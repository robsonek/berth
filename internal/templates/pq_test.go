package templates

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// reNginxDirective matches one nginx directive by name wherever a directive
// can start — at a line start or after `;`, `{` or `}`, so a second directive
// on the same line is found too — and captures its arguments up to (not
// including) the terminating semicolon, which stays available as the next
// directive's boundary. nginx separates a directive's name and arguments by
// any whitespace, newlines included, so the scan does too. Template actions
// ({{ … }}) count as arguments.
func reNginxDirective(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)(?:^|[;{}])\s*` + name + `\s+([^;]*)`)
}

func TestReNginxDirectiveFindsEveryDirective(t *testing.T) {
	src := "    ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519;\nserver { ssl_ecdh_curve auto; }\n# ssl_ecdh_curve commented;\n    ssl_ecdh_curve\n        prime256v1;\n"
	got := reNginxDirective("ssl_ecdh_curve").FindAllStringSubmatch(src, -1)
	var values []string
	for _, m := range got {
		values = append(values, strings.TrimSpace(m[1]))
	}
	if strings.Join(values, ",") != "X25519,auto,prime256v1" {
		t.Errorf("want [X25519 auto prime256v1] (a comment is not a directive; a value may follow on the next line), got %q", values)
	}
	if p := reNginxDirective("ssl_protocols").FindAllStringSubmatch(src, -1); len(p) != 1 {
		t.Errorf("want one ssl_protocols, got %q", p)
	}
}

// pqSources returns every template source and every rendered golden, so the
// rule below holds for what is written as well as for what is rendered.
func pqSources(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := fs.WalkDir(files, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(files, path)
		out[path] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	goldens, err := filepath.Glob(filepath.Join("testdata", "*.golden"))
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range goldens {
		b, err := os.ReadFile(g)
		if err != nil {
			t.Fatal(err)
		}
		out[g] = string(b)
	}
	return out
}

// classicalGroups are the TLS groups a client without post-quantum support
// can still agree on.
var classicalGroups = map[string]bool{"X25519": true, "X448": true, "prime256v1": true, "secp256r1": true, "secp384r1": true, "secp521r1": true}

// hybridFirstWithFallback reports whether an ssl_ecdh_curve value keeps the
// hybrid post-quantum key exchange: `auto` (OpenSSL's default list), or an
// explicit list that leads with X25519MLKEM768 and still names a classical
// group for clients without post-quantum support. It reads OpenSSL 3.5's
// group-list syntax: `:` separates groups, `/` separates preference tuples,
// a `?` or `*` prefix marks a group optional or as a key share. A `-` prefix
// removes a group from the list; a value using it is never accepted, since
// it can take back the hybrid group the list named first.
func hybridFirstWithFallback(value string) bool {
	if value == "auto" {
		return true
	}
	var groups []string
	for _, tuple := range strings.Split(value, "/") {
		for _, g := range strings.Split(tuple, ":") {
			g = strings.TrimSpace(g)
			if strings.HasPrefix(g, "-") {
				return false
			}
			groups = append(groups, strings.TrimLeft(g, "?*"))
		}
	}
	if groups[0] != "X25519MLKEM768" {
		return false
	}
	for _, g := range groups[1:] {
		if classicalGroups[g] {
			return true
		}
	}
	return false
}

func TestHybridFirstWithFallback(t *testing.T) {
	for value, want := range map[string]bool{
		"auto":                                    true,
		"X25519MLKEM768:X25519:prime256v1":        true,
		"X25519MLKEM768:secp384r1":                true,
		"X25519:prime256v1":                       false, // classical only
		"prime256v1":                              false,
		"X25519:X25519MLKEM768":                   false, // hybrid not preferred
		"X25519MLKEM768":                          false, // no fallback for classical clients
		"X25519MLKEM768:SecP256r1MLKEM768":        false,
		"X25519MLKEM768:X25519:-X25519MLKEM768":   false, // the removal takes the hybrid group back
		"X25519MLKEM768/X25519":                   true,  // hybrid tuple first, classical tuple second
		"?*X25519MLKEM768 / ?*X25519:?secp256r1":  true,  // OpenSSL 3.5's default list, spelled out
		"X25519/X25519MLKEM768":                   false, // classical tuple first
		"{{ .Curves }}":                           false, // a template action is not a reviewed value
		"X25519MLKEM768:X25519:{{ .MoreCurves }}": true,
	} {
		if got := hybridFirstWithFallback(value); got != want {
			t.Errorf("hybridFirstWithFallback(%q) = %v, want %v", value, got, want)
		}
	}
}

// TestNginxKeepsHybridPostQuantumKeyExchange guards the TLS key exchange of
// the vhosts berth writes. They set no ssl_ecdh_curve, so nginx uses OpenSSL's
// default group list — with OpenSSL 3.5+, which the nginx step requires, that
// list leads with the hybrid post-quantum X25519MLKEM768. A classical-only
// ssl_ecdh_curve (the usual "hardening" line, e.g. X25519:prime256v1) would
// switch that off for every site. Any ssl_ecdh_curve must therefore be `auto`
// or lead with X25519MLKEM768 and keep a classical fallback, and TLS 1.3 —
// the only version that carries it — must stay enabled wherever ssl_protocols
// is set.
func TestNginxKeepsHybridPostQuantumKeyExchange(t *testing.T) {
	curve := reNginxDirective("ssl_ecdh_curve")
	protocols := reNginxDirective("ssl_protocols")
	sawProtocols := false
	for name, src := range pqSources(t) {
		for _, m := range curve.FindAllStringSubmatch(src, -1) {
			if !hybridFirstWithFallback(strings.TrimSpace(m[1])) {
				t.Errorf("%s: %q drops the hybrid post-quantum key exchange: use auto, or lead with X25519MLKEM768 and keep a classical group", name, strings.TrimSpace(m[0]))
			}
		}
		for _, m := range protocols.FindAllStringSubmatch(src, -1) {
			sawProtocols = true
			if !strings.Contains(" "+m[1]+" ", " TLSv1.3 ") {
				t.Errorf("%s: %q disables TLS 1.3, the only version with a hybrid post-quantum key exchange", name, strings.TrimSpace(m[0]))
			}
		}
	}
	if !sawProtocols {
		t.Error("no ssl_protocols directive found in any template or golden; the scan is not looking where the vhosts are")
	}
}
