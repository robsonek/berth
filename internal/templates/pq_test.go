package templates

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// reNginxDirective matches one nginx directive by name: its arguments up to
// the terminating semicolon. Template actions ({{ … }}) count as arguments.
func reNginxDirective(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^[ \t]*` + name + `[ \t]+([^;]*);`)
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
// group for clients without post-quantum support.
func hybridFirstWithFallback(value string) bool {
	if value == "auto" {
		return true
	}
	groups := strings.Split(value, ":")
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
