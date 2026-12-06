package steps

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	bssh "github.com/robsonek/berth/internal/ssh"
)

// nginxBuildInfoCmd prints nginx's build information, including the TLS
// library it was built with and — when the shared libssl loaded at run time
// differs from the build headers — the one it runs with. nginx writes it to
// stderr.
const nginxBuildInfoCmd = "nginx -V"

// minNginxOpenSSL is the oldest OpenSSL nginx may run with. OpenSSL 3.5 is the
// first release whose DEFAULT TLS 1.3 group list puts the hybrid post-quantum
// X25519MLKEM768 first. berth's vhosts deliberately set no ssl_ecdh_curve, so
// nginx keeps OpenSSL's default list; on an older OpenSSL that list is
// classical only and every TLS session could be recorded now and decrypted by
// a future quantum computer. Debian 13 ships OpenSSL 3.5, and both nginx
// sources berth installs (Debian's and nginx.org's) link it dynamically.
var minNginxOpenSSL = [2]int{3, 5}

var (
	// reNginxBuiltWith matches nginx -V's "built with <lib> X.Y.Z …" line.
	reNginxBuiltWith = regexp.MustCompile(`(?m)^built with ([^\s(]+) (\d+)\.(\d+)\.(\d+).*$`)
	// reNginxRunningWith matches the "(running with <lib> X.Y.Z …" suffix nginx
	// adds to that line when the run-time library text differs from the
	// build-time one.
	reNginxRunningWith = regexp.MustCompile(`\(running with ([^\s(]+) (\d+)\.(\d+)\.(\d+)`)
)

// nginxTLSLibrary reports the TLS library nginx runs with, read from `nginx -V`
// output: the "(running with …)" suffix when nginx prints one, else the
// "built with …" line. line is the whole "built with" line (for messages);
// ok is false when there is no such line or no parseable version on it.
func nginxTLSLibrary(out string) (line, lib string, major, minor int, ok bool) {
	built := reNginxBuiltWith.FindStringSubmatch(out)
	if built == nil {
		for l := range strings.SplitSeq(out, "\n") {
			if strings.HasPrefix(l, "built with ") {
				return strings.TrimSpace(l), "", 0, 0, false
			}
		}
		return "", "", 0, 0, false
	}
	line = strings.TrimSpace(built[0])
	m := built[1:]
	if strings.Contains(line, "(running with ") {
		run := reNginxRunningWith.FindStringSubmatch(line)
		if run == nil {
			// The run-time library differs from the build one and names no
			// version this parser understands (e.g. BoringSSL).
			return line, "", 0, 0, false
		}
		m = run[1:]
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	return line, m[0], major, minor, true
}

// nginxOpenSSLRequirement is the requirement and its reason, appended to every
// shortfall message.
func nginxOpenSSLRequirement() string {
	return fmt.Sprintf("berth requires nginx to run with OpenSSL %d.%d or newer, whose default TLS 1.3 groups put the hybrid post-quantum X25519MLKEM768 first (berth sets no ssl_ecdh_curve, so nginx uses OpenSSL's default list); Debian 13 ships OpenSSL 3.5 and both nginx sources berth installs (nginx.source debian or nginx) link it — replace this nginx with one of those packages",
		minNginxOpenSSL[0], minNginxOpenSSL[1])
}

// nginxOpenSSLGap returns "" when `nginx -V` output shows nginx running with
// OpenSSL minNginxOpenSSL or newer, and otherwise what it found — including
// when the output cannot tell (an nginx without TLS support, another TLS
// library, an unparseable version).
func nginxOpenSSLGap(out string) string {
	why := nginxOpenSSLRequirement()
	line, lib, major, minor, ok := nginxTLSLibrary(out)
	switch {
	case line == "":
		return "nginx -V names no TLS library (nginx built without TLS support?); " + why
	case !ok:
		return fmt.Sprintf("cannot read the OpenSSL version nginx runs with from %q; %s", line, why)
	case lib != "OpenSSL" || strings.Contains(line, "(compatible;"):
		return fmt.Sprintf("nginx runs with a TLS library other than OpenSSL (%q); %s", line, why)
	case major < minNginxOpenSSL[0] || (major == minNginxOpenSSL[0] && minor < minNginxOpenSSL[1]):
		return fmt.Sprintf("nginx runs with OpenSSL %d.%d (%q); %s", major, minor, line, why)
	}
	return ""
}

// nginxOpenSSLShortfall probes `nginx -V` — read-only: nginx prints its build
// information and exits before it opens a log or reads its config — and
// returns "" when the nginx binary loads OpenSSL minNginxOpenSSL or newer, or
// why it does not (a failed probe included: it cannot verify). Only a
// transport failure is an error. What it observes is the binary: a master
// started before a libssl upgrade keeps its old library until a restart (the
// restarts step handles that on a full run).
func nginxOpenSSLShortfall(ctx context.Context, r bssh.Runner) (string, error) {
	res, err := r.Run(ctx, nginxBuildInfoCmd, nil)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return fmt.Sprintf("nginx -V failed (exit %d: %s), cannot verify the OpenSSL nginx runs with; %s", res.ExitCode, strings.TrimSpace(res.Stderr), nginxOpenSSLRequirement()), nil
	}
	return nginxOpenSSLGap(res.Stdout + "\n" + res.Stderr), nil
}

// requireNginxOpenSSL is Apply's form of nginxOpenSSLShortfall: a shortfall is
// a hard error. Check only reports it (unsatisfied), because Apply's install
// may cure it (a source switch, an upgrade); once Apply has installed nginx,
// what remains is refused. Not --force-able: the requirement is what keeps
// the hybrid post-quantum key exchange on, not a question of who owns a file.
func requireNginxOpenSSL(ctx context.Context, r bssh.Runner) error {
	why, err := nginxOpenSSLShortfall(ctx, r)
	if err != nil {
		return err
	}
	if why != "" {
		return errors.New(why)
	}
	return nil
}
