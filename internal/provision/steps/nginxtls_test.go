package steps

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/robsonek/berth/internal/config"
	"github.com/robsonek/berth/internal/provision"
	bssh "github.com/robsonek/berth/internal/ssh"
)

// nginxBuildInfo35 is `nginx -V` (stderr) of an nginx that meets the floor —
// the shape Debian 13's and nginx.org's packages print.
const nginxBuildInfo35 = "nginx version: nginx/1.26.3\nbuilt with OpenSSL 3.5.1 1 Jul 2025 (running with OpenSSL 3.5.10 27 Jan 2026)\nTLS SNI support enabled\nconfigure arguments: --with-cc-opt='-g -O2' --with-http_ssl_module\n"

// stubNginxOpenSSLOK answers the OpenSSL-floor probe with an nginx that meets it.
func stubNginxOpenSSLOK(f *bssh.FakeRunner) {
	f.On(nginxBuildInfoCmd, bssh.Result{Stderr: nginxBuildInfo35})
}

func TestNginxOpenSSLFloor(t *testing.T) {
	const head = "nginx version: nginx/1.29.4\n"
	const tail = "TLS SNI support enabled\nconfigure arguments: --with-http_ssl_module\n"
	cases := []struct {
		name    string
		out     string
		wantErr string // "" = meets the floor, else a substring of the shortfall
	}{
		{"debian 13 package", nginxBuildInfo35, ""},
		{"same build and run-time library", head + "built with OpenSSL 3.5.10 27 Jan 2026\n" + tail, ""},
		{"exactly the floor", head + "built with OpenSSL 3.5.0 8 Apr 2025\n" + tail, ""},
		{"newer minor", head + "built with OpenSSL 3.6.1 27 Jan 2026\n" + tail, ""},
		{"newer major", head + "built with OpenSSL 4.0.0 14 Apr 2026\n" + tail, ""},
		{"pre-release suffix", head + "built with OpenSSL 3.5.0-beta1 18 Mar 2025\n" + tail, ""},
		{"built old, runs new", head + "built with OpenSSL 3.0.15 3 Sep 2024 (running with OpenSSL 3.5.10 27 Jan 2026)\n" + tail, ""},
		{"built new, runs old", head + "built with OpenSSL 3.5.1 1 Jul 2025 (running with OpenSSL 3.0.15 3 Sep 2024)\n" + tail, "nginx runs with OpenSSL 3.0"},
		{"too old", head + "built with OpenSSL 3.4.1 11 Feb 2025\n" + tail, "nginx runs with OpenSSL 3.4"},
		{"bookworm", head + "built with OpenSSL 3.0.17 1 Jul 2025\n" + tail, "nginx runs with OpenSSL 3.0"},
		{"old major", head + "built with OpenSSL 1.1.1w 11 Sep 2023\n" + tail, "nginx runs with OpenSSL 1.1"},
		{"libressl", head + "built with LibreSSL 4.1.0\n" + tail, "other than OpenSSL"},
		{"boringssl", head + "built with OpenSSL 1.1.1 (compatible; BoringSSL)\n" + tail, "other than OpenSSL"},
		{"boringssl at run time", head + "built with OpenSSL 1.1.1 (compatible; BoringSSL) (running with BoringSSL)\n" + tail, "cannot read the OpenSSL version"},
		{"run-time library unparseable", head + "built with OpenSSL 3.5.1 1 Jul 2025 (running with OpenSSL)\n" + tail, "cannot read the OpenSSL version"},
		{"no version", head + "built with OpenSSL\n" + tail, "cannot read the OpenSSL version"},
		{"no TLS library", head + "configure arguments: --without-http_ssl_module\n", "names no TLS library"},
		{"empty", "", "names no TLS library"},
		{"not at line start", head + "configure arguments: --with-cc-opt='built with OpenSSL 3.5.1'\n", "names no TLS library"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gap := nginxOpenSSLGap(tc.out)
			if tc.wantErr == "" {
				if gap != "" {
					t.Fatalf("want the floor met, got %q", gap)
				}
				return
			}
			if gap == "" {
				t.Fatalf("want a shortfall containing %q, got none", tc.wantErr)
			}
			if !strings.Contains(gap, tc.wantErr) {
				t.Errorf("shortfall %q does not contain %q", gap, tc.wantErr)
			}
			// Every shortfall says what is required and why.
			for _, want := range []string{"OpenSSL 3.5 or newer", "X25519MLKEM768", "ssl_ecdh_curve"} {
				if !strings.Contains(gap, want) {
					t.Errorf("shortfall %q does not mention %q", gap, want)
				}
			}
		})
	}
}

func TestRequireNginxOpenSSLReadsStderr(t *testing.T) {
	f := bssh.NewFakeRunner()
	stubNginxOpenSSLOK(f)
	if err := requireNginxOpenSSL(context.Background(), f); err != nil {
		t.Fatalf("nginx -V prints to stderr; the probe must read it: %v", err)
	}
}

func TestRequireNginxOpenSSLRefusesAFailedProbe(t *testing.T) {
	f := bssh.NewFakeRunner()
	f.On(nginxBuildInfoCmd, bssh.Result{ExitCode: 127, Stderr: "sh: 1: nginx: not found"})
	err := requireNginxOpenSSL(context.Background(), f)
	if err == nil || !strings.Contains(err.Error(), "cannot verify") {
		t.Fatalf("a failed nginx -V must refuse (cannot verify), got %v", err)
	}
}

func TestRequireNginxOpenSSLPropagatesTransportErrors(t *testing.T) {
	f := bssh.NewFakeRunner()
	boom := errors.New("transport down")
	f.OnError(nginxBuildInfoCmd, boom)
	if err := requireNginxOpenSSL(context.Background(), f); !errors.Is(err, boom) {
		t.Fatalf("want the transport error, got %v", err)
	}
}

// nginxBuildInfo30 is `nginx -V` of an nginx that loads OpenSSL 3.0 —
// classical-only default TLS groups.
const nginxBuildInfo30 = "nginx version: nginx/1.22.1\nbuilt with OpenSSL 3.0.15 3 Sep 2024\nTLS SNI support enabled\nconfigure arguments: --with-http_ssl_module\n"

// stubNginxCheckOtherwiseConverged stubs a debian-source host on which
// everything nginx.Check probes is converged; the caller answers nginx -V.
func stubNginxCheckOtherwiseConverged(t *testing.T, f *bssh.FakeRunner) {
	t.Helper()
	stubGzipConverged(t, f, false)
	f.On("dpkg -s nginx", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	f.On("systemctl is-active nginx", bssh.Result{ExitCode: 0})
	f.On("systemctl is-enabled nginx", bssh.Result{ExitCode: 0})
	stubDefaultsAbsent(f)
	stubNginxRepoAbsent(f)
	f.On(reloadedSinceCmd("nginx", nginxConfPath, nginxGzipPath), bssh.Result{}) // stamp fresh
}

func TestNginxCheckReportsOldOpenSSLAsUnsatisfied(t *testing.T) {
	// Reported, not refused: Apply's install may cure it (a source switch,
	// an upgrade), and a Check error would stop the run and the drift scan.
	cases := []struct {
		name string
		res  bssh.Result
		want string
	}{
		{"openssl 3.0", bssh.Result{Stderr: nginxBuildInfo30}, "nginx runs with OpenSSL 3.0"},
		{"probe fails", bssh.Result{ExitCode: 1, Stderr: "nginx: [emerg] something"}, "cannot verify"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := bssh.NewFakeRunner()
			stubNginxCheckOtherwiseConverged(t, f)
			f.On(nginxBuildInfoCmd, tc.res)
			cr, err := Nginx().Check(context.Background(), provision.RunCtx{}, &config.Server{}, f)
			if err != nil {
				t.Fatalf("Check must report the shortfall, not fail: %v", err)
			}
			if cr.Satisfied {
				t.Fatal("an nginx below the OpenSSL floor must be unsatisfied")
			}
			if !strings.Contains(cr.Reason, tc.want) || !strings.Contains(cr.Reason, "X25519MLKEM768") {
				t.Errorf("Reason %q must name the shortfall (%q) and the hybrid group", cr.Reason, tc.want)
			}
			// status --drift shows Changes, not Reason: the shortfall itself
			// must be there, or it reads like any other nginx drift.
			if len(cr.Changes) == 0 || !strings.HasPrefix(cr.Changes[0], "fix: ") || !strings.Contains(cr.Changes[0], tc.want) {
				t.Errorf("Changes must lead with the observed shortfall (%q); got %v", tc.want, cr.Changes)
			}
		})
	}
}

func TestNginxCheckSatisfiedNeedsTheOpenSSLFloor(t *testing.T) {
	f := bssh.NewFakeRunner()
	stubNginxCheckOtherwiseConverged(t, f)
	stubNginxOpenSSLOK(f)
	cr, err := Nginx().Check(context.Background(), provision.RunCtx{}, &config.Server{}, f)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Fatalf("a converged nginx on OpenSSL 3.5 must be satisfied; got %+v", cr)
	}
	probed := false
	for _, c := range f.Calls() {
		probed = probed || c.Cmd == nginxBuildInfoCmd
	}
	if !probed {
		t.Error("Check must verify the OpenSSL nginx loads on an installed host")
	}
}

func TestNginxCheckPropagatesOpenSSLProbeTransportError(t *testing.T) {
	f := bssh.NewFakeRunner()
	stubNginxCheckOtherwiseConverged(t, f)
	boom := errors.New("transport down")
	f.OnError(nginxBuildInfoCmd, boom)
	if _, err := Nginx().Check(context.Background(), provision.RunCtx{}, &config.Server{}, f); !errors.Is(err, boom) {
		t.Fatalf("a transport failure must stay an error, got %v", err)
	}
}

func TestNginxCheckNeverProbesOpenSSLWithoutNginx(t *testing.T) {
	f := bssh.NewFakeRunner()
	stubGzipFresh(f)
	f.On("dpkg -s nginx", bssh.Result{ExitCode: 1})
	f.On("systemctl is-active nginx", bssh.Result{ExitCode: 3})
	f.On("systemctl is-enabled nginx", bssh.Result{ExitCode: 1})
	stubDefaultsAbsent(f)
	stubNginxRepoAbsent(f)
	if _, err := Nginx().Check(context.Background(), provision.RunCtx{}, &config.Server{}, f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Calls() {
		if c.Cmd == nginxBuildInfoCmd {
			t.Fatal("a host without the nginx package has no nginx to probe")
		}
	}
}

func TestNginxApplyProbesOpenSSLAfterInstallBeforeValidate(t *testing.T) {
	f := bssh.NewFakeRunner()
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y nginx", bssh.Result{})
	f.On("systemctl enable nginx", bssh.Result{})
	stubNginxApplyTail(f)
	if err := Nginx().Apply(context.Background(), provision.RunCtx{}, &config.Server{}, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	idx := map[string]int{}
	for i, c := range f.Calls() {
		if _, seen := idx[c.Cmd]; !seen {
			idx[c.Cmd] = i
		}
	}
	install, probe, validate := idx["DEBIAN_FRONTEND=noninteractive apt-get install -y nginx"], idx[nginxBuildInfoCmd], idx["nginx -t"]
	if _, ok := idx[nginxBuildInfoCmd]; !ok {
		t.Fatal("Apply must verify the OpenSSL nginx loads")
	}
	if !(install < probe && probe < validate) {
		t.Errorf("order must be install → nginx -V → nginx -t; got install=%d probe=%d validate=%d", install, probe, validate)
	}
}

func TestNginxApplyRefusesOldOpenSSLEvenWithForce(t *testing.T) {
	for _, rc := range []provision.RunCtx{{FullRun: true}, {FullRun: true, Force: true}} {
		f := bssh.NewFakeRunner()
		stubNginxApplyTail(f)
		f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y nginx", bssh.Result{})
		f.On("systemctl enable nginx", bssh.Result{})
		f.On(nginxBuildInfoCmd, bssh.Result{Stderr: nginxBuildInfo30}) // overrides the tail's 3.5 answer
		err := Nginx().Apply(context.Background(), rc, &config.Server{}, f)
		if err == nil || !strings.Contains(err.Error(), "OpenSSL 3.0") || !strings.Contains(err.Error(), "X25519MLKEM768") {
			t.Fatalf("Force=%v: Apply must refuse an nginx on OpenSSL 3.0, got %v", rc.Force, err)
		}
		for _, c := range f.Calls() {
			switch c.Cmd {
			case "nginx -t", "systemctl reload nginx", "systemctl start nginx", "systemctl enable nginx", markReloadedCmd("nginx"):
				t.Errorf("Force=%v: refused before berth (re)loads nginx, yet ran %q", rc.Force, c.Cmd)
			}
		}
		for _, w := range f.Writes() {
			t.Errorf("Force=%v: refused before any nginx config write, yet wrote %s", rc.Force, w.Path)
		}
	}
}
