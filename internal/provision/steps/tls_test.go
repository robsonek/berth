package steps

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/robsonek/berth/internal/config"
	"github.com/robsonek/berth/internal/provision"
	bssh "github.com/robsonek/berth/internal/ssh"
)

func tlsServer() *config.Server {
	return &config.Server{
		Host: "203.0.113.10",
		PHP:  config.PHP{Version: "8.4", Source: "auto"},
		Sites: []config.Site{{
			Domain:     "app.example.com",
			DeployPath: "/var/www/myapp",
			SSL:        true,
			SSLEmail:   "ops@example.com",
		}},
	}
}

// withResolver swaps the DNS resolver for the duration of a test.
func withResolver(t *testing.T, fn func(host string) ([]string, error)) {
	t.Helper()
	old := resolveA
	resolveA = fn
	t.Cleanup(func() { resolveA = old })
}

func TestTLSRequiresSite(t *testing.T) {
	if got := TLS().Requires(); len(got) != 1 || got[0] != "site" {
		t.Fatalf("Requires() = %v, want [site]", got)
	}
}

// certbotCertsOutput mimics `certbot certificates` for a domain with the given
// expiry.
func certbotCertsOutput(domain string, expiry time.Time) string {
	return "Found the following certs:\n" +
		"  Certificate Name: " + domain + "\n" +
		"    Domains: " + domain + "\n" +
		"    Expiry Date: " + expiry.Format("2006-01-02 15:04:05-07:00") + " (VALID: 60 days)\n"
}

// certbotStagingCertsOutput mimics `certbot certificates` for a staging
// (test) certificate: certbot flags those with TEST_CERT in the expiry
// annotation.
func certbotStagingCertsOutput(domain string, expiry time.Time) string {
	return "Found the following certs:\n" +
		"  Certificate Name: " + domain + "\n" +
		"    Domains: " + domain + "\n" +
		"    Expiry Date: " + expiry.Format("2006-01-02 15:04:05-07:00") + " (INVALID: TEST_CERT)\n"
}

func TestTLSCheckSatisfiedWhenValidCertPresent(t *testing.T) {
	s := tlsServer()
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{
		ExitCode: 0,
		Stdout:   certbotCertsOutput(s.Sites[0].Domain, time.Now().Add(60*24*time.Hour)),
	})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	hookStub(t, f)
	f.On("systemctl is-active certbot.timer", bssh.Result{ExitCode: 0, Stdout: "active\n"})
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("expected satisfied when a valid non-near-expiry cert exists; got %+v", cr)
	}
}

func TestTLSCheckUnsatisfiedWhenNoCert(t *testing.T) {
	s := tlsServer()
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: "No certificates found.\n"})
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("expected unsatisfied when no cert exists")
	}
}

func TestTLSCheckUnsatisfiedWhenNearExpiry(t *testing.T) {
	s := tlsServer()
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{
		ExitCode: 0,
		Stdout:   certbotCertsOutput(s.Sites[0].Domain, time.Now().Add(5*24*time.Hour)),
	})
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("expected unsatisfied when the cert is near expiry")
	}
}

func TestTLSApplyShortCircuitsOnValidCert(t *testing.T) {
	s := tlsServer()
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{
		ExitCode: 0,
		Stdout:   certbotCertsOutput(s.Sites[0].Domain, time.Now().Add(60*24*time.Hour)),
	})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1}) // hook write-guard: absent
	f.On("systemctl enable --now certbot.timer", bssh.Result{ExitCode: 0})
	// No certbot certonly, install, or reload stubbed: a present valid cert must
	// short-circuit Apply entirely.
	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	for _, c := range f.Calls() {
		if strings.Contains(c.Cmd, "certonly") {
			t.Error("Apply must short-circuit on a present valid cert (no certonly)")
		}
	}
}

// orderedRunner wraps a FakeRunner and appends every Run command and WriteFile
// path to ONE shared event slice, so cross-channel ordering (a write relative
// to the commands around it) can be asserted — FakeRunner.Calls() orders only
// Run, and a stamp invalidate moved AFTER the vhost write would still pass a
// Calls()-based check. (Pattern precedent: envWriteSpy in database_test.go.)
type orderedRunner struct {
	*bssh.FakeRunner
	events []string
}

func (o *orderedRunner) Run(ctx context.Context, cmd string, stdin []byte) (bssh.Result, error) {
	o.events = append(o.events, "run:"+cmd)
	return o.FakeRunner.Run(ctx, cmd, stdin)
}

func (o *orderedRunner) WriteFile(ctx context.Context, spec bssh.FileSpec) error {
	o.events = append(o.events, "write:"+spec.Path)
	return o.FakeRunner.WriteFile(ctx, spec)
}

func TestTLSApplyUsesWebrootAndIssuesCert(t *testing.T) {
	s := tlsServer()
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: "No certificates found.\n"})
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	certonly := "certbot certonly --webroot -w /var/www/berth-acme/app.example.com -d app.example.com --cert-name app.example.com --agree-tos -m 'ops@example.com' --non-interactive --server https://acme-v02.api.letsencrypt.org/directory"
	f.On(certonly, bssh.Result{ExitCode: 0})
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{}) // swap invalidates first
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	f.On(markReloadedCmd("nginx"), bssh.Result{})
	f.On("systemctl enable --now certbot.timer", bssh.Result{})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1}) // hook write-guard: absent
	spy := &orderedRunner{FakeRunner: f}

	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, spy); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	var sawWebroot, sawHTTPSWrite bool
	for _, c := range f.Calls() {
		if strings.Contains(c.Cmd, "certonly") && strings.Contains(c.Cmd, "--webroot -w /var/www/berth-acme/app.example.com") {
			sawWebroot = true
		}
	}
	for _, w := range f.Writes() {
		if w.Path == nginxAvailablePath(s.Sites[0].Domain) && strings.Contains(string(w.Content), "listen 443") {
			sawHTTPSWrite = true
		}
	}
	if !sawWebroot {
		t.Error("expected certbot certonly --webroot against the ACME webroot")
	}
	if !sawHTTPSWrite {
		t.Error("expected the 443 nginx_https server block to be written")
	}
	// The swap participates in the transactional reload-stamp contract:
	// invalidate BEFORE the 443 vhost write, validate, reload, and mark only
	// after — otherwise a crash mid-swap could leave the stamp blessing a
	// running nginx that never loaded the 443 block. Asserted on the spy's
	// single event stream so the write's position is pinned too.
	idx := func(want string) int {
		for i, e := range spy.events {
			if e == want {
				return i
			}
		}
		return -1
	}
	invalidate := idx("run:rm -f " + shQuote("/var/lib/berth/nginx.reloaded"))
	write := idx("write:" + nginxAvailablePath(s.Sites[0].Domain))
	validate := idx("run:nginx -t")
	reload := idx("run:systemctl reload nginx")
	mark := idx("run:" + markReloadedCmd("nginx"))
	if invalidate < 0 || write < 0 || validate < 0 || reload < 0 || mark < 0 {
		t.Fatalf("missing swap events; invalidate=%d write=%d validate=%d reload=%d mark=%d\nevents: %v",
			invalidate, write, validate, reload, mark, spy.events)
	}
	if !(invalidate < write && write < validate && validate < reload && reload < mark) {
		t.Errorf("want invalidate < vhost write < nginx -t < reload < mark; got invalidate=%d write=%d validate=%d reload=%d mark=%d",
			invalidate, write, validate, reload, mark)
	}
}

func TestTLSApplyHonorsStagingFlag(t *testing.T) {
	s := tlsServer()
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: "No certificates found.\n"})
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	certonly := "certbot certonly --webroot -w /var/www/berth-acme/app.example.com -d app.example.com --cert-name app.example.com --agree-tos -m 'ops@example.com' --non-interactive --staging"
	f.On(certonly, bssh.Result{ExitCode: 0})
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	f.On(markReloadedCmd("nginx"), bssh.Result{})
	f.On("systemctl enable --now certbot.timer", bssh.Result{})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1}) // hook write-guard: absent

	if err := TLS().Apply(context.Background(), provision.RunCtx{SSLStaging: true}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	var sawStaging bool
	for _, c := range f.Calls() {
		if strings.Contains(c.Cmd, "certonly") && strings.Contains(c.Cmd, "--staging") {
			sawStaging = true
		}
	}
	if !sawStaging {
		t.Error("expected --staging to be appended when rc.SSLStaging is set")
	}
}

func TestParseCertStatus(t *testing.T) {
	const expiry = "2026-08-01 12:00:00+00:00"
	cases := map[string]struct {
		annotation string
		wantTest   bool
	}{
		"production valid": {" (VALID: 60 days)", false},
		"staging":          {" (INVALID: TEST_CERT)", true},
		"staging combined": {" (INVALID: TEST_CERT, EXPIRED)", true},
		"no annotation":    {"", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out := "Found the following certs:\n" +
				"  Certificate Name: app.example.com\n" +
				"    Domains: app.example.com\n" +
				"    Expiry Date: " + expiry + tc.annotation + "\n"
			got, testCert, ok := parseCertStatus(out, "app.example.com")
			if !ok {
				t.Fatal("expected ok=true")
			}
			want, _ := time.Parse("2006-01-02 15:04:05-07:00", expiry)
			if !got.Equal(want) {
				t.Errorf("expiry = %v, want %v", got, want)
			}
			if testCert != tc.wantTest {
				t.Errorf("testCert = %v, want %v", testCert, tc.wantTest)
			}
		})
	}
}

func TestParseCertStatusMatchesLineageNameNotSAN(t *testing.T) {
	// Two lineages carry the SAN; only the one whose Certificate Name equals
	// the domain (the /live/<domain> lineage nginx serves) must be selected,
	// regardless of block order.
	staging := "  Certificate Name: app.example.com\n    Domains: app.example.com\n    Expiry Date: 2026-08-01 12:00:00+00:00 (INVALID: TEST_CERT)\n"
	other := "  Certificate Name: app.example.com-0001\n    Domains: app.example.com\n    Expiry Date: 2027-01-01 12:00:00+00:00 (VALID: 200 days)\n"
	for _, out := range []string{"Found:\n" + staging + other, "Found:\n" + other + staging} {
		_, testCert, ok := parseCertStatus(out, "app.example.com")
		if !ok || !testCert {
			t.Errorf("must select the app.example.com lineage (testCert=true); got ok=%v testCert=%v", ok, testCert)
		}
	}
}

func TestParseCertStatusRejectsExactNameWithoutSAN(t *testing.T) {
	// A lineage named exactly app.example.com but issued for a different SAN
	// must NOT be accepted (nginx would serve a hostname-invalid cert).
	out := "Found:\n  Certificate Name: app.example.com\n    Domains: other.example.com\n    Expiry Date: 2027-01-01 12:00:00+00:00 (VALID: 200 days)\n"
	if _, _, ok := parseCertStatus(out, "app.example.com"); ok {
		t.Error("a lineage whose Domains omit the requested SAN must be rejected")
	}
}

func TestTLSCheckReplacesStagingCertOnProductionRun(t *testing.T) {
	s := tlsServer()
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: certbotStagingCertsOutput(s.Sites[0].Domain, time.Now().Add(60*24*time.Hour))})
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Fatal("a staging cert under a production run must be unsatisfied")
	}
	if !strings.Contains(cr.Reason, "staging certificate") {
		t.Errorf("Reason %q should name the staging certificate", cr.Reason)
	}
}

func TestTLSCheckAcceptsStagingCertUnderStagingRun(t *testing.T) {
	s := tlsServer()
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: certbotStagingCertsOutput(s.Sites[0].Domain, time.Now().Add(60*24*time.Hour))})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	hookStub(t, f)
	f.On("systemctl is-active certbot.timer", bssh.Result{ExitCode: 0, Stdout: "active\n"})
	cr, err := TLS().Check(context.Background(), provision.RunCtx{SSLStaging: true}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("a valid staging cert under --ssl-staging must satisfy Check; got %+v", cr)
	}
}

func TestTLSApplyForceRenewsStagingCertOnProductionRun(t *testing.T) {
	s := tlsServer()
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: certbotStagingCertsOutput(s.Sites[0].Domain, time.Now().Add(60*24*time.Hour))})
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	certonly := "certbot certonly --webroot -w /var/www/berth-acme/app.example.com -d app.example.com --cert-name app.example.com --agree-tos -m 'ops@example.com' --non-interactive --server https://acme-v02.api.letsencrypt.org/directory --force-renewal"
	f.On(certonly, bssh.Result{ExitCode: 0})
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	f.On(markReloadedCmd("nginx"), bssh.Result{})
	f.On("systemctl enable --now certbot.timer", bssh.Result{})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1})
	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	var sawReissue bool
	for _, c := range f.Calls() {
		if strings.Contains(c.Cmd, "certonly") {
			sawReissue = true
			if !strings.Contains(c.Cmd, "--force-renewal") {
				t.Errorf("certonly must carry --force-renewal when replacing a staging cert; got %q", c.Cmd)
			}
			if !strings.Contains(c.Cmd, "--server https://acme-v02.api.letsencrypt.org/directory") {
				t.Errorf("the replacement must select the production CA explicitly; got %q", c.Cmd)
			}
			if strings.Contains(c.Cmd, "--staging") {
				t.Errorf("the production replacement must not pass --staging; got %q", c.Cmd)
			}
		}
	}
	if !sawReissue {
		t.Error("expected a certonly re-issue for the staging certificate")
	}
}

func TestTLSApplyLeavesProductionCertUnderStagingRun(t *testing.T) {
	// A production cert (valid OR near expiry) must never be replaced by a
	// staging run — certbot.timer renews it against production on its own.
	for name, expiry := range map[string]time.Time{
		"valid":       time.Now().Add(60 * 24 * time.Hour),
		"near expiry": time.Now().Add(5 * 24 * time.Hour),
	} {
		t.Run(name, func(t *testing.T) {
			s := tlsServer()
			f := bssh.NewFakeRunner()
			stubNoTLSOrphans(f)
			f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: certbotCertsOutput(s.Sites[0].Domain, expiry)})
			f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
			f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1})
			f.On("systemctl enable --now certbot.timer", bssh.Result{ExitCode: 0})
			if err := TLS().Apply(context.Background(), provision.RunCtx{SSLStaging: true}, s, f); err != nil {
				t.Fatalf("Apply() error = %v", err)
			}
			for _, c := range f.Calls() {
				if strings.Contains(c.Cmd, "certonly") {
					t.Errorf("a production cert must never be issued/replaced by a staging run; ran %q", c.Cmd)
				}
			}
		})
	}
}

func TestTLSApplyRefusesStagingReplacementOnDNSMismatch(t *testing.T) {
	s := tlsServer()
	// Host-aware resolver so the domain and the host do NOT share an address
	// (a flat stub would make them intersect and read as a match).
	withResolver(t, func(host string) ([]string, error) {
		if host == s.Sites[0].Domain {
			return []string{"198.51.100.1"}, nil
		}
		return []string{s.Host}, nil
	})
	f := bssh.NewFakeRunner()
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: certbotStagingCertsOutput(s.Sites[0].Domain, time.Now().Add(60*24*time.Hour))})
	err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil || !strings.Contains(err.Error(), "does not resolve") {
		t.Fatalf("Apply() = %v, want a hard error refusing to leave a staging cert when DNS does not point at the host", err)
	}
}

func TestTLSApplyErrorsOnDNSMismatchForExistingCertRenewal(t *testing.T) {
	// An existing production cert due for renewal (found=true, valid=false)
	// with a DNS mismatch must fail loudly rather than skip-and-report-Applied.
	s := tlsServer()
	withResolver(t, func(host string) ([]string, error) {
		if host == s.Sites[0].Domain {
			return []string{"198.51.100.1"}, nil
		}
		return []string{s.Host}, nil
	})
	f := bssh.NewFakeRunner()
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: certbotCertsOutput(s.Sites[0].Domain, time.Now().Add(5*24*time.Hour))})
	err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil || !strings.Contains(err.Error(), "does not resolve") {
		t.Fatalf("Apply() = %v, want a hard error when an existing cert cannot be renewed due to DNS mismatch", err)
	}
}

func TestTLSApplyErrorsOnExpiredProductionCertUnderStagingRun(t *testing.T) {
	// A staging run must not touch a production cert — but an already-expired
	// one it cannot repair, so that is a loud error, not a silent Satisfied.
	s := tlsServer()
	expiredProd := "Found:\n  Certificate Name: app.example.com\n    Domains: app.example.com\n    Expiry Date: " +
		time.Now().Add(-24*time.Hour).Format("2006-01-02 15:04:05-07:00") + " (INVALID: EXPIRED)\n"
	f := bssh.NewFakeRunner()
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: expiredProd})
	err := TLS().Apply(context.Background(), provision.RunCtx{SSLStaging: true}, s, f)
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("Apply() = %v, want a hard error: a staging run cannot renew an expired production cert", err)
	}
}

func TestDNSPointsAtHostHostnameHost(t *testing.T) {
	// config.Host may be a hostname, not just an IP literal. The preflight must
	// resolve both sides and compare their address sets, not string-match the
	// domain's resolved IPs against the hostname.
	withResolver(t, func(host string) ([]string, error) {
		switch host {
		case "app.example.com", "vps.example.net":
			return []string{"203.0.113.10"}, nil
		case "other.example.net":
			return []string{"198.51.100.1"}, nil
		}
		return nil, nil
	})
	if !dnsPointsAtHost("app.example.com", "vps.example.net") {
		t.Error("domain and hostname host resolving to the same IP must match")
	}
	if dnsPointsAtHost("app.example.com", "other.example.net") {
		t.Error("domain and hostname host resolving to different IPs must not match")
	}
}

func TestTLSApplySkipsOnDNSMismatch(t *testing.T) {
	s := tlsServer()
	// The domain resolves to a different IP than the server host.
	withResolver(t, func(host string) ([]string, error) {
		if host == s.Sites[0].Domain {
			return []string{"198.51.100.1"}, nil
		}
		return []string{s.Host}, nil
	})
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: "No certificates found.\n"})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 1}) // never installed: issuance was DNS-skipped
	// install/certonly are NOT stubbed: a DNS mismatch must skip issuance.
	var warned, unconverged []string
	rc := provision.RunCtx{
		Warn:            func(msg string) { warned = append(warned, msg) },
		NoteUnconverged: func(reason string) { unconverged = append(unconverged, reason) },
	}
	if err := TLS().Apply(context.Background(), rc, s, f); err != nil {
		t.Fatalf("Apply() should skip (not error) on DNS mismatch; got %v", err)
	}
	// The skip surfaces through the warning channel (renderer-visible), not a
	// raw fmt.Printf that bypasses both renderers.
	if len(warned) != 1 || !strings.Contains(warned[0], "does not resolve") || !strings.Contains(warned[0], s.Sites[0].Domain) {
		t.Errorf("want one warning naming the unresolved domain, got %q", warned)
	}
	// Skipping issuance knowingly leaves the run unconverged: the terminal
	// manifest step must be able to withhold its attestation.
	if len(unconverged) != 1 || !strings.Contains(unconverged[0], s.Sites[0].Domain) || !strings.Contains(unconverged[0], "does not resolve") {
		t.Errorf("DNS-skip must mark the run unconverged with a matching reason, got %q", unconverged)
	}
	for _, c := range f.Calls() {
		if strings.Contains(c.Cmd, "certonly") {
			t.Error("certbot must not run when DNS does not point at the host")
		}
	}
	for _, w := range f.Writes() {
		if w.Path == certbotDeployHookPath {
			t.Error("hook must not be written on a DNS-skipped box where certbot was never installed")
		}
	}
}

func TestTLSSelfSignedIssuesWithoutCertbotOrDNS(t *testing.T) {
	s := tlsServer()
	s.Sites[0].SSLMode = "selfsigned"
	site := s.Sites[0]
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	// No cert yet.
	f.On("test -e "+shQuote(certFullchainPath(site)), bssh.Result{ExitCode: 1})
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y openssl", bssh.Result{})
	f.On("install -d -m 0755 "+shQuote(certDir(site)), bssh.Result{})
	openssl := fmt.Sprintf("openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout %s -out %s -subj %s -addext %s",
		shQuote(certKeyPath(site)), shQuote(certFullchainPath(site)), shQuote("/CN="+site.Domain), shQuote("subjectAltName=DNS:"+site.Domain))
	f.On(openssl, bssh.Result{})
	f.On("chmod 600 "+shQuote(certKeyPath(site)), bssh.Result{})
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{})
	f.On("nginx -t", bssh.Result{})
	f.On("systemctl reload nginx", bssh.Result{})
	f.On(markReloadedCmd("nginx"), bssh.Result{})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1}) // no lingering hook

	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	for _, c := range f.Calls() {
		if strings.Contains(c.Cmd, "certbot") || strings.Contains(c.Cmd, "certonly") {
			t.Errorf("self-signed mode must not invoke certbot; got %q", c.Cmd)
		}
	}
	// The 443 block must be written, pointing at the self-signed cert dir.
	var wroteHTTPS bool
	for _, w := range f.Writes() {
		if w.Path == nginxAvailablePath(site.Domain) && strings.Contains(string(w.Content), certFullchainPath(site)) {
			wroteHTTPS = true
		}
	}
	if !wroteHTTPS {
		t.Error("expected the 443 block to be written pointing at the self-signed cert")
	}
}

func TestTLSSelfSignedCertValidUsesOpenssl(t *testing.T) {
	s := tlsServer()
	s.Sites[0].SSLMode = "selfsigned"
	site := s.Sites[0]
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("test -e "+shQuote(certFullchainPath(site)), bssh.Result{ExitCode: 0})
	f.On(fmt.Sprintf("openssl x509 -checkend %d -noout -in %s", int(certRenewWindow.Seconds()), shQuote(certFullchainPath(site))), bssh.Result{ExitCode: 0})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1}) // no lingering hook
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("self-signed cert valid beyond the window should be satisfied; got %+v", cr)
	}
}

// hookStub stubs the deploy-hook `cat` probe with the desired managed content.
func hookStub(t *testing.T, f *bssh.FakeRunner) {
	t.Helper()
	hook, err := renderCertbotDeployHook()
	if err != nil {
		t.Fatal(err)
	}
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 0, Stdout: string(hook)})
}

func TestTLSCheckUnsatisfiedWhenDeployHookMissing(t *testing.T) {
	s := tlsServer()
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{
		ExitCode: 0,
		Stdout:   certbotCertsOutput(s.Sites[0].Domain, time.Now().Add(60*24*time.Hour)),
	})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1}) // absent
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("valid certs but no renewal deploy hook must be unsatisfied (renewals would never reload nginx)")
	}
}

func TestTLSCheckAbortsOnForeignDeployHook(t *testing.T) {
	s := tlsServer()
	stubs := func() *bssh.FakeRunner {
		f := bssh.NewFakeRunner()
		stubNoTLSOrphans(f)
		f.On("certbot certificates", bssh.Result{
			ExitCode: 0,
			Stdout:   certbotCertsOutput(s.Sites[0].Domain, time.Now().Add(60*24*time.Hour)),
		})
		f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
		f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 0, Stdout: "service apache2 reload\n"}) // no marker
		return f
	}
	if _, err := TLS().Check(context.Background(), provision.RunCtx{}, s, stubs()); err == nil || !strings.Contains(err.Error(), "not managed by berth") {
		t.Fatalf("foreign hook must abort without --force; got %v", err)
	}
	cr, err := TLS().Check(context.Background(), provision.RunCtx{Force: true}, s, stubs())
	if err != nil {
		t.Fatalf("with --force the foreign hook is reported unsatisfied, not an error; got %v", err)
	}
	if cr.Satisfied {
		t.Error("foreign hook under --force must be unsatisfied (Apply overwrites it)")
	}
}

func TestTLSApplyWritesDeployHook(t *testing.T) {
	s := tlsServer()
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	// Valid cert: the per-site loop short-circuits; the hook must be written anyway.
	f.On("certbot certificates", bssh.Result{
		ExitCode: 0,
		Stdout:   certbotCertsOutput(s.Sites[0].Domain, time.Now().Add(60*24*time.Hour)),
	})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1}) // hook write-guard: absent
	f.On("systemctl enable --now certbot.timer", bssh.Result{ExitCode: 0})
	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	var hook *bssh.FileSpec
	writes := f.Writes()
	for i := range writes {
		if writes[i].Path == certbotDeployHookPath {
			hook = &writes[i]
		}
	}
	if hook == nil {
		t.Fatal("Apply must write the renewal deploy hook even when all certs are already valid")
	}
	if hook.Mode != 0o755 || hook.Owner != "root" || hook.Group != "root" || !hook.Sudo {
		t.Errorf("hook must be root:root 0755 sudo; got %+v", hook)
	}
	body := string(hook.Content)
	if !strings.HasPrefix(body, managedMarker+"\n") {
		t.Errorf("hook must start with the managed marker:\n%s", body)
	}
	if !strings.Contains(body, "nginx -t\nsystemctl reload nginx\n") {
		t.Errorf("hook must validate then reload nginx:\n%s", body)
	}
	if strings.Contains(body, "pipefail") || strings.Contains(body, "#!") {
		t.Errorf("hook must be strict POSIX sh with no shebang (marker is byte 0):\n%s", body)
	}
}

func TestTLSCheckUnsatisfiedWhenCertbotTimerInactive(t *testing.T) {
	s := tlsServer()
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	// A valid production cert exists (per-site loop short-circuits)...
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: certbotCertsOutput(s.Sites[0].Domain, time.Now().Add(60*24*time.Hour))})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	hookStub(t, f) // deploy hook present and current
	f.On("systemctl is-active certbot.timer", bssh.Result{ExitCode: 3, Stdout: "inactive\n"})
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("Check must be unsatisfied when certbot.timer is not active")
	}
	if !strings.Contains(cr.Reason, "certbot.timer") {
		t.Errorf("Reason %q should name certbot.timer", cr.Reason)
	}
}

func TestTLSApplyEnablesCertbotTimerWithoutIssuing(t *testing.T) {
	s := tlsServer()
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	// Valid cert -> per-site loop short-circuits, no certonly this run.
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: certbotCertsOutput(s.Sites[0].Domain, time.Now().Add(60*24*time.Hour))})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1}) // hook write-guard: absent
	f.On("systemctl enable --now certbot.timer", bssh.Result{ExitCode: 0})
	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	var sawEnable, sawCertonly bool
	for _, c := range f.Calls() {
		if c.Cmd == "systemctl enable --now certbot.timer" {
			sawEnable = true
		}
		if strings.Contains(c.Cmd, "certonly") {
			sawCertonly = true
		}
	}
	if !sawEnable {
		t.Error("Apply must enable certbot.timer even when no certificate is issued")
	}
	if sawCertonly {
		t.Error("no certonly should run for a valid cert")
	}
}

func TestTLSApplyRefusesForeignDeployHookWithoutForce(t *testing.T) {
	// tls.Check returns unsatisfied at the first invalid cert BEFORE classifying
	// the deploy hook, so Apply's write path must itself refuse to clobber a
	// foreign (unmanaged) hook unless --force.
	s := tlsServer()
	stubs := func() *bssh.FakeRunner {
		f := bssh.NewFakeRunner()
		stubNoTLSOrphans(f)
		// Valid cert: the per-site loop short-circuits; hook convergence follows.
		f.On("certbot certificates", bssh.Result{
			ExitCode: 0,
			Stdout:   certbotCertsOutput(s.Sites[0].Domain, time.Now().Add(60*24*time.Hour)),
		})
		f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
		f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 0, Stdout: "service apache2 reload\n"}) // no marker
		// Reached only on the --force path (the refusal aborts before the timer).
		f.On("systemctl enable --now certbot.timer", bssh.Result{ExitCode: 0})
		return f
	}

	f := stubs()
	err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil || !strings.Contains(err.Error(), "not managed by berth") {
		t.Fatalf("err = %v, want the unmanaged-file refusal", err)
	}
	for _, w := range f.Writes() {
		if w.Path == certbotDeployHookPath {
			t.Error("a foreign deploy hook must not be overwritten without --force")
		}
	}

	f2 := stubs()
	if err := TLS().Apply(context.Background(), provision.RunCtx{Force: true}, s, f2); err != nil {
		t.Fatalf("Apply() with --force error = %v", err)
	}
	var overwritten bool
	for _, w := range f2.Writes() {
		if w.Path == certbotDeployHookPath {
			overwritten = true
		}
	}
	if !overwritten {
		t.Error("--force must overwrite the foreign deploy hook")
	}
}

func TestTLSRemovesLingeringHookWhenNoLetsEncryptSites(t *testing.T) {
	s := tlsServer()
	s.Sites[0].SSLMode = "selfsigned"
	site := s.Sites[0]
	certStubs := func(f *bssh.FakeRunner) {
		f.On("test -e "+shQuote(certFullchainPath(site)), bssh.Result{ExitCode: 0})
		f.On(fmt.Sprintf("openssl x509 -checkend %d -noout -in %s", int(certRenewWindow.Seconds()), shQuote(certFullchainPath(site))), bssh.Result{ExitCode: 0})
	}
	lingering := bssh.Result{ExitCode: 0, Stdout: managedMarker + "\nset -eu\nnginx -t\nsystemctl reload nginx\n"}

	// Check: a lingering berth-managed hook with no LE site is drift.
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	certStubs(f)
	f.On("cat "+shQuote(certbotDeployHookPath), lingering)
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("lingering managed hook with no LE site must be unsatisfied (removal intent)")
	}

	// Apply removes it (guarded by the marker).
	f2 := bssh.NewFakeRunner()
	stubNoTLSOrphans(f2)
	certStubs(f2)
	f2.On("cat "+shQuote(certbotDeployHookPath), lingering)
	f2.On("rm -f "+shQuote(certbotDeployHookPath), bssh.Result{})
	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f2); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	var removed bool
	for _, c := range f2.Calls() {
		if c.Cmd == "rm -f "+shQuote(certbotDeployHookPath) {
			removed = true
		}
	}
	if !removed {
		t.Error("Apply must rm the lingering berth-managed hook")
	}

	// A FOREIGN hook (no marker) is never touched — rm is deliberately unstubbed.
	f3 := bssh.NewFakeRunner()
	stubNoTLSOrphans(f3)
	certStubs(f3)
	f3.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 0, Stdout: "service apache2 reload\n"})
	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f3); err != nil {
		t.Fatalf("Apply() must leave a foreign hook alone; got %v", err)
	}
}

func TestParseRenewalConf(t *testing.T) {
	berth := `# renew_before_expiry = 30 days
version = 2.1.0
archive_dir = /etc/letsencrypt/archive/old.example.com
cert = /etc/letsencrypt/live/old.example.com/cert.pem

[renewalparams]
account = 0123456789abcdef
authenticator = webroot
server = https://acme-v02.api.letsencrypt.org/directory
webroot_path = /var/www/berth-acme/old.example.com,
[[webroot_map]]
old.example.com = /var/www/berth-acme/old.example.com
`
	foreignHookMention := `[renewalparams]
authenticator = nginx
installer = nginx
renew_hook = /usr/local/bin/sync-cdn /var/www/berth-acme/old.example.com
`
	foreignWebroot := `[renewalparams]
authenticator = webroot
webroot_path = /var/www/html,
[[webroot_map]]
foreign.example = /var/www/html
`
	mixedWebroots := `[renewalparams]
authenticator = webroot
webroot_path = /var/www/berth-acme/old.example.com, /var/www/html,
[[webroot_map]]
old.example.com = /var/www/berth-acme/old.example.com
foreign.example = /var/www/html
`
	multiBerth := `[renewalparams]
authenticator = webroot
webroot_path = /var/www/berth-acme/old.example.com, /var/www/berth-acme/kept.example.com,
[[webroot_map]]
old.example.com = /var/www/berth-acme/old.example.com
kept.example.com = /var/www/berth-acme/kept.example.com
`
	subdirWebroot := `[renewalparams]
authenticator = webroot
webroot_path = /var/www/berth-acme/old.example.com/public,
`
	trailingSlash := `[renewalparams]
authenticator = webroot
webroot_path = /var/www/berth-acme/old.example.com/,
`
	dotdotEscape := `[renewalparams]
authenticator = webroot
webroot_path = /var/www/berth-acme/..,
`
	namespaceRoot := `[renewalparams]
authenticator = webroot
webroot_path = /var/www/berth-acme,
`
	authenticatorConflict := `[renewalparams]
authenticator = dns-cloudflare
dns_cloudflare_credentials = /root/.secrets/cloudflare.ini
webroot_path = /var/www/berth-acme/old.example.com,

[stray]
authenticator = webroot
`
	hookOnly := `[renewalparams]
authenticator = webroot
renew_hook = /usr/local/bin/sync-cdn /var/www/berth-acme/old.example.com
`
	cases := []struct {
		name string
		conf string
		want renewalConf
	}{
		{"berth-issued", berth,
			renewalConf{owned: true, refs: []string{"old.example.com"}, domains: []string{"old.example.com"}}},
		{"foreign-authenticator-hook-mentions-namespace", foreignHookMention, renewalConf{}},
		{"foreign-webroot", foreignWebroot,
			renewalConf{domains: []string{"foreign.example"}}},
		{"mixed-webroots-foreign-but-refs-collected", mixedWebroots,
			renewalConf{refs: []string{"old.example.com"}, domains: []string{"old.example.com", "foreign.example"}}},
		{"multi-berth-webroots", multiBerth,
			renewalConf{owned: true, refs: []string{"old.example.com", "kept.example.com"}, domains: []string{"old.example.com", "kept.example.com"}}},
		// Nested value: not berth-shaped for ownership, but the top-level dir
		// it lands in IS a protection root — sweeping it would break this
		// surviving lineage's next renewal.
		{"subdir-webroot-is-foreign-but-protects", subdirWebroot,
			renewalConf{refs: []string{"old.example.com"}}},
		// A trailing slash cleans to berth's exact namespace shape: owned.
		{"trailing-slash-is-berth-shaped", trailingSlash,
			renewalConf{owned: true, refs: []string{"old.example.com"}}},
		// path.Clean resolves the escape to /var/www: fully foreign, no refs.
		{"dotdot-escapes-namespace", dotdotEscape, renewalConf{}},
		// The namespace root itself: every webroot dir potentially serves it.
		{"namespace-root-is-unbounded", namespaceRoot, renewalConf{unbounded: true}},
		// Conflicting authenticator evidence is never ownership, wherever the
		// webroot line sits; the berth-webroot reference still protects.
		{"authenticator-conflict-is-foreign", authenticatorConflict,
			renewalConf{refs: []string{"old.example.com"}}},
		// webroot authenticator but no webroot value at all (hook-only conf):
		// no evidence berth issued it, nothing to protect.
		{"hook-only-no-webroot-values", hookOnly, renewalConf{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseRenewalConf(c.conf); !reflect.DeepEqual(got, c.want) {
				t.Errorf("parseRenewalConf = %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestListRenewalConfs(t *testing.T) {
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/a.example.com.conf\n/etc/letsencrypt/renewal/b.example.com.conf\n"})
	got, err := listRenewalConfs(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/etc/letsencrypt/renewal/a.example.com.conf", "/etc/letsencrypt/renewal/b.example.com.conf"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("listRenewalConfs = %v, want %v", got, want)
	}
}

func TestListRenewalConfsErrorsOnFindFailure(t *testing.T) {
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{ExitCode: 1, Stderr: "find: permission denied"})
	if _, err := listRenewalConfs(context.Background(), f); err == nil {
		t.Fatal("a failing find must be an error, not an empty result")
	}
}

func TestCertNameBase(t *testing.T) {
	cases := []struct {
		name string
		base string
		ok   bool
	}{
		{"kept.example.com-0001", "kept.example.com", true},
		{"kept.example.com-1", "kept.example.com", true},
		{"kept.example.com", "", false},
		{"kept.example.com-", "", false},
		{"kept.example.com-abc", "", false},
		{"kept.example.com-00a1", "", false},
		{"-0001", "", false},
	}
	for _, c := range cases {
		if base, ok := certNameBase(c.name); base != c.base || ok != c.ok {
			t.Errorf("certNameBase(%q) = (%q, %v), want (%q, %v)", c.name, base, ok, c.base, c.ok)
		}
	}
}

// stubNoTLSOrphans satisfies the orphan-sweep discovery probes with empty
// results — "no TLS leftovers on this host". Discovery runs FIRST in Check
// and again in Apply, so every tls test needs these.
func stubNoTLSOrphans(f *bssh.FakeRunner) {
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi", bssh.Result{})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi", bssh.Result{})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi", bssh.Result{})
}

// tlsNoSSLServer is a config whose only site does not use SSL — the tls step
// still runs (always registered) and owns only sweep + hook drift-removal.
func tlsNoSSLServer() *config.Server {
	return &config.Server{
		Host: "203.0.113.10",
		PHP:  config.PHP{Version: "8.4", Source: "auto"},
		Sites: []config.Site{{
			Domain:     "kept.example.com",
			DeployPath: "/var/www/kept",
		}},
	}
}

// berthRenewalConf renders a minimal berth-shaped renewal conf whose webroot
// references are the given domains.
func berthRenewalConf(domains ...string) string {
	b := "[renewalparams]\nauthenticator = webroot\nwebroot_path = "
	for i, d := range domains {
		if i > 0 {
			b += ", "
		}
		b += "/var/www/berth-acme/" + d
	}
	b += ",\n[[webroot_map]]\n"
	for _, d := range domains {
		b += d + " = /var/www/berth-acme/" + d + "\n"
	}
	return b
}

func TestTLSCheckFlagsOrphanTLSArtifacts(t *testing.T) {
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/old.example.com.conf\n"})
	f.On("cat '/etc/letsencrypt/renewal/old.example.com.conf'",
		bssh.Result{Stdout: berthRenewalConf("old.example.com")})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/var/www/berth-acme/old.example.com\n/var/www/berth-acme/kept.example.com\n"})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/etc/ssl/berth/old.example.com\n"})
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'", bssh.Result{ExitCode: 1})

	res, err := TLS().Check(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Satisfied {
		t.Fatal("orphan TLS artifacts must be unsatisfied drift")
	}
	want := []string{
		"certbot delete --cert-name old.example.com",
		"rm -rf /var/www/berth-acme/old.example.com",
		"rm -rf /etc/ssl/berth/old.example.com",
	}
	if !reflect.DeepEqual(res.Changes, want) {
		t.Errorf("Changes = %v, want %v", res.Changes, want)
	}
	if !strings.Contains(res.Reason, "no longer in the config") {
		t.Errorf("Reason should explain the orphan drift; got %q", res.Reason)
	}
}

func TestTLSCheckIgnoresForeignLineage(t *testing.T) {
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/foreign.example.conf\n"})
	// Webroot authenticator but NO webroot value anywhere — only a renew_hook
	// MENTIONS berth's namespace. Airtight both ways: an implementation
	// counting hook lines as webroot evidence would either own the lineage
	// (certbot delete below) or protect the mentioned dir (no rm below).
	f.On("cat '/etc/letsencrypt/renewal/foreign.example.conf'",
		bssh.Result{Stdout: "[renewalparams]\nauthenticator = webroot\nrenew_hook = /usr/local/bin/sync-cdn /var/www/berth-acme/old.example.com\n"})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/var/www/berth-acme/old.example.com\n"})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi", bssh.Result{})
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'", bssh.Result{ExitCode: 1})

	res, err := TLS().Check(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Satisfied {
		t.Fatal("the hook-mentioned (never webroot-referenced) dir of a removed site is orphaned drift")
	}
	// Exactly the webroot rm: the foreign lineage itself survives (no certbot
	// delete), and a hook mention grants no protection.
	want := []string{"rm -rf /var/www/berth-acme/old.example.com"}
	if !reflect.DeepEqual(res.Changes, want) {
		t.Errorf("Changes = %v, want %v", res.Changes, want)
	}
}

func TestTLSCheckShieldedLineageProtectsItsWebroots(t *testing.T) {
	// A suffixed lineage (certbot's -0001) referencing BOTH a configured and a
	// removed domain survives (shield), and BOTH its webroot dirs survive with
	// it — deleting old.example.com's webroot would break the surviving
	// lineage's next renewal. Only the self-signed dir of the removed domain
	// is genuinely orphaned here.
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/old.example.com-0001.conf\n"})
	f.On("cat '/etc/letsencrypt/renewal/old.example.com-0001.conf'",
		bssh.Result{Stdout: berthRenewalConf("old.example.com", "kept.example.com")})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/var/www/berth-acme/old.example.com\n/var/www/berth-acme/kept.example.com\n"})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/etc/ssl/berth/old.example.com\n"})
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'", bssh.Result{ExitCode: 1})

	res, err := TLS().Check(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Satisfied {
		t.Fatal("the removed domain's self-signed dir is still orphaned drift")
	}
	want := []string{"rm -rf /etc/ssl/berth/old.example.com"}
	if !reflect.DeepEqual(res.Changes, want) {
		t.Errorf("Changes = %v, want %v (no certbot delete, no webroot removal)", res.Changes, want)
	}
}

func TestTLSCheckMapKeyShieldsSuffixedLineage(t *testing.T) {
	// certbot's collision-suffixed lineage kept.example.com-0001 serves the
	// CONFIGURED kept.example.com through a shared webroot dir: neither the
	// cert name nor the ref ("shared") is a desired domain, but the
	// [[webroot_map]] KEY is — the lineage AND its webroot dir must survive.
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/kept.example.com-0001.conf\n"})
	f.On("cat '/etc/letsencrypt/renewal/kept.example.com-0001.conf'",
		bssh.Result{Stdout: "[renewalparams]\nauthenticator = webroot\nwebroot_path = /var/www/berth-acme/shared,\n[[webroot_map]]\nkept.example.com = /var/www/berth-acme/shared\n"})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/var/www/berth-acme/shared\n"})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi", bssh.Result{})
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'", bssh.Result{ExitCode: 1})

	res, err := TLS().Check(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Satisfied {
		t.Fatalf("a lineage serving a configured domain via its webroot_map key must survive with its webroot dir; got %s %v", res.Reason, res.Changes)
	}
}

func TestTLSCheckSuffixBaseShieldsLineageWithoutMap(t *testing.T) {
	// Same collision-suffixed lineage but with NO [[webroot_map]] at all: the
	// cert name minus the -0001 suffix is the configured domain, which alone
	// must shield it (certbot names the retry lineage after the domain).
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/kept.example.com-0001.conf\n"})
	f.On("cat '/etc/letsencrypt/renewal/kept.example.com-0001.conf'",
		bssh.Result{Stdout: "[renewalparams]\nauthenticator = webroot\nwebroot_path = /var/www/berth-acme/shared,\n"})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/var/www/berth-acme/shared\n"})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi", bssh.Result{})
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'", bssh.Result{ExitCode: 1})

	res, err := TLS().Check(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Satisfied {
		t.Fatalf("a lineage whose suffix-stripped name is a configured domain must survive; got %s %v", res.Reason, res.Changes)
	}
}

func TestTLSCheckSweepsSuffixedLineageWithUndesiredBase(t *testing.T) {
	// Negative control for the suffix shield: old.example.com-0001 whose base,
	// refs and map keys are ALL undesired is still a genuine orphan.
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/old.example.com-0001.conf\n"})
	f.On("cat '/etc/letsencrypt/renewal/old.example.com-0001.conf'",
		bssh.Result{Stdout: berthRenewalConf("old.example.com")})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/var/www/berth-acme/old.example.com\n"})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi", bssh.Result{})
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'", bssh.Result{ExitCode: 1})

	res, err := TLS().Check(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Satisfied {
		t.Fatal("a suffixed lineage serving nothing configured is orphaned drift")
	}
	want := []string{
		"certbot delete --cert-name old.example.com-0001",
		"rm -rf /var/www/berth-acme/old.example.com",
	}
	if !reflect.DeepEqual(res.Changes, want) {
		t.Errorf("Changes = %v, want %v", res.Changes, want)
	}
}

func TestTLSCheckNestedForeignWebrootProtectsTopLevelDir(t *testing.T) {
	// A surviving foreign lineage whose webroot value is NESTED under a berth
	// webroot dir (…/old.example.com/public) still renews out of that
	// directory: the top-level dir must survive the sweep even though
	// old.example.com is not configured. Only the genuinely unreferenced
	// gone.example.com dir is orphaned.
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/legacy.example.net.conf\n"})
	f.On("cat '/etc/letsencrypt/renewal/legacy.example.net.conf'",
		bssh.Result{Stdout: "[renewalparams]\nauthenticator = webroot\nwebroot_path = /var/www/berth-acme/old.example.com/public,\n"})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/var/www/berth-acme/old.example.com\n/var/www/berth-acme/gone.example.com\n"})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi", bssh.Result{})
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'", bssh.Result{ExitCode: 1})

	res, err := TLS().Check(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Satisfied {
		t.Fatal("the unreferenced gone.example.com webroot dir is still orphaned drift")
	}
	want := []string{"rm -rf /var/www/berth-acme/gone.example.com"}
	if !reflect.DeepEqual(res.Changes, want) {
		t.Errorf("Changes = %v, want %v (the nested-referenced dir survives, the lineage is never deleted)", res.Changes, want)
	}
}

func TestTLSCheckUnboundedWebrootSuppressesWebrootSweep(t *testing.T) {
	// A surviving foreign conf whose webroot value is the namespace root
	// itself potentially serves EVERY webroot dir: the whole webroot-dir
	// sweep must be suppressed for the run, while the independent
	// self-signed-dir sweep still works.
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/foreign.example.conf\n"})
	f.On("cat '/etc/letsencrypt/renewal/foreign.example.conf'",
		bssh.Result{Stdout: "[renewalparams]\nauthenticator = webroot\nwebroot_path = /var/www/berth-acme,\n"})
	// Stubbed so an implementation that still lists (but must not collect)
	// fails on the assertion below, not on an unstubbed probe.
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/var/www/berth-acme/a.example.com\n/var/www/berth-acme/b.example.com\n"})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/etc/ssl/berth/old.example.com\n"})
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'", bssh.Result{ExitCode: 1})

	res, err := TLS().Check(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Satisfied {
		t.Fatal("the orphan self-signed dir is still drift")
	}
	want := []string{"rm -rf /etc/ssl/berth/old.example.com"}
	if !reflect.DeepEqual(res.Changes, want) {
		t.Errorf("Changes = %v, want %v (no webroot removal may be planned under an unbounded reference)", res.Changes, want)
	}
}

func TestTLSCheckMergesOrphanAndLingeringHookDrift(t *testing.T) {
	// Dry-run completeness for the post-loop tail: with BOTH an orphan
	// self-signed dir and a lingering berth-managed deploy hook, Check must
	// report one unsatisfied result carrying both actions (sweep first —
	// Apply's order), not hide the hook removal behind an orphan-only return.
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi", bssh.Result{})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi", bssh.Result{})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/etc/ssl/berth/old.example.com\n"})
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'",
		bssh.Result{ExitCode: 0, Stdout: managedMarker + "\nset -eu\nnginx -t\nsystemctl reload nginx\n"})

	res, err := TLS().Check(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Satisfied {
		t.Fatal("orphan artifacts plus a lingering hook must be unsatisfied drift")
	}
	want := []string{
		"rm -rf /etc/ssl/berth/old.example.com",
		"remove certbot renewal deploy hook",
	}
	if !reflect.DeepEqual(res.Changes, want) {
		t.Errorf("Changes = %v, want %v (both drift classes, sweep first)", res.Changes, want)
	}
	for _, part := range []string{
		"TLS artifacts linger for sites no longer in the config",
		"certbot deploy hook lingers but no site uses Let's Encrypt",
	} {
		if !strings.Contains(res.Reason, part) {
			t.Errorf("Reason %q must name both drift classes (missing %q)", res.Reason, part)
		}
	}
}

func TestTLSCheckErrorsWhenLineageConfUnreadable(t *testing.T) {
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/old.example.com.conf\n"})
	f.On("cat '/etc/letsencrypt/renewal/old.example.com.conf'",
		bssh.Result{ExitCode: 2, Stderr: "cat: I/O error"})
	// Deliberately stub everything a WRONG implementation (treating the read
	// failure as "foreign" and carrying on) would hit next — the test must
	// fail on the assertion below, not on an unstubbed command.
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi", bssh.Result{})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi", bssh.Result{})
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'", bssh.Result{ExitCode: 1})

	_, err := TLS().Check(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f)
	if err == nil || !strings.Contains(err.Error(), "read /etc/letsencrypt/renewal/old.example.com.conf") {
		t.Fatalf("an unreadable renewal conf must be a loud error naming the file, never 'foreign' or 'orphan'; got %v", err)
	}
}

func TestTLSCheckAppendsOrphanChangesToCertDrift(t *testing.T) {
	// Dry-run completeness: a cert-drift early return must still preview the
	// sweep, or --dry-run hides destructive removals a real run performs.
	s := tlsServer() // one Let's Encrypt site, app.example.com
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/old.example.com.conf\n"})
	f.On("cat '/etc/letsencrypt/renewal/old.example.com.conf'",
		bssh.Result{Stdout: berthRenewalConf("old.example.com")})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/var/www/berth-acme/old.example.com\n"})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi", bssh.Result{})
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: "No certificates found.\n"})

	res, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Satisfied {
		t.Fatal("missing cert must stay unsatisfied")
	}
	joined := strings.Join(res.Changes, "\n")
	if !strings.Contains(joined, "issue letsencrypt certificate for app.example.com") {
		t.Errorf("cert-drift changes lost: %v", res.Changes)
	}
	for _, want := range []string{
		"certbot delete --cert-name old.example.com",
		"rm -rf /var/www/berth-acme/old.example.com",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("orphan action %q must be appended to the cert-drift changes; got %v", want, res.Changes)
		}
	}
}

func TestTLSCheckNoSSLCleanHostConvergedReason(t *testing.T) {
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'", bssh.Result{ExitCode: 1})

	res, err := TLS().Check(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Satisfied {
		t.Fatalf("clean no-SSL host must be satisfied; got %s %v", res.Reason, res.Changes)
	}
	if res.Reason != "TLS state converged" {
		t.Errorf("Reason = %q; a no-SSL run must not claim %q", res.Reason, "valid certificates present")
	}
	if got := len(f.Calls()); got != 4 {
		t.Errorf("clean no-SSL Check cost %d probes, want 4 (three discovery + hook)", got)
	}
}

// stubOrphanTLSHost stubs a host holding all three orphan classes for
// old.example.com plus the no-LE deploy-hook fallthrough of Apply.
func stubOrphanTLSHost(f *bssh.FakeRunner) {
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/old.example.com.conf\n"})
	f.On("cat '/etc/letsencrypt/renewal/old.example.com.conf'",
		bssh.Result{Stdout: berthRenewalConf("old.example.com")})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/var/www/berth-acme/old.example.com\n"})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/etc/ssl/berth/old.example.com\n"})
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'", bssh.Result{ExitCode: 1})
}

func TestTLSApplySweepsOrphanArtifactsInOrder(t *testing.T) {
	f := bssh.NewFakeRunner()
	stubOrphanTLSHost(f)
	f.On("dpkg -s certbot", bssh.Result{Stdout: "Status: install ok installed\n"})
	f.On("certbot delete --cert-name 'old.example.com' -n", bssh.Result{})
	f.On("rm -rf '/var/www/berth-acme/old.example.com'", bssh.Result{})
	f.On("rm -rf '/etc/ssl/berth/old.example.com'", bssh.Result{})

	if err := TLS().Apply(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, c := range f.Calls() {
		switch c.Cmd {
		case "certbot delete --cert-name 'old.example.com' -n",
			"rm -rf '/var/www/berth-acme/old.example.com'",
			"rm -rf '/etc/ssl/berth/old.example.com'":
			order = append(order, c.Cmd)
		}
	}
	want := []string{
		"certbot delete --cert-name 'old.example.com' -n",
		"rm -rf '/var/www/berth-acme/old.example.com'",
		"rm -rf '/etc/ssl/berth/old.example.com'",
	}
	if !reflect.DeepEqual(order, want) {
		t.Errorf("sweep order = %v, want %v (lineage first: it references the webroot)", order, want)
	}
}

func TestTLSApplyCertbotDeleteFailureIsFatal(t *testing.T) {
	f := bssh.NewFakeRunner()
	stubOrphanTLSHost(f)
	f.On("dpkg -s certbot", bssh.Result{Stdout: "Status: install ok installed\n"})
	f.On("certbot delete --cert-name 'old.example.com' -n",
		bssh.Result{ExitCode: 1, Stderr: "No certificate found with name old.example.com"})

	err := TLS().Apply(context.Background(), provision.RunCtx{}, tlsNoSSLServer(), f)
	if err == nil || !strings.Contains(err.Error(), "certbot delete") {
		t.Fatalf("a failing certbot delete must abort the step; got %v", err)
	}
	for _, c := range f.Calls() {
		if strings.HasPrefix(c.Cmd, "rm -rf") {
			t.Fatalf("nothing may be removed after the delete failed; got %q", c.Cmd)
		}
	}
}

func TestTLSApplyKeepsLineageWebrootPairWhenCertbotMissing(t *testing.T) {
	// The suffixed-lineage variant on purpose: the kept lineage is named
	// old.example.com-0001 but references old.example.com's webroot — the
	// pairing must follow the REFERENCES, not the cert name.
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: "/etc/letsencrypt/renewal/old.example.com-0001.conf\n"})
	f.On("cat '/etc/letsencrypt/renewal/old.example.com-0001.conf'",
		bssh.Result{Stdout: berthRenewalConf("old.example.com")})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/var/www/berth-acme/old.example.com\n"})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/etc/ssl/berth/old.example.com\n"})
	f.On("cat '/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload'", bssh.Result{ExitCode: 1})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 1})
	f.On("rm -rf '/etc/ssl/berth/old.example.com'", bssh.Result{})

	var warned, unconverged []string
	rc := provision.RunCtx{
		Warn:            func(msg string) { warned = append(warned, msg) },
		NoteUnconverged: func(reason string) { unconverged = append(unconverged, reason) },
	}
	if err := TLS().Apply(context.Background(), rc, tlsNoSSLServer(), f); err != nil {
		t.Fatal(err)
	}
	if len(warned) != 1 || !strings.Contains(warned[0], "certbot is not installed") {
		t.Errorf("expected one certbot-missing warning; got %v", warned)
	}
	if len(unconverged) != 1 {
		t.Errorf("a knowingly kept orphan lineage must mark the run unconverged; got %v", unconverged)
	}
	var sweptSSLDir bool
	for _, c := range f.Calls() {
		if c.Cmd == "rm -rf '/var/www/berth-acme/old.example.com'" {
			t.Fatal("the kept lineage's REFERENCED webroot must be kept as a pair")
		}
		if strings.HasPrefix(c.Cmd, "certbot delete") {
			t.Fatal("no certbot delete may run without certbot")
		}
		if c.Cmd == "rm -rf '/etc/ssl/berth/old.example.com'" {
			sweptSSLDir = true
		}
	}
	if !sweptSSLDir {
		t.Error("the self-signed dir is independent of the kept lineage/webroot pair and must still be swept")
	}
}

// TestTLSSwapDoesNotProbeIssuedUnit: the swap knows the unit it just issued
// has its certificate, so it never probes it — a site without aliases keeps
// today's exact command sequence (no `test -e …/fullchain.pem` anywhere in a
// Let's Encrypt issuance). Every OTHER unit of the site is rendered cert-aware
// through the shared renderer, so the swapped file equals the site step's
// re-render byte for byte.
func TestTLSSwapDoesNotProbeIssuedUnit(t *testing.T) {
	s := tlsServer()
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: "No certificates found.\n"})
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	f.On("certbot certonly --webroot -w /var/www/berth-acme/app.example.com -d app.example.com --cert-name app.example.com --agree-tos -m 'ops@example.com' --non-interactive --server https://acme-v02.api.letsencrypt.org/directory", bssh.Result{})
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{})
	f.On("nginx -t", bssh.Result{})
	f.On("systemctl reload nginx", bssh.Result{})
	f.On(markReloadedCmd("nginx"), bssh.Result{})
	f.On("systemctl enable --now certbot.timer", bssh.Result{})
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1})
	spy := &orderedRunner{FakeRunner: f}
	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, spy); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	write := eventIndex(spy.events, "write:"+nginxAvailablePath("app.example.com"))
	if write < 0 {
		t.Fatalf("the vhost swap did not run; events %v", spy.events)
	}
	for _, e := range spy.events[:write] {
		if strings.HasPrefix(e, "run:test -e ") && strings.HasSuffix(e, "/fullchain.pem'") {
			t.Errorf("issuing the primary must not probe a certificate before the vhost write; saw %q", e)
		}
	}
	w, _ := writtenFile(f, nginxAvailablePath("app.example.com"))
	want, err := renderNginxHTTPS(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(w.Content) != string(want) {
		t.Error("a site without aliases swaps to exactly the primary-only HTTPS render")
	}

	// With an alias group whose certificate already exists, swapping the
	// primary probes the group (never the primary) and writes the site's
	// cert-aware render of the whole file.
	a := aliasSiteServer()
	site := a.Sites[0]
	group := site.CertUnits()[1]
	g := bssh.NewFakeRunner()
	g.On("test -e "+shQuote(unitFullchainPath(group)), bssh.Result{})
	g.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{})
	g.On("nginx -t", bssh.Result{})
	g.On("systemctl reload nginx", bssh.Result{})
	g.On(markReloadedCmd("nginx"), bssh.Result{})
	if err := swapToHTTPS(context.Background(), g, a, site, site.CertUnits()[0]); err != nil {
		t.Fatal(err)
	}
	if countCalls(g, "test -e "+shQuote(certFullchainPath(site))) != 0 {
		t.Error("the swap must not probe the unit it just issued")
	}
	if countCalls(g, "test -e "+shQuote(unitFullchainPath(group))) != 1 {
		t.Errorf("the swap must probe every other unit once; calls=%v", g.Calls())
	}
	swapped, ok := writtenFile(g, nginxAvailablePath(site.Domain))
	if !ok {
		t.Fatal("swap wrote no vhost")
	}
	if !strings.Contains(string(swapped.Content), "ssl_certificate /etc/letsencrypt/live/shop.example.net/fullchain.pem;") {
		t.Errorf("the swap must keep the group's HTTPS blocks in the file:\n%s", swapped.Content)
	}
	h := bssh.NewFakeRunner()
	h.On("test -e "+shQuote(certFullchainPath(site)), bssh.Result{})
	h.On("test -e "+shQuote(unitFullchainPath(group)), bssh.Result{})
	siteRender, err := renderSiteNginx(context.Background(), h, a, site)
	if err != nil {
		t.Fatal(err)
	}
	if string(swapped.Content) != string(siteRender) {
		t.Errorf("tls swap and site re-render must be byte-identical (endless drift otherwise)\nswap:\n%s\nsite:\n%s", swapped.Content, siteRender)
	}
}

// shopNames is the alias group most alias tests use: key shop.example.net.
func shopNames() []string { return []string{"shop.example.net", "www.shop.example.net"} }

// tlsAliasServer is tlsServer whose one site carries the given alias groups
// (each inheriting the site's Let's Encrypt mode).
func tlsAliasServer(groups ...[]string) *config.Server {
	s := tlsServer()
	for _, g := range groups {
		s.Sites[0].Aliases = append(s.Sites[0].Aliases, config.SiteAlias{Names: g})
	}
	return s
}

// certbotLineage renders one `certbot certificates` block; certbotFound
// prefixes certbot's header to any number of them.
func certbotLineage(name string, domains []string, expiry time.Time) string {
	return "  Certificate Name: " + name + "\n" +
		"    Domains: " + strings.Join(domains, " ") + "\n" +
		"    Expiry Date: " + expiry.Format("2006-01-02 15:04:05-07:00") + " (VALID: 60 days)\n"
}

func certbotFound(blocks ...string) string {
	return "Found the following certs:\n" + strings.Join(blocks, "")
}

// stubSwap stubs the vhost swap's reload transaction (the unit probes are
// the caller's: they depend on which units already hold a certificate).
func stubSwap(f *bssh.FakeRunner) {
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{})
	f.On("nginx -t", bssh.Result{})
	f.On("systemctl reload nginx", bssh.Result{})
	f.On(markReloadedCmd("nginx"), bssh.Result{})
}

// stubLEHookTail stubs Apply's post-loop tail for a converged Let's Encrypt
// host: no orphans, certbot installed, the hook absent (written), the timer.
func stubLEHookTail(f *bssh.FakeRunner) {
	stubNoTLSOrphans(f)
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1})
	f.On("systemctl enable --now certbot.timer", bssh.Result{})
}

const (
	primaryCertonly = "certbot certonly --webroot -w /var/www/berth-acme/app.example.com -d app.example.com --cert-name app.example.com --agree-tos -m 'ops@example.com' --non-interactive --server https://acme-v02.api.letsencrypt.org/directory"
	shopCertonly    = "certbot certonly --webroot -w /var/www/berth-acme/shop.example.net -d shop.example.net -d www.shop.example.net --cert-name shop.example.net --agree-tos -m 'ops@example.com' --non-interactive --server https://acme-v02.api.letsencrypt.org/directory"
	blogCertonly    = "certbot certonly --webroot -w /var/www/berth-acme/blog.example.net -d blog.example.net --cert-name blog.example.net --agree-tos -m 'ops@example.com' --non-interactive --server https://acme-v02.api.letsencrypt.org/directory"
)

func TestCertbotIssueCmd(t *testing.T) {
	s := tlsAliasServer(shopNames())
	site := s.Sites[0]
	primary, group := site.CertUnits()[0], site.CertUnits()[1]
	cases := []struct {
		name  string
		rc    provision.RunCtx
		u     config.CertUnit
		force bool
		want  string
	}{
		// The primary keeps today's exact strings (G6).
		{"primary production", provision.RunCtx{}, primary, false, primaryCertonly},
		{"primary staging", provision.RunCtx{SSLStaging: true}, primary, false,
			"certbot certonly --webroot -w /var/www/berth-acme/app.example.com -d app.example.com --cert-name app.example.com --agree-tos -m 'ops@example.com' --non-interactive --staging"},
		{"primary staging replacement", provision.RunCtx{}, primary, true, primaryCertonly + " --force-renewal"},
		// An alias group: its key's webroot and cert name, every name as -d.
		{"alias production", provision.RunCtx{}, group, false, shopCertonly},
		{"alias staging", provision.RunCtx{SSLStaging: true}, group, false,
			"certbot certonly --webroot -w /var/www/berth-acme/shop.example.net -d shop.example.net -d www.shop.example.net --cert-name shop.example.net --agree-tos -m 'ops@example.com' --non-interactive --staging"},
		{"alias staging replacement", provision.RunCtx{}, group, true, shopCertonly + " --force-renewal"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := certbotIssueCmd(c.rc, site, c.u, c.force); got != c.want {
				t.Errorf("certbotIssueCmd =\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

func TestParseLineageStatusRequiresExactNameSet(t *testing.T) {
	expiry := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	out := certbotFound(
		certbotLineage("app.example.com", []string{"app.example.com"}, expiry.AddDate(0, -1, 0)),
		certbotLineage("shop.example.net", []string{"shop.example.net", "www.shop.example.net"}, expiry),
	)
	unit := func(names ...string) config.CertUnit {
		return config.CertUnit{Key: "shop.example.net", Names: names, Mode: "letsencrypt", Alias: true}
	}
	cases := []struct {
		name  string
		u     config.CertUnit
		match bool
	}{
		{"same names", unit("shop.example.net", "www.shop.example.net"), true},
		{"lineage holds an extra name", unit("shop.example.net"), false},
		{"lineage misses a name", unit("shop.example.net", "www.shop.example.net", "m.shop.example.net"), false},
		{"order does not matter", unit("www.shop.example.net", "shop.example.net"), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, testCert, namesMatch, ok := parseLineageStatus(out, c.u)
			if !ok {
				t.Fatal("the lineage named by the key must be found")
			}
			if !got.Equal(expiry) {
				t.Errorf("expiry = %v, want %v (the key's block, not another lineage's)", got, expiry)
			}
			if testCert {
				t.Error("a VALID lineage is not a test certificate")
			}
			if namesMatch != c.match {
				t.Errorf("namesMatch = %v, want %v", namesMatch, c.match)
			}
		})
	}
	if _, _, _, ok := parseLineageStatus(out, config.CertUnit{Key: "blog.example.net", Names: []string{"blog.example.net"}, Alias: true}); ok {
		t.Error("no lineage named blog.example.net: ok must be false")
	}
	staging := certbotFound("  Certificate Name: shop.example.net\n    Domains: shop.example.net\n    Expiry Date: 2027-01-01 12:00:00+00:00 (INVALID: TEST_CERT)\n")
	if _, testCert, _, ok := parseLineageStatus(staging, unit("shop.example.net")); !ok || !testCert {
		t.Errorf("a staging lineage must report testCert; ok=%v testCert=%v", ok, testCert)
	}
}

func TestTLSCheckAliasNameSetChangeIsDrift(t *testing.T) {
	s := tlsAliasServer(shopNames())
	later := time.Now().Add(60 * 24 * time.Hour)
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	// Both lineages valid for 60 days, but the group's lineage was issued
	// before www.shop.example.net joined the group.
	f.On("certbot certificates", bssh.Result{Stdout: certbotFound(
		certbotLineage("app.example.com", []string{"app.example.com"}, later),
		certbotLineage("shop.example.net", []string{"shop.example.net"}, later),
	)})
	// The lineage is berth's own (foreignAliasLineage reads its conf).
	stubRenewalConf(f, "shop.example.net", certbotRenewalConf("shop.example.net", "/var/www/berth-acme/shop.example.net", "shop.example.net"))
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Fatal("a group lineage whose names differ from the group's must be drift")
	}
	want := []string{"issue letsencrypt certificate for shop.example.net", "install 443 server block"}
	if !reflect.DeepEqual(cr.Changes, want) {
		t.Errorf("Changes = %v, want %v", cr.Changes, want)
	}
	if !strings.Contains(cr.Reason, "shop.example.net") {
		t.Errorf("Reason %q must name the group", cr.Reason)
	}

	// The same lineage holding exactly the group's names converges.
	g := bssh.NewFakeRunner()
	stubNoTLSOrphans(g)
	g.On("certbot certificates", bssh.Result{Stdout: certbotFound(
		certbotLineage("app.example.com", []string{"app.example.com"}, later),
		certbotLineage("shop.example.net", []string{"www.shop.example.net", "shop.example.net"}, later),
	)})
	g.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	hookStub(t, g)
	g.On("systemctl is-active certbot.timer", bssh.Result{Stdout: "active\n"})
	cr, err = TLS().Check(context.Background(), provision.RunCtx{}, s, g)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("a group lineage holding exactly the group's names must converge; got %+v", cr)
	}
}

func TestTLSApplyIssuesAliasGroupWithAllNames(t *testing.T) {
	s := tlsAliasServer(shopNames())
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	stubLEHookTail(f)
	// The primary's lineage is valid; the group has none yet.
	f.On("certbot certificates", bssh.Result{Stdout: certbotFound(
		certbotLineage("app.example.com", []string{"app.example.com"}, time.Now().Add(60*24*time.Hour)),
	)})
	stubNoRenewalConf(f, "shop.example.net")
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	f.On(shopCertonly, bssh.Result{})
	// The swap renders the primary cert-aware (its certificate exists).
	f.On("test -e "+shQuote("/etc/letsencrypt/live/app.example.com/fullchain.pem"), bssh.Result{})
	stubSwap(f)
	spy := &orderedRunner{FakeRunner: f}
	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, spy); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	issue := eventIndex(spy.events, "run:"+shopCertonly)
	write := eventIndex(spy.events, "write:"+nginxAvailablePath("app.example.com"))
	validate := eventIndex(spy.events, "run:nginx -t")
	reload := eventIndex(spy.events, "run:systemctl reload nginx")
	if issue < 0 || !(issue < write && write < validate && validate < reload) {
		t.Errorf("want certonly < vhost write < nginx -t < reload; got %d %d %d %d\nevents: %v", issue, write, validate, reload, spy.events)
	}
	if n := countCalls(f, primaryCertonly); n != 0 {
		t.Errorf("the valid primary must not be re-issued; certonly ran %d times", n)
	}
	w, _ := writtenFile(f, nginxAvailablePath("app.example.com"))
	for _, want := range []string{
		"ssl_certificate /etc/letsencrypt/live/app.example.com/fullchain.pem;",
		"ssl_certificate /etc/letsencrypt/live/shop.example.net/fullchain.pem;",
		"server_name shop.example.net www.shop.example.net;",
	} {
		if !strings.Contains(string(w.Content), want) {
			t.Errorf("the swapped vhost lacks %q:\n%s", want, w.Content)
		}
	}
}

func TestTLSApplySkipsAliasGroupOnDNSMismatchEvenWithCert(t *testing.T) {
	// One name of the group resolves elsewhere. The group is skipped with a
	// warning whether its lineage is due for renewal or lists other names —
	// unlike the primary, which errors once a certificate exists.
	later := time.Now().Add(60 * 24 * time.Hour)
	soon := time.Now().Add(5 * 24 * time.Hour)
	for name, lineage := range map[string]string{
		"renewal due":   certbotLineage("shop.example.net", shopNames(), soon),
		"names changed": certbotLineage("shop.example.net", []string{"shop.example.net"}, later),
	} {
		t.Run(name, func(t *testing.T) {
			s := tlsAliasServer(shopNames())
			withResolver(t, func(host string) ([]string, error) {
				if host == "www.shop.example.net" {
					return []string{"203.0.113.99"}, nil
				}
				return []string{s.Host}, nil
			})
			f := bssh.NewFakeRunner()
			stubLEHookTail(f)
			// The primary has no certificate yet and is issued in the same run.
			f.On("certbot certificates", bssh.Result{Stdout: certbotFound(lineage)})
			f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
			f.On(primaryCertonly, bssh.Result{})
			f.On("test -e "+shQuote("/etc/letsencrypt/live/shop.example.net/fullchain.pem"), bssh.Result{})
			stubSwap(f)
			var warned, unconverged []string
			rc := provision.RunCtx{
				Warn:            func(msg string) { warned = append(warned, msg) },
				NoteUnconverged: func(reason string) { unconverged = append(unconverged, reason) },
			}
			if err := TLS().Apply(context.Background(), rc, s, f); err != nil {
				t.Fatalf("an alias group with unresolved DNS must be skipped, not fail the step; got %v", err)
			}
			if countCalls(f, primaryCertonly) != 1 {
				t.Error("the primary must still be issued")
			}
			for _, c := range f.Calls() {
				if strings.Contains(c.Cmd, "certonly") && strings.Contains(c.Cmd, "--cert-name shop.example.net") {
					t.Errorf("no certbot call may run for the skipped group; ran %q", c.Cmd)
				}
			}
			want := "skipping TLS for alias group shop.example.net: www.shop.example.net does not resolve to 203.0.113.10"
			if len(warned) != 1 || warned[0] != want {
				t.Errorf("warnings = %q, want [%q]", warned, want)
			}
			if len(unconverged) != 1 || !strings.Contains(unconverged[0], "shop.example.net") || !strings.Contains(unconverged[0], "www.shop.example.net") {
				t.Errorf("the skip must mark the run unconverged naming the group and the name; got %q", unconverged)
			}
		})
	}
}

func TestTLSApplyPrimaryDNSMismatchWithCertStillErrors(t *testing.T) {
	// The primary keeps today's rule (a certificate exists, DNS moved: a hard
	// error, today's exact text), while its alias group is still issued.
	s := tlsAliasServer(shopNames())
	withResolver(t, func(host string) ([]string, error) {
		if host == "app.example.com" {
			return []string{"203.0.113.99"}, nil
		}
		return []string{s.Host}, nil
	})
	f := bssh.NewFakeRunner()
	f.On("certbot certificates", bssh.Result{Stdout: certbotFound(
		certbotLineage("app.example.com", []string{"app.example.com"}, time.Now().Add(5*24*time.Hour)),
	)})
	stubNoRenewalConf(f, "shop.example.net")
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	f.On(shopCertonly, bssh.Result{})
	f.On("test -e "+shQuote("/etc/letsencrypt/live/app.example.com/fullchain.pem"), bssh.Result{})
	stubSwap(f)
	stubHookTail(f)
	err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f)
	want := "cannot issue or renew the certificate for app.example.com: it does not resolve to 203.0.113.10; point DNS at the host (or, for a staging cert, re-run with --ssl-staging to keep it)"
	if err == nil || err.Error() != want {
		t.Fatalf("Apply() = %v, want exactly %q", err, want)
	}
	if countCalls(f, shopCertonly) != 1 {
		t.Error("the alias group must still be issued after the primary failed")
	}
	assertHookWithoutSweep(t, f)
}

// assertNoTLSTail fails if Apply reached the orphan sweep or the deploy-hook
// convergence: in a config without alias groups (or a cancelled run) a
// failed unit must stop the step before both. With alias groups the hook
// still converges (assertHookWithoutSweep).
func assertNoTLSTail(t *testing.T, f *bssh.FakeRunner) {
	t.Helper()
	for _, c := range f.Calls() {
		if strings.Contains(c.Cmd, "find ") || c.Cmd == "dpkg -s certbot" || c.Cmd == "cat "+shQuote(certbotDeployHookPath) {
			t.Errorf("a failed unit must stop Apply before the orphan sweep and the hook; ran %q", c.Cmd)
		}
	}
}

func TestTLSApplyContinuesAfterUnitFailure(t *testing.T) {
	s := tlsAliasServer(shopNames(), []string{"blog.example.net"})
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	f.On("certbot certificates", bssh.Result{Stdout: certbotFound(
		certbotLineage("app.example.com", []string{"app.example.com"}, time.Now().Add(60*24*time.Hour)),
	)})
	stubNoRenewalConf(f, "shop.example.net", "blog.example.net")
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	f.On(shopCertonly, bssh.Result{ExitCode: 1, Stderr: "Some challenges have failed."})
	f.On(blogCertonly, bssh.Result{})
	f.On("test -e "+shQuote("/etc/letsencrypt/live/app.example.com/fullchain.pem"), bssh.Result{})
	f.On("test -e "+shQuote("/etc/letsencrypt/live/shop.example.net/fullchain.pem"), bssh.Result{ExitCode: 1})
	stubSwap(f)
	stubHookTail(f)
	err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil {
		t.Fatal("a failed group must fail the step")
	}
	if want := "certbot certonly for shop.example.net: Some challenges have failed."; err.Error() != want {
		t.Errorf("Apply() = %q, want %q", err, want)
	}
	if countCalls(f, blogCertonly) != 1 {
		t.Error("the second group must still be issued after the first failed")
	}
	w, ok := writtenFile(f, nginxAvailablePath("app.example.com"))
	if !ok || !strings.Contains(string(w.Content), "ssl_certificate /etc/letsencrypt/live/blog.example.net/fullchain.pem;") {
		t.Error("the second group's swap must write its HTTPS blocks")
	}
	assertHookWithoutSweep(t, f)
}

func TestTLSApplyNamesEveryFailedUnit(t *testing.T) {
	// Both groups fail in the shared swap, whose message names no unit: the
	// joined error prefixes each with its key. A message that already names
	// its unit is not prefixed again.
	s := tlsAliasServer(shopNames(), []string{"blog.example.net"})
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	f.On("certbot certificates", bssh.Result{Stdout: certbotFound(
		certbotLineage("app.example.com", []string{"app.example.com"}, time.Now().Add(5*24*time.Hour)),
	)})
	stubNoRenewalConf(f, "shop.example.net", "blog.example.net")
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	f.On(primaryCertonly, bssh.Result{ExitCode: 1, Stderr: "rate limited"})
	f.On(shopCertonly, bssh.Result{})
	f.On(blogCertonly, bssh.Result{})
	f.On("test -e "+shQuote("/etc/letsencrypt/live/app.example.com/fullchain.pem"), bssh.Result{})
	f.On("test -e "+shQuote("/etc/letsencrypt/live/shop.example.net/fullchain.pem"), bssh.Result{ExitCode: 1})
	f.On("test -e "+shQuote("/etc/letsencrypt/live/blog.example.net/fullchain.pem"), bssh.Result{ExitCode: 1})
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 1, Stderr: "emerg"})
	stubHookTail(f)
	err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil {
		t.Fatal("failed units must fail the step")
	}
	want := "certbot certonly for app.example.com: rate limited\n" +
		"shop.example.net: nginx -t failed after enabling TLS, refusing to reload: emerg\n" +
		"blog.example.net: nginx -t failed after enabling TLS, refusing to reload: emerg"
	if err.Error() != want {
		t.Errorf("Apply() =\n%s\nwant\n%s", err, want)
	}
	assertHookWithoutSweep(t, f)
}

func TestTLSApplyContinuesToNextSiteAfterFailure(t *testing.T) {
	// Without aliases too, a failed site no longer stops a later one; a lone
	// failure keeps its exact text.
	s := tlsServer()
	s.Sites = append(s.Sites, config.Site{Domain: "blog.example.net", DeployPath: "/var/www/blog", SSL: true, SSLEmail: "ops@example.com"})
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: "No certificates found.\n"})
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	f.On(primaryCertonly, bssh.Result{ExitCode: 1, Stderr: "rate limited"})
	f.On(blogCertonly, bssh.Result{})
	stubSwap(f)
	f.On("systemctl enable --now certbot.timer", bssh.Result{})
	err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil || err.Error() != "certbot certonly for app.example.com: rate limited" {
		t.Fatalf("Apply() = %v, want the first site's own error text", err)
	}
	if countCalls(f, blogCertonly) != 1 {
		t.Error("the later site must still be issued")
	}
	assertNoTLSTail(t, f)
}

func TestTLSSelfSignedAliasUsesAllNamesAsSAN(t *testing.T) {
	s := tlsAliasServer(shopNames())
	s.Sites[0].SSLMode = "selfsigned" // the group inherits it
	site := s.Sites[0]
	group := site.CertUnits()[1]
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	// The primary's self-signed cert is valid (no SAN probe for it); the
	// group has none yet.
	f.On("test -e "+shQuote("/etc/ssl/berth/app.example.com/fullchain.pem"), bssh.Result{})
	f.On(fmt.Sprintf("openssl x509 -checkend %d -noout -in %s", int(certRenewWindow.Seconds()), shQuote("/etc/ssl/berth/app.example.com/fullchain.pem")), bssh.Result{})
	f.On("test -e "+shQuote("/etc/ssl/berth/shop.example.net/fullchain.pem"), bssh.Result{ExitCode: 1})
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y openssl", bssh.Result{})
	f.On("install -d -m 0755 "+shQuote("/etc/ssl/berth/shop.example.net"), bssh.Result{})
	gen := "openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout '/etc/ssl/berth/shop.example.net/privkey.pem' -out '/etc/ssl/berth/shop.example.net/fullchain.pem' -subj '/CN=shop.example.net' -addext 'subjectAltName=DNS:shop.example.net,DNS:www.shop.example.net'"
	f.On(gen, bssh.Result{})
	f.On("chmod 600 "+shQuote("/etc/ssl/berth/shop.example.net/privkey.pem"), bssh.Result{})
	stubSwap(f)
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1})
	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if countCalls(f, gen) != 1 {
		t.Errorf("want one openssl req with every name as SAN; calls %v", f.Calls())
	}
	for _, c := range f.Calls() {
		if strings.HasPrefix(c.Cmd, "openssl req") && c.Cmd != gen {
			t.Errorf("only the group may be generated; ran %q", c.Cmd)
		}
		if strings.Contains(c.Cmd, "-ext subjectAltName") && strings.Contains(c.Cmd, "app.example.com") {
			t.Errorf("the primary self-signed path must not probe SANs; ran %q", c.Cmd)
		}
	}
	w, _ := writtenFile(f, nginxAvailablePath(site.Domain))
	if !strings.Contains(string(w.Content), "ssl_certificate "+unitFullchainPath(group)+";") {
		t.Errorf("the swap must point the group at its self-signed cert:\n%s", w.Content)
	}
}

func TestTLSCheckSelfSignedAliasSANChangeIsDrift(t *testing.T) {
	s := tlsAliasServer(shopNames())
	s.Sites[0].SSLMode = "selfsigned"
	checkend := func(dir string) string {
		return fmt.Sprintf("openssl x509 -checkend %d -noout -in %s", int(certRenewWindow.Seconds()), shQuote(dir+"/fullchain.pem"))
	}
	san := fmt.Sprintf(sanProbeFmt, shQuote("/etc/ssl/berth/shop.example.net/fullchain.pem"))
	stubs := func(sanOut string) *bssh.FakeRunner {
		f := bssh.NewFakeRunner()
		stubNoTLSOrphans(f)
		for _, dir := range []string{"/etc/ssl/berth/app.example.com", "/etc/ssl/berth/shop.example.net"} {
			f.On("test -e "+shQuote(dir+"/fullchain.pem"), bssh.Result{})
			f.On(checkend(dir), bssh.Result{})
		}
		f.On(san, bssh.Result{Stdout: sanOut})
		f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1})
		return f
	}
	f := stubs("X509v3 Subject Alternative Name: \n    DNS:shop.example.net\n")
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Fatal("a self-signed group cert lacking a configured name must be drift")
	}
	if want := []string{"issue selfsigned certificate for shop.example.net", "install 443 server block"}; !reflect.DeepEqual(cr.Changes, want) {
		t.Errorf("Changes = %v, want %v", cr.Changes, want)
	}
	if n := countCalls(f, fmt.Sprintf(sanProbeFmt, shQuote("/etc/ssl/berth/app.example.com/fullchain.pem"))); n != 0 {
		t.Error("the primary self-signed path must stay unchanged (no SAN probe)")
	}

	g := stubs("X509v3 Subject Alternative Name: \n    DNS:www.shop.example.net, DNS:shop.example.net\n")
	cr, err = TLS().Check(context.Background(), provision.RunCtx{}, s, g)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("a self-signed group cert naming exactly the group must converge; got %+v", cr)
	}
}

func TestParseSANs(t *testing.T) {
	out := "X509v3 Subject Alternative Name: \n    DNS:shop.example.net, DNS:www.shop.example.net\n"
	if got, want := parseSANs(out), []string{"shop.example.net", "www.shop.example.net"}; !reflect.DeepEqual(got, want) {
		t.Errorf("parseSANs = %v, want %v", got, want)
	}
	if got := parseSANs(""); got != nil {
		t.Errorf("no extension: parseSANs = %v, want nil", got)
	}
	mixed := "X509v3 Subject Alternative Name: critical\n    DNS:shop.example.net, IP Address:203.0.113.10\n"
	if got, want := parseSANs(mixed), []string{"shop.example.net"}; !reflect.DeepEqual(got, want) {
		t.Errorf("only DNS entries count: parseSANs = %v, want %v", got, want)
	}
}

// cancelOnRunner cancels the run's context when it reaches one command and
// answers it the way a cancelled live Run does (ctx.Err(), zero Result).
type cancelOnRunner struct {
	*bssh.FakeRunner
	cmd    string
	cancel context.CancelFunc
}

func (c *cancelOnRunner) Run(ctx context.Context, cmd string, stdin []byte) (bssh.Result, error) {
	if cmd == c.cmd {
		c.cancel()
		return bssh.Result{}, ctx.Err()
	}
	return c.FakeRunner.Run(ctx, cmd, stdin)
}

func TestTLSApplyStopsAtCancellation(t *testing.T) {
	// A cancelled run (interrupt, lost host lock) must not walk the remaining
	// units: each would only fail again with the same context error.
	s := tlsAliasServer(shopNames(), []string{"blog.example.net"})
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	f.On("certbot certificates", bssh.Result{Stdout: certbotFound(
		certbotLineage("app.example.com", []string{"app.example.com"}, time.Now().Add(60*24*time.Hour)),
	)})
	stubNoRenewalConf(f, "shop.example.net", "blog.example.net")
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	f.On(blogCertonly, bssh.Result{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &cancelOnRunner{FakeRunner: f, cmd: shopCertonly, cancel: cancel}
	err := TLS().Apply(ctx, provision.RunCtx{}, s, r)
	if err == nil || !strings.Contains(err.Error(), "shop.example.net") || !strings.Contains(err.Error(), context.Canceled.Error()) {
		t.Fatalf("Apply() = %v, want the cancelled group's error", err)
	}
	if countCalls(f, blogCertonly) != 0 {
		t.Error("no later unit may run once the context is cancelled")
	}
	assertNoTLSTail(t, f)
}

func TestTLSApplyLonePrimaryFailureKeepsTodaysText(t *testing.T) {
	// A config without aliases fails with exactly today's error, even one
	// whose text names no domain (the swap's nginx -t): no unit prefix.
	s := tlsServer()
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: "No certificates found.\n"})
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	f.On(primaryCertonly, bssh.Result{})
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 1, Stderr: "emerg"})
	err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil || err.Error() != "nginx -t failed after enabling TLS, refusing to reload: emerg" {
		t.Fatalf("Apply() = %v, want today's exact text", err)
	}
	assertNoTLSTail(t, f)
}

// Alias groups in the orphan sweep: two name sets instead of one. A lineage
// survives by name when its cert name (or that name minus certbot's -0001
// suffix) is a KEPT name (site domain or group key); it is shielded when a
// webroot reference or [[webroot_map]] key names a SHIELD name (site domain
// only). A group's later names are in neither: nginx reads only
// /etc/letsencrypt/live/<key>.

// certbotRenewalConf renders a renewal conf the way certbot 2.x/4.x writes it
// for `certbot certonly --webroot -w <webroot> -d <n1> -d <n2> … --cert-name
// <name>`: one webroot_path value and one [[webroot_map]] entry per name, all
// pointing at that webroot.
func certbotRenewalConf(name, webroot string, names ...string) string {
	b := "# renew_before_expiry = 30 days\n" +
		"version = 4.0.0\n" +
		"archive_dir = /etc/letsencrypt/archive/" + name + "\n" +
		"cert = /etc/letsencrypt/live/" + name + "/cert.pem\n" +
		"privkey = /etc/letsencrypt/live/" + name + "/privkey.pem\n" +
		"chain = /etc/letsencrypt/live/" + name + "/chain.pem\n" +
		"fullchain = /etc/letsencrypt/live/" + name + "/fullchain.pem\n" +
		"\n" +
		"# Options used in the renewal process\n" +
		"[renewalparams]\n" +
		"account = 0123456789abcdef0123456789abcdef\n" +
		"authenticator = webroot\n" +
		"webroot_path = " + webroot + ",\n" +
		"server = https://acme-v02.api.letsencrypt.org/directory\n" +
		"key_type = ecdsa\n" +
		"[[webroot_map]]\n"
	for _, n := range names {
		b += n + " = " + webroot + "\n"
	}
	return b
}

// hostLineage is one renewal conf on a stubbed host: its lineage name and
// the conf's text.
type hostLineage struct{ name, conf string }

// stubSweepHost stubs the three orphan-discovery probes: the given renewal
// confs (listed and readable, in order), plus the ACME webroot and
// self-signed directory names present under berth's two namespaces.
func stubSweepHost(f *bssh.FakeRunner, lineages []hostLineage, webroots, sslDirs []string) {
	var list, wr, ssl strings.Builder
	for _, l := range lineages {
		p := "/etc/letsencrypt/renewal/" + l.name + ".conf"
		list.WriteString(p + "\n")
		f.On("cat "+shQuote(p), bssh.Result{Stdout: l.conf})
	}
	for _, d := range webroots {
		wr.WriteString("/var/www/berth-acme/" + d + "\n")
	}
	for _, d := range sslDirs {
		ssl.WriteString("/etc/ssl/berth/" + d + "\n")
	}
	f.On("if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi",
		bssh.Result{Stdout: list.String()})
	f.On("if [ -d '/var/www/berth-acme' ]; then find '/var/www/berth-acme' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: wr.String()})
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: ssl.String()})
}

// sweepPlan runs orphan discovery — the one code path Check's preview and
// Apply's sweep share — and returns its planned actions in Apply's order.
func sweepPlan(t *testing.T, s *config.Server, f *bssh.FakeRunner) []string {
	t.Helper()
	o, err := discoverTLSOrphans(context.Background(), f, s)
	if err != nil {
		t.Fatal(err)
	}
	return o.changes()
}

// primaryLineage is the site's own berth-issued lineage, app.example.com.
func primaryLineage() hostLineage {
	return hostLineage{"app.example.com", certbotRenewalConf("app.example.com", "/var/www/berth-acme/app.example.com", "app.example.com")}
}

func TestSweepDropsLineageAfterGroupRemoved(t *testing.T) {
	// The shop group is gone from the config: its lineage (both names in the
	// map, neither a site domain) and its webroot are orphans.
	f := bssh.NewFakeRunner()
	stubSweepHost(f, []hostLineage{
		primaryLineage(),
		{"shop.example.net", certbotRenewalConf("shop.example.net", "/var/www/berth-acme/shop.example.net", shopNames()...)},
	}, []string{"app.example.com", "shop.example.net"}, nil)
	want := []string{
		"certbot delete --cert-name shop.example.net",
		"rm -rf /var/www/berth-acme/shop.example.net",
	}
	if got := sweepPlan(t, tlsServer(), f); !reflect.DeepEqual(got, want) {
		t.Errorf("sweep = %v, want %v", got, want)
	}
}

func TestSweepDropsOldKeyAfterReorder(t *testing.T) {
	// names reordered: the key is now www.shop.example.net, whose lineage
	// Apply issued this run. The old shop.example.net lineage lists the new
	// key as a [[webroot_map]] key — map keys are not shield names, so it is
	// swept with its webroot; the new key's lineage and webroot stay.
	s := tlsAliasServer([]string{"www.shop.example.net", "shop.example.net"})
	f := bssh.NewFakeRunner()
	stubSweepHost(f, []hostLineage{
		primaryLineage(),
		{"shop.example.net", certbotRenewalConf("shop.example.net", "/var/www/berth-acme/shop.example.net", shopNames()...)},
		{"www.shop.example.net", certbotRenewalConf("www.shop.example.net", "/var/www/berth-acme/www.shop.example.net", "www.shop.example.net", "shop.example.net")},
	}, []string{"app.example.com", "shop.example.net", "www.shop.example.net"}, nil)
	want := []string{
		"certbot delete --cert-name shop.example.net",
		"rm -rf /var/www/berth-acme/shop.example.net",
	}
	if got := sweepPlan(t, s, f); !reflect.DeepEqual(got, want) {
		t.Errorf("sweep = %v, want %v", got, want)
	}
}

func TestSweepDropsOldKeyAfterFirstNameDropped(t *testing.T) {
	// shop.example.net left the group; www.shop.example.net is now its only
	// name and key. The old lineage names the new key in its map and is
	// still swept; the new key's lineage and webroot stay.
	s := tlsAliasServer([]string{"www.shop.example.net"})
	f := bssh.NewFakeRunner()
	stubSweepHost(f, []hostLineage{
		primaryLineage(),
		{"shop.example.net", certbotRenewalConf("shop.example.net", "/var/www/berth-acme/shop.example.net", shopNames()...)},
		{"www.shop.example.net", certbotRenewalConf("www.shop.example.net", "/var/www/berth-acme/www.shop.example.net", "www.shop.example.net")},
	}, []string{"app.example.com", "shop.example.net", "www.shop.example.net"}, nil)
	want := []string{
		"certbot delete --cert-name shop.example.net",
		"rm -rf /var/www/berth-acme/shop.example.net",
	}
	if got := sweepPlan(t, s, f); !reflect.DeepEqual(got, want) {
		t.Errorf("sweep = %v, want %v", got, want)
	}
}

func TestSweepKeepsAliasKeyCollisionVariant(t *testing.T) {
	// certbot's collision variant of a group key survives exactly like a
	// site domain's -0001 does, and every webroot it references survives
	// with it: legacy.example.net is neither a kept name nor anything the
	// config names, but the surviving lineage renews www.shop.example.net
	// out of it.
	s := tlsAliasServer(shopNames())
	collision := "# renew_before_expiry = 30 days\n" +
		"version = 4.0.0\n" +
		"archive_dir = /etc/letsencrypt/archive/shop.example.net-0001\n" +
		"cert = /etc/letsencrypt/live/shop.example.net-0001/cert.pem\n" +
		"\n" +
		"[renewalparams]\n" +
		"account = 0123456789abcdef0123456789abcdef\n" +
		"authenticator = webroot\n" +
		"webroot_path = /var/www/berth-acme/shop.example.net, /var/www/berth-acme/legacy.example.net,\n" +
		"server = https://acme-v02.api.letsencrypt.org/directory\n" +
		"[[webroot_map]]\n" +
		"shop.example.net = /var/www/berth-acme/shop.example.net\n" +
		"www.shop.example.net = /var/www/berth-acme/legacy.example.net\n"
	if pc := parseRenewalConf(collision); !pc.owned {
		t.Fatalf("fixture must be berth-owned to exercise the name rule; got %+v", pc)
	}
	host := func() *bssh.FakeRunner {
		f := bssh.NewFakeRunner()
		stubSweepHost(f, []hostLineage{
			primaryLineage(),
			{"shop.example.net-0001", collision},
		}, []string{"app.example.com", "shop.example.net", "legacy.example.net"}, nil)
		return f
	}
	if got := sweepPlan(t, s, host()); len(got) != 0 {
		t.Errorf("a group key's collision variant and its webroots must survive; sweep = %v", got)
	}
	// Negative control: the survival comes from the group key alone. With
	// the group gone, the same variant and both its webroots are orphans.
	want := []string{
		"certbot delete --cert-name shop.example.net-0001",
		"rm -rf /var/www/berth-acme/shop.example.net",
		"rm -rf /var/www/berth-acme/legacy.example.net",
	}
	if got := sweepPlan(t, tlsServer(), host()); !reflect.DeepEqual(got, want) {
		t.Errorf("without the group: sweep = %v, want %v", got, want)
	}
}

func TestSweepKeepsLineageShieldedBySiteDomain(t *testing.T) {
	// Today's shield, unchanged by alias groups in the config: a berth-owned
	// lineage whose [[webroot_map]] names the site domain survives, and so
	// does the webroot it references. A lineage whose map names only a
	// group's later name is not shielded — alias names are not shield names.
	s := tlsAliasServer(shopNames())
	f := bssh.NewFakeRunner()
	stubSweepHost(f, []hostLineage{
		primaryLineage(),
		{"old.example.org", certbotRenewalConf("old.example.org", "/var/www/berth-acme/old.example.org", "old.example.org", "app.example.com")},
		{"old.example.net", certbotRenewalConf("old.example.net", "/var/www/berth-acme/old.example.net", "old.example.net", "www.shop.example.net")},
	}, []string{"app.example.com", "shop.example.net", "old.example.org", "old.example.net"}, nil)
	want := []string{
		"certbot delete --cert-name old.example.net",
		"rm -rf /var/www/berth-acme/old.example.net",
	}
	if got := sweepPlan(t, s, f); !reflect.DeepEqual(got, want) {
		t.Errorf("sweep = %v, want %v (old.example.org and its webroot survive by the site-domain shield)", got, want)
	}
}

func TestSweepWithoutAliasesUnchanged(t *testing.T) {
	// Without aliases both sets are today's one desired set — every site
	// domain, SSL or not — so the sweep decides exactly as before (the
	// existing sweep tests above run unedited against the same code).
	s := tlsServer()
	s.Sites = append(s.Sites, tlsNoSSLServer().Sites...)
	kept, shield := tlsNameSets(s)
	want := map[string]bool{"app.example.com": true, "kept.example.com": true}
	if !reflect.DeepEqual(kept, want) || !reflect.DeepEqual(shield, want) {
		t.Errorf("tlsNameSets = %v, %v; want both %v", kept, shield, want)
	}
}

func TestSweepNameSetsKeysAndDomains(t *testing.T) {
	// kept = site domains + group keys of EVERY site (appdirs creates a
	// group's webroot on a non-SSL site too, so sweeping it would flap);
	// shield = site domains only; a group's later names are in neither.
	s := tlsAliasServer(shopNames())
	plain := tlsNoSSLServer().Sites[0]
	plain.Aliases = []config.SiteAlias{{Names: []string{"blog.example.org", "www.blog.example.org"}}}
	s.Sites = append(s.Sites, plain)
	kept, shield := tlsNameSets(s)
	wantKept := map[string]bool{"app.example.com": true, "shop.example.net": true, "kept.example.com": true, "blog.example.org": true}
	wantShield := map[string]bool{"app.example.com": true, "kept.example.com": true}
	if !reflect.DeepEqual(kept, wantKept) {
		t.Errorf("kept = %v, want %v", kept, wantKept)
	}
	if !reflect.DeepEqual(shield, wantShield) {
		t.Errorf("shield = %v, want %v", shield, wantShield)
	}
}

func TestSweepKeepsSelfSignedAliasDir(t *testing.T) {
	// A self-signed group's cert dir (and the webroot appdirs keeps for it)
	// is named by its key and survives; once the group leaves the config,
	// both are orphans.
	s := tlsServer()
	s.Sites[0].Aliases = []config.SiteAlias{{Names: []string{"test.example.org", "www.test.example.org"}, SSLMode: "selfsigned"}}
	host := func() *bssh.FakeRunner {
		f := bssh.NewFakeRunner()
		stubSweepHost(f, []hostLineage{primaryLineage()},
			[]string{"app.example.com", "test.example.org"}, []string{"test.example.org"})
		return f
	}
	if got := sweepPlan(t, s, host()); len(got) != 0 {
		t.Errorf("a configured self-signed group's dirs must survive; sweep = %v", got)
	}
	want := []string{
		"rm -rf /var/www/berth-acme/test.example.org",
		"rm -rf /etc/ssl/berth/test.example.org",
	}
	if got := sweepPlan(t, tlsServer(), host()); !reflect.DeepEqual(got, want) {
		t.Errorf("after the group is dropped: sweep = %v, want %v", got, want)
	}
}

func TestSweepKeepsConvergedAliasGroup(t *testing.T) {
	// The end-to-end regression: on a converged host the group's lineage
	// and webroot are neither previewed by Check nor removed by Apply.
	// Every sweep command is left unstubbed, so attempting one fails Apply.
	s := tlsAliasServer(shopNames())
	later := time.Now().Add(60 * 24 * time.Hour)
	host := func() *bssh.FakeRunner {
		f := bssh.NewFakeRunner()
		stubLEHookTail(f)
		stubSweepHost(f, []hostLineage{
			primaryLineage(),
			{"shop.example.net", certbotRenewalConf("shop.example.net", "/var/www/berth-acme/shop.example.net", shopNames()...)},
		}, []string{"app.example.com", "shop.example.net"}, nil)
		f.On("certbot certificates", bssh.Result{Stdout: certbotFound(
			certbotLineage("app.example.com", []string{"app.example.com"}, later),
			certbotLineage("shop.example.net", shopNames(), later),
		)})
		return f
	}

	c := host()
	hookStub(t, c)
	c.On("systemctl is-active certbot.timer", bssh.Result{Stdout: "active\n"})
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, c)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("a converged alias group must not read as orphan drift; got %s %v", cr.Reason, cr.Changes)
	}

	a := host()
	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, a); err != nil {
		t.Fatalf("Apply() = %v", err)
	}
	for _, call := range a.Calls() {
		if strings.HasPrefix(call.Cmd, "certbot delete") || strings.HasPrefix(call.Cmd, "rm -rf") {
			t.Errorf("Apply swept a configured group's artifact: %q", call.Cmd)
		}
	}
}

// TestParseLineageConfRequiresItsOwnPaths: certbot delete follows the paths
// a renewal conf names, so a conf counts as berth's only while every path it
// names is its own lineage's — archive_dir /etc/letsencrypt/archive/<name>,
// cert/privkey/chain/fullchain /etc/letsencrypt/live/<name>/<file>.pem. A
// missing path line is no evidence either way; a path naming another lineage
// (a hand-copied conf) is foreign, so the conf is retained. Only ownership
// moves: refs and domains stay, so a retained conf still protects its webroot.
func TestParseLineageConfRequiresItsOwnPaths(t *testing.T) {
	own := certbotRenewalConf("old.example.net", "/var/www/berth-acme/old.example.net", "old.example.net")
	copied := certbotRenewalConf("shop.example.net", "/var/www/berth-acme/old.example.net", "old.example.net")
	swap := func(from, to string) string { return strings.Replace(own, from, to, 1) }
	cases := []struct {
		name  string
		conf  string
		owned bool
	}{
		{"every path its own", own, true},
		{"no path lines (no evidence)", berthRenewalConf("old.example.net"), true},
		{"copied conf naming another lineage", copied, false},
		{"archive_dir elsewhere", swap("archive_dir = /etc/letsencrypt/archive/old.example.net", "archive_dir = /etc/letsencrypt/archive/shop.example.net"), false},
		{"cert elsewhere", swap("cert = /etc/letsencrypt/live/old.example.net/cert.pem", "cert = /etc/letsencrypt/live/shop.example.net/cert.pem"), false},
		{"privkey elsewhere", swap("privkey = /etc/letsencrypt/live/old.example.net/privkey.pem", "privkey = /etc/letsencrypt/live/shop.example.net/privkey.pem"), false},
		{"chain elsewhere", swap("chain = /etc/letsencrypt/live/old.example.net/chain.pem", "chain = /etc/letsencrypt/live/shop.example.net/chain.pem"), false},
		{"fullchain elsewhere", swap("fullchain = /etc/letsencrypt/live/old.example.net/fullchain.pem", "fullchain = /etc/letsencrypt/live/shop.example.net/fullchain.pem"), false},
		{"path spelled differently", swap("cert = /etc/letsencrypt/live/old.example.net/cert.pem", "cert = /etc/letsencrypt/live/old.example.net/../old.example.net/cert.pem"), false},
		{"path inside renewalparams", own + "[renewalparams]\ncert = /etc/letsencrypt/live/shop.example.net/cert.pem\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := parseLineageConf("old.example.net", c.conf)
			if got.owned != c.owned {
				t.Errorf("owned = %v, want %v", got.owned, c.owned)
			}
			base := parseRenewalConf(c.conf)
			if !reflect.DeepEqual(got.refs, base.refs) || !reflect.DeepEqual(got.domains, base.domains) || got.unbounded != base.unbounded {
				t.Errorf("only ownership may change: got %+v, parseRenewalConf %+v", got, base)
			}
		})
	}
}

func TestSweepKeepsConfCopiedFromAnotherLineage(t *testing.T) {
	// old-shop.example.net's conf was hand-copied from the group's: its
	// paths name /etc/letsencrypt/live/shop.example.net, so certbot delete
	// --cert-name old-shop.example.net would delete the group's live
	// certificate. It is retained, and so is the webroot it references.
	s := tlsAliasServer(shopNames())
	host := func(oldConf string) *bssh.FakeRunner {
		f := bssh.NewFakeRunner()
		stubSweepHost(f, []hostLineage{
			primaryLineage(),
			{"shop.example.net", certbotRenewalConf("shop.example.net", "/var/www/berth-acme/shop.example.net", shopNames()...)},
			{"old-shop.example.net", oldConf},
		}, []string{"app.example.com", "shop.example.net", "old-shop.example.net"}, nil)
		return f
	}
	copied := certbotRenewalConf("shop.example.net", "/var/www/berth-acme/old-shop.example.net", "old-shop.example.net")
	if got := sweepPlan(t, s, host(copied)); len(got) != 0 {
		t.Errorf("a conf whose paths name another lineage must be retained with its webroot; sweep = %v", got)
	}
	// Negative control: the same lineage with its own paths is berth's and
	// is swept as before.
	own := certbotRenewalConf("old-shop.example.net", "/var/www/berth-acme/old-shop.example.net", "old-shop.example.net")
	want := []string{
		"certbot delete --cert-name old-shop.example.net",
		"rm -rf /var/www/berth-acme/old-shop.example.net",
	}
	if got := sweepPlan(t, s, host(own)); !reflect.DeepEqual(got, want) {
		t.Errorf("sweep = %v, want %v", got, want)
	}
}

// stubHookTail stubs Apply's deploy-hook convergence on a Let's Encrypt
// host — certbot installed, the hook absent (written), the timer — without
// the orphan-discovery probes, so a sweep attempt fails as unstubbed.
func stubHookTail(f *bssh.FakeRunner) {
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1})
	f.On("systemctl enable --now certbot.timer", bssh.Result{})
}

// assertHookWithoutSweep fails unless Apply converged the deploy hook (the
// hook written) while skipping the orphan sweep (no discovery probe ran).
func assertHookWithoutSweep(t *testing.T, f *bssh.FakeRunner) {
	t.Helper()
	if _, ok := writtenFile(f, certbotDeployHookPath); !ok {
		t.Error("with alias groups a failed unit must not keep the renewal deploy hook from converging")
	}
	for _, c := range f.Calls() {
		if strings.Contains(c.Cmd, "find ") || strings.HasPrefix(c.Cmd, "certbot delete") {
			t.Errorf("a failed unit must still stop the orphan sweep; ran %q", c.Cmd)
		}
	}
}

func TestTLSApplyConvergesHookDespiteFailedAliasGroup(t *testing.T) {
	// One alias group keeps failing: every other certificate still renews
	// on disk, so the deploy hook (nginx reload after renewal) and the timer
	// must converge anyway — otherwise the panel expires at ~day 90 behind a
	// renewed file. The sweep still waits for a run without failures.
	s := tlsAliasServer(shopNames())
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	run := func(timer bssh.Result) (*bssh.FakeRunner, error) {
		f := bssh.NewFakeRunner()
		f.On("certbot certificates", bssh.Result{Stdout: certbotFound(
			certbotLineage("app.example.com", []string{"app.example.com"}, time.Now().Add(60*24*time.Hour)),
		)})
		stubNoRenewalConf(f, "shop.example.net")
		f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
		f.On(shopCertonly, bssh.Result{ExitCode: 1, Stderr: "Some challenges have failed."})
		stubHookTail(f)
		f.On("systemctl enable --now certbot.timer", timer)
		return f, TLS().Apply(context.Background(), provision.RunCtx{}, s, f)
	}
	f, err := run(bssh.Result{})
	if err == nil || err.Error() != "certbot certonly for shop.example.net: Some challenges have failed." {
		t.Fatalf("Apply() = %v, want the group's own error", err)
	}
	assertHookWithoutSweep(t, f)
	if countCalls(f, "systemctl enable --now certbot.timer") != 1 {
		t.Error("the renewal timer must be enabled despite the failed group")
	}

	// A hook-convergence error joins the unit errors.
	f, err = run(bssh.Result{ExitCode: 1, Stderr: "unit masked"})
	if err == nil || !strings.Contains(err.Error(), "certbot certonly for shop.example.net") || !strings.Contains(err.Error(), "enable certbot.timer: unit masked") {
		t.Fatalf("Apply() = %v, want both the group's error and the timer's", err)
	}
	assertHookWithoutSweep(t, f)
}

func TestAliasDNSGate(t *testing.T) {
	const host = "203.0.113.10"
	table := map[string][]string{
		host:                   {host},
		"dual.example.com":     {host, "2001:db8::10"},
		"shop.example.net":     {host},
		"v6.example.net":       {host, "2001:db8::10"},
		"stray.example.net":    {host, "2001:db8::99"},
		"other.example.net":    {host, "203.0.113.99"},
		"away.example.net":     {"203.0.113.99"},
		"only-v6.example.net":  {"2001:db8::10"},
		"empty.example.net":    {},
		"v6-short.example.net": {host, "2001:0db8:0000:0000:0000:0000:0000:0010"},
	}
	withResolver(t, func(name string) ([]string, error) {
		if a, ok := table[name]; ok {
			return a, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	})
	unit := func(names ...string) config.CertUnit {
		return config.CertUnit{Key: names[0], Names: names, Mode: "letsencrypt", Alias: true}
	}
	cases := []struct {
		name      string
		host      string
		u         config.CertUnit
		skip      string // substring of the skip reason; "" = not skipped
		noteMatch string // substring every note must carry; "" = no notes
		noteCount int
	}{
		{"all on a v4 host", host, unit("shop.example.net"), "", "", 0},
		{"all on a dual-stack host", "dual.example.com", unit("v6.example.net", "shop.example.net"), "", "", 0},
		{"v6 spelled out matches", "dual.example.com", unit("v6-short.example.net"), "", "", 0},
		{"stray AAAA on a dual-stack host", "dual.example.com", unit("shop.example.net", "stray.example.net"), "2001:db8::99", "", 0},
		{"stray A beside the host's", host, unit("other.example.net"), "203.0.113.99", "", 0},
		{"AAAA on a v4-only host is a note", host, unit("stray.example.net"), "", "2001:db8::99", 1},
		{"nothing on the host", host, unit("away.example.net"), "away.example.net does not resolve to 203.0.113.10", "", 0},
		{"only an uncheckable family", host, unit("only-v6.example.net"), "only-v6.example.net does not resolve to 203.0.113.10", "", 0},
		{"no address", host, unit("empty.example.net"), "does not resolve", "", 0},
		{"nxdomain", host, unit("missing.example.net"), "does not resolve", "", 0},
		{"host does not resolve", "gone.example.org", unit("shop.example.net"), "does not resolve", "", 0},
		{"name is the host", "shop.example.net", unit("shop.example.net"), "", "", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := aliasDNSGate(c.u, c.host)
			if (v.skip == "") != (c.skip == "") || !strings.Contains(v.skip, c.skip) {
				t.Errorf("skip = %q, want %q", v.skip, c.skip)
			}
			if len(v.notes) != c.noteCount {
				t.Fatalf("notes = %q, want %d", v.notes, c.noteCount)
			}
			for _, n := range v.notes {
				if !strings.Contains(n, c.noteMatch) || !strings.Contains(n, "IPv6") {
					t.Errorf("note %q must name %s and its family", n, c.noteMatch)
				}
			}
		})
	}
}

// tlsAliasDNSRun runs Apply for the shop group (the primary's certificate
// valid) with the given resolver table; a missing name fails like NXDOMAIN.
func tlsAliasDNSRun(t *testing.T, table map[string][]string) (f *bssh.FakeRunner, warned, unconverged []string, err error) {
	t.Helper()
	s := tlsAliasServer(shopNames())
	withResolver(t, func(name string) ([]string, error) {
		if a, ok := table[name]; ok {
			return a, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	})
	f = bssh.NewFakeRunner()
	stubLEHookTail(f)
	f.On("certbot certificates", bssh.Result{Stdout: certbotFound(
		certbotLineage("app.example.com", []string{"app.example.com"}, time.Now().Add(60*24*time.Hour)),
	)})
	stubNoRenewalConf(f, "shop.example.net")
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	f.On(shopCertonly, bssh.Result{})
	f.On("test -e "+shQuote("/etc/letsencrypt/live/app.example.com/fullchain.pem"), bssh.Result{})
	stubSwap(f)
	rc := provision.RunCtx{
		Warn:            func(msg string) { warned = append(warned, msg) },
		NoteUnconverged: func(reason string) { unconverged = append(unconverged, reason) },
	}
	err = TLS().Apply(context.Background(), rc, s, f)
	return f, warned, unconverged, err
}

func TestTLSApplySkipsAliasGroupWithStrayAAAA(t *testing.T) {
	// The host has IPv6, the group's A record is right, but one name also
	// carries an AAAA record pointing elsewhere: Let's Encrypt would try that
	// address first and fail, so the group is skipped like any DNS miss.
	f, warned, unconverged, err := tlsAliasDNSRun(t, map[string][]string{
		"203.0.113.10":         {"203.0.113.10", "2001:db8::10"},
		"shop.example.net":     {"203.0.113.10", "2001:db8::10"},
		"www.shop.example.net": {"203.0.113.10", "2001:db8::99"},
	})
	if err != nil {
		t.Fatalf("a DNS skip must not fail the step; got %v", err)
	}
	if countCalls(f, shopCertonly) != 0 {
		t.Error("no certbot call may run for a group with a stray AAAA record")
	}
	want := "skipping TLS for alias group shop.example.net: www.shop.example.net also resolves to 2001:db8::99, which is not an address of 203.0.113.10"
	if len(warned) != 1 || warned[0] != want {
		t.Errorf("warnings = %q, want [%q]", warned, want)
	}
	if len(unconverged) != 1 || !strings.Contains(unconverged[0], "2001:db8::99") {
		t.Errorf("the skip must mark the run unconverged naming the address; got %q", unconverged)
	}
}

func TestTLSApplyWarnsOnUncheckableAAAA(t *testing.T) {
	// The host resolves to IPv4 only (an IPv4 literal in the config, say),
	// so an AAAA record of a name cannot be compared: the group is issued,
	// with a warning naming the address.
	f, warned, unconverged, err := tlsAliasDNSRun(t, map[string][]string{
		"203.0.113.10":         {"203.0.113.10"},
		"shop.example.net":     {"203.0.113.10"},
		"www.shop.example.net": {"203.0.113.10", "2001:db8::99"},
	})
	if err != nil {
		t.Fatalf("Apply() = %v", err)
	}
	if countCalls(f, shopCertonly) != 1 {
		t.Error("an uncheckable AAAA record must not skip the group")
	}
	if len(warned) != 1 || !strings.Contains(warned[0], "shop.example.net") || !strings.Contains(warned[0], "2001:db8::99") ||
		!strings.Contains(warned[0], "www.shop.example.net") || !strings.Contains(warned[0], "IPv6") {
		t.Errorf("warnings = %q, want one naming the group, the name, the IPv6 address", warned)
	}
	if len(unconverged) != 0 {
		t.Errorf("an issued group must not mark the run unconverged; got %q", unconverged)
	}
}

func TestTLSApplyAliasAddressesOnHostIssueSilently(t *testing.T) {
	f, warned, _, err := tlsAliasDNSRun(t, map[string][]string{
		"203.0.113.10":         {"203.0.113.10", "2001:db8::10"},
		"shop.example.net":     {"203.0.113.10", "2001:db8::10"},
		"www.shop.example.net": {"2001:db8::10", "203.0.113.10"},
	})
	if err != nil {
		t.Fatalf("Apply() = %v", err)
	}
	if countCalls(f, shopCertonly) != 1 || len(warned) != 0 {
		t.Errorf("every address on the host: want the group issued without warnings; certonly %d, warnings %q", countCalls(f, shopCertonly), warned)
	}
}

func TestTLSApplyPrimaryKeepsAnyAddressRule(t *testing.T) {
	// The site's own domain keeps today's rule: one address on the host is
	// enough, a stray AAAA beside it does not stop the issuance (G6).
	s := tlsServer()
	withResolver(t, func(name string) ([]string, error) {
		if name == "app.example.com" {
			return []string{s.Host, "2001:db8::99"}, nil
		}
		return []string{s.Host, "2001:db8::10"}, nil
	})
	f := bssh.NewFakeRunner()
	stubLEHookTail(f)
	f.On("certbot certificates", bssh.Result{ExitCode: 0, Stdout: "No certificates found.\n"})
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	f.On(primaryCertonly, bssh.Result{})
	stubSwap(f)
	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() = %v", err)
	}
	if countCalls(f, primaryCertonly) != 1 {
		t.Error("the primary must be issued under today's any-address rule")
	}
}

// foreignRenewalConf is a renewal conf certbot wrote for a lineage berth did
// not issue (the nginx authenticator).
func foreignRenewalConf(name string) string {
	return "archive_dir = /etc/letsencrypt/archive/" + name + "\n" +
		"cert = /etc/letsencrypt/live/" + name + "/cert.pem\n" +
		"[renewalparams]\nauthenticator = nginx\ninstaller = nginx\n"
}

func TestTLSApplyRefusesForeignLineageForAliasKey(t *testing.T) {
	// A lineage named like the group's key exists, but berth did not issue
	// it: re-issuing it would drop the names its owner put in it. The group
	// fails on its own; the primary is unaffected.
	s := tlsAliasServer(shopNames())
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	later := time.Now().Add(60 * 24 * time.Hour)
	run := func(conf string) (*bssh.FakeRunner, error) {
		f := bssh.NewFakeRunner()
		f.On("certbot certificates", bssh.Result{Stdout: certbotFound(
			certbotLineage("app.example.com", []string{"app.example.com"}, later),
			certbotLineage("shop.example.net", []string{"shop.example.net", "admin.example.org"}, later),
		)})
		stubRenewalConf(f, "shop.example.net", conf)
		f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
		f.On(shopCertonly, bssh.Result{})
		f.On("test -e "+shQuote("/etc/letsencrypt/live/app.example.com/fullchain.pem"), bssh.Result{})
		stubSwap(f)
		stubLEHookTail(f)
		return f, TLS().Apply(context.Background(), provision.RunCtx{}, s, f)
	}
	f, err := run(foreignRenewalConf("shop.example.net"))
	if err == nil || !strings.Contains(err.Error(), "shop.example.net") || !strings.Contains(err.Error(), "not berth's") {
		t.Fatalf("Apply() = %v, want the group refused for a foreign lineage", err)
	}
	for _, c := range f.Calls() {
		if strings.HasPrefix(c.Cmd, "certbot certonly") {
			t.Errorf("a foreign lineage must never be re-issued; ran %q", c.Cmd)
		}
	}
	if len(f.Writes()) != 1 || f.Writes()[0].Path != certbotDeployHookPath {
		t.Errorf("only the deploy hook may be written; writes %v", f.Writes())
	}

	// The same lineage with berth's own renewal conf is re-issued as before.
	f, err = run(certbotRenewalConf("shop.example.net", "/var/www/berth-acme/shop.example.net", "shop.example.net"))
	if err != nil {
		t.Fatalf("Apply() = %v", err)
	}
	if countCalls(f, shopCertonly) != 1 {
		t.Error("berth's own lineage with changed names must be re-issued")
	}
}

func TestTLSCheckReportsForeignLineageForAliasKey(t *testing.T) {
	s := tlsAliasServer(shopNames())
	later := time.Now().Add(60 * 24 * time.Hour)
	f := bssh.NewFakeRunner()
	stubNoTLSOrphans(f)
	f.On("certbot certificates", bssh.Result{Stdout: certbotFound(
		certbotLineage("app.example.com", []string{"app.example.com"}, later),
		certbotLineage("shop.example.net", []string{"shop.example.net"}, later),
	)})
	stubRenewalConf(f, "shop.example.net", foreignRenewalConf("shop.example.net"))
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied || !strings.Contains(cr.Reason, "not berth's") || !strings.Contains(cr.Reason, "shop.example.net") {
		t.Fatalf("Check = %+v, want unsatisfied naming the foreign lineage", cr)
	}
	if len(cr.Changes) != 1 || !strings.HasPrefix(cr.Changes[0], "fix: ") || !strings.Contains(cr.Changes[0], "not berth's") {
		t.Errorf("Changes = %q, want one fix: line naming the conflict (no issuance planned)", cr.Changes)
	}
	if len(f.Writes()) != 0 {
		t.Errorf("Check must not write; writes %v", f.Writes())
	}
}

// renewalConfPath is the renewal conf certbot keeps for the lineage name.
func renewalConfPath(name string) string { return "/etc/letsencrypt/renewal/" + name + ".conf" }

// stubNoRenewalConf answers foreignAliasLineage's existence probe for each
// named lineage: no renewal conf, so no lineage the issuance could rewrite.
func stubNoRenewalConf(f *bssh.FakeRunner, names ...string) {
	for _, n := range names {
		f.On("test -e "+shQuote(renewalConfPath(n)), bssh.Result{ExitCode: 1})
	}
}

// stubRenewalConf answers foreignAliasLineage's probes for a lineage whose
// renewal conf exists with the given content.
func stubRenewalConf(f *bssh.FakeRunner, name, conf string) {
	f.On("test -e "+shQuote(renewalConfPath(name)), bssh.Result{})
	f.On("cat "+shQuote(renewalConfPath(name)), bssh.Result{Stdout: conf})
}

// tlsSelfSignedSiteLEGroup is a self-signed site whose first group, names,
// uses Let's Encrypt, followed by any more groups: a host where certbot need
// not be installed for the site itself.
func tlsSelfSignedSiteLEGroup(names []string, more ...config.SiteAlias) *config.Server {
	s := tlsServer()
	s.Sites[0].SSLMode = "selfsigned"
	s.Sites[0].Aliases = append([]config.SiteAlias{{Names: names, SSLMode: "letsencrypt"}}, more...)
	return s
}

// stubValidSelfSignedPrimary answers the primary's self-signed probes: its
// certificate exists and is valid beyond the renew window.
func stubValidSelfSignedPrimary(f *bssh.FakeRunner) {
	path := "/etc/ssl/berth/app.example.com/fullchain.pem"
	f.On("test -e "+shQuote(path), bssh.Result{})
	f.On(fmt.Sprintf("openssl x509 -checkend %d -noout -in %s", int(certRenewWindow.Seconds()), shQuote(path)), bssh.Result{})
}

// certbotMissing is `certbot certificates` on a host without certbot.
var certbotMissing = bssh.Result{ExitCode: 127, Stderr: "sh: 1: certbot: not found"}

func TestTLSApplyRefusesForeignAliasLineageWithoutCertbot(t *testing.T) {
	// certbot was removed while /etc/letsencrypt was kept: `certbot
	// certificates` fails, so the group's lineage reads as missing — but its
	// renewal conf is still there, and berth did not issue it. Installing
	// certbot and issuing the group's names under that cert name would drop
	// the names its owner put in it. The group fails on its own; the blog
	// group after it is still converged.
	s := tlsSelfSignedSiteLEGroup(shopNames(), config.SiteAlias{Names: []string{"blog.example.net"}})
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	f.On("certbot certificates", certbotMissing)
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 1, Stderr: "dpkg-query: package 'certbot' is not installed"})
	stubValidSelfSignedPrimary(f)
	stubRenewalConf(f, "shop.example.net", foreignRenewalConf("shop.example.net"))
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	f.On(shopCertonly, bssh.Result{})
	// The blog group (self-signed, inherited) has no certificate yet.
	blogCert := "/etc/ssl/berth/blog.example.net/fullchain.pem"
	f.On("test -e "+shQuote(blogCert), bssh.Result{ExitCode: 1})
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y openssl", bssh.Result{})
	f.On("install -d -m 0755 "+shQuote("/etc/ssl/berth/blog.example.net"), bssh.Result{})
	blogGen := "openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout '/etc/ssl/berth/blog.example.net/privkey.pem' -out '/etc/ssl/berth/blog.example.net/fullchain.pem' -subj '/CN=blog.example.net' -addext 'subjectAltName=DNS:blog.example.net'"
	f.On(blogGen, bssh.Result{})
	f.On("chmod 600 "+shQuote("/etc/ssl/berth/blog.example.net/privkey.pem"), bssh.Result{})
	f.On("test -e "+shQuote("/etc/letsencrypt/live/shop.example.net/fullchain.pem"), bssh.Result{})
	stubSwap(f)
	err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil || !strings.Contains(err.Error(), "shop.example.net") || !strings.Contains(err.Error(), "not berth's") {
		t.Fatalf("Apply() = %v, want the group refused for a foreign lineage", err)
	}
	for _, c := range f.Calls() {
		if strings.HasPrefix(c.Cmd, "certbot certonly") || strings.Contains(c.Cmd, "apt-get install -y certbot") {
			t.Errorf("a foreign lineage must never be re-issued, nor certbot installed for it; ran %q", c.Cmd)
		}
	}
	if countCalls(f, blogGen) != 1 {
		t.Errorf("the blog group must still be generated after the refusal; calls %v", f.Calls())
	}
}

func TestTLSCheckReportsForeignAliasLineageWithoutCertbot(t *testing.T) {
	// The same host through Check, for a group keyed blog.example.net: the
	// guard looks up the conf named by the group's own key.
	s := tlsSelfSignedSiteLEGroup([]string{"blog.example.net"})
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	// Orphan discovery lists the kept conf; it names a live group, so it is
	// no orphan.
	stubSweepHost(f, []hostLineage{{"blog.example.net", foreignRenewalConf("blog.example.net")}}, nil, []string{"app.example.com"})
	f.On("certbot certificates", certbotMissing)
	stubValidSelfSignedPrimary(f)
	stubRenewalConf(f, "blog.example.net", foreignRenewalConf("blog.example.net"))
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied || !strings.Contains(cr.Reason, "not berth's") || !strings.Contains(cr.Reason, "blog.example.net") {
		t.Fatalf("Check = %+v, want unsatisfied naming the foreign lineage", cr)
	}
	if len(cr.Changes) != 1 || !strings.HasPrefix(cr.Changes[0], "fix: ") || !strings.Contains(cr.Changes[0], "not berth's") {
		t.Errorf("Changes = %q, want one fix: line naming the conflict (no issuance planned)", cr.Changes)
	}
	if len(f.Writes()) != 0 {
		t.Errorf("Check must not write; writes %v", f.Writes())
	}
}

func TestTLSApplyIssuesAliasGroupWithoutCertbot(t *testing.T) {
	// certbot is absent. Without a renewal conf for the group's key (a fresh
	// host) or with berth's own conf, the group is issued as before.
	owned := certbotRenewalConf("shop.example.net", "/var/www/berth-acme/shop.example.net", shopNames()...)
	for name, conf := range map[string]*string{"no lineage": nil, "berth's own lineage": &owned} {
		t.Run(name, func(t *testing.T) {
			s := tlsSelfSignedSiteLEGroup(shopNames())
			withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
			f := bssh.NewFakeRunner()
			f.On("certbot certificates", certbotMissing)
			stubValidSelfSignedPrimary(f)
			if conf == nil {
				stubNoRenewalConf(f, "shop.example.net")
				stubNoTLSOrphans(f)
			} else {
				stubRenewalConf(f, "shop.example.net", *conf)
				stubSweepHost(f, []hostLineage{{"shop.example.net", *conf}}, []string{"shop.example.net"}, []string{"app.example.com"})
			}
			f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
			f.On(shopCertonly, bssh.Result{})
			stubSwap(f)
			f.On("systemctl enable --now certbot.timer", bssh.Result{})
			f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
			f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1})
			if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
				t.Fatalf("Apply() = %v", err)
			}
			if countCalls(f, "DEBIAN_FRONTEND=noninteractive apt-get install -y certbot") != 1 || countCalls(f, shopCertonly) != 1 {
				t.Errorf("want certbot installed and the group issued once; calls %v", f.Calls())
			}
		})
	}
}

// reorderedShop is the shop group re-keyed by a reorder: its key, the first
// name, is now www.shop.example.net.
func reorderedShop() []string { return []string{"www.shop.example.net", "shop.example.net"} }

// stubReorderHost models a host after the reorder: the primary and the old
// shop.example.net lineage (both names mapped to its webroot) are valid; no
// lineage for the new key exists yet.
func stubReorderHost(f *bssh.FakeRunner) {
	later := time.Now().Add(60 * 24 * time.Hour)
	stubSweepHost(f, []hostLineage{
		primaryLineage(),
		{"shop.example.net", certbotRenewalConf("shop.example.net", "/var/www/berth-acme/shop.example.net", shopNames()...)},
	}, []string{"app.example.com", "shop.example.net", "www.shop.example.net"}, nil)
	f.On("certbot certificates", bssh.Result{Stdout: certbotFound(
		certbotLineage("app.example.com", []string{"app.example.com"}, later),
		certbotLineage("shop.example.net", shopNames(), later),
	)})
	stubNoRenewalConf(f, "www.shop.example.net")
	f.On("dpkg -s certbot", bssh.Result{ExitCode: 0, Stdout: "Status: install ok installed\n"})
	f.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1})
	f.On("systemctl enable --now certbot.timer", bssh.Result{})
}

const wwwShopCertonly = "certbot certonly --webroot -w /var/www/berth-acme/www.shop.example.net -d www.shop.example.net -d shop.example.net --cert-name www.shop.example.net --agree-tos -m 'ops@example.com' --non-interactive --server https://acme-v02.api.letsencrypt.org/directory"

func TestTLSApplyDefersPredecessorSweepWhileReplacementSkipped(t *testing.T) {
	// The group was reordered while its new first name does not resolve to
	// the host yet: the new key is skipped for DNS, so the old, still valid
	// lineage and its webroot stay until the new key is issued.
	s := tlsAliasServer(reorderedShop())
	withResolver(t, func(name string) ([]string, error) {
		if name == "www.shop.example.net" {
			return []string{"203.0.113.99"}, nil
		}
		return []string{s.Host}, nil
	})
	f := bssh.NewFakeRunner()
	stubReorderHost(f)
	var warned []string
	rc := provision.RunCtx{Warn: func(msg string) { warned = append(warned, msg) }, NoteUnconverged: func(string) {}}
	if err := TLS().Apply(context.Background(), rc, s, f); err != nil {
		t.Fatalf("Apply() = %v", err)
	}
	for _, c := range f.Calls() {
		if strings.HasPrefix(c.Cmd, "certbot delete") || strings.HasPrefix(c.Cmd, "rm -rf") || strings.HasPrefix(c.Cmd, "certbot certonly") {
			t.Errorf("the predecessor of a skipped group must be kept; ran %q", c.Cmd)
		}
	}
	found := false
	for _, w := range warned {
		if strings.Contains(w, "shop.example.net") && strings.Contains(w, "deferred") && strings.Contains(w, "www.shop.example.net") {
			found = true
		}
	}
	if !found {
		t.Errorf("warnings = %q, want one saying the deletion of shop.example.net waits for www.shop.example.net", warned)
	}

	// Check's dry-run preview agrees: no deletion of the kept lineage.
	c := bssh.NewFakeRunner()
	stubReorderHost(c)
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range cr.Changes {
		if strings.Contains(ch, "shop.example.net") && (strings.HasPrefix(ch, "certbot delete") || strings.HasPrefix(ch, "rm -rf")) {
			t.Errorf("Check previews a sweep Apply defers: %q (all: %q)", ch, cr.Changes)
		}
	}
}

func TestTLSApplySweepsPredecessorOnceReplacementIssued(t *testing.T) {
	// The same reorder with every name resolving: the new key is issued and
	// the old lineage is swept in the same run, as before.
	s := tlsAliasServer(reorderedShop())
	withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
	f := bssh.NewFakeRunner()
	stubReorderHost(f)
	f.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
	f.On(wwwShopCertonly, bssh.Result{})
	f.On("test -e "+shQuote("/etc/letsencrypt/live/app.example.com/fullchain.pem"), bssh.Result{})
	stubSwap(f)
	f.On("certbot delete --cert-name 'shop.example.net' -n", bssh.Result{})
	f.On("rm -rf '/var/www/berth-acme/shop.example.net'", bssh.Result{})
	if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() = %v", err)
	}
	if countCalls(f, wwwShopCertonly) != 1 || countCalls(f, "certbot delete --cert-name 'shop.example.net' -n") != 1 ||
		countCalls(f, "rm -rf '/var/www/berth-acme/shop.example.net'") != 1 {
		t.Errorf("want the new key issued and the old lineage swept with its webroot; calls %v", f.Calls())
	}

	c := bssh.NewFakeRunner()
	stubReorderHost(c)
	cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, c)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"issue letsencrypt certificate for www.shop.example.net", "install 443 server block",
		"certbot delete --cert-name shop.example.net", "rm -rf /var/www/berth-acme/shop.example.net",
	}
	if !reflect.DeepEqual(cr.Changes, want) {
		t.Errorf("Changes = %q, want %q", cr.Changes, want)
	}
}

// certbotStagingLineage renders one `certbot certificates` block of a
// staging (TEST_CERT) lineage.
func certbotStagingLineage(name string, domains []string, expiry time.Time) string {
	return "  Certificate Name: " + name + "\n" +
		"    Domains: " + strings.Join(domains, " ") + "\n" +
		"    Expiry Date: " + expiry.Format("2006-01-02 15:04:05-07:00") + " (INVALID: TEST_CERT)\n"
}

// TestTLSAliasStagingProductionMatrix: an alias group follows the site's
// staging/production rules, name-set changes included.
func TestTLSAliasStagingProductionMatrix(t *testing.T) {
	later := time.Now().Add(60 * 24 * time.Hour)
	primary := certbotLineage("app.example.com", []string{"app.example.com"}, later)
	staging := provision.RunCtx{SSLStaging: true}

	t.Run("staging run keeps a production lineage whose names changed", func(t *testing.T) {
		s := tlsAliasServer(shopNames())
		withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
		host := func() *bssh.FakeRunner {
			f := bssh.NewFakeRunner()
			f.On("certbot certificates", bssh.Result{Stdout: certbotFound(primary,
				certbotLineage("shop.example.net", []string{"shop.example.net"}, later))})
			stubLEHookTail(f)
			return f
		}
		c := host()
		hookStub(t, c)
		c.On("systemctl is-active certbot.timer", bssh.Result{Stdout: "active\n"})
		cr, err := TLS().Check(context.Background(), staging, s, c)
		if err != nil {
			t.Fatal(err)
		}
		if !cr.Satisfied {
			t.Errorf("a staging run must leave a production group lineage alone; got %s %v", cr.Reason, cr.Changes)
		}
		a := host()
		if err := TLS().Apply(context.Background(), staging, s, a); err != nil {
			t.Fatalf("Apply() = %v", err)
		}
		for _, call := range a.Calls() {
			if strings.HasPrefix(call.Cmd, "certbot certonly") {
				t.Errorf("a staging run must not re-issue a production lineage; ran %q", call.Cmd)
			}
		}
	})

	t.Run("production run replaces a staging lineage", func(t *testing.T) {
		s := tlsAliasServer(shopNames())
		withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
		host := func() *bssh.FakeRunner {
			f := bssh.NewFakeRunner()
			f.On("certbot certificates", bssh.Result{Stdout: certbotFound(primary,
				certbotStagingLineage("shop.example.net", shopNames(), later))})
			stubRenewalConf(f, "shop.example.net", certbotRenewalConf("shop.example.net", "/var/www/berth-acme/shop.example.net", shopNames()...))
			stubLEHookTail(f)
			return f
		}
		cr, err := TLS().Check(context.Background(), provision.RunCtx{}, s, host())
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"re-issue production certificate for shop.example.net (--force-renewal)", "install 443 server block"}
		if cr.Satisfied || !reflect.DeepEqual(cr.Changes, want) {
			t.Errorf("Check = %+v, want the staging group lineage re-issued", cr)
		}
		a := host()
		a.On("DEBIAN_FRONTEND=noninteractive apt-get install -y certbot", bssh.Result{})
		a.On(shopCertonly+" --force-renewal", bssh.Result{})
		a.On("test -e "+shQuote("/etc/letsencrypt/live/app.example.com/fullchain.pem"), bssh.Result{})
		stubSwap(a)
		if err := TLS().Apply(context.Background(), provision.RunCtx{}, s, a); err != nil {
			t.Fatalf("Apply() = %v", err)
		}
		if countCalls(a, shopCertonly+" --force-renewal") != 1 {
			t.Errorf("want one production certonly with --force-renewal for the group; calls %v", a.Calls())
		}
	})

	t.Run("staging run refuses an expired production lineage", func(t *testing.T) {
		s := tlsAliasServer(shopNames())
		withResolver(t, func(_ string) ([]string, error) { return []string{s.Host}, nil })
		host := func() *bssh.FakeRunner {
			f := bssh.NewFakeRunner()
			f.On("certbot certificates", bssh.Result{Stdout: certbotFound(primary,
				certbotLineage("shop.example.net", shopNames(), time.Now().Add(-24*time.Hour)))})
			stubLEHookTail(f)
			return f
		}
		want := "production certificate for shop.example.net has expired and a --ssl-staging run cannot renew it; re-run without --ssl-staging"
		if _, err := TLS().Check(context.Background(), staging, s, host()); err == nil || err.Error() != want {
			t.Errorf("Check() error = %v, want %q", err, want)
		}
		a := host()
		if err := TLS().Apply(context.Background(), staging, s, a); err == nil || err.Error() != want {
			t.Errorf("Apply() = %v, want %q", err, want)
		}
		for _, call := range a.Calls() {
			if strings.HasPrefix(call.Cmd, "certbot certonly") {
				t.Errorf("a staging run must not touch an expired production lineage; ran %q", call.Cmd)
			}
		}
	})
}
