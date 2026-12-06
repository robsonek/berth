package steps

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/robsonek/berth/internal/config"
	"github.com/robsonek/berth/internal/provision"
	bssh "github.com/robsonek/berth/internal/ssh"
)

func siteServer() *config.Server {
	return &config.Server{
		Host:      "app.example.com",
		PHP:       config.PHP{Version: "8.4", Source: "auto"},
		Scheduler: true,
		Sites: []config.Site{{
			Domain:     "app.example.com",
			DeployPath: "/var/www/myapp",
		}},
	}
}

func TestSiteRequires(t *testing.T) {
	got := Site().Requires()
	want := []string{"php", "nginx", "appdirs", "database"}
	if len(got) != len(want) {
		t.Fatalf("Requires() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Requires() = %v, want %v", got, want)
		}
	}
}

func TestSiteApplyValidatesNginxBeforeReload(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	// nginx -t must run before systemctl reload nginx.
	var idxTest, idxReload = -1, -1
	for i, c := range f.Calls() {
		switch c.Cmd {
		case "nginx -t":
			idxTest = i
		case "systemctl reload nginx":
			idxReload = i
		}
	}
	if idxTest < 0 || idxReload < 0 {
		t.Fatalf("expected both nginx -t and reload; calls=%v", f.Calls())
	}
	if idxTest > idxReload {
		t.Error("nginx -t must run before systemctl reload nginx")
	}
}

func TestSiteApplyAbortsOnNginxTestFailure(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubEmptyDiscovery(f, s)                                                              // Apply's read-only orphan discovery runs first
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{})                // stamp invalidation up front
	f.On("cat "+shQuote(nginxAvailablePath("app.example.com")), bssh.Result{ExitCode: 1}) // vhost write-guard: absent
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 1, Stderr: "invalid config"})
	f.On("cat "+shQuote(cloudflareConfPath), bssh.Result{ExitCode: 1}) // disabled cloudflare snippet absent
	stubDefaultServerAbsent(f)
	// systemctl reload is intentionally NOT stubbed: it must never be called.

	err := Site().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil {
		t.Fatal("expected Apply to abort when nginx -t fails")
	}
	// site just re-rendered everything it owns, so its -t failure is the
	// TERMINAL diagnosis (php/nginx defer here since P13) — the message must
	// say what the validator's path can point at, without overclaiming
	// (site does not own nginx.conf, the bridge or the PHP drop-ins).
	for _, want := range []string{"invalid config", "site-owned", "unmanaged file"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to contain %q", err, want)
		}
	}
	var ranNginxT bool
	for _, c := range f.Calls() {
		if c.Cmd == "nginx -t" {
			ranNginxT = true
		}
		if c.Cmd == "systemctl reload nginx" {
			t.Error("reload must not run after a failed nginx -t")
		}
	}
	if !ranNginxT {
		t.Fatal("Apply must reach and fail at nginx -t (not abort earlier)")
	}
}

func TestSiteMultiSiteDriftInSecondSiteRewritesEverySite(t *testing.T) {
	// The deferral design (P13) hangs on this property: whichever single file
	// drifted, site.Apply re-renders EVERY configured vhost and pool — an
	// early return after healing the first site would leave the unit broken
	// and the deferred reload never blessed.
	s := siteServer()
	s.Sites = append(s.Sites, config.Site{Domain: "second.example.com", DeployPath: "/var/www/second"})

	// Check: everything up to date EXCEPT the second site's pool → unsatisfied.
	fc := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, fc)
	fc.On("cat "+shQuote(fpmPoolPath("8.4", "second.example.com")),
		bssh.Result{ExitCode: 0, Stdout: managedMarker + "\ncorrupted\n"}) // drifted (marker, wrong bytes)
	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, fc)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Fatal("a drifted second-site pool must be unsatisfied")
	}

	// Apply: all four unit files rewritten, both units validated and reloaded.
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("ln -sfn '/etc/nginx/sites-available/second.example.com' '/etc/nginx/sites-enabled/second.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	got := map[string]bool{}
	for _, w := range f.Writes() {
		got[w.Path] = true
	}
	for _, p := range []string{
		nginxAvailablePath("app.example.com"),
		nginxAvailablePath("second.example.com"),
		fpmPoolPath("8.4", "app.example.com"),
		fpmPoolPath("8.4", "second.example.com"),
	} {
		if !got[p] {
			t.Errorf("Apply must rewrite %s for every configured site", p)
		}
	}
}

func TestSiteApplyFPMTestFailureIsTerminalDiagnosis(t *testing.T) {
	// Same terminal-diagnosis contract for the FPM window.
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubEmptyDiscovery(f, s)
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{})
	f.On("cat "+shQuote(nginxAvailablePath("app.example.com")), bssh.Result{ExitCode: 1})
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("cat "+shQuote(cloudflareConfPath), bssh.Result{ExitCode: 1})
	stubDefaultServerAbsent(f)
	f.On("nginx -t", bssh.Result{})
	f.On("systemctl reload nginx", bssh.Result{})
	f.On(markReloadedCmd("nginx"), bssh.Result{})
	f.On("rm -f "+shQuote("/var/lib/berth/php8.4-fpm.reloaded"), bssh.Result{})
	f.On(fmt.Sprintf("test -f %[1]s && mv -f %[1]s %[1]s.disabled || true", shQuote(defaultFPMPoolPath(s))), bssh.Result{})
	f.On("cat "+shQuote(fpmPoolPath("8.4", "app.example.com")), bssh.Result{ExitCode: 1}) // pool write-guard: absent
	f.On("php-fpm8.4 -t", bssh.Result{ExitCode: 1, Stderr: "broken pool"})
	// systemctl reload php8.4-fpm intentionally NOT stubbed.

	err := Site().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil {
		t.Fatal("expected Apply to abort when php-fpm -t fails")
	}
	for _, want := range []string{"broken pool", "site-owned", "unmanaged file"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to contain %q", err, want)
		}
	}
	for _, c := range f.Calls() {
		if c.Cmd == "systemctl reload php8.4-fpm" || c.Cmd == markReloadedCmd("php8.4-fpm") {
			t.Errorf("%q must not run after a failed php-fpm -t", c.Cmd)
		}
	}
}

func TestSiteApplyRefusesForeignVhost(t *testing.T) {
	// Check's managed-file loop returns unsatisfied at the FIRST conflict, so a
	// foreign vhost later in the list can reach Apply unclassified; the write
	// path itself must refuse to clobber a config berth does not manage.
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubEmptyDiscovery(f, s)                                               // Apply's read-only orphan discovery runs first
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{}) // stamp invalidation up front
	stubDefaultServerAbsent(f)
	f.On("cat "+shQuote(nginxAvailablePath("app.example.com")), bssh.Result{ExitCode: 0, Stdout: "server { listen 80; } # hand-written\n"})

	err := Site().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil || !strings.Contains(err.Error(), "not managed by berth") {
		t.Fatalf("err = %v, want the unmanaged-file refusal", err)
	}
	for _, w := range f.Writes() {
		if w.Path == nginxAvailablePath("app.example.com") {
			t.Error("a foreign vhost must not be overwritten without --force")
		}
	}
}

func TestSiteApplyOverwritesForeignVhostWithForce(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	// AFTER stubFPMApply (On overwrites map entries): the vhost is foreign.
	f.On("cat "+shQuote(nginxAvailablePath("app.example.com")), bssh.Result{ExitCode: 0, Stdout: "server { listen 80; } # hand-written\n"})

	if err := Site().Apply(context.Background(), provision.RunCtx{Force: true}, s, f); err != nil {
		t.Fatalf("Apply() with --force error = %v", err)
	}
	var overwritten bool
	for _, w := range f.Writes() {
		if w.Path == nginxAvailablePath("app.example.com") {
			overwritten = true
		}
	}
	if !overwritten {
		t.Error("--force must overwrite the foreign vhost")
	}
}

func TestSiteApplyWritesManagedFiles(t *testing.T) {
	s := siteServer()
	s.Queue = true // queue enabled so a worker program (autostart=false) is written
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	wantPaths := map[string]bool{
		"/etc/nginx/sites-available/app.example.com": false,
	}
	var supervisorBody string
	for _, w := range f.Writes() {
		if _, ok := wantPaths[w.Path]; ok {
			wantPaths[w.Path] = true
		}
		if strings.Contains(w.Path, "/etc/supervisor/conf.d/") {
			supervisorBody = string(w.Content)
		}
		if strings.HasPrefix(w.Path, "/etc/cron.d/berth-site-") {
			wantPaths["cron"] = true
		}
		if strings.Contains(w.Path, "fpm/pool.d/") {
			wantPaths["fpm"] = true
		}
	}
	for path, seen := range wantPaths {
		if !seen {
			t.Errorf("expected a write for %q", path)
		}
	}
	if !strings.Contains(supervisorBody, "autostart=false") {
		t.Error("supervisor program must be installed dormant (autostart=false)")
	}
}

func TestSiteCheckSatisfiedWhenFilesManagedAndNginxValid(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, f)

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("expected satisfied when managed files match and nginx -t passes; got %+v", cr)
	}
}

func TestSiteCheckUnsatisfiedWhenNginxInvalid(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{ExitCode: 1})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("expected unsatisfied when nginx -t fails")
	}
}

func TestSiteNginxIsCertAware(t *testing.T) {
	s := siteServer()
	s.Sites[0].SSL = true
	certPath := "/etc/letsencrypt/live/" + s.Sites[0].Domain + "/fullchain.pem"

	// No certificate yet: the nginx block must be HTTP-only so the ACME webroot
	// challenge can complete (never reference a cert that does not exist).
	noCert := bssh.NewFakeRunner()
	noCert.On("test -e "+shQuote(certPath), bssh.Result{ExitCode: 1})
	noCert.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{})
	stubEmptyDiscovery(noCert, s)
	mfs, err := managedSiteFiles(context.Background(), noCert, s)
	if err != nil {
		t.Fatal(err)
	}
	if c := string(mfs[0].content); !strings.Contains(c, "listen 80;") || strings.Contains(c, "listen 443") {
		t.Errorf("without a cert, expected HTTP-only block; got:\n%s", c)
	}

	// Certificate present: the nginx block must be the HTTPS (443) one, so a
	// re-run does not revert the TLS step's 443 block back to HTTP.
	withCert := bssh.NewFakeRunner()
	withCert.On("test -e "+shQuote(certPath), bssh.Result{ExitCode: 0})
	withCert.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{})
	stubEmptyDiscovery(withCert, s)
	mfs, err = managedSiteFiles(context.Background(), withCert, s)
	if err != nil {
		t.Fatal(err)
	}
	if c := string(mfs[0].content); !strings.Contains(c, "listen 443") {
		t.Errorf("with a cert, expected the HTTPS 443 block; got:\n%s", c)
	}
}

func TestSiteRenderHTTP3(t *testing.T) {
	// Sites are listed REVERSE-alphabetically on purpose: nginx loads
	// sites-enabled/* in lexicographic order, so reuseport must land on the
	// alphabetically-first domain (a.example.com), NOT the config-first one (b).
	s := &config.Server{
		Host:  "b.example.com",
		Nginx: config.Nginx{Source: "nginx"},
		PHP:   config.PHP{Version: "8.4"},
		Sites: []config.Site{
			{Domain: "b.example.com", DeployPath: "/var/www/b", SSL: true, HTTP3: true}, // config-first, alphabetically last
			{Domain: "a.example.com", DeployPath: "/var/www/a", SSL: true, HTTP3: true}, // config-last, alphabetically first
		},
	}
	b, err := renderNginxHTTPS(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	a, err := renderNginxHTTPS(s, s.Sites[1])
	if err != nil {
		t.Fatal(err)
	}
	as, bs := string(a), string(b)
	// nginx parses a.example.com first (sorted glob), so it must own reuseport.
	if !strings.Contains(as, "listen 443 quic reuseport;") || !strings.Contains(as, "listen [::]:443 quic reuseport;") {
		t.Errorf("the alphabetically-first http3 site must own reuseport:\n%s", as)
	}
	if !strings.Contains(as, "http3 on;") || !strings.Contains(as, `add_header Alt-Svc 'h3=":443"; ma=86400' always;`) {
		t.Errorf("http3 site must enable http3 and advertise Alt-Svc:\n%s", as)
	}
	// b is config-first but alphabetically later -> plain quic, NO reuseport
	// (a later `listen 443 quic reuseport;` would make nginx -t fail).
	if !strings.Contains(bs, "listen 443 quic;") {
		t.Errorf("the later (alphabetically) http3 site must use a plain quic listener:\n%s", bs)
	}
	if strings.Contains(bs, "reuseport") {
		t.Errorf("only the alphabetically-first http3 site may use reuseport:\n%s", bs)
	}
}

func TestQUICReuseportOwner(t *testing.T) {
	// Reverse-alphabetical config order: the owner must still be the
	// alphabetically-smallest HTTP/3 domain (the block nginx parses first).
	s := &config.Server{Sites: []config.Site{
		{Domain: "z.example.com", HTTP3: true},
		{Domain: "x.example.com"}, // no http3
		{Domain: "y.example.com", HTTP3: true},
	}}
	if got := quicReuseportOwner(s); got != "y.example.com" {
		t.Errorf("quicReuseportOwner = %q, want y.example.com (alphabetically-smallest http3 domain)", got)
	}
	if !anySiteHTTP3(s) {
		t.Error("anySiteHTTP3 should be true when a site enables http3")
	}
	none := &config.Server{Sites: []config.Site{{Domain: "x.example.com"}}}
	if quicReuseportOwner(none) != "" || anySiteHTTP3(none) {
		t.Error("no http3 site -> owner empty and anySiteHTTP3 false")
	}
}

func TestNginxHTTPListensIPv6(t *testing.T) {
	s := siteServer()
	got, err := renderNginxHTTP(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "listen [::]:80;") {
		t.Errorf("nginx HTTP block must listen on IPv6 :80;\n%s", got)
	}
}

func TestNginxHTTPSRedirectListensIPv6(t *testing.T) {
	s := siteServer()
	got, err := renderNginxHTTPS(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "listen [::]:80;") {
		t.Errorf("nginx HTTPS redirect block must listen on IPv6 :80;\n%s", got)
	}
}

func TestNginxHTTPSHSTSForRealCert(t *testing.T) {
	s := siteServer()
	s.Sites[0].SSL = true // CertMode() defaults to letsencrypt -> real cert -> HSTS on
	got, err := renderNginxHTTPS(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `add_header Strict-Transport-Security "max-age=31536000" always;`) {
		t.Errorf("a real-cert HTTPS vhost must send HSTS;\n%s", got)
	}
}

func TestNginxHTTPSNoHSTSForSelfSigned(t *testing.T) {
	s := siteServer()
	s.Sites[0].SSL = true
	s.Sites[0].SSLMode = "selfsigned" // self-signed must NOT pin browsers via HSTS
	got, err := renderNginxHTTPS(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "Strict-Transport-Security") {
		t.Errorf("a self-signed HTTPS vhost must NOT send HSTS;\n%s", got)
	}
}

func TestNginxHTTPSHasTLSTuning(t *testing.T) {
	s := siteServer()
	s.Sites[0].SSL = true
	got, err := renderNginxHTTPS(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "ssl_protocols TLSv1.2 TLSv1.3;") {
		t.Errorf("HTTPS vhost must pin modern TLS protocols;\n%s", got)
	}
	if !strings.Contains(string(got), "ssl_session_tickets off;") {
		t.Errorf("HTTPS vhost must disable TLS session tickets;\n%s", got)
	}
}

func TestSiteVhostHonorsUploadMax(t *testing.T) {
	// The derived request-body cap must reach client_max_body_size in BOTH
	// vhost renders, so nginx never rejects an upload PHP would accept.
	s := &config.Server{
		Tuning: config.Tuning{PHPUploadMax: "64M"},
		Sites: []config.Site{{
			Domain: "app.example.com", DeployPath: "/var/www/myapp", SSL: true,
		}},
	}
	want := "client_max_body_size " + s.Tuning.PHPPostBodyMaxEff() + ";" // 64M + 5% (floored) = 70464307
	httpBody, err := renderNginxHTTP(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(httpBody), want) {
		t.Errorf("HTTP vhost missing %q; got:\n%s", want, httpBody)
	}
	httpsBody, err := renderNginxHTTPS(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(httpsBody), want) {
		t.Errorf("HTTPS vhost missing %q; got:\n%s", want, httpsBody)
	}
}

func TestSiteHTTPSRenderMatchesTLSSwap(t *testing.T) {
	// site's cert-aware render and the tls step's swap both compose the vhost
	// through renderSiteNginxWith (they differ only in how a unit's installed
	// certificate is learned); for a site without aliases whose certificate is
	// installed that composition is exactly the primary's HTTPS blocks
	// (renderNginxHTTPS). They must be byte-identical or `site` re-runs detect
	// endless drift; the alias-block case is held by the read-only contract's
	// maximal converged profile, whose vhost is modelled through the same
	// composer.
	s := siteServer()
	s.Sites[0].SSL = true
	withCert := bssh.NewFakeRunner()
	withCert.On("test -e "+shQuote(certFullchainPath(s.Sites[0])), bssh.Result{ExitCode: 0})
	siteRender, err := renderSiteNginx(context.Background(), withCert, s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	swapRender, err := renderNginxHTTPS(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(siteRender) != string(swapRender) {
		t.Errorf("site cert-aware HTTPS render must equal tls swap render (byte-identical)")
	}
}

// assertCloudflareGuards checks that every named content location carries the
// cloudflare guard as its first directive exactly `want[loc]` times, that no
// guards exist beyond those, and that no ACME challenge location is guarded.
func assertCloudflareGuards(t *testing.T, render, label string, want map[string]int) {
	t.Helper()
	const guard = "if ($berth_cloudflare = 0) { return 444; }"
	total := 0
	for loc, n := range want {
		if got := strings.Count(render, loc+"\n        "+guard); got != n {
			t.Errorf("%s: location %q must carry the guard as its first directive %d time(s), got %d:\n%s", label, loc, n, got, render)
		}
		total += n
	}
	if got := strings.Count(render, guard); got != total {
		t.Errorf("%s: expected %d guards in total, got %d:\n%s", label, total, got, render)
	}
	// ACME must stay reachable so Let's Encrypt HTTP-01 still works: NO ACME block
	// (port-80 OR 443) may contain the guard. Scan every occurrence, panic-safe.
	const acmeLoc = "location /.well-known/acme-challenge/"
	for rest := render; ; {
		i := strings.Index(rest, acmeLoc)
		if i == -1 {
			break
		}
		block := rest[i:]
		if end := strings.Index(block, "}"); end != -1 {
			block = block[:end]
		}
		if strings.Contains(block, "$berth_cloudflare") {
			t.Errorf("%s: the ACME challenge location must NOT be guarded", label)
		}
		rest = rest[i+len(acmeLoc):]
	}
}

func TestNginxGuardWhenCloudflareOnly(t *testing.T) {
	s := siteServer()
	tru := true
	s.Sites[0].CloudflareOnly = &tru
	s.Sites[0].SSL = true

	http, err := renderNginxHTTP(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	assertCloudflareGuards(t, string(http), "HTTP", map[string]int{
		"location / {":                 1,
		`location ~ \.php$ {`:          1,
		"location = /favicon.ico {":    1,
		"location = /robots.txt {":     1,
		"location ^~ /build/assets/ {": 1,
	})

	https, err := renderNginxHTTPS(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	// location / appears twice on the HTTPS side: the port-80 redirect block
	// and the 443 content block — both must be guarded.
	assertCloudflareGuards(t, string(https), "HTTPS", map[string]int{
		"location / {":                 2,
		`location ~ \.php$ {`:          1,
		"location = /favicon.ico {":    1,
		"location = /robots.txt {":     1,
		"location ^~ /build/assets/ {": 1,
	})
}

func TestNginxNoGuardWhenNotCloudflareOnly(t *testing.T) {
	s := siteServer() // cloudflare_only unset -> false
	http, err := renderNginxHTTP(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(http), "$berth_cloudflare") {
		t.Errorf("no guard expected when cloudflare_only is off:\n%s", http)
	}
}

func TestSiteApplyWritesLogrotate(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	var lr *bssh.FileSpec
	for i := range f.Writes() {
		if f.Writes()[i].Path == logrotatePath {
			lr = &f.Writes()[i]
		}
	}
	if lr == nil {
		t.Fatal("logrotate fragment was not written")
	}
	if !strings.Contains(string(lr.Content), "managed by berth") || !strings.Contains(string(lr.Content), "copytruncate") {
		t.Errorf("logrotate fragment must carry the marker and use copytruncate;\n%s", lr.Content)
	}
	var validated bool
	for _, c := range f.Calls() {
		if c.Cmd == "logrotate -d "+shQuote(logrotatePath) {
			validated = true
		}
	}
	if !validated {
		t.Error("Apply must validate the logrotate fragment with `logrotate -d`")
	}
}

func TestSiteCheckUnsatisfiedWhenLogrotateMissing(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	// Override: the global logrotate fragment is absent on the host.
	f.On("cat "+shQuote(logrotatePath), bssh.Result{ExitCode: 1})
	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("expected unsatisfied when the global logrotate fragment is absent")
	}
}

func TestSiteApplyRemovesCronWhenSchedulerDisabled(t *testing.T) {
	s := siteServer()
	off := false
	s.Sites[0].Scheduler = &off
	cp := cronPath(s.Sites[0].Domain)

	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	// A berth-managed cron currently exists -> Apply must remove it.
	f.On("cat "+shQuote(cp), bssh.Result{Stdout: managedMarker + "\n* * * * * deploy ...\n", ExitCode: 0})
	f.On("rm -f "+shQuote(cp), bssh.Result{})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	var rmSeen bool
	for _, c := range f.Calls() {
		if c.Cmd == "rm -f "+shQuote(cp) {
			rmSeen = true
		}
	}
	if !rmSeen {
		t.Error("expected the disabled scheduler cron to be removed")
	}
	for _, w := range f.Writes() {
		if w.Path == cp {
			t.Error("must not write a cron when the scheduler is disabled")
		}
	}
}

func TestSiteCheckUnsatisfiedWhenDisabledCronLingers(t *testing.T) {
	s := siteServer()
	off := false
	s.Sites[0].Scheduler = &off
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	// Override: a berth-managed cron still exists at the path that should be empty.
	cp := cronPath(s.Sites[0].Domain)
	f.On("cat "+shQuote(cp), bssh.Result{Stdout: managedMarker + "\n* * * * * deploy ...\n", ExitCode: 0})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("expected unsatisfied: a disabled scheduler's cron still lingers")
	}
}

// TestSiteCheckUnsatisfiedWhenCronDownWithScheduler proves the scheduler
// promise is probed end to end: /etc/cron.d drop-ins are inert without a
// running cron daemon, so an otherwise converged host with cron down must
// report drift (Apply heals it via ensureCron).
func TestSiteCheckUnsatisfiedWhenCronDownWithScheduler(t *testing.T) {
	s := siteServer() // Scheduler: true
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, f)
	// Override the helper's converged cron probes: the daemon is down.
	f.On("systemctl is-active cron", bssh.Result{ExitCode: 3})
	f.On("systemctl is-enabled cron", bssh.Result{ExitCode: 1})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("expected unsatisfied when the cron daemon is down and a scheduler cron is desired")
	}
	if !strings.Contains(cr.Reason, "cron") {
		t.Errorf("Reason must mention cron; got %q", cr.Reason)
	}
}

// TestSiteApplyEnsuresCronWhenSchedulerEnabled proves Apply ensures the cron
// daemon BEFORE writing the scheduler crons that depend on it (here cron is
// already active+enabled, so ensureCron probes and installs nothing). The cron
// file's write-guard cat is the closest observable proxy for its write (Run
// and WriteFile orders cannot be correlated on the FakeRunner).
func TestSiteApplyEnsuresCronWhenSchedulerEnabled(t *testing.T) {
	s := siteServer() // Scheduler: true
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	// ensureCron pre-check: cron already active+enabled -> no install.
	f.On("systemctl is-active cron", bssh.Result{})
	f.On("systemctl is-enabled cron", bssh.Result{})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	idxProbe, idxCronGuard := -1, -1
	for i, c := range f.Calls() {
		switch c.Cmd {
		case "systemctl is-active cron":
			idxProbe = i
		case "cat " + shQuote(cronPath(s.Sites[0].Domain)):
			idxCronGuard = i
		}
	}
	if idxProbe < 0 {
		t.Fatal("Apply must ensure the cron daemon (ensureCron probe) when a scheduler cron is desired")
	}
	if idxCronGuard < 0 || idxProbe > idxCronGuard {
		t.Errorf("ensureCron (idx %d) must run BEFORE the scheduler cron write (write-guard idx %d)", idxProbe, idxCronGuard)
	}
}

// siteStampFileLists mirrors Check's stamp-probe list construction: the
// cloudflare snippet FIRST when any site is cloudflare_only, then the catch-all
// default server when nginx.reject_unknown_hosts is on, then every site's
// vhost / pool in config order, then the governing directory (sites-enabled /
// pool.d) whose mtime covers link/file creation and removal. Kept in lock-step
// with site.Check by the tests that use it.
func siteStampFileLists(s *config.Server) (vhosts, pools []string) {
	if s.AnyCloudflareOnly() {
		vhosts = append(vhosts, cloudflareConfPath)
	}
	if s.Nginx.RejectUnknownHosts {
		vhosts = append(vhosts, nginxDefaultServerPath)
	}
	for _, site := range s.Sites {
		vhosts = append(vhosts, nginxAvailablePath(site.Domain))
		pools = append(pools, fpmPoolPath(s.PHP.Version, site.Domain))
	}
	vhosts = append(vhosts, nginxEnabledDir)
	pools = append(pools, fpmPoolDir(s.PHP.Version))
	return vhosts, pools
}

// stubSiteConvergedProbes stubs Check's enabled-symlink, stock-pool,
// reload-stamp and cron-daemon probes the way a converged host answers: every
// sites-enabled link resolves to its vhost, the stock www pool is absent, the
// running nginx/php-fpm postdate every managed vhost/pool, and the cron daemon
// is active+enabled (probed only when a site wants the scheduler; unused
// stubs are harmless otherwise).
func stubSiteConvergedProbes(s *config.Server, f *bssh.FakeRunner) {
	for _, site := range s.Sites {
		f.On("[ "+shQuote(nginxEnabledPath(site.Domain))+" -ef "+shQuote(nginxAvailablePath(site.Domain))+" ]", bssh.Result{})
	}
	f.On("test -e "+shQuote(defaultFPMPoolPath(s)), bssh.Result{ExitCode: 1})
	vhosts, pools := siteStampFileLists(s)
	f.On(reloadedSinceCmd("nginx", vhosts...), bssh.Result{})
	f.On(reloadedSinceCmd(fpmService(s), pools...), bssh.Result{})
	f.On("systemctl is-active cron", bssh.Result{})
	f.On("systemctl is-enabled cron", bssh.Result{})
}

// findFilesCmd mirrors findRegularFiles' command shape (orphan discovery).
func findFilesCmd(dir, pattern string) string {
	cmd := "find " + shQuote(dir) + " -maxdepth 1 -type f"
	if pattern != "" {
		cmd += " -name " + shQuote(pattern)
	}
	return "if [ -d " + shQuote(dir) + " ]; then " + cmd + "; fi"
}

// rmVhostPairCmd mirrors Apply's guarded orphan-vhost pair removal: the
// disposition check runs FIRST (exit 3, nothing deleted, when the enabled
// entry exists but is not berth's symlink to this vhost), then link and file go.
func rmVhostPairCmd(link, file string) string {
	return "if [ -e " + shQuote(link) + " ] && ! { [ -L " + shQuote(link) + " ] && [ " + shQuote(link) + " -ef " + shQuote(file) + " ]; }; then exit 3; fi; if [ -L " + shQuote(link) + " ]; then rm -f " + shQuote(link) + "; fi; rm -f " + shQuote(file)
}

// stubEmptyDiscovery stubs the three orphan-discovery listings as empty.
// Apply it in every satisfied-shaped fixture (and every direct
// managedSiteFiles caller); orphan tests OVERRIDE single listings AFTER it
// (FakeRunner.On is last-wins).
func stubEmptyDiscovery(f *bssh.FakeRunner, s *config.Server) {
	f.On(findFilesCmd("/etc/nginx/sites-available", ""), bssh.Result{})
	f.On(findFilesCmd(fpmPoolDir(s.PHP.Version), "*.conf"), bssh.Result{})
	f.On(findFilesCmd("/etc/cron.d", "berth-site-*"), bssh.Result{})
}

// stubManagedSiteFiles makes every managed site file read back as up-to-date so
// the Check's content-hash comparison is satisfied.
func stubManagedSiteFiles(t *testing.T, s *config.Server, f *bssh.FakeRunner) {
	t.Helper()
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{})
	stubEmptyDiscovery(f, s)
	mfs, err := managedSiteFiles(context.Background(), f, s)
	if err != nil {
		t.Fatalf("managedSiteFiles: %v", err)
	}
	for _, mf := range mfs {
		f.On("cat "+shQuote(mf.path), bssh.Result{Stdout: string(mf.content)})
	}
}

// stubDefaultServerAbsent answers the catch-all's marker probe (cat) as
// "absent". With nginx.reject_unknown_hosts off, the site step's marker-guarded
// drift-removal entry for the catch-all probes it on every Check and Apply;
// with the knob on, the same cat is the write-guard read.
func stubDefaultServerAbsent(f *bssh.FakeRunner) {
	f.On("cat "+shQuote(nginxDefaultServerPath), bssh.Result{ExitCode: 1})
}

// stubFPMApply stubs the commands the Apply path runs after writing the pool:
// disabling the stock www pool, validating + reloading php-fpm, validating the
// global logrotate fragment, and refreshing supervisord (reread/update) so a
// queue/daemon site's programs load. The supervisor verbs are stubbed
// unconditionally; they fire only when NeedsSupervisor (or an orphan was removed
// on a host that has supervisor), so non-supervisor Apply tests leave them unused.
// It also stubs the step-0 Cloudflare-snippet probe (cat -> absent), which every
// Apply success path now hits via managedFilePresent when cloudflare_only is off.
func stubFPMApply(s *config.Server, f *bssh.FakeRunner) {
	// Reload-stamp bookkeeping: both units are invalidated up front and
	// re-stamped after their successful reloads.
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{})
	f.On("rm -f "+shQuote("/var/lib/berth/"+fpmService(s)+".reloaded"), bssh.Result{})
	f.On(markReloadedCmd("nginx"), bssh.Result{})
	f.On(markReloadedCmd(fpmService(s)), bssh.Result{})
	f.On(fmt.Sprintf("test -f %[1]s && mv -f %[1]s %[1]s.disabled || true", shQuote(defaultFPMPoolPath(s))), bssh.Result{})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload "+fpmService(s), bssh.Result{})
	f.On("logrotate -d "+shQuote(logrotatePath), bssh.Result{})
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{})
	stubEmptyDiscovery(f, s)
	f.On("supervisorctl reread", bssh.Result{})
	f.On("supervisorctl update", bssh.Result{})
	// ensureCron pre-check (runs only when a site wants the scheduler): cron is
	// already active+enabled -> no install.
	f.On("systemctl is-active cron", bssh.Result{})
	f.On("systemctl is-enabled cron", bssh.Result{})
	f.On("cat "+shQuote(cloudflareConfPath), bssh.Result{ExitCode: 1}) // step-0 cloudflare snippet absent
	stubDefaultServerAbsent(f)
	// Write-guard reads: every managed file Apply may write is absent by default.
	// Tests that model a pre-existing file re-stub the specific path AFTER this.
	f.On("cat "+shQuote(logrotatePath), bssh.Result{ExitCode: 1})
	for _, site := range s.Sites {
		f.On("cat "+shQuote(nginxAvailablePath(site.Domain)), bssh.Result{ExitCode: 1})
		f.On("cat "+shQuote(fpmPoolPath(s.PHP.Version, site.Domain)), bssh.Result{ExitCode: 1})
		f.On("cat "+shQuote(supervisorProgramPath(site.Domain)), bssh.Result{ExitCode: 1})
		f.On("cat "+shQuote(cronPath(site.Domain)), bssh.Result{ExitCode: 1})
		for _, d := range site.Daemons {
			f.On("cat "+shQuote(daemonProgramPath(site.Domain, d.Name)), bssh.Result{ExitCode: 1})
		}
	}
}

// replayWritesAsReads seeds dst with `cat '<path>'` stubs for every file written
// during an Apply phase, last-write-wins: a Go map dedupes by path, so a later
// overwrite (e.g. the tls step swapping the vhost to the 443 block) wins. This
// models a real host where the files an earlier step wrote are what a later
// Check reads back via `cat`.
func replayWritesAsReads(dst *bssh.FakeRunner, writes []bssh.FileSpec) {
	latest := map[string][]byte{}
	for _, w := range writes {
		latest[w.Path] = w.Content
	}
	for path, content := range latest {
		dst.On("cat "+shQuote(path), bssh.Result{Stdout: string(content), ExitCode: 0})
	}
}

// TestSiteCheckSatisfiedAfterTLSSwap proves the cross-step contract end to end:
// after `site` writes the HTTP block (no cert yet) and `tls` issues a self-signed
// cert + swaps the vhost to the 443 block, a subsequent `site.Check` is satisfied
// with no further write — so the engine never re-applies `site` and never reverts
// TLS back to HTTP. Self-signed avoids any DNS/certbot dependency.
func TestSiteCheckSatisfiedAfterTLSSwap(t *testing.T) {
	s := siteServer()
	s.Sites[0].SSL = true
	s.Sites[0].SSLMode = "selfsigned"
	site := s.Sites[0]
	ctx := context.Background()

	// --- Apply phase: site.Apply then tls.Apply over one runner; cert absent. ---
	fApply := bssh.NewFakeRunner()
	fApply.On("test -e "+shQuote(certFullchainPath(site)), bssh.Result{ExitCode: 1}) // no cert yet
	// site.Apply commands:
	fApply.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	fApply.On("nginx -t", bssh.Result{ExitCode: 0})
	fApply.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, fApply)
	// tls.Apply (self-signed) commands:
	stubNoTLSOrphans(fApply)
	fApply.On("DEBIAN_FRONTEND=noninteractive apt-get install -y openssl", bssh.Result{})
	fApply.On("install -d -m 0755 "+shQuote(certDir(site)), bssh.Result{})
	openssl := fmt.Sprintf("openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout %s -out %s -subj %s -addext %s",
		shQuote(certKeyPath(site)), shQuote(certFullchainPath(site)),
		shQuote("/CN="+site.Domain), shQuote("subjectAltName=DNS:"+site.Domain))
	fApply.On(openssl, bssh.Result{})
	fApply.On("chmod 600 "+shQuote(certKeyPath(site)), bssh.Result{})
	fApply.On("cat "+shQuote(certbotDeployHookPath), bssh.Result{ExitCode: 1}) // no lingering hook

	if err := Site().Apply(ctx, provision.RunCtx{}, s, fApply); err != nil {
		t.Fatalf("site.Apply: %v", err)
	}
	if err := TLS().Apply(ctx, provision.RunCtx{}, s, fApply); err != nil {
		t.Fatalf("tls.Apply: %v", err)
	}

	// --- Check phase: fresh runner seeded from what Apply wrote; cert now present. ---
	fCheck := bssh.NewFakeRunner()
	replayWritesAsReads(fCheck, fApply.Writes())
	fCheck.On("test -e "+shQuote(certFullchainPath(site)), bssh.Result{ExitCode: 0})
	fCheck.On("nginx -t", bssh.Result{ExitCode: 0})
	fCheck.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, fCheck)
	fCheck.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{})
	stubEmptyDiscovery(fCheck, s)
	fCheck.On("cat "+shQuote(cloudflareConfPath), bssh.Result{ExitCode: 1}) // cloudflare snippet absent (off), remove-entry satisfied
	stubDefaultServerAbsent(fCheck)

	cr, err := Site().Check(ctx, provision.RunCtx{}, s, fCheck)
	if err != nil {
		t.Fatalf("site.Check after tls swap: %v", err)
	}
	if !cr.Satisfied {
		t.Errorf("site.Check must be satisfied after the tls swap (no drift); got %+v", cr)
	}
	if n := len(fCheck.Writes()); n != 0 {
		t.Errorf("site.Check must be side-effect-free; got %d writes", n)
	}
}

func TestManagedSiteFilesEnumeratesWorkerAndDaemons(t *testing.T) {
	s := siteServer()
	s.Queue = true
	s.Sites[0].Daemons = []config.Daemon{{Name: "reverb", Command: "php artisan reverb:start"}}
	f := bssh.NewFakeRunner()
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{ExitCode: 0, Stdout: ""})
	stubEmptyDiscovery(f, s)
	mfs, err := managedSiteFiles(context.Background(), f, s)
	if err != nil {
		t.Fatal(err)
	}
	var sawWorker, sawDaemon bool
	for _, mf := range mfs {
		if mf.path == "/etc/supervisor/conf.d/berth-app_example_com.conf" && !mf.remove {
			sawWorker = true
		}
		if mf.path == "/etc/supervisor/conf.d/berth-app_example_com-reverb.conf" && !mf.remove {
			sawDaemon = true
		}
	}
	if !sawWorker || !sawDaemon {
		t.Errorf("expected worker + daemon program files; worker=%v daemon=%v", sawWorker, sawDaemon)
	}
}

func TestManagedSiteFilesNoWorkerWhenQueueDisabled(t *testing.T) {
	s := siteServer() // Server.Queue false, no site.Queue -> QueueEnabled false
	s.Queue = false
	f := bssh.NewFakeRunner()
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{ExitCode: 0, Stdout: ""})
	stubEmptyDiscovery(f, s)
	mfs, err := managedSiteFiles(context.Background(), f, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.path == "/etc/supervisor/conf.d/berth-app_example_com.conf" && !mf.remove {
			t.Error("no worker program expected when queue disabled")
		}
	}
}

func TestManagedSiteFilesNoWorkerWhenSiteQueueNone(t *testing.T) {
	s := siteServer()
	s.Queue = true // server-wide default ON; the site opts out below
	s.Sites[0].Queue = &config.QueueConfig{Driver: "none"}
	f := bssh.NewFakeRunner()
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{ExitCode: 0, Stdout: ""})
	stubEmptyDiscovery(f, s)
	mfs, err := managedSiteFiles(context.Background(), f, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.path == "/etc/supervisor/conf.d/berth-app_example_com.conf" && !mf.remove {
			t.Error("queue: none must opt the site out of the server-wide worker program")
		}
	}
}

func TestManagedSiteFilesFlagsOrphanProgram(t *testing.T) {
	s := siteServer()
	s.Queue = true // worker berth-app_example_com is desired; berth-app_example_com-old is NOT
	f := bssh.NewFakeRunner()
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{ExitCode: 0,
		Stdout: "/etc/supervisor/conf.d/berth-app_example_com.conf\n/etc/supervisor/conf.d/berth-app_example_com-old.conf\n"})
	stubEmptyDiscovery(f, s)
	mfs, err := managedSiteFiles(context.Background(), f, s)
	if err != nil {
		t.Fatal(err)
	}
	var sawOrphanRemove bool
	for _, mf := range mfs {
		if mf.path == "/etc/supervisor/conf.d/berth-app_example_com-old.conf" && mf.remove {
			sawOrphanRemove = true
		}
		if mf.path == "/etc/supervisor/conf.d/berth-app_example_com.conf" && mf.remove {
			t.Error("the desired worker must NOT be flagged for removal")
		}
	}
	if !sawOrphanRemove {
		t.Error("an undesired berth-*.conf program file must be flagged for removal")
	}
}

func TestManagedSiteFilesIncludesCloudflareConf(t *testing.T) {
	s := siteServer()
	tru := true
	s.Sites[0].CloudflareOnly = &tru
	f := bssh.NewFakeRunner()
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{})
	stubEmptyDiscovery(f, s)
	mfs, err := managedSiteFiles(context.Background(), f, s)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, mf := range mfs {
		if mf.path == cloudflareConfPath {
			found = true
			if mf.remove {
				t.Error("cloudflare conf should be present (content), not marked for removal")
			}
			if !strings.Contains(string(mf.content), "geo $realip_remote_addr $berth_cloudflare {") {
				t.Errorf("cloudflare conf content missing geo block:\n%s", mf.content)
			}
		}
	}
	if !found {
		t.Errorf("managedSiteFiles must include %s when a site is cloudflare_only", cloudflareConfPath)
	}
}

func TestManagedSiteFilesRemovesCloudflareConfWhenDisabled(t *testing.T) {
	s := siteServer() // cloudflare_only off
	f := bssh.NewFakeRunner()
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{})
	stubEmptyDiscovery(f, s)
	mfs, err := managedSiteFiles(context.Background(), f, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.path == cloudflareConfPath {
			if !mf.remove {
				t.Error("cloudflare conf should be marked for removal when no site is cloudflare_only")
			}
			return
		}
	}
	t.Errorf("managedSiteFiles must include a remove entry for %s when disabled", cloudflareConfPath)
}

func TestSiteApplyWritesCloudflareConfWhenEnabled(t *testing.T) {
	s := siteServer()
	tru := true
	s.Sites[0].CloudflareOnly = &tru
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	var wrote bool
	for _, w := range f.Writes() {
		if w.Path == cloudflareConfPath {
			wrote = true
			if !strings.Contains(string(w.Content), "geo $realip_remote_addr $berth_cloudflare {") {
				t.Errorf("cloudflare conf write missing geo block:\n%s", w.Content)
			}
		}
	}
	if !wrote {
		t.Errorf("Apply must write %s when a site is cloudflare_only", cloudflareConfPath)
	}
	// NOTE: FakeRunner records WriteFile (Writes) and Run (Calls) in separate logs,
	// so the "snippet written before the first nginx -t" ordering cannot be asserted
	// here — it is guaranteed structurally by step 0 being the first action in Apply
	// (see Task 4 Step 7) and is covered by code review, not this test.
}

func TestSiteApplyRemovesDisabledCloudflareBeforeReload(t *testing.T) {
	s := siteServer() // cloudflare_only off
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	// A lingering berth-managed snippet is present -> Apply must rm it.
	f.On("cat "+shQuote(cloudflareConfPath), bssh.Result{ExitCode: 0, Stdout: "# managed by berth\nold\n"})
	f.On("rm -f "+shQuote(cloudflareConfPath), bssh.Result{ExitCode: 0})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	// The rm must run AFTER the vhosts are rewritten unguarded (so validation
	// passes without the geo) but BEFORE nginx -t + reload: under the
	// transactional reload stamp nothing may mutate nginx config after the
	// mark, and the mark directly follows the reload. The vhost's write-guard
	// cat is the closest observable proxy for its rewrite (Run and WriteFile
	// orders cannot be correlated on the FakeRunner).
	idxVhostGuard, idxTest, idxReload, idxRemove := -1, -1, -1, -1
	for i, c := range f.Calls() {
		switch c.Cmd {
		case "cat " + shQuote(nginxAvailablePath(s.Sites[0].Domain)):
			idxVhostGuard = i
		case "nginx -t":
			idxTest = i
		case "systemctl reload nginx":
			idxReload = i
		case "rm -f " + shQuote(cloudflareConfPath):
			idxRemove = i
		}
	}
	if idxRemove < 0 {
		t.Fatal("Apply must rm the lingering berth-managed cloudflare conf when disabled")
	}
	if idxVhostGuard < 0 || idxRemove < idxVhostGuard {
		t.Errorf("rm of the cloudflare snippet (idx %d) must run AFTER the vhost rewrite (write-guard idx %d) so a guarded vhost never outlives its geo", idxRemove, idxVhostGuard)
	}
	if idxTest < 0 || idxRemove > idxTest {
		t.Errorf("rm of the cloudflare snippet (idx %d) must run BEFORE nginx -t (idx %d)", idxRemove, idxTest)
	}
	if idxReload < 0 || idxRemove > idxReload {
		t.Errorf("rm of the cloudflare snippet (idx %d) must run BEFORE systemctl reload nginx (idx %d)", idxRemove, idxReload)
	}
}

// An unmanaged (foreign) berth-cloudflare.conf must abort Check without --force,
// even when an earlier-drifting guarded vhost would otherwise short-circuit the
// managed-site-files loop before the snippet's unmanaged-conflict check ran. We
// force that short-circuit by making the per-site vhost read back as drifted
// (managed marker, different content) — the realistic case on a disable->enable
// transition where the vhost just gained the guard.
func TestSiteCheckAbortsOnUnmanagedCloudflareConf(t *testing.T) {
	s := siteServer()
	tru := true
	s.Sites[0].CloudflareOnly = &tru
	vhost := nginxAvailablePath(s.Sites[0].Domain)
	drifted := bssh.Result{ExitCode: 0, Stdout: "# managed by berth\nserver { listen 80; } # stale\n"}
	foreign := bssh.Result{ExitCode: 0, Stdout: "server { listen 80; }\n"} // no berth marker

	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f) // stubs cat for all managed files (incl. cloudflare, with the marker)
	// The vhost drifts FIRST in the loop; the snippet is the LAST entry. Without the
	// unconditional pre-check, the loop returns at the vhost and never reaches the
	// snippet's unmanaged-conflict check.
	f.On("cat "+shQuote(vhost), drifted)
	// Override: the snippet exists but is FOREIGN (no berth marker).
	f.On("cat "+shQuote(cloudflareConfPath), foreign)
	_, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err == nil {
		t.Fatal("Check must error on an unmanaged berth-cloudflare.conf (no --force)")
	}
	// And with Force it must NOT error on that account.
	f2 := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f2)
	f2.On("cat "+shQuote(vhost), drifted)
	f2.On("cat "+shQuote(cloudflareConfPath), foreign)
	f2.On("nginx -t", bssh.Result{ExitCode: 0})
	f2.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	cr, err := Site().Check(context.Background(), provision.RunCtx{Force: true}, s, f2)
	if err != nil {
		t.Fatalf("with --force, Check must not abort on the unmanaged snippet: %v", err)
	}
	// With force, the unmanaged snippet no longer aborts; the drifted vhost still
	// makes Check unsatisfied (it will be reconciled by Apply).
	if cr.Satisfied {
		t.Error("a drifted vhost must leave Check unsatisfied (reconciled by Apply)")
	}
}

func TestSiteApplyWritesDaemonAndRemovesOrphan(t *testing.T) {
	s := siteServer()
	s.Queue = true
	s.Sites[0].Daemons = []config.Daemon{{Name: "reverb", Command: "php artisan reverb:start"}}
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	// One orphan program file exists on the host and must be removed.
	orphan := "/etc/supervisor/conf.d/berth-app_example_com-old.conf"
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{ExitCode: 0,
		Stdout: "/etc/supervisor/conf.d/berth-app_example_com.conf\n/etc/supervisor/conf.d/berth-app_example_com-reverb.conf\n" + orphan + "\n"})
	f.On("cat "+shQuote(orphan), bssh.Result{ExitCode: 0, Stdout: managedMarker + "\n[program:berth-app_example_com-old]\n"})
	f.On("rm -f "+shQuote(orphan), bssh.Result{})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	var wroteDaemon, removedOrphan bool
	for _, w := range f.Writes() {
		if w.Path == "/etc/supervisor/conf.d/berth-app_example_com-reverb.conf" && strings.Contains(string(w.Content), "reverb:start") {
			wroteDaemon = true
		}
	}
	for _, c := range f.Calls() {
		if c.Cmd == "rm -f "+shQuote(orphan) {
			removedOrphan = true
		}
	}
	if !wroteDaemon {
		t.Error("expected the reverb daemon program file to be written")
	}
	if !removedOrphan {
		t.Error("expected the orphan program file to be removed")
	}
}

func TestQueueCommandDefaultByteIdentical(t *testing.T) {
	s := siteServer()
	s.Queue = true
	got := queueCommand(s, s.Sites[0])
	want := "php /var/www/myapp/current/artisan queue:work --sleep=3 --tries=3 --max-time=3600"
	if got != want {
		t.Errorf("default queue command must be byte-identical to today\n got: %s\nwant: %s", got, want)
	}
}

func TestQueueCommandTuned(t *testing.T) {
	s := siteServer()
	s.Sites[0].Queue = &config.QueueConfig{Processes: 2, Connection: "redis", Queue: "emails", Tries: 5, Timeout: 90, MaxMemory: 128}
	got := queueCommand(s, s.Sites[0])
	want := "php /var/www/myapp/current/artisan queue:work redis --queue=emails --sleep=3 --tries=5 --max-time=3600 --timeout=90 --memory=128"
	if got != want {
		t.Errorf("tuned queue command wrong\n got: %s\nwant: %s", got, want)
	}
}

func TestQueueCommandHorizon(t *testing.T) {
	s := siteServer()
	s.Sites[0].Queue = &config.QueueConfig{Driver: "horizon"}
	got := queueCommand(s, s.Sites[0])
	want := "php /var/www/myapp/current/artisan horizon"
	if got != want {
		t.Errorf("horizon command wrong: %s", got)
	}
}

// TestSiteApplyRereadsAndUpdatesSupervisor proves a queue site's Apply registers
// its program set with the running supervisord (reread THEN update) — otherwise
// the conf is on disk but never loaded and the deployer's restart hits "no such
// process". update does not start an autostart=false program, so it stays dormant.
func TestSiteApplyRereadsAndUpdatesSupervisor(t *testing.T) {
	s := siteServer()
	s.Queue = true // a worker program exists -> supervisord must be told to load it
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	idxReread, idxUpdate := -1, -1
	for i, c := range f.Calls() {
		switch c.Cmd {
		case "supervisorctl reread":
			idxReread = i
		case "supervisorctl update":
			idxUpdate = i
		}
	}
	if idxReread < 0 || idxUpdate < 0 {
		t.Fatalf("expected supervisorctl reread + update; calls=%v", f.Calls())
	}
	if idxReread > idxUpdate {
		t.Error("supervisorctl reread must run before supervisorctl update")
	}
}

// TestSiteApplyReloadsSupervisorAfterOrphanRemovalWithoutQueue covers the
// disabled-queue path: NeedsSupervisor is false, but a stale berth-managed
// program lingers from a prior config. Removing the conf is not enough —
// supervisord still has it loaded — so Apply must reread/update to unload it,
// gated on supervisor actually being present.
func TestSiteApplyReloadsSupervisorAfterOrphanRemovalWithoutQueue(t *testing.T) {
	s := siteServer() // no queue, no daemons -> NeedsSupervisor false
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	// A stale managed program lingers from a prior queue config and must be unloaded.
	orphan := "/etc/supervisor/conf.d/berth-app_example_com.conf"
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{Stdout: orphan + "\n"})
	f.On("cat "+shQuote(orphan), bssh.Result{ExitCode: 0, Stdout: managedMarker + "\n[program:berth-app_example_com]\n"})
	f.On("rm -f "+shQuote(orphan), bssh.Result{})
	// supervisord is present, so the orphan removal must be followed by reread/update.
	f.On("systemctl is-active supervisor", bssh.Result{ExitCode: 0, Stdout: "active\n"})
	f.On("systemctl is-enabled supervisor", bssh.Result{ExitCode: 0, Stdout: "enabled\n"})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	var sawReread, sawUpdate bool
	for _, c := range f.Calls() {
		switch c.Cmd {
		case "supervisorctl reread":
			sawReread = true
		case "supervisorctl update":
			sawUpdate = true
		}
	}
	if !sawReread || !sawUpdate {
		t.Errorf("orphan removal on a supervisor host must refresh supervisord; reread=%v update=%v", sawReread, sawUpdate)
	}
}

// TestSiteApplyQueueNoneSweepsExistingWorker covers the opt-out transition on
// an already-provisioned host: the server-wide queue stays true, but the site
// flips to queue: none. Its worker program is no longer desired, so the global
// sweep must drift-remove the conf and reread/update supervisord to unload it
// (NeedsSupervisor is false — the reload rides the removed-orphan gate).
func TestSiteApplyQueueNoneSweepsExistingWorker(t *testing.T) {
	s := siteServer()
	s.Queue = true
	s.Sites[0].Queue = &config.QueueConfig{Driver: "none"}
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	// The worker a previous (pre-opt-out) run installed still exists on the host.
	worker := "/etc/supervisor/conf.d/berth-app_example_com.conf"
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{Stdout: worker + "\n"})
	f.On("cat "+shQuote(worker), bssh.Result{ExitCode: 0, Stdout: managedMarker + "\n[program:berth-app_example_com]\n"})
	f.On("rm -f "+shQuote(worker), bssh.Result{})
	// supervisord is present, so the removal must be followed by reread/update.
	f.On("systemctl is-active supervisor", bssh.Result{ExitCode: 0, Stdout: "active\n"})
	f.On("systemctl is-enabled supervisor", bssh.Result{ExitCode: 0, Stdout: "enabled\n"})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	var removed, sawReread, sawUpdate bool
	for _, c := range f.Calls() {
		switch c.Cmd {
		case "rm -f " + shQuote(worker):
			removed = true
		case "supervisorctl reread":
			sawReread = true
		case "supervisorctl update":
			sawUpdate = true
		}
	}
	if !removed {
		t.Error("flipping to queue: none must remove the site's existing worker program")
	}
	if !sawReread || !sawUpdate {
		t.Errorf("removing the opted-out worker must refresh supervisord; reread=%v update=%v", sawReread, sawUpdate)
	}
	for _, w := range f.Writes() {
		if w.Path == worker {
			t.Errorf("queue: none site must not have its worker program re-written")
		}
	}
}

// TestSiteApplyNoSupervisorReloadWhenNotNeeded pins the negative gate: a site
// with no queue/daemons and no orphan to remove must NOT touch supervisord, so a
// regression that always reloaded would be caught (the stubs make reread/update
// available but they must stay uncalled).
func TestSiteApplyNoSupervisorReloadWhenNotNeeded(t *testing.T) {
	s := siteServer() // no queue, no daemons -> NeedsSupervisor false
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f) // ls returns empty -> no orphan removed

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	for _, c := range f.Calls() {
		if c.Cmd == "supervisorctl reread" || c.Cmd == "supervisorctl update" {
			t.Errorf("must not refresh supervisord when no program is desired and none removed; saw %q", c.Cmd)
		}
	}
}

// TestSiteApplyOrphanReloadSkippedWhenSupervisorAbsent pins the safety guard on
// the orphan-unload path: when supervisord is not present (serviceUp false), the
// stale conf is still removed but supervisorctl is NOT invoked.
func TestSiteApplyOrphanReloadSkippedWhenSupervisorAbsent(t *testing.T) {
	s := siteServer() // no queue -> NeedsSupervisor false; reload only via removedOrphan
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	orphan := "/etc/supervisor/conf.d/berth-app_example_com.conf"
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{Stdout: orphan + "\n"})
	f.On("cat "+shQuote(orphan), bssh.Result{ExitCode: 0, Stdout: managedMarker + "\n[program:berth-app_example_com]\n"})
	f.On("rm -f "+shQuote(orphan), bssh.Result{})
	// supervisord is absent: both probes report non-zero (serviceUp => false).
	f.On("systemctl is-active supervisor", bssh.Result{ExitCode: 3, Stdout: "inactive\n"})
	f.On("systemctl is-enabled supervisor", bssh.Result{ExitCode: 1, Stdout: "disabled\n"})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	var rmSeen bool
	for _, c := range f.Calls() {
		if c.Cmd == "rm -f "+shQuote(orphan) {
			rmSeen = true
		}
		if c.Cmd == "supervisorctl reread" || c.Cmd == "supervisorctl update" {
			t.Errorf("must not invoke supervisorctl when supervisord is absent; saw %q", c.Cmd)
		}
	}
	if !rmSeen {
		t.Error("the stale orphan conf must still be removed even when supervisord is absent")
	}
}

// TestSiteApplyOrphanReloadPropagatesServiceUpError proves the orphan-unload
// path surfaces a transport failure from the supervisor probe rather than
// swallowing it (a non-zero exit means "absent" and is fine; a Go error is not).
func TestSiteApplyOrphanReloadPropagatesServiceUpError(t *testing.T) {
	s := siteServer() // no queue -> reload only via removedOrphan
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	orphan := "/etc/supervisor/conf.d/berth-app_example_com.conf"
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{Stdout: orphan + "\n"})
	f.On("cat "+shQuote(orphan), bssh.Result{ExitCode: 0, Stdout: managedMarker + "\n[program:berth-app_example_com]\n"})
	f.On("rm -f "+shQuote(orphan), bssh.Result{})
	// The probe itself fails at the transport layer -> Apply must not hide it.
	f.OnError("systemctl is-active supervisor", fmt.Errorf("ssh: connection lost"))

	err := Site().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil {
		t.Fatal("expected Apply to propagate the serviceUp transport error, got nil")
	}
	if !strings.Contains(err.Error(), "connection lost") {
		t.Errorf("expected the transport error to surface; got %v", err)
	}
}

// TestSiteCheckUnsatisfiedWhenSupervisorProgramNotLoaded proves Check is
// convergent for a box whose worker conf is on disk but was never loaded into
// supervisord (the real bug the live run found): status reports "no such group",
// so Check must flag drift -> Apply reread/updates it.
func TestSiteCheckUnsatisfiedWhenSupervisorProgramNotLoaded(t *testing.T) {
	s := siteServer()
	s.Queue = true
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, f)
	// The worker conf is on disk but supervisord never loaded it. The glob is
	// shell-quoted (so /bin/sh -c never pathname-expands it), matching the step.
	f.On("supervisorctl status "+shQuote("berth-app_example_com:*"), bssh.Result{ExitCode: 4, Stdout: "berth-app_example_com: ERROR (no such group)\n"})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("expected unsatisfied when the supervisor program is on disk but not loaded")
	}
}

// TestSiteCheckSatisfiedWhenSupervisorProgramLoaded guards the convergence
// endpoint: once the program is loaded (dormant STOPPED, no "no such"), Check is
// satisfied so the engine stops re-applying. Inverting the load condition would
// trip this.
func TestSiteCheckSatisfiedWhenSupervisorProgramLoaded(t *testing.T) {
	s := siteServer()
	s.Queue = true
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, f)
	// supervisord has the program loaded (dormant); status lists it, no "no such".
	f.On("supervisorctl status "+shQuote("berth-app_example_com:*"), bssh.Result{ExitCode: 3, Stdout: "berth-app_example_com:berth-app_example_com_00   STOPPED   Not started\n"})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("expected satisfied when the supervisor program is loaded; got %+v", cr)
	}
}

// TestSupervisorProgramSurfacesAgree pins every surface that names a site's
// supervisor programs to config.SiteProgramNames for a queue+daemons fixture:
// the managed write paths (with the [program:] header inside each rendered
// body), the sweep's desired set, Check's supervisorctl probes and the sudoers
// grants. A rename reaching one surface but not another would strand programs
// (sweep misses them) or break the deployer's sudo lines.
func TestSupervisorProgramSurfacesAgree(t *testing.T) {
	s := siteServer()
	s.Queue = true
	s.Sites[0].Daemons = []config.Daemon{
		{Name: "sockets", Command: "php artisan sockets:serve"},
		{Name: "pulse", Command: "php artisan pulse:work"},
	}
	site := s.Sites[0]
	names := s.SiteProgramNames(site)
	if len(names) != 3 {
		t.Fatalf("fixture must yield worker + 2 daemons, got %v", names)
	}
	wantPaths := map[string]bool{}
	for _, n := range names {
		wantPaths["/etc/supervisor/conf.d/"+n+".conf"] = true
	}

	// Surface 1: the write paths managedSiteFiles produces, and the program
	// header rendered into each body (what supervisord registers).
	f := bssh.NewFakeRunner()
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{})
	stubEmptyDiscovery(f, s)
	mfs, err := managedSiteFiles(context.Background(), f, s)
	if err != nil {
		t.Fatalf("managedSiteFiles: %v", err)
	}
	gotPaths := map[string]bool{}
	for _, mf := range mfs {
		if !strings.HasPrefix(mf.path, "/etc/supervisor/conf.d/") || mf.remove {
			continue
		}
		gotPaths[mf.path] = true
		prog := strings.TrimSuffix(strings.TrimPrefix(mf.path, "/etc/supervisor/conf.d/"), ".conf")
		if !strings.Contains(string(mf.content), "[program:"+prog+"]") {
			t.Errorf("%s does not declare [program:%s]:\n%s", mf.path, prog, mf.content)
		}
	}
	for p := range wantPaths {
		if !gotPaths[p] {
			t.Errorf("managedSiteFiles is missing the write for %s", p)
		}
	}
	for p := range gotPaths {
		if !wantPaths[p] {
			t.Errorf("managedSiteFiles writes %s, which SiteProgramNames does not own", p)
		}
	}

	// Surface 2: the sweep's desired set (what protects a program file from
	// orphan removal).
	desired := desiredProgramPaths(s)
	for p := range wantPaths {
		if !desired[p] {
			t.Errorf("desiredProgramPaths is missing %s — the sweep would remove a desired program", p)
		}
	}
	for p := range desired {
		if !wantPaths[p] {
			t.Errorf("desiredProgramPaths protects %s, which SiteProgramNames does not own", p)
		}
	}

	// Surface 3: the sudoers grants the deployer drives the programs with.
	sudoers, err := renderSiteSudoers(s, site)
	if err != nil {
		t.Fatalf("renderSiteSudoers: %v", err)
	}
	for _, n := range names {
		if !strings.Contains(string(sudoers), `supervisorctl restart `+n+`\:\*`) {
			t.Errorf("sudoers is missing the restart grant for %s:\n%s", n, sudoers)
		}
	}

	// Surface 4: Check's loaded-in-supervisord probes ask for exactly these
	// program groups (stub them loaded; a diverged name would surface as an
	// unstubbed-command error or a missing probe below).
	f2 := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f2)
	f2.On("nginx -t", bssh.Result{ExitCode: 0})
	f2.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, f2)
	for _, n := range names {
		f2.On("supervisorctl status "+shQuote(n+":*"), bssh.Result{ExitCode: 3, Stdout: n + ": STOPPED\n"})
	}
	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f2)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("expected satisfied with all programs loaded; got %+v", cr)
	}
	probed := map[string]bool{}
	for _, c := range f2.Calls() {
		if strings.HasPrefix(c.Cmd, "supervisorctl status ") {
			probed[c.Cmd] = true
		}
	}
	for _, n := range names {
		if !probed["supervisorctl status "+shQuote(n+":*")] {
			t.Errorf("Check never probed supervisord for %s", n)
		}
	}
	if len(probed) != len(names) {
		t.Errorf("Check probed %d supervisor programs, want %d: %v", len(probed), len(names), probed)
	}
}

func TestSiteCheckUnsatisfiedWhenVhostNewerThanNginxStamp(t *testing.T) {
	// A crash between writing a vhost and reloading nginx leaves the daemon
	// serving the old server block forever while the on-disk bytes read
	// converged — only the reload stamp catches it.
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, f)
	vhosts, _ := siteStampFileLists(s)
	stubNotReloaded(f, "nginx", vhosts...)
	// (FPM stamp probe not reached — Check returns at the first failed probe.)

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("a vhost newer than the nginx reload stamp must be unsatisfied (written but not reloaded)")
	}
}

func TestSiteCheckUnsatisfiedWhenPoolNewerThanFPMStamp(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, f)
	_, pools := siteStampFileLists(s)
	stubNotReloaded(f, fpmService(s), pools...)

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("a pool newer than the php-fpm reload stamp must be unsatisfied (written but not reloaded)")
	}
}

func TestSiteCheckUnsatisfiedWhenEnabledLinkMissing(t *testing.T) {
	// Apply converges the sites-enabled symlink every run, but nothing
	// re-triggered it when only the link drifted (deleted or repointed).
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, f)
	f.On("[ "+shQuote(nginxEnabledPath(s.Sites[0].Domain))+" -ef "+shQuote(nginxAvailablePath(s.Sites[0].Domain))+" ]", bssh.Result{ExitCode: 1})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("a missing/wrong sites-enabled link must be unsatisfied (the vhost is not actually served)")
	}
}

func TestSiteCheckUnsatisfiedWhenStockPoolPresent(t *testing.T) {
	// Apply disables the stock www pool every run; a pool that reappeared
	// (e.g. a php-fpm package upgrade restoring www.conf) must re-trigger it.
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, f)
	f.On("test -e "+shQuote(defaultFPMPoolPath(s)), bssh.Result{})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Error("a present stock FPM pool must be unsatisfied (it must stay disabled)")
	}
}

func TestSiteApplyStampsNginxAndFPMAfterReloads(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	idx := func(want string) int {
		for i, c := range f.Calls() {
			if c.Cmd == want {
				return i
			}
		}
		return -1
	}
	reloadNginx := idx("systemctl reload nginx")
	markNginx := idx(markReloadedCmd("nginx"))
	reloadFPM := idx("systemctl reload " + fpmService(s))
	markFPM := idx(markReloadedCmd(fpmService(s)))
	if markNginx < 0 || markFPM < 0 {
		t.Fatalf("both reload stamps must be recorded; markNginx=%d markFPM=%d", markNginx, markFPM)
	}
	if reloadNginx < 0 || reloadNginx > markNginx {
		t.Errorf("nginx stamp must be recorded AFTER systemctl reload nginx; reload=%d mark=%d", reloadNginx, markNginx)
	}
	if reloadFPM < 0 || reloadFPM > markFPM {
		t.Errorf("FPM stamp must be recorded AFTER systemctl reload %s; reload=%d mark=%d", fpmService(s), reloadFPM, markFPM)
	}
	// Invalidate-before-mutation: the write-guard cat is issued by
	// writeManagedFile immediately before each WriteFile — the closest
	// observable proxy for the write itself (Run and WriteFile orders cannot
	// be correlated on the FakeRunner). The FPM phase's first mutation is the
	// stock-pool disable.
	rmNginx := idx("rm -f " + shQuote("/var/lib/berth/nginx.reloaded"))
	guardVhost := idx("cat " + shQuote(nginxAvailablePath(s.Sites[0].Domain)))
	if rmNginx < 0 || guardVhost < 0 || rmNginx > guardVhost {
		t.Errorf("nginx stamp must be invalidated BEFORE the vhost write; rm=%d write-guard=%d", rmNginx, guardVhost)
	}
	rmFPM := idx("rm -f " + shQuote("/var/lib/berth/"+fpmService(s)+".reloaded"))
	disableWWW := idx(fmt.Sprintf("test -f %[1]s && mv -f %[1]s %[1]s.disabled || true", shQuote(defaultFPMPoolPath(s))))
	if rmFPM < 0 || disableWWW < 0 || rmFPM > disableWWW {
		t.Errorf("FPM stamp must be invalidated BEFORE the stock-pool disable; rm=%d disable=%d", rmFPM, disableWWW)
	}
}

func TestSiteApplyNoNginxStampWhenValidationFails(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubEmptyDiscovery(f, s) // Apply's read-only orphan discovery runs first
	f.On("rm -f "+shQuote("/var/lib/berth/nginx.reloaded"), bssh.Result{})
	f.On("cat "+shQuote(nginxAvailablePath("app.example.com")), bssh.Result{ExitCode: 1}) // vhost write-guard: absent
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("cat "+shQuote(cloudflareConfPath), bssh.Result{ExitCode: 1}) // disabled-snippet probe: absent
	stubDefaultServerAbsent(f)
	f.On("nginx -t", bssh.Result{ExitCode: 1, Stderr: "broken"})

	err := Site().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil {
		t.Fatal("expected Apply to abort when nginx -t fails")
	}
	var invalidated bool
	for _, c := range f.Calls() {
		if c.Cmd == "rm -f "+shQuote("/var/lib/berth/nginx.reloaded") {
			invalidated = true
		}
		if c.Cmd == markReloadedCmd("nginx") {
			t.Error("the nginx reload stamp must not be recorded after a failed nginx -t")
		}
		if c.Cmd == "systemctl reload nginx" {
			t.Error("reload must not run after a failed nginx -t")
		}
	}
	if !invalidated {
		t.Error("the nginx stamp must be invalidated before the vhost writes (crash-safe window)")
	}
}

func TestSiteCronPathUsesDisjointNamespace(t *testing.T) {
	if got := cronPath("backup-shop.example.com"); got != "/etc/cron.d/berth-site-backup-shop_example_com" {
		t.Fatalf("cronPath() = %q; the berth-site- prefix keeps a backup-*.tld domain out of the backups sweep glob", got)
	}
	if strings.HasPrefix(cronPath("shop.example.com"), backupCronPrefix) {
		t.Fatal("a scheduler cron must never fall inside the backups namespace")
	}
}

func TestSiteCheckFlagsOrphanVhostAndAggregatesRemovals(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	// Overrides AFTER the empty-discovery stubs (On is last-wins): the vhost
	// listing also holds a berth-managed leftover of a removed site, and the
	// cron listing a berth-managed leftover scheduler cron.
	goneVhost := "/etc/nginx/sites-available/gone.example.com"
	goneCron := "/etc/cron.d/berth-site-gone_example_com"
	f.On(findFilesCmd("/etc/nginx/sites-available", ""), bssh.Result{Stdout: nginxAvailablePath(s.Sites[0].Domain) + "\n" + goneVhost + "\n"})
	f.On("cat "+shQuote(goneVhost), bssh.Result{Stdout: managedMarker + "\nserver {}\n"})
	f.On(findFilesCmd("/etc/cron.d", "berth-site-*"), bssh.Result{Stdout: goneCron + "\n"})
	f.On("cat "+shQuote(goneCron), bssh.Result{Stdout: managedMarker + "\n* * * * * gone ...\n"})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Fatal("expected unsatisfied when a removed site's berth-managed vhost lingers")
	}
	if !strings.Contains(cr.Reason, "removed") {
		t.Errorf("Reason must mention removal; got %q", cr.Reason)
	}
	// Dry-run must preview EVERY planned removal, not just the first one found.
	for _, want := range []string{"remove: " + goneVhost, "remove: " + goneCron} {
		var seen bool
		for _, c := range cr.Changes {
			if c == want {
				seen = true
			}
		}
		if !seen {
			t.Errorf("Changes must list the planned removal %q; got %v", want, cr.Changes)
		}
	}
}

// TestSiteCheckPreviewsRemovalsOnEarlierContentDrift pins the dry-run
// contract: the configured site's cron is absent (a content drift that trips
// the managed-file loop BEFORE any remove entry) while a removed site's
// berth-site- cron lingers berth-managed. The destructive preview must ride
// along on THAT result too — Apply will delete the orphan regardless of which
// entry tripped Check first.
func TestSiteCheckPreviewsRemovalsOnEarlierContentDrift(t *testing.T) {
	s := siteServer() // Scheduler: true
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	orphan := "/etc/cron.d/berth-site-gone_example_com"
	f.On("cat "+shQuote(cronPath(s.Sites[0].Domain)), bssh.Result{ExitCode: 1}) // desired cron absent -> content drift
	f.On(findFilesCmd("/etc/cron.d", "berth-site-*"), bssh.Result{Stdout: orphan + "\n"})
	f.On("cat "+shQuote(orphan), bssh.Result{Stdout: managedMarker + "\n* * * * * gone ...\n"})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied {
		t.Fatal("expected unsatisfied: the desired cron is absent and an orphan cron lingers")
	}
	want := "remove: " + orphan
	var seen bool
	for _, c := range cr.Changes {
		if c == want {
			seen = true
		}
	}
	if !seen {
		t.Errorf("Changes must preview the orphan cron's removal even when a content drift tripped the loop first; got %v", cr.Changes)
	}
}

// TestSiteCheckTreatsMissingSweepDirAsEmpty pins the fresh-provision shape: on
// a minimal image /etc/cron.d does not exist until site.Apply's own ensureCron
// installs cron, so the discovery command must guard the listing with [ -d ]
// (missing dir -> exit 0, no output, no orphans) instead of erroring — a Check
// error here fail-fasts the engine and Apply never gets to install cron.
func TestSiteCheckTreatsMissingSweepDirAsEmpty(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, f)
	// Missing /etc/cron.d: the guarded listing returns exit 0 with no output.
	f.On(findFilesCmd("/etc/cron.d", "berth-site-*"), bssh.Result{})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatalf("a missing sweep dir must read as \"no candidates\", not a Check error: %v", err)
	}
	if !cr.Satisfied {
		t.Errorf("expected satisfied; got %+v", cr)
	}
	// Pin the property that makes the above true on a REAL host: the issued
	// command short-circuits on a missing directory.
	var issued string
	for _, c := range f.Calls() {
		if strings.Contains(c.Cmd, "-maxdepth 1 -type f") && strings.Contains(c.Cmd, "/etc/cron.d") {
			issued = c.Cmd
		}
	}
	if !strings.HasPrefix(issued, "if [ -d "+shQuote("/etc/cron.d")+" ]; then ") {
		t.Errorf("the discovery command must guard the listing with [ -d ]; issued %q", issued)
	}
}

// TestSiteCheckErrorsWhenOrphanDiscoveryFindFails pins fail-loud discovery: a
// find failure (permission, I/O) yields empty output + nonzero exit, which
// used to read as "no orphans" and silently skip every removal forever. All
// three swept directories exist by the time the site step runs (their owning
// steps precede it), so a nonzero exit is never a quiet "missing dir" case.
func TestSiteCheckErrorsWhenOrphanDiscoveryFindFails(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, f)
	// Override AFTER the empty-discovery stubs: the cron listing fails.
	f.On(findFilesCmd("/etc/cron.d", "berth-site-*"), bssh.Result{ExitCode: 2, Stderr: "find: '/etc/cron.d': Permission denied"})

	_, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err == nil {
		t.Fatal("Check must fail loud when an orphan-discovery find exits nonzero")
	}
	if !strings.Contains(err.Error(), "/etc/cron.d") || !strings.Contains(err.Error(), "Permission denied") {
		t.Errorf("the error must name the directory and carry find's stderr; got %v", err)
	}
}

func TestSiteCheckIgnoresForeignVhost(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{ExitCode: 0})
	stubSiteConvergedProbes(s, f)
	// The listing returns a stray file WITHOUT the berth marker: an operator's
	// hand-written vhost must never be flagged (let alone removed).
	foreign := "/etc/nginx/sites-available/foreign.example.com"
	f.On(findFilesCmd("/etc/nginx/sites-available", ""), bssh.Result{Stdout: nginxAvailablePath(s.Sites[0].Domain) + "\n" + foreign + "\n"})
	f.On("cat "+shQuote(foreign), bssh.Result{Stdout: "server {}\n"})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("a foreign (unmarked) vhost must not make Check unsatisfied; got %+v", cr)
	}
}

func TestSiteApplyRemovesOrphanVhostPairBeforeReload(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	// Discovery override AFTER stubFPMApply's empty stubs.
	goneVhost := "/etc/nginx/sites-available/gone.example.com"
	goneLink := nginxEnabledPath("gone.example.com")
	f.On(findFilesCmd("/etc/nginx/sites-available", ""), bssh.Result{Stdout: nginxAvailablePath(s.Sites[0].Domain) + "\n" + goneVhost + "\n"})
	f.On("cat "+shQuote(goneVhost), bssh.Result{Stdout: managedMarker + "\nserver {}\n"})
	// The GUARDED pair removal: the enabled entry goes only when it is a
	// symlink resolving to exactly this vhost.
	rmPair := rmVhostPairCmd(goneLink, goneVhost)
	f.On(rmPair, bssh.Result{})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	idx := func(want string) int {
		last := -1
		for i, c := range f.Calls() {
			if c.Cmd == want {
				last = i
			}
		}
		return last
	}
	idxRm := idx(rmPair)
	idxVhostGuard := idx("cat " + shQuote(nginxAvailablePath(s.Sites[0].Domain)))
	idxTest := idx("nginx -t")
	idxReload := idx("systemctl reload nginx")
	idxMark := idx(markReloadedCmd("nginx"))
	if idxRm < 0 {
		t.Fatalf("Apply must remove the orphan vhost pair; calls=%v", f.Calls())
	}
	if idxVhostGuard < 0 || idxRm < idxVhostGuard {
		t.Errorf("the orphan removal (idx %d) must run AFTER the desired vhost writes (write-guard idx %d)", idxRm, idxVhostGuard)
	}
	if idxTest < 0 || idxRm > idxTest {
		t.Errorf("the orphan removal (idx %d) must run BEFORE nginx -t (idx %d)", idxRm, idxTest)
	}
	if idxReload < 0 || idxTest > idxReload || idxMark < 0 || idxReload > idxMark {
		t.Errorf("expected nginx -t (%d) < reload (%d) < mark (%d)", idxTest, idxReload, idxMark)
	}
}

// TestSiteApplyForeignEnabledEntryFailsLoudAndStable pins the reworked pair
// removal: when the enabled entry is a foreign file, hardlink or repointed
// link, the disposition check fires BEFORE anything is deleted (exit 3), so
// the berth-marked sites-available anchor SURVIVES, discovery re-finds the
// orphan on every later run, and both Check and Apply repeat the same
// actionable signal — not a one-shot error after which the host goes green
// while nginx keeps serving the leftover.
func TestSiteApplyForeignEnabledEntryFailsLoudAndStable(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	stubFPMApply(s, f)
	goneVhost := "/etc/nginx/sites-available/gone.example.com"
	goneLink := nginxEnabledPath("gone.example.com")
	f.On(findFilesCmd("/etc/nginx/sites-available", ""), bssh.Result{Stdout: nginxAvailablePath(s.Sites[0].Domain) + "\n" + goneVhost + "\n"})
	f.On("cat "+shQuote(goneVhost), bssh.Result{Stdout: managedMarker + "\nserver {}\n"})
	f.On(rmVhostPairCmd(goneLink, goneVhost), bssh.Result{ExitCode: 3}) // foreign leftover: nothing deleted

	err1 := Site().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err1 == nil || !strings.Contains(err1.Error(), goneLink) || !strings.Contains(err1.Error(), "foreign file or hardlink") {
		t.Fatalf("Apply must fail loud pointing at the foreign enabled entry; got %v", err1)
	}
	// SECOND cycle on the same host state: identical failure, nothing forgotten.
	err2 := Site().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err2 == nil || err2.Error() != err1.Error() {
		t.Fatalf("the failure must be stable across runs; first %v, second %v", err1, err2)
	}
	for _, c := range f.Calls() {
		if c.Cmd == "rm -f "+shQuote(goneVhost) || c.Cmd == "rm -f "+shQuote(goneLink) {
			t.Errorf("nothing may be deleted when the enabled entry is not berth's; saw %q", c.Cmd)
		}
		if c.Cmd == "systemctl reload nginx" {
			t.Error("nginx must not be reloaded after the removal failed loudly")
		}
	}

	// Check stays unsatisfied with the same removal preview on every run: the
	// surviving anchor keeps the orphan discoverable.
	fc := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, fc)
	fc.On(findFilesCmd("/etc/nginx/sites-available", ""), bssh.Result{Stdout: nginxAvailablePath(s.Sites[0].Domain) + "\n" + goneVhost + "\n"})
	fc.On("cat "+shQuote(goneVhost), bssh.Result{Stdout: managedMarker + "\nserver {}\n"})
	for run := 1; run <= 2; run++ {
		cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, fc)
		if err != nil {
			t.Fatal(err)
		}
		if cr.Satisfied {
			t.Fatalf("run %d: Check must stay unsatisfied while the orphan anchor survives", run)
		}
		var previewed bool
		for _, c := range cr.Changes {
			if c == "remove: "+goneVhost {
				previewed = true
			}
		}
		if !previewed {
			t.Errorf("run %d: Changes must keep previewing the orphan removal; got %v", run, cr.Changes)
		}
	}
}

func TestSiteApplyRemovesOrphanPoolBeforeFPMReload(t *testing.T) {
	s := siteServer()
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	orphanPool := fpmPoolPath(s.PHP.Version, "gone.example.com")
	f.On(findFilesCmd(fpmPoolDir(s.PHP.Version), "*.conf"), bssh.Result{Stdout: orphanPool + "\n"})
	f.On("cat "+shQuote(orphanPool), bssh.Result{Stdout: managedMarkerINI + "\n[gone_example_com]\n"})
	f.On("rm -f "+shQuote(orphanPool), bssh.Result{})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	idx := func(want string) int {
		last := -1
		for i, c := range f.Calls() {
			if c.Cmd == want {
				last = i
			}
		}
		return last
	}
	idxRm := idx("rm -f " + shQuote(orphanPool))
	idxPoolGuard := idx("cat " + shQuote(fpmPoolPath(s.PHP.Version, s.Sites[0].Domain)))
	idxTest := idx("php-fpm" + s.PHP.Version + " -t")
	idxReload := idx("systemctl reload " + fpmService(s))
	idxMark := idx(markReloadedCmd(fpmService(s)))
	if idxRm < 0 {
		t.Fatalf("Apply must remove the orphan FPM pool; calls=%v", f.Calls())
	}
	if idxPoolGuard < 0 || idxRm < idxPoolGuard {
		t.Errorf("the orphan pool removal (idx %d) must run AFTER the desired pool writes (write-guard idx %d)", idxRm, idxPoolGuard)
	}
	if idxTest < 0 || idxRm > idxTest {
		t.Errorf("the orphan pool removal (idx %d) must run BEFORE php-fpm -t (idx %d)", idxRm, idxTest)
	}
	if idxReload < 0 || idxTest > idxReload || idxMark < 0 || idxReload > idxMark {
		t.Errorf("expected php-fpm -t (%d) < reload (%d) < mark (%d)", idxTest, idxReload, idxMark)
	}
}

// TestSiteApplyUpdatesSupervisorWhenActiveButDisabled pins the post-removal
// supervisor gate to serviceActive: an ACTIVE but boot-DISABLED supervisord
// still runs the removed site's worker, so reread/update MUST run after the
// orphan conf removal (enablement stays the supervisor step's business).
func TestSiteApplyUpdatesSupervisorWhenActiveButDisabled(t *testing.T) {
	s := siteServer() // no queue, no daemons -> NeedsSupervisor false
	f := bssh.NewFakeRunner()
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{ExitCode: 0})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
	orphan := "/etc/supervisor/conf.d/berth-app_example_com.conf"
	f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{Stdout: orphan + "\n"})
	f.On("cat "+shQuote(orphan), bssh.Result{ExitCode: 0, Stdout: managedMarker + "\n[program:berth-app_example_com]\n"})
	f.On("rm -f "+shQuote(orphan), bssh.Result{})
	// supervisord is running but disabled at boot (is-active 0, is-enabled 1).
	f.On("systemctl is-active supervisor", bssh.Result{ExitCode: 0, Stdout: "active\n"})
	f.On("systemctl is-enabled supervisor", bssh.Result{ExitCode: 1, Stdout: "disabled\n"})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	var sawReread, sawUpdate bool
	for _, c := range f.Calls() {
		switch c.Cmd {
		case "supervisorctl reread":
			sawReread = true
		case "supervisorctl update":
			sawUpdate = true
		}
	}
	if !sawReread || !sawUpdate {
		t.Errorf("an active-but-disabled supervisord must still be reread/updated after the orphan removal; reread=%v update=%v", sawReread, sawUpdate)
	}
}

func TestRenderFPMPoolMaxChildren(t *testing.T) {
	s := &config.Server{Sites: []config.Site{{Domain: "app.example.com", DeployPath: "/srv/app", User: "webuser"}}}
	def, err := renderFPMPool(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(def), "pm.max_children = 10\n") {
		t.Errorf("default pool must keep pm.max_children = 10 (byte-identity):\n%s", def)
	}
	s.Tuning.PHPFPMMaxChildren = 16
	got, err := renderFPMPool(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "pm.max_children = 16\n") {
		t.Errorf("tuned pool must render pm.max_children = 16:\n%s", got)
	}
}

// TestRenderFPMPoolLogPathMatchesLogrotateGlob pins the three surfaces that
// share the per-site FPM error-log location to phpLogDir (php.go): php.Apply
// creates the directory, the pool template points error_log into it, and the
// logrotate template rotates it by glob. The templates embed the path as a
// literal (templates cannot import Go), so a phpLogDir change that misses one
// template would silently log to — or rotate — a directory nothing else uses.
func TestRenderFPMPoolLogPathMatchesLogrotateGlob(t *testing.T) {
	s := siteServer()
	pool, err := renderFPMPool(s, s.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	logLine := "php_admin_value[error_log] = " + phpLogDir + "/" + poolName(s.Sites[0].Domain) + "-fpm.error.log\n"
	if !strings.Contains(string(pool), logLine) {
		t.Errorf("pool template's error_log diverged from phpLogDir (%s), missing %q:\n%s", phpLogDir, logLine, pool)
	}
	lr, err := renderLogrotate()
	if err != nil {
		t.Fatal(err)
	}
	glob := phpLogDir + "/*-fpm.error.log\n"
	if !strings.Contains(string(lr), glob) {
		t.Errorf("logrotate template's glob diverged from phpLogDir (%s), missing %q:\n%s", phpLogDir, glob, lr)
	}
}

func TestFindDirectories(t *testing.T) {
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{Stdout: "/etc/ssl/berth/old.example.com\n/etc/ssl/berth/kept.example.com\n"})
	got, err := findDirectories(context.Background(), f, "/etc/ssl/berth")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/etc/ssl/berth/old.example.com", "/etc/ssl/berth/kept.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findDirectories = %v, want %v", got, want)
	}
}

func TestFindDirectoriesErrorsOnFindFailure(t *testing.T) {
	f := bssh.NewFakeRunner()
	f.On("if [ -d '/etc/ssl/berth' ]; then find '/etc/ssl/berth' -mindepth 1 -maxdepth 1 -type d; fi",
		bssh.Result{ExitCode: 1, Stderr: "find: permission denied"})
	if _, err := findDirectories(context.Background(), f, "/etc/ssl/berth"); err == nil {
		t.Fatal("a failing find must be an error, not an empty result")
	}
}

// ---- workers: running ----

const (
	workerProg      = "berth-app_example_com"
	workerStatusCmd = "supervisorctl status 'berth-app_example_com:*'"
	workerStartCmd  = "supervisorctl start 'berth-app_example_com:*'"
)

// workerStatus is one `supervisorctl status` line for the fixture worker's
// first process, in supervisorctl's own column layout.
func workerStatus(state, tail string) string {
	return workerProg + ":" + workerProg + "_00   " + state + "   " + tail + "\n"
}

// workersRunningServer is siteServer with a queue worker and workers: running.
func workersRunningServer() *config.Server {
	s := siteServer()
	s.Queue = true
	s.Workers = "running"
	return s
}

// stubSiteApply stubs every command a single-site Apply success path issues
// outside the supervisor programs: the vhost link, nginx validate+reload and
// the FPM/logrotate/supervisord tail (stubFPMApply).
func stubSiteApply(s *config.Server, f *bssh.FakeRunner) {
	f.On("ln -sfn '/etc/nginx/sites-available/app.example.com' '/etc/nginx/sites-enabled/app.example.com'", bssh.Result{})
	f.On("nginx -t", bssh.Result{})
	f.On("systemctl reload nginx", bssh.Result{})
	stubFPMApply(s, f)
}

// warnCollector returns a RunCtx whose warnings land in the returned slice.
func warnCollector() (provision.RunCtx, *[]string) {
	var warns []string
	return provision.RunCtx{Warn: func(m string) { warns = append(warns, m) }}, &warns
}

// countCalls counts the exact command among the runner's calls.
func countCalls(f *bssh.FakeRunner, cmd string) int {
	n := 0
	for _, c := range f.Calls() {
		if c.Cmd == cmd {
			n++
		}
	}
	return n
}

// callIndex is the position of the first exact cmd among the calls (-1 if absent).
func callIndex(f *bssh.FakeRunner, cmd string) int {
	for i, c := range f.Calls() {
		if c.Cmd == cmd {
			return i
		}
	}
	return -1
}

// stubNoSettleSleep makes programSettleSleep return immediately and counts
// how often it was called.
func stubNoSettleSleep(t *testing.T) *int {
	t.Helper()
	n := 0
	prev := programSettleSleep
	programSettleSleep = func() { n++ }
	t.Cleanup(func() { programSettleSleep = prev })
	return &n
}

// TestSupervisorProgramDormantBytesUnchanged pins the default rendering to the
// bytes every provisioned host already carries: a dormant program that changed
// by one byte would read drifted on every host, and its rewrite would let
// supervisorctl update stop a program the deployer runs. The literal is
// internal/templates/testdata/supervisor.golden as it stood before workers:
// running existed; it is kept here as a literal on purpose, so refreshing the
// golden with -update cannot move it. The golden itself must still agree.
func TestSupervisorProgramDormantBytesUnchanged(t *testing.T) {
	const want = "# managed by berth\n" +
		"[program:berth-app_example_com]\n" +
		"process_name=%(program_name)s_%(process_num)02d\n" +
		"command=php /home/deploy/myapp/current/artisan queue:work --sleep=3 --tries=3 --max-time=3600\n" +
		"directory=/home/deploy/myapp/current\n" +
		"user=webuser\n" +
		"numprocs=1\n" +
		"autostart=false\n" +
		"autorestart=true\n" +
		"stopwaitsecs=3600\n" +
		"redirect_stderr=true\n" +
		"stdout_logfile=/var/log/supervisor/berth-app_example_com.log\n" +
		"stopasgroup=true\n" +
		"killasgroup=true\n"
	got, err := renderSupervisorProgram("berth-app_example_com",
		"php /home/deploy/myapp/current/artisan queue:work --sleep=3 --tries=3 --max-time=3600",
		1, "webuser", "/home/deploy/myapp", false)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("dormant program bytes changed:\n got %q\nwant %q", got, want)
	}
	golden, err := os.ReadFile(filepath.Join("..", "..", "templates", "testdata", "supervisor.golden"))
	if err != nil {
		t.Fatal(err)
	}
	if string(golden) != want {
		t.Errorf("supervisor.golden no longer holds the dormant bytes:\n got %q\nwant %q", golden, want)
	}
}

// TestProgramsAutostart pins the single source of the autostart decision:
// only workers: running WITH a release in place starts programs, the dormant
// default issues no probe at all (zero new commands on every existing host),
// and a site without programs is never probed either.
func TestProgramsAutostart(t *testing.T) {
	const probe = "test -e '/var/www/myapp/current'"
	cases := []struct {
		name          string
		server, site  string
		programs      bool
		current       bool
		want, probing bool
	}{
		{"dormant default", "", "", true, true, false, false},
		{"server running, release present", "running", "", true, true, true, true},
		{"server running, no release yet", "running", "", true, false, false, true},
		{"site overrides server to dormant", "running", "dormant", true, true, false, false},
		{"site opts into running", "", "running", true, true, true, true},
		{"running without programs", "running", "", false, true, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := siteServer()
			s.Queue = tc.programs
			s.Workers = tc.server
			s.Sites[0].Workers = tc.site
			f := bssh.NewFakeRunner()
			if tc.current {
				f.On(probe, bssh.Result{})
			} else {
				f.On(probe, bssh.Result{ExitCode: 1})
			}
			got, err := programsAutostart(context.Background(), f, s, s.Sites[0])
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("programsAutostart = %v, want %v", got, tc.want)
			}
			if probed := countCalls(f, probe) > 0; probed != tc.probing {
				t.Errorf("probed %s = %v, want %v (calls: %v)", probe, probed, tc.probing, f.Calls())
			}
		})
	}
}

// TestProgramStatesParsesSecondColumn: the state is the second column of
// every line, and supervisorctl's exit code (3 for any non-RUNNING process)
// is not the verdict.
func TestProgramStatesParsesSecondColumn(t *testing.T) {
	f := bssh.NewFakeRunner()
	f.On(workerStatusCmd, bssh.Result{ExitCode: 3, Stdout: workerProg + ":" + workerProg + "_00   RUNNING   pid 41, uptime 0:01:00\n" +
		workerProg + ":" + workerProg + "_01   FATAL     Exited too quickly (process log may have details)\n\n"})
	got, err := programStates(context.Background(), f, workerProg)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"RUNNING", "FATAL"}; !reflect.DeepEqual(got, want) {
		t.Errorf("programStates = %v, want %v", got, want)
	}
}

// TestWorkersRunningWithoutReleaseStaysDormantAndWarns: workers: running
// before the first deploy must not start anything (no restart loop, no silent
// FATAL on a missing current/): the conf stays dormant and the operator is
// told why. The conf is absent, so nothing is probed for the dormant-rewrite
// warning either — an unstubbed supervisorctl status would fail the Apply.
func TestWorkersRunningWithoutReleaseStaysDormantAndWarns(t *testing.T) {
	s := workersRunningServer()
	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	f.On("test -e '/var/www/myapp/current'", bssh.Result{ExitCode: 1}) // no deploy yet
	rc, warns := warnCollector()

	if err := Site().Apply(context.Background(), rc, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	conf := string(writtenContent(f, supervisorProgramPath("app.example.com")))
	if !strings.Contains(conf, "autostart=false\n") {
		t.Errorf("without a release the program must stay dormant (autostart=false):\n%s", conf)
	}
	for _, c := range f.Calls() {
		if strings.HasPrefix(c.Cmd, "supervisorctl start ") || strings.HasPrefix(c.Cmd, "supervisorctl status ") {
			t.Errorf("nothing may be started or probed without a release; saw %q", c.Cmd)
		}
	}
	want := "workers: running is set, but /var/www/myapp/current does not exist yet"
	if !strings.Contains(strings.Join(*warns, "\n"), want) {
		t.Errorf("warnings = %q, want one containing %q", *warns, want)
	}
}

// TestWorkersRunningStartsStoppedProgram: with a release in place the conf
// gets autostart=true (so supervisord restarts it after a reboot) and a
// program that is not RUNNING is started once, after supervisord loaded the
// new conf.
func TestWorkersRunningStartsStoppedProgram(t *testing.T) {
	s := workersRunningServer()
	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	f.On("test -e '/var/www/myapp/current'", bssh.Result{})
	f.OnSeq(workerStatusCmd,
		bssh.Result{ExitCode: 3, Stdout: workerStatus("STOPPED", "Not started")},
		bssh.Result{Stdout: workerStatus("RUNNING", "pid 4242, uptime 0:00:02")})
	f.On(workerStartCmd, bssh.Result{Stdout: workerProg + ":" + workerProg + "_00: started\n"})
	rc, warns := warnCollector()

	if err := Site().Apply(context.Background(), rc, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if n := countCalls(f, workerStartCmd); n != 1 {
		t.Errorf("supervisorctl start called %d times, want exactly 1", n)
	}
	if callIndex(f, workerStartCmd) < callIndex(f, "supervisorctl update") {
		t.Error("the program must be started only after supervisorctl update loaded its conf")
	}
	if conf := string(writtenContent(f, supervisorProgramPath("app.example.com"))); !strings.Contains(conf, "autostart=true\n") {
		t.Errorf("workers: running with a release must render autostart=true:\n%s", conf)
	}
	if len(*warns) != 0 {
		t.Errorf("a healthy start must not warn; got %q", *warns)
	}
}

// TestWorkersRunningStartsDaemons: the knob covers every program of the site,
// daemons included, not just the queue worker.
func TestWorkersRunningStartsDaemons(t *testing.T) {
	s := siteServer()
	s.Workers = "running"
	s.Sites[0].Daemons = []config.Daemon{{Name: "reverb", Command: "php artisan reverb:start"}}
	const status = "supervisorctl status 'berth-app_example_com-reverb:*'"
	const start = "supervisorctl start 'berth-app_example_com-reverb:*'"
	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	f.On("test -e '/var/www/myapp/current'", bssh.Result{})
	f.OnSeq(status,
		bssh.Result{ExitCode: 3, Stdout: "berth-app_example_com-reverb:berth-app_example_com-reverb_00   STOPPED   Not started\n"},
		bssh.Result{Stdout: "berth-app_example_com-reverb:berth-app_example_com-reverb_00   RUNNING   pid 7, uptime 0:00:02\n"})
	f.On(start, bssh.Result{})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if n := countCalls(f, start); n != 1 {
		t.Errorf("daemon start called %d times, want 1", n)
	}
	if conf := string(writtenContent(f, daemonProgramPath("app.example.com", "reverb"))); !strings.Contains(conf, "autostart=true\n") {
		t.Errorf("daemon conf must render autostart=true:\n%s", conf)
	}
}

// TestWorkersRunningWaitsOutStartingState: supervisorctl update starts an
// autostart=true group asynchronously, and `supervisorctl start '<prog>:*'`
// skips processes already STARTING — so right after the start the state can
// still be STARTING. Apply re-reads until it settles instead of failing a
// healthy program.
func TestWorkersRunningWaitsOutStartingState(t *testing.T) {
	sleeps := stubNoSettleSleep(t)
	s := workersRunningServer()
	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	f.On("test -e '/var/www/myapp/current'", bssh.Result{})
	f.OnSeq(workerStatusCmd,
		bssh.Result{ExitCode: 3, Stdout: workerStatus("STARTING", "")},
		bssh.Result{ExitCode: 3, Stdout: workerStatus("STARTING", "")},
		bssh.Result{Stdout: workerStatus("RUNNING", "pid 4242, uptime 0:00:01")})
	f.On(workerStartCmd, bssh.Result{})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if n := countCalls(f, workerStartCmd); n != 1 {
		t.Errorf("supervisorctl start called %d times, want exactly 1", n)
	}
	if *sleeps != 1 {
		t.Errorf("settle sleeps = %d, want 1", *sleeps)
	}
}

// TestWorkersRunningGivesUpOnEndlessTransition: a program that never leaves
// STARTING/BACKOFF fails loudly after the bounded wait, never hangs.
func TestWorkersRunningGivesUpOnEndlessTransition(t *testing.T) {
	sleeps := stubNoSettleSleep(t)
	s := workersRunningServer()
	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	f.On("test -e '/var/www/myapp/current'", bssh.Result{})
	f.On(workerStatusCmd, bssh.Result{ExitCode: 3, Stdout: workerStatus("BACKOFF", "Exited too quickly (process log may have details)")})
	f.On(workerStartCmd, bssh.Result{})

	err := Site().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil || !strings.Contains(err.Error(), "/var/log/supervisor/berth-app_example_com.log") {
		t.Fatalf("Apply() error = %v, want the program's log path", err)
	}
	if *sleeps != programSettleAttempts {
		t.Errorf("settle sleeps = %d, want the bound %d", *sleeps, programSettleAttempts)
	}
}

// TestWorkersRunningStartFailureIsLoud: a program that does not come up is an
// Apply error naming the program and its log, never a silent FATAL.
func TestWorkersRunningStartFailureIsLoud(t *testing.T) {
	s := workersRunningServer()
	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	f.On("test -e '/var/www/myapp/current'", bssh.Result{})
	f.OnSeq(workerStatusCmd,
		bssh.Result{ExitCode: 3, Stdout: workerStatus("STOPPED", "Not started")},
		bssh.Result{ExitCode: 3, Stdout: workerStatus("FATAL", "Exited too quickly (process log may have details)")})
	f.On(workerStartCmd, bssh.Result{ExitCode: 7, Stdout: workerProg + ":" + workerProg + "_00: ERROR (spawn error)\n"})

	err := Site().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil {
		t.Fatal("Apply() must fail when the program does not reach RUNNING")
	}
	for _, want := range []string{
		"berth-app_example_com",
		// The raw status line, description column included: it is the
		// first thing that says WHY (here, a crash loop).
		strings.TrimSpace(workerStatus("FATAL", "Exited too quickly (process log may have details)")),
		"ERROR (spawn error)",
		// Both logs: the program's output AND supervisord's own log, where
		// spawn errors land while the program log stays empty.
		"/var/log/supervisor/berth-app_example_com.log",
		"/var/log/supervisor/supervisord.log",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q must contain %q", err, want)
		}
	}
}

// TestWorkersRunningSpawnErrorNamesSupervisordLog: a command supervisord
// cannot find never forks — the program log stays EMPTY and the reason lives
// only in the status description and supervisord's own log. The error must
// carry both, not send the operator to the empty program log.
func TestWorkersRunningSpawnErrorNamesSupervisordLog(t *testing.T) {
	s := siteServer()
	s.Workers = "running"
	s.Sites[0].Daemons = []config.Daemon{{Name: "relay", Command: "/opt/relay/run"}}
	const prog = "berth-app_example_com-relay"
	const status = "supervisorctl status '" + prog + ":*'"
	const spawnLine = prog + ":" + prog + "_00   FATAL     can't find command '/opt/relay/run'"
	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	f.On("test -e '/var/www/myapp/current'", bssh.Result{})
	f.On(status, bssh.Result{ExitCode: 3, Stdout: spawnLine + "\n"})
	f.On("supervisorctl start '"+prog+":*'", bssh.Result{ExitCode: 7, Stdout: prog + ":" + prog + "_00: ERROR (spawn error)\n"})

	err := Site().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil {
		t.Fatal("Apply() must fail when the program cannot be spawned")
	}
	for _, want := range []string{spawnLine, "/var/log/supervisor/" + prog + ".log", "/var/log/supervisor/supervisord.log"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q must contain %q", err, want)
		}
	}
}

// TestWorkersRunningUnloadedProgramPointsAtSupervisord: a program
// supervisord never loaded has no process and no output, so the hint must
// lead to supervisord's own log (why the conf was not added) — never to the
// program log alone.
func TestWorkersRunningUnloadedProgramPointsAtSupervisord(t *testing.T) {
	s := workersRunningServer()
	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	f.On("test -e '/var/www/myapp/current'", bssh.Result{})
	f.On(workerStatusCmd, bssh.Result{ExitCode: 4, Stdout: workerProg + ":*: ERROR (no such group)\n"})
	f.On(workerStartCmd, bssh.Result{ExitCode: 2, Stdout: workerProg + ": ERROR (no such group)\n"})

	err := Site().Apply(context.Background(), provision.RunCtx{}, s, f)
	if err == nil {
		t.Fatal("Apply() must fail when the program is not loaded")
	}
	msg := err.Error()
	for _, want := range []string{"not loaded", "ERROR (no such group)", "/var/log/supervisor/supervisord.log", supervisorProgramPath("app.example.com")} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q must contain %q", msg, want)
		}
	}
	if strings.Contains(msg, "/var/log/supervisor/"+workerProg+".log") {
		t.Errorf("an unloaded program has no output; the hint must not send the operator to its log: %q", msg)
	}
}

// stubWorkersCheck stubs a converged single-site host for site.Check under
// workers: running with a release in place; the caller stubs the status.
func stubWorkersCheck(t *testing.T, s *config.Server, f *bssh.FakeRunner) {
	t.Helper()
	f.On("test -e '/var/www/myapp/current'", bssh.Result{})
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{})
	stubSiteConvergedProbes(s, f)
}

// TestWorkersRunningCheckReportsStoppedProgram: the target is declarative —
// a conf that matches but a program that is not running is drift, so the
// next provision starts it.
func TestWorkersRunningCheckReportsStoppedProgram(t *testing.T) {
	s := workersRunningServer()
	f := bssh.NewFakeRunner()
	stubWorkersCheck(t, s, f)
	f.On(workerStatusCmd, bssh.Result{ExitCode: 3, Stdout: workerStatus("STOPPED", "Jan 01 00:00 AM")})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied || cr.Reason != "berth-app_example_com not running (workers: running)" {
		t.Errorf("Check = (satisfied=%v, %q), want unsatisfied with the not-running reason", cr.Satisfied, cr.Reason)
	}
	if len(f.Writes()) != 0 {
		t.Error("Check must never write")
	}
}

// TestWorkersRunningCheckVerdicts: every process must be RUNNING; STARTING
// (and any other state) is not converged yet.
func TestWorkersRunningCheckVerdicts(t *testing.T) {
	cases := []struct {
		name   string
		stdout string
		want   bool
	}{
		{"all running", workerProg + ":" + workerProg + "_00   RUNNING   pid 1, uptime 1:00:00\n" + workerProg + ":" + workerProg + "_01   RUNNING   pid 2, uptime 1:00:00\n", true},
		{"one stopped", workerProg + ":" + workerProg + "_00   RUNNING   pid 1, uptime 1:00:00\n" + workerProg + ":" + workerProg + "_01   STOPPED   Not started\n", false},
		{"starting", workerStatus("STARTING", ""), false},
		{"fatal", workerStatus("FATAL", "Exited too quickly (process log may have details)"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := workersRunningServer()
			f := bssh.NewFakeRunner()
			stubWorkersCheck(t, s, f)
			f.On(workerStatusCmd, bssh.Result{Stdout: tc.stdout})
			cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
			if err != nil {
				t.Fatal(err)
			}
			if cr.Satisfied != tc.want {
				t.Errorf("Check satisfied = %v (%q), want %v", cr.Satisfied, cr.Reason, tc.want)
			}
		})
	}
}

// TestWorkersRunningWithoutReleaseCheckIsSatisfied: before the first deploy
// the dormant conf IS the converged state for workers: running — no endless
// drift, no attempt to start a program that has no code to run.
func TestWorkersRunningWithoutReleaseCheckIsSatisfied(t *testing.T) {
	s := workersRunningServer()
	f := bssh.NewFakeRunner()
	f.On("test -e '/var/www/myapp/current'", bssh.Result{ExitCode: 1})
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{})
	stubSiteConvergedProbes(s, f)
	f.On(workerStatusCmd, bssh.Result{ExitCode: 3, Stdout: workerStatus("STOPPED", "Not started")})

	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("Check = %q, want satisfied (dormant until the first deploy)", cr.Reason)
	}
}

// TestDormantRewriteOfRunningProgramWarns: supervisorctl update removes and
// re-adds a CHANGED group, and with autostart=false the re-added group stays
// STOPPED — rewriting the conf of a program the deployer started stops it.
// The operator is told, before it happens.
func TestDormantRewriteOfRunningProgramWarns(t *testing.T) {
	s := siteServer()
	s.Queue = true // workers: dormant (the default)
	site := s.Sites[0]
	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	// The host holds a DIFFERENT berth rendering (left by workers: running).
	old, err := renderSupervisorProgram(programName(site.Domain), queueCommand(s, site), queueNumprocs(site), s.SiteUser(site), site.DeployPath, true)
	if err != nil {
		t.Fatal(err)
	}
	f.On("cat "+shQuote(supervisorProgramPath(site.Domain)), bssh.Result{Stdout: string(old)})
	f.On(workerStatusCmd, bssh.Result{Stdout: workerStatus("RUNNING", "pid 4242, uptime 3:00:00")})
	rc, warns := warnCollector()

	if err := Site().Apply(context.Background(), rc, s, f); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	want := "supervisorctl update leaves berth-app_example_com STOPPED"
	if !strings.Contains(strings.Join(*warns, "\n"), want) {
		t.Errorf("warnings = %q, want one containing %q", *warns, want)
	}
	if countCalls(f, workerStartCmd) != 0 {
		t.Error("dormant mode must never start a program")
	}
	if idx := callIndex(f, workerStatusCmd); idx < 0 || idx > callIndex(f, "supervisorctl update") {
		t.Error("the program state must be read before supervisorctl update stops it")
	}
}

// TestDormantUnchangedProgramIsNotProbed (ruling R4): an existing conf whose
// bytes do not change is not probed — supervisorctl update leaves an
// unchanged group alone, so there is nothing to warn about, and an
// up-to-date host issues exactly the commands it did before workers existed.
func TestDormantUnchangedProgramIsNotProbed(t *testing.T) {
	s := siteServer()
	s.Queue = true
	site := s.Sites[0]
	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	cur, err := renderSupervisorProgram(programName(site.Domain), queueCommand(s, site), queueNumprocs(site), s.SiteUser(site), site.DeployPath, false)
	if err != nil {
		t.Fatal(err)
	}
	f.On("cat "+shQuote(supervisorProgramPath(site.Domain)), bssh.Result{Stdout: string(cur)})

	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatalf("Apply() error = %v (an unstubbed status probe would surface here)", err)
	}
	if n := countCalls(f, workerStatusCmd); n != 0 {
		t.Errorf("an unchanged dormant conf was probed %d times, want 0", n)
	}
}

// TestSiteChangesListStartWorkersOnlyWhenRunning: the dry-run plan names
// starting programs only when some site resolves to workers: running — on a
// dormant (default) host berth never starts anything, so listing it lied.
func TestSiteChangesListStartWorkersOnlyWhenRunning(t *testing.T) {
	const start = "start workers: running programs that are not RUNNING"
	dormant := siteServer()
	dormant.Queue = true
	if got := (site{}).changes(dormant); slices.Contains(got, start) {
		t.Errorf("dormant changes = %q, must not list %q", got, start)
	}
	running := workersRunningServer()
	if got := (site{}).changes(running); !slices.Contains(got, start) {
		t.Errorf("running changes = %q, want %q", got, start)
	}
	perSite := siteServer()
	perSite.Queue = true
	perSite.Workers = "running"
	perSite.Sites[0].Workers = "dormant" // the site override wins
	if got := (site{}).changes(perSite); slices.Contains(got, start) {
		t.Errorf("site-overridden-to-dormant changes = %q, must not list %q", got, start)
	}
}

// --- site aliases (one vhost file, one block set per cert unit) and the
// --- opt-in catch-all default server (nginx.reject_unknown_hosts).

// updateGoldens rewrites this package's testdata goldens, the internal/templates
// checkGolden pattern for renders composed in this package:
// go test ./internal/provision/steps/ -run Golden -update (then read the diff).
var updateGoldens = flag.Bool("update", false, "rewrite the steps package's testdata goldens")

func checkStepsGolden(t *testing.T, golden string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", golden)
	if *updateGoldens {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatalf("write golden %q: %v", path, err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %q (run with -update to create): %v", path, err)
	}
	if string(got) != string(want) {
		t.Errorf("render mismatch for %s; run with -update to refresh\n got:\n%s", golden, got)
	}
}

// templatesGolden reads one of internal/templates' goldens. Those are frozen
// for this feature, so they pin the primary-only vhost and the catch-all byte
// for byte from outside the steps package's own render path.
func templatesGolden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "templates", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// aliasSiteServer is siteServer with Let's Encrypt SSL and one alias group.
func aliasSiteServer() *config.Server {
	s := siteServer()
	s.Sites[0].SSL = true
	s.Sites[0].SSLEmail = "ops@example.com"
	s.Sites[0].Aliases = []config.SiteAlias{{Names: []string{"shop.example.net", "www.shop.example.net"}}}
	return s
}

// writtenFile returns the content Apply last wrote to path, and whether it did.
func writtenFile(f *bssh.FakeRunner, path string) (bssh.FileSpec, bool) {
	var got bssh.FileSpec
	var ok bool
	for _, w := range f.Writes() {
		if w.Path == path {
			got, ok = w, true
		}
	}
	return got, ok
}

func TestSiteRendersOneBlockSetPerCertUnit(t *testing.T) {
	s := aliasSiteServer()
	site := s.Sites[0]
	group := site.CertUnits()[1]
	primaryHTTPS, err := renderNginxHTTPS(s, site)
	if err != nil {
		t.Fatal(err)
	}
	render := func(groupCertExit int) string {
		t.Helper()
		f := bssh.NewFakeRunner()
		f.On("test -e "+shQuote(certFullchainPath(site)), bssh.Result{})
		f.On("test -e "+shQuote(unitFullchainPath(group)), bssh.Result{ExitCode: groupCertExit})
		got, err := renderSiteNginx(context.Background(), f, s, site)
		if err != nil {
			t.Fatal(err)
		}
		return string(got)
	}
	groupPart := func(got string) string {
		t.Helper()
		if n := strings.Count(got, managedMarker); n != 1 || !strings.HasPrefix(got, managedMarker+"\n") {
			t.Errorf("the vhost must carry exactly one managed marker, as its first line (got %d):\n%s", n, got)
		}
		rest, ok := strings.CutPrefix(got, string(primaryHTTPS)+"\n")
		if !ok {
			t.Fatalf("the primary blocks must come first, byte-identical to the primary-only render:\n%s", got)
		}
		return rest
	}

	// Group certificate absent: its HTTP-only block serves the app and the
	// group's own ACME webroot, so the tls step's challenge can pass.
	rest := groupPart(render(1))
	for _, want := range []string{
		"listen 80;",
		"server_name shop.example.net www.shop.example.net;",
		"root /var/www/berth-acme/shop.example.net;",
		"fastcgi_pass unix:/run/php/berth-app_example_com.sock;",
	} {
		if !strings.Contains(rest, want) {
			t.Errorf("the group's HTTP-only block lacks %q:\n%s", want, rest)
		}
	}
	if strings.Contains(rest, "listen 443") || strings.Contains(rest, "ssl_certificate") {
		t.Errorf("a group without its certificate must stay HTTP-only:\n%s", rest)
	}

	// Group certificate present: the group's own HTTPS blocks, still the
	// site's deploy path and FPM socket.
	rest = groupPart(render(0))
	for _, want := range []string{
		"listen 443 ssl;",
		"ssl_certificate /etc/letsencrypt/live/shop.example.net/fullchain.pem;",
		"ssl_certificate_key /etc/letsencrypt/live/shop.example.net/privkey.pem;",
		"root /var/www/myapp/current/public;",
		"fastcgi_pass unix:/run/php/berth-app_example_com.sock;",
		`add_header Strict-Transport-Security "max-age=31536000" always;`,
	} {
		if !strings.Contains(rest, want) {
			t.Errorf("the group's HTTPS blocks lack %q:\n%s", want, rest)
		}
	}
	if n := strings.Count(rest, "server_name shop.example.net www.shop.example.net;"); n != 2 {
		t.Errorf("the group's redirect and 443 blocks must both name the group (%d found):\n%s", n, rest)
	}
	if strings.Contains(rest, "app.example.com") {
		t.Errorf("the group's blocks must not name the site domain or its certificate:\n%s", rest)
	}
}

// TestSiteAliasVhostGoldens pins the whole composed vhost file of a site with
// one alias group: primary HTTPS + group HTTP-only, and both HTTPS.
func TestSiteAliasVhostGoldens(t *testing.T) {
	s := aliasSiteServer()
	site := s.Sites[0]
	primaryOnly := func(u config.CertUnit) (bool, error) { return !u.Alias, nil }
	everyUnit := func(config.CertUnit) (bool, error) { return true, nil }
	got, err := renderSiteNginxWith(s, site, primaryOnly)
	if err != nil {
		t.Fatal(err)
	}
	checkStepsGolden(t, "site_alias_vhost_http.golden", got)
	got, err = renderSiteNginxWith(s, site, everyUnit)
	if err != nil {
		t.Fatal(err)
	}
	checkStepsGolden(t, "site_alias_vhost_https.golden", got)
}

func TestSiteAliasBlocksOnNonSSLSite(t *testing.T) {
	s := aliasSiteServer()
	s.Sites[0].SSL = false
	s.Sites[0].SSLEmail = ""
	site := s.Sites[0]
	f := bssh.NewFakeRunner() // nothing stubbed: any certificate probe would fail the render
	got, err := renderSiteNginx(context.Background(), f, s, site)
	if err != nil {
		t.Fatal(err)
	}
	if calls := f.Calls(); len(calls) != 0 {
		t.Errorf("a non-SSL site probes no certificate (its groups' neither); got %v", calls)
	}
	primaryHTTP, err := renderNginxHTTP(s, site)
	if err != nil {
		t.Fatal(err)
	}
	rest, ok := strings.CutPrefix(string(got), string(primaryHTTP)+"\n")
	if !ok {
		t.Fatalf("the primary HTTP block must come first, byte-identical to the primary-only render:\n%s", got)
	}
	for _, want := range []string{"listen 80;", "server_name shop.example.net www.shop.example.net;", "root /var/www/berth-acme/shop.example.net;"} {
		if !strings.Contains(rest, want) {
			t.Errorf("the group's HTTP block lacks %q:\n%s", want, rest)
		}
	}
	if strings.Contains(string(got), "listen 443") || strings.Contains(string(got), "Strict-Transport-Security") {
		t.Errorf("a non-SSL site's blocks are all plain HTTP:\n%s", got)
	}
}

// TestSiteWithoutAliasesRendersToday: a site without aliases renders the
// frozen internal/templates goldens byte for byte, with the one certificate
// probe it always made (none for a non-SSL site), and its Apply touches the
// catch-all path only through the one read-only drift-removal probe.
func TestSiteWithoutAliasesRendersToday(t *testing.T) {
	for _, c := range []struct {
		ssl, http3 bool
		certExit   int
		golden     string
	}{
		{ssl: false, golden: "nginx_http.golden"},
		{ssl: true, certExit: 1, golden: "nginx_http.golden"},
		{ssl: true, certExit: 0, golden: "nginx_https.golden"},
		{ssl: true, http3: true, certExit: 0, golden: "nginx_https_http3.golden"},
	} {
		s := siteServer()
		s.Sites[0].DeployPath = "/home/deploy/myapp" // the goldens' deploy path
		s.Sites[0].SSL = c.ssl
		s.Sites[0].HTTP3 = c.http3
		site := s.Sites[0]
		probe := "test -e " + shQuote(certFullchainPath(site))
		f := bssh.NewFakeRunner()
		f.On(probe, bssh.Result{ExitCode: c.certExit})
		got, err := renderSiteNginx(context.Background(), f, s, site)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != templatesGolden(t, c.golden) {
			t.Errorf("ssl=%v http3=%v cert=%d: vhost differs from %s:\n%s", c.ssl, c.http3, c.certExit, c.golden, got)
		}
		var want []string
		if c.ssl {
			want = []string{probe}
		}
		var calls []string
		for _, call := range f.Calls() {
			calls = append(calls, call.Cmd)
		}
		if !slices.Equal(calls, want) {
			t.Errorf("ssl=%v: render probes = %q, want %q", c.ssl, calls, want)
		}
		if c.ssl && c.certExit == 0 {
			primary, err := renderNginxHTTPS(s, site)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(primary) {
				t.Error("the cert-aware render must equal the primary-only HTTPS renderer")
			}
		}
	}

	s := siteServer()
	s.Queue = true // TestSiteApplyWritesManagedFiles' setup
	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Calls() {
		if strings.Contains(c.Cmd, nginxDefaultServerPath) && c.Cmd != "cat "+shQuote(nginxDefaultServerPath) {
			t.Errorf("knob off: only the read-only marker probe may name the catch-all; got %q", c.Cmd)
		}
	}
	if _, wrote := writtenFile(f, nginxDefaultServerPath); wrote {
		t.Error("knob off: the catch-all must not be written")
	}
}

func TestManagedSiteFilesDefaultServerEntry(t *testing.T) {
	for _, on := range []bool{false, true} {
		s := siteServer()
		s.Nginx.RejectUnknownHosts = on
		f := bssh.NewFakeRunner()
		f.On("ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", bssh.Result{})
		stubEmptyDiscovery(f, s)
		mfs, err := managedSiteFiles(context.Background(), f, s)
		if err != nil {
			t.Fatal(err)
		}
		want, err := renderDefaultServer(s)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, mf := range mfs {
			if mf.path != nginxDefaultServerPath {
				continue
			}
			n++
			if on && (mf.remove || string(mf.content) != string(want)) {
				t.Errorf("knob on: want a content entry with the rendered catch-all, got remove=%v", mf.remove)
			}
			if !on && !mf.remove {
				t.Error("knob off: want a (marker-guarded) remove entry")
			}
		}
		if n != 1 {
			t.Errorf("on=%v: managedSiteFiles lists the catch-all %d times, want 1", on, n)
		}
	}
}

func TestSiteWritesDefaultServerWhenRejectUnknownHosts(t *testing.T) {
	for _, c := range []struct {
		http3  bool
		golden string
	}{
		{false, "nginx_default_server.golden"},
		{true, "nginx_default_server_quic.golden"},
	} {
		s := siteServer()
		s.Nginx.RejectUnknownHosts = true
		s.Sites[0].HTTP3 = c.http3
		f := bssh.NewFakeRunner()
		stubSiteApply(s, f)
		if err := Site().Apply(context.Background(), provision.RunCtx{}, s, f); err != nil {
			t.Fatalf("http3=%v: Apply: %v", c.http3, err)
		}
		w, ok := writtenFile(f, nginxDefaultServerPath)
		if !ok {
			t.Fatalf("http3=%v: Apply must write %s", c.http3, nginxDefaultServerPath)
		}
		if string(w.Content) != templatesGolden(t, c.golden) {
			t.Errorf("http3=%v: catch-all differs from %s:\n%s", c.http3, c.golden, w.Content)
		}
		if w.Owner != "root" || w.Group != "root" || w.Mode != 0o644 || !w.Sudo {
			t.Errorf("catch-all must be root:root 0644 via sudo; got %+v", w)
		}
	}

	// Check: the catch-all joins the nginx reload-stamp probe set (after any
	// Cloudflare snippet, before the vhosts).
	s := siteServer()
	s.Nginx.RejectUnknownHosts = true
	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("nginx -t", bssh.Result{})
	f.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{})
	stubSiteConvergedProbes(s, f)
	stamp := reloadedSinceCmd("nginx", nginxDefaultServerPath, nginxAvailablePath("app.example.com"), nginxEnabledDir)
	f.On(stamp, bssh.Result{})
	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("converged host with the catch-all in place must be satisfied; got %+v", cr)
	}
	if countCalls(f, stamp) != 1 {
		t.Errorf("Check must probe the nginx stamp against the catch-all; calls=%v", f.Calls())
	}
	if !slices.Contains((site{}).changes(s), defaultServerChange) {
		t.Errorf("knob on: the plan must name the catch-all; got %q", (site{}).changes(s))
	}
	if slices.Contains((site{}).changes(siteServer()), defaultServerChange) {
		t.Error("knob off: the plan must not name writing the catch-all")
	}
}

func TestSiteRemovesManagedDefaultServerWhenOff(t *testing.T) {
	s := siteServer() // knob off
	berthCopy := bssh.Result{Stdout: managedMarker + "\nserver { return 444; }\n"}

	fc := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, fc)
	fc.On("cat "+shQuote(nginxDefaultServerPath), berthCopy)
	cr, err := Site().Check(context.Background(), provision.RunCtx{}, s, fc)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Satisfied || !strings.Contains(cr.Reason, nginxDefaultServerPath) {
		t.Errorf("a lingering berth catch-all must be drift; got %+v", cr)
	}
	if !slices.Contains(cr.Changes, "remove: "+nginxDefaultServerPath) {
		t.Errorf("the plan must preview the removal; got %q", cr.Changes)
	}

	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	f.On("cat "+shQuote(nginxDefaultServerPath), berthCopy)
	f.On("rm -f "+shQuote(nginxDefaultServerPath), bssh.Result{})
	o := &orderedRunner{FakeRunner: f}
	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, o); err != nil {
		t.Fatal(err)
	}
	rm := eventIndex(o.events, "run:rm -f "+shQuote(nginxDefaultServerPath))
	invalidate := eventIndex(o.events, "run:rm -f "+shQuote("/var/lib/berth/nginx.reloaded"))
	vhost := eventIndex(o.events, "write:"+nginxAvailablePath("app.example.com"))
	validate := eventIndex(o.events, "run:nginx -t")
	if rm < 0 {
		t.Fatalf("Apply must remove the berth catch-all; events %v", o.events)
	}
	// Inside the nginx window, and before the vhosts: an owner vhost that
	// regains `reuseport` never shares the disk with the catch-all's.
	if invalidate < 0 || rm < invalidate || vhost < 0 || rm > vhost || validate < 0 || rm > validate {
		t.Errorf("removal must follow the stamp invalidation and precede the vhost write and nginx -t; invalidate=%d rm=%d vhost=%d nginx-t=%d", invalidate, rm, vhost, validate)
	}
	if _, wrote := writtenFile(f, nginxDefaultServerPath); wrote {
		t.Error("knob off: the catch-all must not be written")
	}
}

func TestSiteKeepsForeignDefaultServerWhenOff(t *testing.T) {
	s := siteServer() // knob off
	foreign := bssh.Result{Stdout: "server { listen 80 default_server; return 444; }\n"}

	fc := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, fc)
	fc.On("cat "+shQuote(nginxDefaultServerPath), foreign)
	fc.On("nginx -t", bssh.Result{})
	fc.On("php-fpm"+s.PHP.Version+" -t", bssh.Result{})
	stubSiteConvergedProbes(s, fc)
	cr, err := Site().Check(context.Background(), provision.RunCtx{Force: true}, s, fc)
	if err != nil {
		t.Fatal(err)
	}
	if !cr.Satisfied {
		t.Errorf("a foreign file at the catch-all path is not berth's drift; got %+v", cr)
	}

	f := bssh.NewFakeRunner()
	stubSiteApply(s, f)
	f.On("cat "+shQuote(nginxDefaultServerPath), foreign)
	if err := Site().Apply(context.Background(), provision.RunCtx{Force: true}, s, f); err != nil {
		t.Fatal(err)
	}
	if countCalls(f, "rm -f "+shQuote(nginxDefaultServerPath)) != 0 {
		t.Error("a foreign file at the catch-all path must never be removed, even with --force")
	}
	if _, wrote := writtenFile(f, nginxDefaultServerPath); wrote {
		t.Error("knob off: the catch-all must not be written")
	}
}

// TestSiteRefusesForeignDefaultServerWithoutForce: the knob-on catch-all gets
// the same unconditional pre-check as berth-cloudflare.conf — a vhost that
// drifts earlier in the managed-file loop must not hide the conflict.
func TestSiteRefusesForeignDefaultServerWithoutForce(t *testing.T) {
	s := siteServer()
	s.Nginx.RejectUnknownHosts = true
	drifted := bssh.Result{Stdout: managedMarker + "\nserver { listen 80; } # stale\n"}
	foreign := bssh.Result{Stdout: "server { listen 80 default_server; return 444; }\n"}

	f := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f)
	f.On("cat "+shQuote(nginxAvailablePath("app.example.com")), drifted)
	f.On("cat "+shQuote(nginxDefaultServerPath), foreign)
	_, err := Site().Check(context.Background(), provision.RunCtx{}, s, f)
	if err == nil || !strings.Contains(err.Error(), nginxDefaultServerPath) || !strings.Contains(err.Error(), "not managed by berth") {
		t.Fatalf("Check must refuse a foreign catch-all without --force; err = %v", err)
	}

	f2 := bssh.NewFakeRunner()
	stubManagedSiteFiles(t, s, f2)
	f2.On("cat "+shQuote(nginxAvailablePath("app.example.com")), drifted)
	f2.On("cat "+shQuote(nginxDefaultServerPath), foreign)
	cr, err := Site().Check(context.Background(), provision.RunCtx{Force: true}, s, f2)
	if err != nil {
		t.Fatalf("with --force the foreign catch-all no longer aborts Check: %v", err)
	}
	if cr.Satisfied {
		t.Error("the drifted vhost still leaves Check unsatisfied")
	}

	fa := bssh.NewFakeRunner()
	stubSiteApply(s, fa)
	fa.On("cat "+shQuote(nginxDefaultServerPath), foreign)
	if err := Site().Apply(context.Background(), provision.RunCtx{}, s, fa); err == nil || !strings.Contains(err.Error(), "not managed by berth") {
		t.Errorf("Apply must refuse to overwrite a foreign catch-all without --force; err = %v", err)
	}
	if _, wrote := writtenFile(fa, nginxDefaultServerPath); wrote {
		t.Error("a foreign catch-all must not be overwritten without --force")
	}
	if countCalls(fa, "systemctl reload nginx") != 0 {
		t.Error("nginx must not be reloaded after the refusal")
	}
}

func TestQUICReuseportMovesToDefaultServer(t *testing.T) {
	for _, reject := range []bool{false, true} {
		s := siteServer()
		s.Sites[0].SSL = true
		s.Sites[0].SSLEmail = "ops@example.com"
		s.Sites[0].HTTP3 = true
		s.Nginx.RejectUnknownHosts = reject
		f := bssh.NewFakeRunner()
		stubSiteApply(s, f)
		f.On("test -e "+shQuote(certFullchainPath(s.Sites[0])), bssh.Result{})
		o := &orderedRunner{FakeRunner: f}
		if err := Site().Apply(context.Background(), provision.RunCtx{}, s, o); err != nil {
			t.Fatalf("reject=%v: %v", reject, err)
		}
		w, ok := writtenFile(f, nginxAvailablePath("app.example.com"))
		if !ok {
			t.Fatal("vhost not written")
		}
		vhost := string(w.Content)
		ds, wroteDS := writtenFile(f, nginxDefaultServerPath)
		if !reject {
			if !strings.Contains(vhost, "listen 443 quic reuseport;") || !strings.Contains(vhost, "listen [::]:443 quic reuseport;") {
				t.Errorf("knob off: the owner vhost keeps reuseport:\n%s", vhost)
			}
			if wroteDS {
				t.Error("knob off: no catch-all")
			}
			continue
		}
		if strings.Contains(vhost, "reuseport") || !strings.Contains(vhost, "listen 443 quic;") || !strings.Contains(vhost, "listen [::]:443 quic;") {
			t.Errorf("knob on: no vhost carries reuseport, the QUIC listeners stay:\n%s", vhost)
		}
		if !wroteDS || !strings.Contains(string(ds.Content), "listen 443 quic reuseport default_server;") ||
			!strings.Contains(string(ds.Content), "listen [::]:443 quic reuseport default_server;") {
			t.Errorf("knob on: the catch-all carries reuseport:\n%s", ds.Content)
		}
		// One write set, one validation: both files land after the stamp
		// invalidation and before the single nginx -t.
		invalidate := eventIndex(o.events, "run:rm -f "+shQuote("/var/lib/berth/nginx.reloaded"))
		wv := eventIndex(o.events, "write:"+nginxAvailablePath("app.example.com"))
		wd := eventIndex(o.events, "write:"+nginxDefaultServerPath)
		validate := eventIndex(o.events, "run:nginx -t")
		if countCalls(f, "nginx -t") != 1 {
			t.Errorf("want exactly one nginx -t; calls=%v", f.Calls())
		}
		if invalidate < 0 || wv < invalidate || wd < invalidate || validate < wv || validate < wd {
			t.Errorf("both writes must sit between the stamp invalidation and nginx -t; invalidate=%d vhost=%d catch-all=%d nginx-t=%d", invalidate, wv, wd, validate)
		}
		// The owner vhost drops reuseport before the catch-all claims it, so the
		// files on disk never carry two reuseport listeners.
		if wd < wv {
			t.Errorf("the catch-all (event %d) must be written after the owner vhost (event %d)", wd, wv)
		}
	}

	// Several HTTP/3 sites, knob on: the owner rule is off for every vhost.
	s := &config.Server{
		Nginx: config.Nginx{Source: "nginx", RejectUnknownHosts: true},
		PHP:   config.PHP{Version: "8.4"},
		Sites: []config.Site{
			{Domain: "b.example.com", DeployPath: "/var/www/b", SSL: true, HTTP3: true},
			{Domain: "a.example.com", DeployPath: "/var/www/a", SSL: true, HTTP3: true},
		},
	}
	for _, site := range s.Sites {
		got, err := renderNginxHTTPS(s, site)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(got), "reuseport") {
			t.Errorf("knob on: %s must not carry reuseport:\n%s", site.Domain, got)
		}
	}
}

func TestAliasBlocksNeverCarryReuseport(t *testing.T) {
	s := aliasSiteServer()
	s.Sites[0].HTTP3 = true
	site := s.Sites[0]
	f := bssh.NewFakeRunner()
	f.On("test -e "+shQuote(certFullchainPath(site)), bssh.Result{})
	f.On("test -e "+shQuote(unitFullchainPath(site.CertUnits()[1])), bssh.Result{})
	got, err := renderSiteNginx(context.Background(), f, s, site)
	if err != nil {
		t.Fatal(err)
	}
	vhost := string(got)
	for _, l := range []string{"listen 443 quic reuseport;", "listen [::]:443 quic reuseport;"} {
		if n := strings.Count(vhost, l); n != 1 {
			t.Errorf("%q must appear exactly once (the primary 443 block), got %d:\n%s", l, n, vhost)
		}
	}
	primary, err := renderNginxHTTPS(s, site)
	if err != nil {
		t.Fatal(err)
	}
	rest, ok := strings.CutPrefix(vhost, string(primary)+"\n")
	if !ok {
		t.Fatalf("primary blocks must come first:\n%s", vhost)
	}
	if strings.Contains(rest, "reuseport") || !strings.Contains(rest, "listen 443 quic;") || !strings.Contains(rest, "http3 on;") {
		t.Errorf("the group keeps the site's HTTP/3 listeners without reuseport:\n%s", rest)
	}
}
