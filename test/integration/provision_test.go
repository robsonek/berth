//go:build integration

// Package integration holds berth's release-gate smoke test. It is guarded by
// the `integration` build tag so the default `go test ./...` never compiles or
// runs it. Provide a real Debian 13 target via BERTH_TEST_SERVER to exercise it;
// see README.md for how to stand one up (LXD/Incus container or ephemeral VPS).
package integration

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/robsonek/berth/internal/config"
	"github.com/robsonek/berth/internal/provision"
	"github.com/robsonek/berth/internal/provision/steps"
	"github.com/robsonek/berth/internal/secret"
	bssh "github.com/robsonek/berth/internal/ssh"
)

// TestProvisionFreshDebian13 provisions a throwaway host described by
// BERTH_TEST_SERVER (a servers/*.yml) and asserts the end state. Self-signed TLS
// runs by default (no DNS needed); Let's Encrypt is opt-in via
// BERTH_TEST_SKIP_SSL=false (it needs real public DNS).
//
// End state asserted (design §9):
//   - `systemctl is-active nginx php{ver}-fpm mariadb` all "active"; with Valkey
//     enabled, every per-site berth-valkey-<pool> instance is active and the
//     stock valkey-server is inactive
//   - `nginx -t` exits 0
//   - `mariadb --protocol=socket -e 'SELECT 1'` exits 0
//   - HTTP GET / returns a response (502 is acceptable pre-deploy: no app yet)
//   - every site answers a staged tenant-unique PHP probe through its own Host
//     header (and SNI over TLS) — the per-site routing and pool proof
//   - every alias name answers the same probe of its site, over HTTPS with a
//     certificate valid for that name whenever its group holds one
//   - with nginx.reject_unknown_hosts, an unknown or missing Host on :80 gets
//     its connection closed and an unknown or missing SNI on :443 is refused
//     without a certificate
//   - self-signed certs (sites and alias groups) present + valid beyond the
//     renew window (when configured)
func TestProvisionFreshDebian13(t *testing.T) {
	cfgPath := os.Getenv("BERTH_TEST_SERVER")
	if cfgPath == "" {
		t.Skip("set BERTH_TEST_SERVER to a Debian 13 target to run")
	}

	srv, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config %q: %v", cfgPath, err)
	}

	// A long-lived context: provisioning a fresh box (apt, builds) is slow.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	// Connect exactly as `berth provision` does, but without interactive TOFU:
	// the test harness is non-interactive, so the target's key must already be
	// pinned (ssh.fingerprint) or present in the known_hosts file.
	client, err := bssh.Connect(ctx, srv, bssh.HostKeyPolicy{
		Pinned:     srv.SSH.Fingerprint,
		KnownHosts: knownHostsPath(),
	})
	if err != nil {
		t.Fatalf("connect to %s: %v", srv.Host, err)
	}
	defer func() { _ = client.Close() }()

	// Self-signed TLS needs no public DNS, so it runs by default. Let's Encrypt
	// (HTTP-01/ACME) needs real DNS, so it is opt-in via BERTH_TEST_SKIP_SSL=false.
	// BERTH_TEST_SKIP_SSL=true forces a hard skip even for self-signed.
	sslEnv := os.Getenv("BERTH_TEST_SKIP_SSL")
	skipSSL, sslExplicit, err := sslRunSwitches(sslEnv, anySiteSelfSigned(srv))
	if err != nil {
		t.Fatal(err)
	}
	sslStaging := os.Getenv("BERTH_TEST_SSL_STAGING") == "true"

	// Snapshot the host manifest BEFORE the run: under --skip-ssl the manifest
	// step is unregistered (a truncated pipeline must not attest), so the run
	// must leave the file exactly as found — asserted in assertManifests.
	preManifest := snapshotHostManifest(ctx, t, client)

	// Run the full pipeline, under the host session lock like `berth
	// provision` (released when the pass ends; a failed step is fatal).
	red := secret.NewRedactor()
	eng := provision.New(steps.Pipeline(srv, red, skipSSL)...)
	lockedPass(ctx, t, client, eng, srv, provision.Options{
		Force:      os.Getenv("BERTH_TEST_FORCE") == "true",
		SSLStaging: sslStaging,
		Redact:     red,
	}, "first run", func(ev provision.Event) {
		// Warnings ride on terminal events (e.g. a unit-validation failure
		// deferred to the site step); surface them so a live run's log shows
		// the deferral happened.
		for _, w := range ev.Warnings {
			t.Logf("warning %s: %s", ev.Step, w)
		}
		switch ev.Kind {
		case provision.EventApplied:
			t.Logf("applied %s", ev.Step)
		case provision.EventSatisfied:
			t.Logf("satisfied %s", ev.Step)
		}
	})

	// Assert the documented end state over the same connection.
	assertServicesActive(ctx, t, client, srv)
	assertExitZero(ctx, t, client, "nginx -t", "sudo nginx -t")
	if srv.Database.Engine == "postgres" {
		assertExitZero(ctx, t, client, "postgres peer",
			`sudo -u postgres psql -tAc 'SELECT 1'`)
	} else {
		assertExitZero(ctx, t, client, "mariadb socket",
			`sudo mariadb --protocol=socket -e 'SELECT 1'`)
	}
	if srv.Nginx.RejectUnknownHosts && !namedByConfig(srv, srv.Host) {
		// The catch-all refuses a request naming no configured host, and a
		// probe by the config's host is exactly that when the host is an
		// address or a name no site serves: assertUnknownHostRefused asserts
		// the refusal below, and the per-site and alias probes prove every
		// configured name is served through the same address.
		t.Logf("bare-host probes skipped: reject_unknown_hosts refuses %s, which names no site", srv.Host)
	} else {
		assertHTTPServes(t, "http://"+net.JoinHostPort(srv.Host, "80")+"/", false)

		// When TLS was actually provisioned, the site must answer over HTTPS too.
		if !skipSSL && anySiteSSL(srv) {
			assertHTTPServes(t, "https://"+net.JoinHostPort(srv.Host, "443")+"/",
				insecureHTTPSProbes(anySiteSelfSigned(srv), sslExplicit, sslStaging))
		}
	}

	// Self-signed certs are asserted directly on disk (no public CA to validate).
	if !skipSSL && anySiteSelfSigned(srv) {
		assertSelfSignedCert(ctx, t, client, srv)
	}

	// Load-bearing invariants (iter-4): cross-tenant isolation (multi-site only),
	// per-site DB auth over the app's real path + Postgres e2e, hardening end-state.
	// Fresh context — a slow first provision may have nearly exhausted ctx (30m); these
	// are quick read-only checks (mirrors assertSecondRunIdempotent's fresh deadline).
	invCtx, invCancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer invCancel()

	// Per-site tenant probes: the global HTTP/HTTPS probes above never see sites
	// 2..n (without reject_unknown_hosts berth writes no default_server, so nginx
	// answers with the FIRST vhost for any unmatched name). Stage a tenant-unique
	// PHP marker per site and demand it back through the host address with the
	// site's own Host header (and SNI over TLS) — HTTPS eligibility comes from
	// the on-host cert state, per site, see siteHTTPSProbe. Every alias name
	// must answer the same site's marker (per group: its own cert state and
	// trust, see unitHTTPSProbe), and with reject_unknown_hosts every other
	// name must be refused at nginx.
	for _, site := range srv.Sites {
		useHTTPS, insecureTLS := siteHTTPSProbe(invCtx, t, client, site, sslExplicit)
		assertSiteServesOwnContent(invCtx, t, client, srv, site, useHTTPS, insecureTLS)
		assertAliasesServeSiteContent(invCtx, t, client, srv, site, skipSSL, sslExplicit)
	}
	assertUnknownHostRefused(invCtx, t, srv)
	assertGzipResponses(invCtx, t, client, srv, sslExplicit)
	assertComposerAutoUpdate(invCtx, t, client, srv)

	assertMultiSiteIsolation(invCtx, t, client, srv)
	assertDBAuth(invCtx, t, client, srv)
	assertHardeningEndState(invCtx, t, client, srv)
	assertValkeyIsolation(invCtx, t, client, srv)
	assertSwapSysctl(invCtx, t, client, srv)
	assertBackups(invCtx, t, client, srv)
	// Upgrade machinery: the host + per-site backup manifests. The host
	// manifest step is unregistered under --skip-ssl entirely (tls is an
	// always-run step, so every skip-ssl run truncates the pipeline —
	// steps.Pipeline's exact condition, mirrored here); a skip-ssl run must
	// then leave the host manifest byte-identical to the pre-run snapshot.
	assertManifests(invCtx, t, client, srv, !skipSSL, preManifest)

	// iter-5: runtime + deploy-reload (#36) and apt provenance (#35).
	assertRuntime(invCtx, t, client, srv)
	assertOpcacheEffective(invCtx, t, client, srv)
	assertPHPTuning(invCtx, t, client, srv)
	assertTuningKnobs(invCtx, t, client, srv)
	assertAptProvenance(invCtx, t, client, srv)
	assertUnattendedOrigins(invCtx, t, client, srv)
	// v0.13 ops quick-wins: per-site client DB credentials, deploy keys, and
	// the MariaDB slow query log (hostname is asserted in assertSwapSysctl).
	assertClientDBAuth(invCtx, t, client, srv)
	assertDeployKeys(invCtx, t, client, srv)
	assertSlowQueryLog(invCtx, t, client, srv)
	assertBreakGlass(invCtx, t, client, srv)
	// Each site's post-reload probe rides the scheme its TLS state provably serves.
	assertDeployReload(invCtx, t, client, srv, sslExplicit)

	// berth's defining contract: an immediate second run must change nothing
	// (every step satisfied), except preflight which re-runs apt by design.
	assertSecondRunIdempotent(t, eng, red, srv, client)

	// The status collector's gate, deliberately right after the idempotency
	// proof: the engine just showed the host converged, so `berth status
	// --drift` (the same collection path) must read it as clean — and before
	// the restore drill, which diverges live state on purpose. No session
	// lock is held here: every pass above released its own.
	assertStatus(t, cfgPath, srv, skipSSL, sslStaging)

	// LAST on purpose: the restore drill deliberately diverges live state
	// (fresh shared/.env secrets) and re-runs the pipeline to prove the
	// database step heals the role, the local cache and the client-auth file
	// back to convergence.
	assertRestoreDrill(t, eng, red, srv, client)
}

// assertSecondRunIdempotent runs the pipeline a SECOND time over the same
// connection (under its own host session lock) and asserts berth's defining
// contract: every step is already satisfied. The SOLE exception is
// `preflight`, the only AlwaysRun step (it re-runs `apt-get update` every run
// by design). Any other EventApplied, or any EventFailed, on the second run is
// an idempotency regression and fails the test.
func assertSecondRunIdempotent(t *testing.T, eng *provision.Engine, red *secret.Redactor, srv *config.Server, client *bssh.Client) {
	t.Helper()
	// Fresh deadline: the shared test context may be nearly exhausted by a slow
	// first provision; the second run is read-only Checks + preflight apt and is fast.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	lockedPass(ctx, t, client, eng, srv, provision.Options{SSLStaging: os.Getenv("BERTH_TEST_SSL_STAGING") == "true", Redact: red}, "second run", func(ev provision.Event) {
		if ev.Kind == provision.EventApplied && ev.Step != "preflight" {
			t.Errorf("second run: step %q re-applied — berth is not idempotent (only preflight may re-apply)", ev.Step)
		}
	})
}

// anySiteSSL reports whether any configured site enables TLS.
func anySiteSSL(srv *config.Server) bool {
	for _, site := range srv.Sites {
		if site.SSL {
			return true
		}
	}
	return false
}

// anySiteSelfSigned reports whether any SSL site holds a self-signed
// certificate — for its own domain or for an alias group (a cert unit whose
// effective mode is "selfsigned") — which needs no DNS/ACME and so can be
// exercised in the gate by default.
func anySiteSelfSigned(srv *config.Server) bool {
	for _, site := range srv.Sites {
		if !site.SSL {
			continue
		}
		for _, u := range site.CertUnits() {
			if u.Mode == "selfsigned" {
				return true
			}
		}
	}
	return false
}

// assertServicesActive fails unless every core service is reported "active".
func assertServicesActive(ctx context.Context, t *testing.T, c *bssh.Client, srv *config.Server) {
	t.Helper()
	units := []string{
		"nginx",
		fmt.Sprintf("php%s-fpm", srv.PHP.Version),
		dbServiceName(srv.Database.Engine),
	}
	for _, unit := range units {
		res, err := c.Run(ctx, "systemctl is-active "+unit, nil)
		if err != nil {
			t.Fatalf("is-active %s: %v", unit, err)
		}
		if got := strings.TrimSpace(res.Stdout); got != "active" {
			t.Errorf("service %s: is-active = %q (exit %d, stderr %q), want \"active\"",
				unit, got, res.ExitCode, strings.TrimSpace(res.Stderr))
		}
	}
	// Valkey runs as one instance per site; the stock shared service must be off.
	if srv.Valkey {
		stock, err := c.Run(ctx, "systemctl is-active valkey-server", nil)
		if err != nil {
			t.Fatalf("probe stock valkey-server: %v", err)
		}
		if stock.ExitCode == 0 {
			t.Error("stock valkey-server must be inactive: per-site instances replace it")
		}
		for _, site := range srv.Sites {
			unit := "berth-valkey-" + config.PoolName(site.Domain) + ".service"
			assertExitZero(ctx, t, c, "valkey instance "+site.Domain, "sudo systemctl is-active "+unit)
			if srv.ValkeyQueue {
				queue := "berth-valkey-" + config.PoolName(site.Domain) + "-queue.service"
				assertExitZero(ctx, t, c, "valkey queue instance "+site.Domain, "sudo systemctl is-active "+queue)
			}
		}
	}
}

// assertSelfSignedCert verifies each self-signed cert unit — a site's own
// domain or an alias group — has a berth-managed certificate under
// /etc/ssl/berth/<key> (config.UnitCertDir) that is valid beyond the renewal
// window — the same condition the tls step's certStatus uses, so a re-run's
// tls.Check stays satisfied.
func assertSelfSignedCert(ctx context.Context, t *testing.T, c *bssh.Client, srv *config.Server) {
	t.Helper()
	const renewWindowSecs = 30 * 24 * 60 * 60 // mirror steps.certRenewWindow (30 days)
	for _, site := range srv.Sites {
		if !site.SSL {
			continue
		}
		for _, u := range site.CertUnits() {
			if u.Mode != "selfsigned" {
				continue
			}
			fullchain := config.UnitCertDir(u) + "/fullchain.pem"
			assertExitZero(ctx, t, c, "self-signed cert present "+u.Key,
				"test -e "+fullchain)
			assertExitZero(ctx, t, c, "self-signed cert valid "+u.Key,
				fmt.Sprintf("openssl x509 -checkend %d -noout -in %s", renewWindowSecs, fullchain))
		}
	}
}

// assertHTTPServes fails if the server never answers, or answers with an
// unexpected server error. A 502 (Bad Gateway) is accepted: nginx is up and
// correctly proxying to PHP-FPM, but no app is deployed yet ("Primary script
// unknown"). Any other 5xx signals a real nginx/PHP-FPM regression and fails.
// insecureTLS skips certificate verification; the HTTPS call site passes the
// run's shared trust decision (see insecureHTTPSProbes).
func assertHTTPServes(t *testing.T, url string, insecureTLS bool) {
	t.Helper()
	cl := &http.Client{
		Timeout: 10 * time.Second,
		// Do not follow redirects: an HTTP probe should see the 301 to HTTPS.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if insecureTLS {
		cl.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	}
	resp, err := cl.Get(url)
	if err != nil {
		t.Errorf("GET %s: %v", url, err)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	t.Logf("GET %s -> %d", url, resp.StatusCode)
	if resp.StatusCode >= 500 && resp.StatusCode != http.StatusBadGateway {
		t.Errorf("GET %s -> %d, want < 500 or the pre-deploy 502", url, resp.StatusCode)
	}
}
