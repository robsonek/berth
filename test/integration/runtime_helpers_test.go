//go:build integration

package integration

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/robsonek/berth/internal/config"
	"github.com/robsonek/berth/internal/status"
)

func TestAptProvenanceChecks(t *testing.T) {
	mar := &config.Server{PHP: config.PHP{Version: "8.5", Source: "sury"}, Nginx: config.Nginx{Source: "nginx"}, Database: config.Database{Source: "mariadb"}}
	got := map[string]string{}
	for _, c := range aptProvenanceChecks(mar) {
		got[c.repo.Name] = c.pkg
	}
	if got["sury-php"] != "php8.5-fpm" || got["nginx-org"] != "nginx" || got["mariadb-org"] != "mariadb-server" || len(got) != 3 {
		t.Errorf("mariadb config checks = %+v", got)
	}
	// php source "auto" + non-stock version still uses Surý (wizard default).
	autoNonStock := &config.Server{PHP: config.PHP{Version: "8.5", Source: "auto"}, Database: config.Database{Source: "pgdg"}}
	names := map[string]string{}
	for _, c := range aptProvenanceChecks(autoNonStock) {
		names[c.repo.Name] = c.pkg
	}
	if names["sury-php"] == "" || names["pgdg"] == "" {
		t.Errorf("auto+8.5+pgdg should check sury+pgdg; got %v", names)
	}
	// PGDG's witness is never the (never-upgraded) postgresql metapackage.
	if names["pgdg"] != "postgresql-common" {
		t.Errorf("pgdg provenance witness = %q, want postgresql-common", names["pgdg"])
	}
	// auto + Debian-stock 8.4 does NOT use Surý; all-debian => no checks.
	stock := &config.Server{PHP: config.PHP{Version: "8.4", Source: "auto"}, Nginx: config.Nginx{Source: "debian"}, Database: config.Database{Source: "debian"}}
	if got := aptProvenanceChecks(stock); len(got) != 0 {
		t.Errorf("auto+8.4+all-debian: want 0 checks, got %+v", got)
	}
}

func TestInstalledFromHost(t *testing.T) {
	fromUpstream := `nginx:
  Installed: 1.27.4-1~trixie
  Candidate: 1.27.4-1~trixie
  Version table:
 *** 1.27.4-1~trixie 500
        500 https://nginx.org/packages/mainline/debian trixie/nginx amd64 Packages
        100 /var/lib/dpkg/status
     1.26.0-1 500
        500 http://deb.debian.org/debian trixie/main amd64 Packages`
	if !installedFromHost(fromUpstream, "nginx.org") {
		t.Error("installed version is from nginx.org; want true")
	}
	if installedFromHost(fromUpstream, "deb.debian.org") {
		t.Error("installed version is NOT from deb.debian.org (that's a non-installed row); want false")
	}

	// Debian-installed but nginx.org merely available (the false-pass the naive check had).
	fromDebian := `nginx:
  Installed: 1.26.0-1
  Candidate: 1.27.4-1~trixie
  Version table:
     1.27.4-1~trixie 500
        500 https://nginx.org/packages/mainline/debian trixie/nginx amd64 Packages
 *** 1.26.0-1 500
        500 http://deb.debian.org/debian trixie/main amd64 Packages
        100 /var/lib/dpkg/status`
	if installedFromHost(fromDebian, "nginx.org") {
		t.Error("installed version is from debian, nginx.org only available; want false")
	}
}

func TestSupervisorAllStopped(t *testing.T) {
	one := "berth-x:berth-x_00                STOPPED   Not started"
	two := one + "\nberth-x:berth-x_01                STOPPED   Not started"
	if !supervisorAllStopped(one) || !supervisorAllStopped(two) {
		t.Error("all-STOPPED lines should report dormant")
	}
	if supervisorAllStopped(one + "\nberth-x:berth-x_01   RUNNING   pid 1234") {
		t.Error("a RUNNING process must not count as dormant")
	}
	if supervisorAllStopped("berth-x:berth-x_00   FATAL   exited") {
		t.Error("FATAL must not count as dormant")
	}
	if supervisorAllStopped("") {
		t.Error("no processes must not count as dormant")
	}
}

func TestSSLRunSwitches(t *testing.T) {
	cases := []struct {
		name                 string
		env                  string
		anySelfSigned        bool
		skipSSL, sslExplicit bool
		wantErr              bool
	}{
		{"unset-le-only-skips", "", false, true, false, false},
		{"unset-selfsigned-runs", "", true, false, false, false},
		{"true-hard-skip", "true", true, true, false, false},
		{"true-hard-skip-le-only", "true", false, true, false, false},
		{"false-explicit-optin", "false", false, false, true, false},
		{"false-explicit-optin-selfsigned", "false", true, false, true, false},
		{"typo-rejected", "False", false, false, false, true},
		{"garbage-rejected", "1", true, false, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			skipSSL, sslExplicit, err := sslRunSwitches(c.env, c.anySelfSigned)
			if (err != nil) != c.wantErr {
				t.Fatalf("sslRunSwitches(%q, %v) err = %v, wantErr %v", c.env, c.anySelfSigned, err, c.wantErr)
			}
			if err != nil {
				return
			}
			if skipSSL != c.skipSSL || sslExplicit != c.sslExplicit {
				t.Errorf("sslRunSwitches(%q, %v) = (%v, %v), want (%v, %v)",
					c.env, c.anySelfSigned, skipSSL, sslExplicit, c.skipSSL, c.sslExplicit)
			}
		})
	}
}

func TestInsecureHTTPSProbes(t *testing.T) {
	cases := []struct {
		name                             string
		selfSigned, sslExplicit, staging bool
		want                             bool
	}{
		{"le-real-dns-production-verifies", false, true, false, false},
		{"le-real-dns-staging-skips", false, true, true, true},
		{"selfsigned-always-untrusted", true, true, false, true},
		{"no-real-dns-opt-in-skips", false, false, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := insecureHTTPSProbes(c.selfSigned, c.sslExplicit, c.staging); got != c.want {
				t.Errorf("insecureHTTPSProbes(%v, %v, %v) = %v, want %v",
					c.selfSigned, c.sslExplicit, c.staging, got, c.want)
			}
		})
	}
}

// TestInstalledProvenance pins the stale-host rule: Sury and PGDG keep only
// recent builds, so on a long-lived host the INSTALLED version can drop out of
// the index and `apt-cache policy` lists it under /var/lib/dpkg/status alone.
// Such a version still came from the repo when its string carries the repo's
// build signature; a Debian build — current or stale — never does.
func TestInstalledProvenance(t *testing.T) {
	cases := []struct {
		name               string
		policy, host       string
		marker             string // a buildMarkers key
		fromHost, superset bool
	}{
		{"current sury build, listed by the repo", `php8.5-fpm:
  Installed: 8.5.11-1+0~20260924.26+debian13~1.gbpbcb504
  Candidate: 8.5.11-1+0~20260924.26+debian13~1.gbpbcb504
  Version table:
 *** 8.5.11-1+0~20260924.26+debian13~1.gbpbcb504 500
        500 https://packages.sury.org/php trixie/main amd64 Packages
        100 /var/lib/dpkg/status`, "packages.sury.org", "sury-php", true, false},
		// The exact listing that false-failed the suite on 2026-09-30.
		{"superseded sury build, gone from the index", `php8.5-fpm:
  Installed: 8.5.10-1+0~20260828.25+debian13~1.gbpfea0b8
  Candidate: 8.5.11-1+0~20260924.26+debian13~1.gbpbcb504
  Version table:
     8.5.11-1+0~20260924.26+debian13~1.gbpbcb504 500
        500 https://packages.sury.org/php trixie/main amd64 Packages
 *** 8.5.10-1+0~20260828.25+debian13~1.gbpfea0b8 100
        100 /var/lib/dpkg/status`, "packages.sury.org", "sury-php", false, true},
		// The full listing, WITH Debian's lower row: Debian's postgresql-common
		// version is a bare integer ("278"), which a parser keyed on "first
		// field is numeric" mistakes for a source line.
		{"superseded pgdg build, debian row below", `postgresql-common:
  Installed: 293.pgdg13+1
  Candidate: 294.pgdg13+1
  Version table:
     294.pgdg13+1 500
        500 https://apt.postgresql.org/pub/repos/apt trixie-pgdg/main amd64 Packages
 *** 293.pgdg13+1 100
        100 /var/lib/dpkg/status
     278 500
        500 mirror+file:/etc/apt/mirrors/debian.list trixie/main amd64 Packages`, "apt.postgresql.org", "pgdg", false, true},
		// PGDG's early trixie builds used the pgdg130 suffix.
		{"superseded historical pgdg130 build", `postgresql-common:
  Installed: 278.pgdg130+1
  Candidate: 294.pgdg13+1
  Version table:
     294.pgdg13+1 500
        500 https://apt.postgresql.org/pub/repos/apt trixie-pgdg/main amd64 Packages
 *** 278.pgdg130+1 100
        100 /var/lib/dpkg/status
     278 500
        500 mirror+file:/etc/apt/mirrors/debian.list trixie/main amd64 Packages`, "apt.postgresql.org", "pgdg", false, true},
		{"current pgdg build, debian row below", `postgresql-common:
  Installed: 294.pgdg13+1
  Candidate: 294.pgdg13+1
  Version table:
 *** 294.pgdg13+1 500
        500 https://apt.postgresql.org/pub/repos/apt trixie-pgdg/main amd64 Packages
        100 /var/lib/dpkg/status
     278 500
        500 mirror+file:/etc/apt/mirrors/debian.list trixie/main amd64 Packages`, "apt.postgresql.org", "pgdg", true, false},
		// apt priorities may be negative (apt_preferences pins); a "-10 <uri>"
		// row is still a source line, and must not end the installed block early.
		{"negative-priority source line before dpkg status", `postgresql-common:
  Installed: 293.pgdg13+1
  Candidate: 294.pgdg13+1
  Version table:
     294.pgdg13+1 500
        500 https://apt.postgresql.org/pub/repos/apt trixie-pgdg/main amd64 Packages
 *** 293.pgdg13+1 100
        -10 https://example.com/pgdg trixie-pgdg/main amd64 Packages
        100 /var/lib/dpkg/status`, "apt.postgresql.org", "pgdg", false, false},
		{"negative-priority source line from the repo", `nginx:
  Installed: 1.31.6-1~trixie
  Candidate: 1.31.6-1~trixie
  Version table:
 *** 1.31.6-1~trixie -10
        -10 https://nginx.org/packages/mainline/debian trixie/nginx amd64 Packages
        100 /var/lib/dpkg/status`, "nginx.org", "nginx-org", true, false},
		// No source line at all under the installed row is not evidence of
		// anything — never "superseded".
		{"installed row without any source line", `postgresql-common:
  Installed: 293.pgdg13+1
  Candidate: 293.pgdg13+1
  Version table:
 *** 293.pgdg13+1 100`, "apt.postgresql.org", "pgdg", false, false},
		// The silent-fallback class (MariaDB mirror bug): Debian's build installed.
		{"debian build installed instead of upstream", `mariadb-server:
  Installed: 1:11.8.6-0+deb13u1
  Candidate: 1:11.8.6-0+deb13u1
  Version table:
 *** 1:11.8.6-0+deb13u1 500
        500 mirror+file:/etc/apt/mirrors/debian.list trixie/main amd64 Packages
        100 /var/lib/dpkg/status`, "dlm.mariadb.com", "mariadb-org", false, false},
		// A stale Debian build is ALSO listed under dpkg status alone — only the
		// missing build signature tells it apart from a superseded upstream one.
		{"stale debian build, gone from the index", `mariadb-server:
  Installed: 1:11.8.5-0+deb13u1
  Candidate: 1:11.8.6-0+deb13u1
  Version table:
     1:11.8.6-0+deb13u1 500
        500 mirror+file:/etc/apt/mirrors/debian.list trixie/main amd64 Packages
 *** 1:11.8.5-0+deb13u1 100
        100 /var/lib/dpkg/status`, "dlm.mariadb.com", "mariadb-org", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fromHost, superseded, _ := installedProvenance(c.policy, c.host, buildMarkers[c.marker])
			if fromHost != c.fromHost || superseded != c.superset {
				t.Errorf("fromHost=%v superseded=%v, want %v/%v", fromHost, superseded, c.fromHost, c.superset)
			}
		})
	}
}

// TestBuildMarkersMatchOnlyUpstream: each repo's build signature matches that
// repo's real version strings and none of Debian's.
func TestBuildMarkersMatchOnlyUpstream(t *testing.T) {
	upstream := map[string][]string{
		"sury-php":    {"8.5.11-1+0~20260924.26+debian13~1.gbpbcb504", "8.4.16-1+0~20260101.3+debian13~1.gbp0123ab"},
		"nginx-org":   {"1.31.6-1~trixie", "1.27.4-1~trixie"},
		"mariadb-org": {"1:12.3.3+maria~deb13"},
		"pgdg":        {"293.pgdg13+1", "18.6-1.pgdg13+2", "278.pgdg130+1"},
	}
	debian := []string{"1:11.8.6-0+deb13u1", "1.26.3-3+deb13u1", "278", "17.6-0+deb13u1", "8.4.16-1~deb13u1", "3.5.7-1~deb13u3",
		// other releases' upstream builds must not pass as trixie ones either
		"293.pgdg120+1", "1.31.6-1~bookworm", "1:12.3.3+maria~deb12"}
	for name, versions := range upstream {
		m := buildMarkers[name]
		if m == nil {
			t.Fatalf("no build marker for %s", name)
		}
		for _, v := range versions {
			if !m.MatchString(v) {
				t.Errorf("%s marker misses its own build %q", name, v)
			}
		}
		for _, v := range debian {
			if m.MatchString(v) {
				t.Errorf("%s marker matches Debian build %q", name, v)
			}
		}
	}
}

// TestPlainHTTPRefused pins the :80 refusal verdict: only a connection the
// server closes without sending a single byte back (nginx's return 444,
// whether it ends in a FIN or an RST) counts. An HTTP answer and a closed
// port do not count; a closed port would make the probe vacuous.
func TestPlainHTTPRefused(t *testing.T) {
	ctx := context.Background()
	const req = "GET / HTTP/1.1\r\nHost: unknown.invalid\r\nConnection: close\r\n\r\n"

	for _, reset := range []bool{false, true} {
		if err := plainHTTPRefused(ctx, closingServer(t, reset), req); err != nil {
			t.Errorf("server closing without an answer (reset=%v): got %v, want a refusal", reset, err)
		}
	}

	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "app")
	}))
	defer hs.Close()
	if err := plainHTTPRefused(ctx, hs.Listener.Addr().String(), req); err == nil || !strings.Contains(err.Error(), "HTTP/1.1 200") {
		t.Errorf("server answering HTTP: got %v, want an error quoting the status line", err)
	}

	if err := plainHTTPRefused(ctx, closedPort(t), req); err == nil {
		t.Error("closed port: got a refusal, want a connect error")
	}
}

// TestTLSHandshakeRefused pins the :443 refusal verdict: the server must
// refuse the handshake with a TLS alert before presenting any certificate
// (nginx's ssl_reject_handshake), with or without SNI. A presented
// certificate, a completed handshake, a closed port, a silent server, a close
// without an alert and a non-TLS answer are not refusals, and the error says
// which one happened.
func TestTLSHandshakeRefused(t *testing.T) {
	ctx := context.Background()
	reject := rejectingTLSServer(t)
	for _, sni := range []string{unknownHost, ""} {
		why, err := tlsHandshakeRefused(ctx, reject, sni)
		if err != nil || why == "" {
			t.Errorf("rejecting server, SNI %q: got (%q, %v), want a refusal with its reason", sni, why, err)
		}
	}

	hs := httptest.NewUnstartedServer(http.NotFoundHandler())
	hs.Config.ErrorLog = log.New(io.Discard, "", 0)
	hs.StartTLS()
	defer hs.Close()
	for _, sni := range []string{unknownHost, ""} {
		if _, err := tlsHandshakeRefused(ctx, hs.Listener.Addr().String(), sni); err == nil || !strings.Contains(err.Error(), "presented") {
			t.Errorf("server presenting a certificate, SNI %q: got %v, want an error naming the presented certificate", sni, err)
		}
	}

	if _, err := tlsHandshakeRefused(ctx, closedPort(t), unknownHost); err == nil {
		t.Error("closed port: got a refusal, want a connect error")
	}

	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	// A short deadline stands in for the probe's own timeout, so the silent
	// row does not wait the full probeTimeout.
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	for _, c := range []struct {
		name, addr string
		ctx        context.Context
		want       string
	}{
		{"silent server", silentServer(t), short, "no answer"},
		{"close without an alert", closingServer(t, false), ctx, "without a TLS alert"},
		{"reset without an alert", closingServer(t, true), ctx, "without a TLS alert"},
		{"plaintext answer", plain.Listener.Addr().String(), ctx, "not TLS"},
	} {
		if why, err := tlsHandshakeRefused(c.ctx, c.addr, unknownHost); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got (%q, %v), want an error mentioning %q", c.name, why, err, c.want)
		}
	}
}

// silentServer accepts connections on a loopback port and never answers.
func silentServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var conns []net.Conn
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns = append(conns, conn)
		}
	}()
	return ln.Addr().String()
}

// closingServer accepts one connection on a loopback port, reads the request
// and closes the connection without answering: with an RST instead of a FIN
// when reset is set. It drains everything the client sent (until 100 ms of
// silence) first, because closing with unread input sends an RST anyway.
func closingServer(t *testing.T, reset bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 4096)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, err := conn.Read(buf); err != nil {
				break
			}
		}
		if tc, ok := conn.(*net.TCPConn); ok && reset {
			_ = tc.SetLinger(0)
		}
		_ = conn.Close()
	}()
	return ln.Addr().String()
}

// rejectingTLSServer serves TLS on a loopback port and fails every handshake
// right after the ClientHello, before any certificate is sent.
func rejectingTLSServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cfg := &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return nil, errors.New("no such host")
	}}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				s := tls.Server(conn, cfg)
				_ = s.Handshake()
				_ = s.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// closedPort returns a loopback address nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// stubLookupHost answers lookupHost from table for the test's duration; a
// name missing from it fails like an NXDOMAIN.
func stubLookupHost(t *testing.T, table map[string][]string) {
	t.Helper()
	orig := lookupHost
	lookupHost = func(name string) ([]string, error) {
		if addrs, ok := table[name]; ok {
			return addrs, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	t.Cleanup(func() { lookupHost = orig })
}

// TestUnresolvedName mirrors the tls step's DNS gate for an alias group
// (steps.aliasDNSGate): a name passes when it is the host itself, or when
// one of its addresses is the host's and every other address of a family
// the host resolves to is the host's too; an address of a family the host
// has none of cannot be checked and does not refuse the name.
func TestUnresolvedName(t *testing.T) {
	stubLookupHost(t, map[string][]string{
		"host.example.com":     {"203.0.113.10"},
		"dual.example.com":     {"203.0.113.10", "2001:db8::10"},
		"203.0.113.10":         {"203.0.113.10"},
		"shop.example.net":     {"203.0.113.10"},
		"www.shop.example.net": {"203.0.113.10", "2001:db8::10"},
		"stray.example.net":    {"203.0.113.10", "2001:db8::99"},
		"other.example.net":    {"203.0.113.11", "203.0.113.10"},
		"away.example.org":     {"203.0.113.99"},
		"only-v6.example.org":  {"2001:db8::10"},
	})
	cases := []struct {
		name  string
		names []string
		host  string
		want  string
	}{
		{"all-resolve-to-host", []string{"shop.example.net", "www.shop.example.net"}, "dual.example.com", ""},
		{"host-is-an-ip", []string{"shop.example.net"}, "203.0.113.10", ""},
		{"name-is-the-host", []string{"host.example.com"}, "host.example.com", ""},
		{"one-points-elsewhere", []string{"shop.example.net", "away.example.org"}, "host.example.com", "away.example.org"},
		{"one-does-not-resolve", []string{"missing.example.net", "shop.example.net"}, "host.example.com", "missing.example.net"},
		{"host-does-not-resolve", []string{"shop.example.net"}, "gone.example.org", "shop.example.net"},
		{"stray-a-beside-the-host", []string{"other.example.net"}, "host.example.com", "other.example.net"},
		{"stray-aaaa-on-a-dual-stack-host", []string{"shop.example.net", "stray.example.net"}, "dual.example.com", "stray.example.net"},
		{"aaaa-on-a-v4-only-host-cannot-be-checked", []string{"stray.example.net"}, "host.example.com", ""},
		{"only-an-uncheckable-family", []string{"only-v6.example.org"}, "host.example.com", "only-v6.example.org"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := unresolvedName(c.names, c.host); got != c.want {
				t.Errorf("unresolvedName(%v, %q) = %q, want %q", c.names, c.host, got, c.want)
			}
		})
	}
}

// TestCertAbsenceExplained: an absent alias certificate is legitimate only on
// a skip-ssl run, or for a Let's Encrypt group with a name the tls step's DNS
// gate refuses. A self-signed group needs no DNS, so its absence never is.
func TestCertAbsenceExplained(t *testing.T) {
	stubLookupHost(t, map[string][]string{
		"host.example.com": {"203.0.113.10"},
		"shop.example.net": {"203.0.113.10"},
		"away.example.org": {"203.0.113.99"},
	})
	le := config.CertUnit{Key: "shop.example.net", Names: []string{"shop.example.net"}, Mode: "letsencrypt", Alias: true}
	away := config.CertUnit{Key: "away.example.org", Names: []string{"away.example.org"}, Mode: "letsencrypt", Alias: true}
	self := config.CertUnit{Key: "away.example.org", Names: []string{"away.example.org"}, Mode: "selfsigned", Alias: true}
	cases := []struct {
		name    string
		u       config.CertUnit
		skipSSL bool
		want    bool
		mention string
	}{
		{"skip-ssl-run", self, true, true, "skip"},
		{"le-dns-elsewhere", away, false, true, "away.example.org"},
		{"le-dns-points-here", le, false, false, ""},
		{"selfsigned-never-needs-dns", self, false, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			why, ok := certAbsenceExplained(c.u, "host.example.com", c.skipSSL)
			if ok != c.want || !strings.Contains(why, c.mention) {
				t.Errorf("certAbsenceExplained(%s %s, skipSSL=%v) = (%q, %v), want (%v, mentioning %q)",
					c.u.Mode, c.u.Key, c.skipSSL, why, ok, c.want, c.mention)
			}
		})
	}
}

// TestAnySiteSelfSignedCountsAliasGroups: a self-signed alias group needs no
// DNS either, so it alone runs TLS by default; a non-SSL site never counts.
func TestAnySiteSelfSignedCountsAliasGroups(t *testing.T) {
	group := func(mode string) []config.SiteAlias {
		return []config.SiteAlias{{Names: []string{"shop.example.net"}, SSLMode: mode}}
	}
	cases := []struct {
		name string
		site config.Site
		want bool
	}{
		{"le-site-alone", config.Site{Domain: "app.example.com", SSL: true}, false},
		{"selfsigned-site", config.Site{Domain: "app.example.com", SSL: true, SSLMode: "selfsigned"}, true},
		{"le-site-selfsigned-group", config.Site{Domain: "app.example.com", SSL: true, Aliases: group("selfsigned")}, true},
		{"selfsigned-site-le-group", config.Site{Domain: "app.example.com", SSL: true, SSLMode: "selfsigned", Aliases: group("letsencrypt")}, true},
		{"le-site-inheriting-group", config.Site{Domain: "app.example.com", SSL: true, Aliases: group("")}, false},
		{"non-ssl-site-with-group", config.Site{Domain: "app.example.com", SSLMode: "selfsigned", Aliases: group("")}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := anySiteSelfSigned(&config.Server{Sites: []config.Site{c.site}}); got != c.want {
				t.Errorf("anySiteSelfSigned = %v, want %v", got, c.want)
			}
		})
	}
}

// TestNamedByConfig: a host the config names (a site domain or an alias
// name) is served through the catch-all; any other name is refused by it.
func TestNamedByConfig(t *testing.T) {
	srv := &config.Server{Sites: []config.Site{
		{Domain: "app.example.com", Aliases: []config.SiteAlias{{Names: []string{"shop.example.net", "www.shop.example.net"}}}},
		{Domain: "blog.example.org"},
	}}
	for name, want := range map[string]bool{
		"app.example.com":      true,
		"www.shop.example.net": true,
		"blog.example.org":     true,
		"203.0.113.10":         false,
		"host.example.com":     false,
	} {
		if got := namedByConfig(srv, name); got != want {
			t.Errorf("namedByConfig(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestStatusAliasProblems pins the status gate for alias groups: every
// group listed with its names in config order and its effective mode (none
// for a non-SSL site), no invented groups, and after a TLS run a present
// certificate unless its absence is explained (a Let's Encrypt group whose
// name does not resolve to the host, or a skip-ssl run).
func TestStatusAliasProblems(t *testing.T) {
	stubLookupHost(t, map[string][]string{
		"host.example.com":     {"203.0.113.10"},
		"shop.example.net":     {"203.0.113.10"},
		"www.shop.example.net": {"203.0.113.10"},
		"away.example.org":     {"203.0.113.99"},
	})
	srv := &config.Server{Host: "host.example.com", Sites: []config.Site{
		{Domain: "app.example.com", SSL: true, SSLMode: "selfsigned", Aliases: []config.SiteAlias{
			{Names: []string{"shop.example.net", "www.shop.example.net"}},
			{Names: []string{"away.example.org"}, SSLMode: "letsencrypt"},
		}},
		{Domain: "plain.example.com", Aliases: []config.SiteAlias{{Names: []string{"plain.example.net"}}}},
		{Domain: "solo.example.com", SSL: true},
	}}
	converged := func() []status.SiteStatus {
		return []status.SiteStatus{
			{Domain: "app.example.com", Aliases: []status.AliasStatus{
				{Names: []string{"shop.example.net", "www.shop.example.net"}, Cert: status.CertStatus{Mode: "selfsigned", Present: true}},
				{Names: []string{"away.example.org"}, Cert: status.CertStatus{Mode: "letsencrypt"}},
			}},
			{Domain: "plain.example.com", Aliases: []status.AliasStatus{{Names: []string{"plain.example.net"}}}},
			{Domain: "solo.example.com"},
		}
	}
	cases := []struct {
		name         string
		skipSSL      bool
		mutate       func([]status.SiteStatus) []status.SiteStatus
		wantProblem  string // "" = no problem expected
		wantNoteName string
	}{
		{"converged", false, nil, "", "away.example.org"},
		{"names-reordered", false, func(s []status.SiteStatus) []status.SiteStatus {
			s[0].Aliases[0].Names = []string{"www.shop.example.net", "shop.example.net"}
			return s
		}, "names", ""},
		{"group-missing", false, func(s []status.SiteStatus) []status.SiteStatus {
			s[0].Aliases = s[0].Aliases[:1]
			return s
		}, "1 alias groups", ""},
		{"invented-group", false, func(s []status.SiteStatus) []status.SiteStatus {
			s[2].Aliases = []status.AliasStatus{{Names: []string{"shop.example.net"}}}
			return s
		}, "solo.example.com", ""},
		{"wrong-mode", false, func(s []status.SiteStatus) []status.SiteStatus {
			s[0].Aliases[0].Cert.Mode = "letsencrypt"
			return s
		}, "mode", ""},
		{"non-ssl-group-with-mode", false, func(s []status.SiteStatus) []status.SiteStatus {
			s[1].Aliases[0].Cert.Mode = "letsencrypt"
			return s
		}, "plain.example.net", ""},
		{"selfsigned-cert-absent-after-tls-run", false, func(s []status.SiteStatus) []status.SiteStatus {
			s[0].Aliases[0].Cert.Present = false
			return s
		}, "shop.example.net", ""},
		{"selfsigned-cert-absent-under-skip-ssl", true, func(s []status.SiteStatus) []status.SiteStatus {
			s[0].Aliases[0].Cert.Present = false
			return s
		}, "", "shop.example.net"},
		{"site-row-missing", false, func(s []status.SiteStatus) []status.SiteStatus {
			return s[1:]
		}, "app.example.com", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sites := converged()
			if c.mutate != nil {
				sites = c.mutate(sites)
			}
			problems, notes := statusAliasProblems(sites, srv, c.skipSSL)
			if c.wantProblem == "" && len(problems) != 0 {
				t.Errorf("problems = %q, want none", problems)
			}
			if c.wantProblem != "" && !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, c.wantProblem) }) {
				t.Errorf("problems = %q, want one mentioning %q", problems, c.wantProblem)
			}
			if c.wantNoteName != "" && !slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, c.wantNoteName) }) {
				t.Errorf("notes = %q, want one mentioning %q", notes, c.wantNoteName)
			}
		})
	}
}

// TestSameDNSNames: an alias group's certificate must name exactly the
// group's names — order and repeats aside, nothing missing, nothing extra.
func TestSameDNSNames(t *testing.T) {
	cases := []struct {
		name      string
		got, want []string
		same      bool
	}{
		{"equal", []string{"shop.example.net", "www.shop.example.net"}, []string{"shop.example.net", "www.shop.example.net"}, true},
		{"order", []string{"www.shop.example.net", "shop.example.net"}, []string{"shop.example.net", "www.shop.example.net"}, true},
		{"missing", []string{"shop.example.net"}, []string{"shop.example.net", "www.shop.example.net"}, false},
		{"extra", []string{"shop.example.net", "app.example.com"}, []string{"shop.example.net"}, false},
		{"none", nil, []string{"shop.example.net"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := sameDNSNames(c.got, c.want); got != c.same {
				t.Errorf("sameDNSNames(%v, %v) = %v, want %v", c.got, c.want, got, c.same)
			}
		})
	}
}

// TestHostsAliasConverged pins the integration mirror of the system step's
// /etc/hosts rule: exactly one 127.0.1.1 line naming the FQDN and its short
// name, berth's marker optional (cloud-init writes the line unmarked).
func TestHostsAliasConverged(t *testing.T) {
	const fqdn = "web1.example.com"
	cases := []struct {
		name  string
		hosts string
		want  bool
	}{
		{"marked line", "127.0.0.1 localhost\n127.0.1.1 web1.example.com web1 # managed by berth\n", true},
		{"unmarked cloud-init line", "127.0.1.1 web1.example.com web1\n127.0.0.1 localhost\n", true},
		{"wrong names", "127.0.1.1 web2.example.com web2\n", false},
		{"fqdn without the short alias", "127.0.1.1 web1.example.com\n", false},
		{"two 127.0.1.1 lines", "127.0.1.1 web1.example.com web1 # managed by berth\n127.0.1.1 web1.example.com web1\n", false},
		{"no 127.0.1.1 line", "127.0.0.1 localhost\n", false},
		{"commented-out alias only", "# 127.0.1.1 web1.example.com web1\n", false},
	}
	for _, tc := range cases {
		if got := hostsAliasConverged(tc.hosts, fqdn); got != tc.want {
			t.Errorf("%s: hostsAliasConverged = %v, want %v", tc.name, got, tc.want)
		}
	}
}
