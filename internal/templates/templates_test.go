package templates

import (
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/robsonek/berth/internal/config"
)

var update = flag.Bool("update", false, "update golden files")

// checkGolden renders the named template and compares it against the golden
// file under testdata/, refreshing the golden when -update is passed.
func checkGolden(t *testing.T, name, golden string, data any) {
	t.Helper()
	checkGoldenRender(t, Render, name, golden, data)
}

// checkGoldenINI compares a template rendered with the INI (semicolon) marker.
func checkGoldenINI(t *testing.T, name, golden string, data any) {
	t.Helper()
	checkGoldenRender(t, RenderINI, name, golden, data)
}

func checkGoldenRender(t *testing.T, render func(string, any) ([]byte, error), name, golden string, data any) {
	t.Helper()
	got, err := render(name, data)
	if err != nil {
		t.Fatalf("render(%q) error = %v", name, err)
	}
	path := filepath.Join("testdata", golden)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatalf("write golden %q: %v", path, err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %q (run with -update to create): %v", path, err)
	}
	if string(got) != string(want) {
		t.Errorf("render mismatch; run with -update to refresh\n got:\n%s", got)
	}
}

// The marker text is FROZEN FOREVER as of the first real deployment: it is
// the first line of every managed file on every host, and the drift
// machinery classifies files by comparing it exactly. Changing either
// constant would make every already-provisioned host read as foreign
// (abort-unless--force on every write) and blind every marker-guarded sweep.
// If this test fails, you are about to break every live host — stop.
func TestManagedMarkerIsFrozen(t *testing.T) {
	if ManagedMarker != "# managed by berth" {
		t.Fatalf("ManagedMarker changed: %q", ManagedMarker)
	}
	if ManagedMarkerINI != "; managed by berth" {
		t.Fatalf("ManagedMarkerINI changed: %q", ManagedMarkerINI)
	}
}

type nginxData struct {
	ServerNames, DeployPath, ACMEWebroot, Socket, CertPath, KeyPath, BodyMax string
	HTTP3, QUICReuseport, HSTS, CloudflareOnly                               bool
}

const testSocket = "/run/php/berth-app_example_com.sock"

func nginxGoldenData() nginxData {
	return nginxData{
		ServerNames: "app.example.com", DeployPath: "/home/deploy/myapp",
		ACMEWebroot: "/var/www/berth-acme/app.example.com", Socket: testSocket,
		CertPath: "/etc/letsencrypt/live/app.example.com/fullchain.pem",
		KeyPath:  "/etc/letsencrypt/live/app.example.com/privkey.pem",
		BodyMax:  "35651584",
		HSTS:     true,
	}
}

func TestRenderNginxHTTPGolden(t *testing.T) {
	checkGolden(t, "nginx_http.conf.tmpl", "nginx_http.golden", nginxGoldenData())
}

func TestRenderNginxHTTPSGolden(t *testing.T) {
	checkGolden(t, "nginx_https.conf.tmpl", "nginx_https.golden", nginxGoldenData())
}

func TestRenderNginxHTTPSHTTP3Golden(t *testing.T) {
	d := nginxGoldenData()
	d.HTTP3 = true
	d.QUICReuseport = true
	checkGolden(t, "nginx_https.conf.tmpl", "nginx_https_http3.golden", d)
}

func TestRenderNginxHTTPSNoHSTSGolden(t *testing.T) {
	// HSTS:false is a direct template-field override (template isolation), not a
	// selfsigned scenario — the test-local nginxData has no cert-mode concept.
	d := nginxGoldenData()
	d.HSTS = false
	checkGolden(t, "nginx_https.conf.tmpl", "nginx_https_nohsts.golden", d)
}

func TestRenderNginxHTTPCloudflareGolden(t *testing.T) {
	d := nginxGoldenData()
	d.CloudflareOnly = true
	checkGolden(t, "nginx_http.conf.tmpl", "nginx_http_cloudflare.golden", d)
}

func TestRenderNginxHTTPSCloudflareGolden(t *testing.T) {
	d := nginxGoldenData()
	d.CloudflareOnly = true
	checkGolden(t, "nginx_https.conf.tmpl", "nginx_https_cloudflare.golden", d)
}

// TestNginxHTTPSMultipleServerNames: an alias group renders as one server
// block per listener set whose server_name lists every name of the group,
// space-separated — the HTTPS template's redirect block and its 443 block,
// the HTTP-only template's single block.
func TestNginxHTTPSMultipleServerNames(t *testing.T) {
	d := nginxGoldenData()
	d.ServerNames = "shop.example.net www.shop.example.net"
	const want = "server_name shop.example.net www.shop.example.net;"
	for tmplName, count := range map[string]int{"nginx_https.conf.tmpl": 2, "nginx_http.conf.tmpl": 1} {
		out, err := Render(tmplName, d)
		if err != nil {
			t.Fatalf("Render(%q): %v", tmplName, err)
		}
		if got := strings.Count(string(out), want); got != count {
			t.Errorf("%s: %q appears %d times, want %d:\n%s", tmplName, want, got, count, out)
		}
	}
}

// TestRenderFragmentHasNoMarker: a fragment is the template body alone, so it
// can be appended to a Render result in the same file without a second marker
// line — and it is byte-for-byte what Render writes after the marker.
func TestRenderFragmentHasNoMarker(t *testing.T) {
	d := nginxGoldenData()
	frag, err := RenderFragment("nginx_http.conf.tmpl", d)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(string(frag), ManagedMarker) {
		t.Errorf("RenderFragment output starts with the managed marker:\n%s", frag)
	}
	full, err := Render("nginx_http.conf.tmpl", d)
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(full), "\n")
	if !ok {
		t.Fatalf("Render output has no newline:\n%s", full)
	}
	if string(frag) != body {
		t.Errorf("RenderFragment differs from Render minus its marker line\n got:\n%s\nwant:\n%s", frag, body)
	}
}

// defaultServerData mirrors the catch-all's render input, the steps package's
// defaultServerData (rendered by steps.renderDefaultServer): keep the fields in
// sync.
type defaultServerData struct{ QUIC bool }

func TestRenderNginxDefaultServerGolden(t *testing.T) {
	checkGolden(t, "nginx_default_server.conf.tmpl", "nginx_default_server.golden", defaultServerData{})
}

func TestRenderNginxDefaultServerQUICGolden(t *testing.T) {
	checkGolden(t, "nginx_default_server.conf.tmpl", "nginx_default_server_quic.golden", defaultServerData{QUIC: true})
}

// TestDefaultServerRejectsWithoutCertificate: the catch-all answers every
// unknown name without a certificate of its own — 444 over plain HTTP, a
// refused handshake over TLS — so it can never present a site's certificate
// for a name the site does not serve. Only with HTTP/3 does it carry the QUIC
// listeners, and then it owns the one `reuseport` on that socket.
func TestDefaultServerRejectsWithoutCertificate(t *testing.T) {
	quicLines := []string{
		"listen 443 quic reuseport default_server;",
		"listen [::]:443 quic reuseport default_server;",
	}
	for _, quic := range []bool{false, true} {
		out, err := Render("nginx_default_server.conf.tmpl", defaultServerData{QUIC: quic})
		if err != nil {
			t.Fatal(err)
		}
		s := string(out)
		for _, want := range []string{
			"listen 80 default_server;",
			"listen [::]:80 default_server;",
			"listen 443 ssl default_server;",
			"listen [::]:443 ssl default_server;",
			"server_name _;",
			"ssl_reject_handshake on;",
			"return 444;",
			// The default server's TLS settings govern the handshake on its
			// sockets, so it carries the vhosts' exact lines; and an error
			// page it answers (a 400 for an HTTP/1.1 request without Host)
			// names no nginx version.
			"server_tokens off;",
		} {
			if !strings.Contains(s, want) {
				t.Errorf("QUIC=%v: missing %q:\n%s", quic, want, s)
			}
		}
		for _, line := range httpsVhostTLSLines(t) {
			if !strings.Contains(s, line) {
				t.Errorf("QUIC=%v: missing the HTTPS vhost's %q:\n%s", quic, line, s)
			}
		}
		for _, banned := range []string{"ssl_certificate", "ssl_ecdh_curve"} {
			if strings.Contains(s, banned) {
				t.Errorf("QUIC=%v: the catch-all must not set %s:\n%s", quic, banned, s)
			}
		}
		for _, line := range quicLines {
			if got := strings.Contains(s, line); got != quic {
				t.Errorf("QUIC=%v: contains %q = %v:\n%s", quic, line, got, s)
			}
		}
		if !quic && strings.Contains(s, "quic") {
			t.Errorf("QUIC=false: no QUIC listener expected:\n%s", s)
		}
	}
}

// httpsVhostTLSLines returns the protocol, cipher and session lines of the
// HTTPS vhost template (every `ssl_` directive except the certificate pair),
// so the catch-all's copy can never drift from the vhosts'.
func httpsVhostTLSLines(t *testing.T) []string {
	t.Helper()
	src, err := fs.ReadFile(files, "nginx_https.conf.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(src), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "ssl_") && !strings.HasPrefix(l, "ssl_certificate") && !slices.Contains(lines, l) {
			lines = append(lines, l)
		}
	}
	if len(lines) < 6 {
		t.Fatalf("found only %q in the HTTPS vhost template; the scan is not looking where the TLS lines are", lines)
	}
	return lines
}

func TestRenderPHPOpcacheGolden(t *testing.T) {
	checkGoldenINI(t, "php_opcache.ini.tmpl", "php_opcache.golden", nil)
}

func TestRenderPHPTuningGolden(t *testing.T) {
	checkGoldenINI(t, "php_tuning.ini.tmpl", "php_tuning.golden", struct {
		MemoryLimit, UploadMax, PostMax string
		MaxExecutionTime, MaxInputVars  int
	}{MemoryLimit: "256M", UploadMax: "32M", PostMax: "35651584", MaxExecutionTime: 30, MaxInputVars: 1000})
}

func TestRenderFPMPoolGolden(t *testing.T) {
	checkGoldenINI(t, "fpm_pool.conf.tmpl", "fpm_pool.golden", struct {
		PoolName, User, Socket, DeployPath string
		MaxChildren                        int
	}{
		PoolName: "app_example_com", User: "webuser", Socket: testSocket, DeployPath: "/home/deploy/myapp",
		MaxChildren: 10,
	})
}

func TestRenderFPMPoolMaxChildrenGolden(t *testing.T) {
	checkGoldenINI(t, "fpm_pool.conf.tmpl", "fpm_pool_maxchildren.golden", struct {
		PoolName, User, Socket, DeployPath string
		MaxChildren                        int
	}{
		PoolName: "app_example_com", User: "webuser", Socket: testSocket, DeployPath: "/home/deploy/myapp",
		MaxChildren: 16,
	})
}

func TestRenderSupervisorGolden(t *testing.T) {
	checkGolden(t, "supervisor.conf.tmpl", "supervisor.golden", struct {
		ProgramName, Command, DeployPath, User string
		Numprocs                               int
		Autostart                              bool
	}{
		ProgramName: "berth-app_example_com",
		Command:     "php /home/deploy/myapp/current/artisan queue:work --sleep=3 --tries=3 --max-time=3600",
		DeployPath:  "/home/deploy/myapp", User: "webuser", Numprocs: 1,
	})
}

// TestRenderSupervisorRunningGolden pins the workers: running variant: the
// same program with autostart=true, so supervisord starts it on load and at
// every boot. The dormant goldens above stay autostart=false byte-for-byte.
func TestRenderSupervisorRunningGolden(t *testing.T) {
	checkGolden(t, "supervisor.conf.tmpl", "supervisor_running.golden", struct {
		ProgramName, Command, DeployPath, User string
		Numprocs                               int
		Autostart                              bool
	}{
		ProgramName: "berth-app_example_com",
		Command:     "php /home/deploy/myapp/current/artisan queue:work --sleep=3 --tries=3 --max-time=3600",
		DeployPath:  "/home/deploy/myapp", User: "webuser", Numprocs: 1, Autostart: true,
	})
}

func TestRenderSupervisorHorizonGolden(t *testing.T) {
	checkGolden(t, "supervisor.conf.tmpl", "supervisor_horizon.golden", struct {
		ProgramName, Command, DeployPath, User string
		Numprocs                               int
		Autostart                              bool
	}{
		ProgramName: "berth-app_example_com",
		Command:     "php /home/deploy/myapp/current/artisan horizon",
		DeployPath:  "/home/deploy/myapp", User: "webuser", Numprocs: 1,
	})
}

func TestRenderSupervisorDaemonGolden(t *testing.T) {
	checkGolden(t, "supervisor.conf.tmpl", "supervisor_daemon.golden", struct {
		ProgramName, Command, DeployPath, User string
		Numprocs                               int
		Autostart                              bool
	}{
		ProgramName: "berth-app_example_com-reverb",
		Command:     "php /home/deploy/myapp/current/artisan reverb:start",
		DeployPath:  "/home/deploy/myapp", User: "webuser", Numprocs: 2,
	})
}

func TestRenderSudoersDeployGolden(t *testing.T) {
	checkGolden(t, "sudoers_deploy.tmpl", "sudoers_deploy.golden", struct {
		User     string
		Programs []string
	}{User: "webuser", Programs: []string{"berth-app_example_com"}})
}

func TestRenderSudoersDeployDaemonsGolden(t *testing.T) {
	checkGolden(t, "sudoers_deploy.tmpl", "sudoers_deploy_daemons.golden", struct {
		User     string
		Programs []string
	}{User: "webuser", Programs: []string{"berth-app_example_com", "berth-app_example_com-reverb"}})
}

func TestRenderReloadFPMGolden(t *testing.T) {
	// The deployer-facing sudoers grant is version-stable (/bin/sh + this
	// wrapper's path); the PHP version lives only INSIDE the wrapper body, so a
	// php.version migration rewrites one root-owned file instead of every
	// deploy pipeline. systemctl is invoked by ABSOLUTE path — the wrapper must
	// never depend on PATH.
	checkGolden(t, "reload_fpm.sh.tmpl", "reload_fpm.golden", struct{ PHPVersion string }{"8.5"})
}

func TestRenderSchedulerCronGolden(t *testing.T) {
	checkGolden(t, "scheduler.cron.tmpl", "scheduler.cron.golden", struct{ DeployPath, User string }{
		DeployPath: "/home/deploy/myapp", User: "webuser",
	})
}

func TestRenderAptAutoUpgradesGolden(t *testing.T) {
	checkGolden(t, "apt_auto_upgrades.conf.tmpl", "apt_auto_upgrades.golden", nil)
}

func TestAptSourceTemplate(t *testing.T) {
	checkGolden(t, "apt_source.list.tmpl", "apt_source.golden", map[string]string{
		"Keyring":    "/usr/share/keyrings/nginx-org.gpg",
		"URI":        "https://nginx.org/packages/mainline/debian/",
		"Suite":      "trixie",
		"Components": "nginx",
	})
}

func TestRenderFail2banJailGolden(t *testing.T) {
	checkGolden(t, "fail2ban_jail.tmpl", "fail2ban_jail.golden", struct {
		Bantime, Findtime string
		Maxretry, SSHPort int
	}{Bantime: "1h", Findtime: "10m", Maxretry: 5, SSHPort: 22})
}

func TestRenderLogrotateGolden(t *testing.T) {
	checkGolden(t, "logrotate.conf.tmpl", "logrotate.golden", nil)
}

// valkeyUnitGoldenData mirrors the valkey step's render struct for
// berth_valkey.service.tmpl (test-local copy — keep the fields in sync).
// Queue/Preserve/StateSuffix/SocketName select between the cache instance
// (zero values: the pre-valkey_queue bytes, pinned by the unchanged golden)
// and the queue instance.
type valkeyUnitGoldenData struct {
	Domain, User, Pool, Maxmemory, Policy string
	Queue, Preserve                       bool
	StateSuffix, SocketName               string
}

func TestRenderBerthValkeyServiceGolden(t *testing.T) {
	// The cache unit WITHOUT valkey_queue: this golden must never change —
	// it is every provisioned host's current unit, byte for byte.
	checkGolden(t, "berth_valkey.service.tmpl", "berth_valkey.service.golden", valkeyUnitGoldenData{
		Domain: "app.example.com", User: "webuser", Pool: "app_example_com",
		Maxmemory: "256mb", Policy: "allkeys-lru",
		SocketName: "valkey.sock",
	})
}

// TestRenderBerthValkeyServicePreserveGolden: the cache unit once
// valkey_queue is on — identical to the plain one except for
// RuntimeDirectoryPreserve=yes (the runtime dir is shared with the queue
// instance's socket; systemd would otherwise remove it when either stops).
func TestRenderBerthValkeyServicePreserveGolden(t *testing.T) {
	checkGolden(t, "berth_valkey.service.tmpl", "berth_valkey_preserve.service.golden", valkeyUnitGoldenData{
		Domain: "app.example.com", User: "webuser", Pool: "app_example_com",
		Maxmemory: "256mb", Policy: "allkeys-lru",
		Preserve: true, SocketName: "valkey.sock",
	})
}

// TestRenderBerthValkeyQueueServiceGolden: the queue instance — same unit
// shape, its own state dir and socket leaf, a fixed noeviction policy and
// AOF persistence on the ExecStart line.
func TestRenderBerthValkeyQueueServiceGolden(t *testing.T) {
	checkGolden(t, "berth_valkey.service.tmpl", "berth_valkey_queue.service.golden", valkeyUnitGoldenData{
		Domain: "app.example.com", User: "webuser", Pool: "app_example_com",
		Maxmemory: "256mb", Policy: "noeviction",
		Queue: true, Preserve: true, StateSuffix: "-queue", SocketName: "queue.sock",
	})
}

// TestRenderSupervisorAfterGolden: the supervisor.service ordering drop-in
// written when any site runs workers — the database unit first, then each
// site's Valkey instance (the caller sorts them).
func TestRenderSupervisorAfterGolden(t *testing.T) {
	checkGolden(t, "supervisor_after.conf.tmpl", "supervisor_after.golden", struct{ After []string }{
		After: []string{"mariadb.service", "berth-valkey-api_example_com.service", "berth-valkey-app_example_com.service"},
	})
}

// mariadbTuningGoldenData mirrors the render struct in steps.renderMariaDBTuning
// (test-local copy — keep the fields in sync).
type mariadbTuningGoldenData struct {
	BufferPool       string
	LogFileSize      string
	TmpTableSize     string
	MaxConnections   int
	MaxAllowedPacket string
	SlowQueryLog     bool
	LongQueryTime    int
}

func TestRenderMariaDBTuningGolden(t *testing.T) {
	checkGolden(t, "mariadb_tuning.cnf.tmpl", "mariadb_tuning.golden", mariadbTuningGoldenData{BufferPool: "256M"})
}

func TestRenderMariaDBTuningSlowLogGolden(t *testing.T) {
	checkGolden(t, "mariadb_tuning.cnf.tmpl", "mariadb_tuning_slowlog.golden", mariadbTuningGoldenData{
		BufferPool: "256M", SlowQueryLog: true, LongQueryTime: 2,
	})
}

func TestRenderMariaDBTuningParityGolden(t *testing.T) {
	checkGolden(t, "mariadb_tuning.cnf.tmpl", "mariadb_tuning_parity.golden", mariadbTuningGoldenData{
		BufferPool: "256M", LogFileSize: "1G", TmpTableSize: "128M",
		MaxConnections: 256, MaxAllowedPacket: "64M", SlowQueryLog: true, LongQueryTime: 2,
	})
}

func TestRenderCloudflareGolden(t *testing.T) {
	checkGolden(t, "cloudflare.conf.tmpl", "cloudflare.golden", struct{ Ranges []string }{
		[]string{"203.0.113.0/24", "2001:db8::/32"},
	})
}

func TestRenderSysctlSwapGolden(t *testing.T) {
	checkGolden(t, "sysctl_swap.conf.tmpl", "sysctl_swap.golden", nil)
}

func TestRenderSysctlBerthGolden(t *testing.T) {
	checkGolden(t, "sysctl_berth.conf.tmpl", "sysctl_berth.golden", nil)
}

// backupScriptGoldenData mirrors the backups step's render struct for
// backup.sh.tmpl (test-local copy — keep the fields in sync). QueueSocket /
// ValkeyQueueData are empty without valkey_queue and select the queue
// snapshot block and the sidecar fact with it.
type backupScriptGoldenData struct {
	Pool, DumpCommand, DBName, DeployPath, BackupDir, LogFile, LockFile string
	ArtifactsLock                                                       string
	BerthVersion, Domain, Engine, DBUser, SiteUser                      string
	RetentionDays                                                       int
	QueueSocket, ValkeyQueueData                                        string
}

func backupScriptGoldenBase() backupScriptGoldenData {
	return backupScriptGoldenData{
		Pool:          "app_example_com",
		DumpCommand:   "mariadb-dump --protocol=socket --single-transaction --no-tablespaces --routines --events 'myapp'",
		DBName:        "myapp",
		DeployPath:    "/home/deploy/myapp",
		BackupDir:     "/var/backups/berth/app_example_com",
		LogFile:       "/var/log/berth/backup-app_example_com.log",
		LockFile:      "/var/backups/berth/app_example_com/.lock",
		ArtifactsLock: "/var/backups/berth/.artifacts.lock",
		BerthVersion:  "v9.9.9",
		Domain:        "app.example.com",
		Engine:        "mariadb",
		DBUser:        "myapp",
		SiteUser:      "b_appexamplecom_dd46c94b",
		RetentionDays: 7,
	}
}

func TestRenderBackupScriptGolden(t *testing.T) {
	checkGolden(t, "backup.sh.tmpl", "backup_sh.golden", backupScriptGoldenBase())
}

// TestRenderBackupScriptQueueGolden: the same script with the queue
// snapshot block (valkey_queue: true).
func TestRenderBackupScriptQueueGolden(t *testing.T) {
	d := backupScriptGoldenBase()
	d.QueueSocket = "/run/berth-valkey/app_example_com/queue.sock"
	d.ValkeyQueueData = "/var/lib/berth-valkey/app_example_com-queue"
	checkGolden(t, "backup.sh.tmpl", "backup_sh_queue.golden", d)
}

// offsiteScriptGoldenData mirrors the offsite step's render struct for
// offsite.sh.tmpl (test-local copy — keep the fields in sync).
type offsiteScriptGoldenData struct {
	LogFile, LockFile, ArtifactsLock, EnvLoader, EnvLoad, ResticOpts, BackupBaseDir, HostID string
	KeepLast, KeepHourly, KeepDaily, KeepWeekly, KeepMonthly                                int
}

func offsiteScriptGoldenBase() offsiteScriptGoldenData {
	return offsiteScriptGoldenData{
		LogFile:       "/var/log/berth/backup-offsite.log",
		LockFile:      "/var/backups/berth/.offsite.lock",
		ArtifactsLock: "/var/backups/berth/.artifacts.lock",
		// The real loader definition, not a sample: the golden file freezes
		// the exact parser bytes every provisioned host will run as root, so
		// any change to config.OffsiteEnvLoader shows up as a golden diff.
		EnvLoader:     config.OffsiteEnvLoader(),
		EnvLoad:       config.OffsiteEnvLoadName,
		BackupBaseDir: "/var/backups/berth",
		HostID:        "box-1",
		KeepDaily:     7, KeepWeekly: 4, KeepMonthly: 6,
	}
}

func TestRenderOffsiteScriptGolden(t *testing.T) {
	// S3 flavor: no extra restic options — ResticOpts stays empty so the
	// invocation composes as a bare "restic".
	checkGolden(t, "offsite.sh.tmpl", "offsite_sh.golden", offsiteScriptGoldenBase())
}

func TestRenderOffsiteScriptSFTPGolden(t *testing.T) {
	// SFTP flavor: ResticOpts is non-empty and MUST begin with a space —
	// "restic{{ .ResticOpts }}" composes without a separator of its own.
	// The sample string is the real offsiteResticOpts shape (keep in sync).
	d := offsiteScriptGoldenBase()
	d.ResticOpts = " -o sftp.command='ssh -F /dev/null -o BatchMode=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=/root/.ssh/berth_offsite_known_hosts -i /root/.ssh/berth_offsite -p 22 backup@sftp.example.com -s sftp'"
	checkGolden(t, "offsite.sh.tmpl", "offsite_sh_sftp.golden", d)
}

func TestRenderOffsiteScriptSubdailyGolden(t *testing.T) {
	// Sub-daily retention: keep.last / keep.hourly are opt-in (0 = off), so
	// only this fixture sets them — the s3/sftp cases above leave both at 0
	// and their goldens must stay byte-identical.
	d := offsiteScriptGoldenBase()
	d.KeepLast = 12
	d.KeepHourly = 24
	checkGolden(t, "offsite.sh.tmpl", "offsite_sh_subdaily.golden", d)
}

func TestRenderOffsiteEnvGolden(t *testing.T) {
	checkGolden(t, "offsite_env.tmpl", "offsite_env.golden", struct {
		Repository, Password string
		S3                   bool
		AccessKey, SecretKey string
	}{
		Repository: "s3:https://s3.example.com/bkt/berth/box-1",
		Password:   "fake-password-123",
		S3:         true,
		AccessKey:  "AKIAEXAMPLE",
		SecretKey:  "fake/secret+KEY",
	})
}

func TestRenderOffsiteEnvSFTPGolden(t *testing.T) {
	// S3=false must render a password-only file: no AWS block and no stray
	// blank line where the trimmed conditional was.
	checkGolden(t, "offsite_env.tmpl", "offsite_env_sftp.golden", struct {
		Repository, Password string
		S3                   bool
		AccessKey, SecretKey string
	}{
		Repository: "sftp:off@backup.example.net:/srv/berth/box-1",
		Password:   "fake-password-123",
		S3:         false,
	})
}

func TestRenderBackupCronGolden(t *testing.T) {
	checkGolden(t, "backup.cron.tmpl", "backup_cron.golden", struct{ Schedule, ScriptPath string }{
		Schedule: "30 3 * * *", ScriptPath: "/usr/local/sbin/berth-backup-app_example_com",
	})
}

func TestRenderBackupLogrotateGolden(t *testing.T) {
	checkGolden(t, "backup_logrotate.conf.tmpl", "backup_logrotate.golden", nil)
}

// backupManifestGoldenData mirrors the backups step's manifest render struct
// (test-local copy — keep the fields in sync).
type backupManifestGoldenData struct {
	BerthVersion, Domain, Pool, Engine, DBName, DBUser, SiteUser, DeployPath string
	ValkeyQueueData                                                          string
}

func backupManifestGoldenBase() backupManifestGoldenData {
	return backupManifestGoldenData{
		BerthVersion: "v9.9.9",
		Domain:       "app.example.com",
		Pool:         "app_example_com",
		Engine:       "mariadb",
		DBName:       "myapp",
		DBUser:       "myapp",
		SiteUser:     "b_appexamplecom_dd46c94b",
		DeployPath:   "/home/deploy/myapp",
	}
}

func TestRenderBackupManifestGolden(t *testing.T) {
	checkGolden(t, "backup_manifest.tmpl", "backup_manifest.golden", backupManifestGoldenBase())
}

func TestRenderBackupManifestQueueGolden(t *testing.T) {
	d := backupManifestGoldenBase()
	d.ValkeyQueueData = "/var/lib/berth-valkey/app_example_com-queue"
	checkGolden(t, "backup_manifest.tmpl", "backup_manifest_queue.golden", d)
}

func TestRenderManifestGolden(t *testing.T) {
	checkGolden(t, "manifest.tmpl", "manifest.golden", struct{ Version, ProvisionedAt string }{
		Version: "v9.9.9", ProvisionedAt: "2026-01-02T03:04:05Z",
	})
}

func TestRenderVersionFloorGolden(t *testing.T) {
	checkGolden(t, "version_floor.tmpl", "version_floor.golden", struct{ Version string }{"v1.0.0"})
}

func TestRenderCertbotDeployHookGolden(t *testing.T) {
	// Static POSIX-sh certbot deploy hook: certbot executes directory hooks via
	// `sh -c <path>` (ENOEXEC fallback), so no shebang — the managed marker must
	// stay the first byte — and no bashisms (no pipefail).
	checkGolden(t, "certbot_deploy_hook.sh.tmpl", "certbot_deploy_hook.golden", nil)
}

func TestFPMPoolIsolatesTempDirs(t *testing.T) {
	out, err := RenderINI("fpm_pool.conf.tmpl", struct {
		PoolName, User, Socket, DeployPath string
		MaxChildren                        int
	}{
		PoolName: "app_example_com", User: "webuser", Socket: testSocket, DeployPath: "/home/deploy/myapp",
		MaxChildren: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	// The shared /tmp is world-readable across tenants; open_basedir must be
	// exactly current:shared and PHP's temp/upload staging must live inside
	// shared/tmp (which appdirs creates 0700 <user>:<user>).
	if !strings.Contains(s, "php_admin_value[open_basedir] = /home/deploy/myapp/current:/home/deploy/myapp/shared\n") {
		t.Errorf("open_basedir must be exactly current:shared (no shared /tmp):\n%s", s)
	}
	for _, want := range []string{
		"php_admin_value[sys_temp_dir] = /home/deploy/myapp/shared/tmp",
		"php_admin_value[upload_tmp_dir] = /home/deploy/myapp/shared/tmp",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in pool config:\n%s", want, s)
		}
	}
}

// unattendedOriginsGoldenData mirrors steps.unattendedOriginsData (field names
// are what the template reads).
type unattendedOriginsGoldenData struct {
	Patterns  []string
	Blacklist []string
}

func TestRenderUnattendedOriginsGolden(t *testing.T) {
	const (
		sury   = "origin=deb.sury.org,codename=trixie,site=packages.sury.org"
		nginx  = "origin=nginx,codename=trixie,site=nginx.org"
		maria  = "origin=MariaDB,codename=trixie,site=dlm.mariadb.com"
		pgdg   = "origin=apt.postgresql.org,codename=trixie-pgdg,site=apt.postgresql.org"
		phpRx  = `php(?![0-9])(?!.*common)(-.+)?$`
		modPHP = `libapache2-mod-php$`
		embed  = `libphp-embed$`
		pgRx   = `postgresql(?!.*common)(?!.*-[0-9][0-9.]*(-|$))(-.+)?$`
	)
	cases := map[string]unattendedOriginsGoldenData{
		"apt_unattended_origins_sury.golden":               {Patterns: []string{sury}, Blacklist: []string{phpRx, modPHP, embed}},
		"apt_unattended_origins_sury_nginx_mariadb.golden": {Patterns: []string{sury, nginx, maria}, Blacklist: []string{phpRx, modPHP, embed}},
		"apt_unattended_origins_sury_nginx_pgdg.golden":    {Patterns: []string{sury, nginx, pgdg}, Blacklist: []string{phpRx, modPHP, embed, pgRx}},
		"apt_unattended_origins_nginx.golden":              {Patterns: []string{nginx}},
		"apt_unattended_origins_pgdg.golden":               {Patterns: []string{pgdg}, Blacklist: []string{pgRx}},
	}
	for golden, data := range cases {
		t.Run(golden, func(t *testing.T) {
			checkGolden(t, "apt_unattended_origins.conf.tmpl", golden, data)
		})
	}
}

// The conf.d gzip drop-in (nginx step). Each gzip directive is written only
// when nginx.conf does not already set it at http level — nginx rejects a
// second gzip / gzip_vary / gzip_proxied / gzip_comp_level / gzip_min_length
// in one context as a duplicate — while gzip_types is additive and always
// present. Three shapes: nginx.org's stock nginx.conf sets nothing (full
// drop-in), Debian's sets `gzip on;` (tuning only), an operator who
// uncommented Debian's suggested tuning gets gzip_types alone.
type nginxGzipData struct {
	Gzip, Vary, Proxied, CompLevel, MinLength bool
}

func TestRenderNginxGzipGolden(t *testing.T) {
	checkGolden(t, "nginx_gzip.conf.tmpl", "nginx_gzip.golden", nginxGzipData{Gzip: true, Vary: true, Proxied: true, CompLevel: true, MinLength: true})
}

func TestRenderNginxGzipStockOnGolden(t *testing.T) {
	checkGolden(t, "nginx_gzip.conf.tmpl", "nginx_gzip_stock_on.golden", nginxGzipData{Vary: true, Proxied: true, CompLevel: true, MinLength: true})
}

func TestRenderNginxGzipTypesOnlyGolden(t *testing.T) {
	checkGolden(t, "nginx_gzip.conf.tmpl", "nginx_gzip_types_only.golden", nginxGzipData{})
}

func TestRenderComposerUpdateCronGolden(t *testing.T) {
	checkGolden(t, "composer_update.cron.tmpl", "composer_update_cron.golden", nil)
}
