package steps

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/robsonek/berth/internal/config"
	"github.com/robsonek/berth/internal/provision"
	bssh "github.com/robsonek/berth/internal/ssh"
	"github.com/robsonek/berth/internal/templates"
)

// poolName derives the FPM pool / supervisor program slug (dots -> underscores).
func poolName(domain string) string { return config.PoolName(domain) }

// programName is the Supervisor program name for a site's queue worker.
func programName(domain string) string { return config.SiteWorkerProgram(domain) }

// fpmSocket is the per-site PHP-FPM unix socket (one per site so sites do not
// share a socket and each runs under its own user).
func fpmSocket(domain string) string { return config.FPMSocketPath(poolName(domain)) }

// nginxEnabledDir / fpmPoolDir are the directories governing which vhosts and
// pools the units load. They join the reload-stamp probes as a whole: a
// directory's mtime changes on any create/remove/rename inside it, covering
// topology drift (an out-of-band link recreation, a recreated stock file) that
// the per-file probes cannot see.
const nginxEnabledDir = "/etc/nginx/sites-enabled"

func fpmPoolDir(phpVersion string) string { return "/etc/php/" + phpVersion + "/fpm/pool.d" }

func nginxAvailablePath(domain string) string { return "/etc/nginx/sites-available/" + domain }
func nginxEnabledPath(domain string) string   { return nginxEnabledDir + "/" + domain }
func fpmPoolPath(phpVersion, domain string) string {
	return fpmPoolDir(phpVersion) + "/" + poolName(domain) + ".conf"
}

// supervisorProgramConfPath is THE conf.d path for one Supervisor program
// name; every surface that paths a program (write, sweep, orphan removal)
// goes through it so path and name derivation can never disagree.
func supervisorProgramConfPath(prog string) string {
	return "/etc/supervisor/conf.d/" + prog + ".conf"
}

func supervisorProgramPath(domain string) string {
	return supervisorProgramConfPath(programName(domain))
}

// cronPath is the scheduler cron for a site. The "berth-site-" prefix keeps
// the namespace disjoint from the backups step's "berth-backup-" crons: a
// domain literally named backup-<x>.tld would otherwise produce
// /etc/cron.d/berth-backup-<x>_tld — colliding with the backups step's
// namespace. Scheduler crons live under berth-site-, backup crons under
// berth-backup-; any FUTURE berth cron family needs its own prefix.
func cronPath(domain string) string { return "/etc/cron.d/berth-site-" + poolName(domain) }

// anySchedulerEnabled reports whether at least one site wants the scheduler cron.
func anySchedulerEnabled(s *config.Server) bool {
	for _, site := range s.Sites {
		if s.SchedulerEnabled(site) {
			return true
		}
	}
	return false
}

// logrotatePath is the single global logrotate fragment covering every site's
// FPM and supervisor logs via globs (rotation is host-global, not per-tenant).
const logrotatePath = "/etc/logrotate.d/berth"

func renderLogrotate() ([]byte, error) { return templates.Render("logrotate.conf.tmpl", nil) }

// fpmService is the systemd unit for the configured PHP-FPM version.
func fpmService(s *config.Server) string { return config.FPMServiceName(s.PHP.Version) }

// defaultFPMPoolPath is the distro's default pool; berth disables it so its own
// per-site pools own their sockets rather than colliding with the stock www pool.
func defaultFPMPoolPath(s *config.Server) string {
	return fpmPoolDir(s.PHP.Version) + "/www.conf"
}

// siteFile pairs a desired managed file's path with its rendered content. When
// remove is true the file must be ABSENT (a disabled feature): Check flags a
// lingering berth-managed file as drift and Apply rm -f's it.
type siteFile struct {
	path    string
	content []byte
	remove  bool
	// program names the Supervisor program a program-conf entry renders, and
	// autostart records that it was rendered with autostart=true (workers:
	// running with a release in place): Check then requires every process of
	// that program RUNNING. One probe of <deploy_path>/current per site feeds
	// both the bytes and that verdict, so the two can never disagree.
	program   string
	autostart bool
}

// managedSiteFiles returns every config file the site step owns for every site,
// in render order. Both Check (content-hash drift) and Apply (WriteFile) use
// this list so they stay in lock-step. The vhost is cert-aware per cert unit
// (a unit's HTTPS blocks once its certificate is installed) so a re-run does
// not revert the tls step's 443 blocks.
func managedSiteFiles(ctx context.Context, r bssh.Runner, s *config.Server) ([]siteFile, error) {
	var files []siteFile
	for _, site := range s.Sites {
		conf, err := renderSiteNginx(ctx, r, s, site)
		if err != nil {
			return nil, err
		}
		files = append(files, siteFile{path: nginxAvailablePath(site.Domain), content: conf})
		pool, err := renderFPMPool(s, site)
		if err != nil {
			return nil, err
		}
		files = append(files, siteFile{path: fpmPoolPath(s.PHP.Version, site.Domain), content: pool})
		autostart, err := programsAutostart(ctx, r, s, site)
		if err != nil {
			return nil, err
		}
		if s.QueueEnabled(site) {
			prog := programName(site.Domain)
			worker, err := renderSupervisorProgram(prog, queueCommand(s, site), queueNumprocs(site), s.SiteUser(site), site.DeployPath, autostart)
			if err != nil {
				return nil, err
			}
			files = append(files, siteFile{path: supervisorProgramPath(site.Domain), content: worker, program: prog, autostart: autostart})
		}
		for _, d := range site.Daemons {
			prog := daemonProgramName(site.Domain, d.Name)
			body, err := renderSupervisorProgram(prog, d.Command, daemonNumprocs(d), s.SiteUser(site), site.DeployPath, autostart)
			if err != nil {
				return nil, err
			}
			files = append(files, siteFile{path: daemonProgramPath(site.Domain, d.Name), content: body, program: prog, autostart: autostart})
		}
		if s.SchedulerEnabled(site) {
			cron, err := renderCron(s, site)
			if err != nil {
				return nil, err
			}
			files = append(files, siteFile{path: cronPath(site.Domain), content: cron})
		} else {
			files = append(files, siteFile{path: cronPath(site.Domain), remove: true})
		}
	}
	// Global orphan drift-removal: any berth-*.conf program file no site desires
	// is flagged for removal. Global glob (never per-pool) because pool names can
	// be prefixes of one another, so a per-site glob could match a sibling's file.
	desired := desiredProgramPaths(s)
	progs, err := listSupervisorPrograms(ctx, r)
	if err != nil {
		return nil, err
	}
	for _, p := range progs {
		if !desired[p] {
			files = append(files, siteFile{path: p, remove: true})
		}
	}
	orphans, err := orphanSiteFiles(ctx, r, s)
	if err != nil {
		return nil, err
	}
	files = append(files, orphans...)
	lr, err := renderLogrotate()
	if err != nil {
		return nil, err
	}
	files = append(files, siteFile{path: logrotatePath, content: lr})
	// Global http-context snippet defining the $berth_cloudflare geo flag +
	// real-IP restoration. Present when any site is cloudflare_only; otherwise a
	// remove entry drift-cleans a lingering berth-managed copy (guarded so a
	// foreign conf.d file is never clobbered).
	if s.AnyCloudflareOnly() {
		cf, err := renderCloudflareConf()
		if err != nil {
			return nil, err
		}
		files = append(files, siteFile{path: cloudflareConfPath, content: cf})
	} else {
		files = append(files, siteFile{path: cloudflareConfPath, remove: true})
	}
	// The catch-all default server: present while nginx.reject_unknown_hosts
	// is on; otherwise a remove entry drift-cleans a lingering berth-managed
	// copy (marker-guarded: a foreign conf.d file is never touched).
	if s.Nginx.RejectUnknownHosts {
		ds, err := renderDefaultServer(s)
		if err != nil {
			return nil, err
		}
		files = append(files, siteFile{path: nginxDefaultServerPath, content: ds})
	} else {
		files = append(files, siteFile{path: nginxDefaultServerPath, remove: true})
	}
	return files, nil
}

// selfSignedCertBase is berth's own namespace for self-signed material; the
// TLS orphan sweep treats everything under it as berth-owned. The value is
// single-sourced in config beside the other on-host derivations.
const selfSignedCertBase = config.SelfSignedCertBase

func selfSignedCertDir(domain string) string { return selfSignedCertBase + "/" + domain }

// certDir is where a site's TLS certificate lives: Let's Encrypt's live dir, or
// a berth-managed dir for self-signed certs. Single-sourced in config.
func certDir(site config.Site) string { return config.CertDir(site) }

// certFullchainPath / certKeyPath are the site's own (primary unit's) TLS
// material; unitFullchainPath / unitKeyPath are any cert unit's — the primary
// or an alias group — under the dir its effective mode selects.
func certFullchainPath(site config.Site) string { return unitFullchainPath(site.CertUnits()[0]) }
func certKeyPath(site config.Site) string       { return unitKeyPath(site.CertUnits()[0]) }

func unitFullchainPath(u config.CertUnit) string { return config.UnitCertDir(u) + "/fullchain.pem" }
func unitKeyPath(u config.CertUnit) string       { return config.UnitCertDir(u) + "/privkey.pem" }

// nginxDefaultServerPath is the catch-all default server written while
// nginx.reject_unknown_hosts is on. The site step owns it (beside
// berth-cloudflare.conf) because it also decides which listener carries the
// QUIC `reuseport` flag: moving that flag from a vhost to the catch-all is one
// write set validated by one nginx -t. conf.d/*.conf is included before
// sites-enabled/* for both nginx sources, so this block is parsed before every
// vhost.
const nginxDefaultServerPath = "/etc/nginx/conf.d/berth-default-server.conf"

// defaultServerChange is the site step's plan line for writing the catch-all.
const defaultServerChange = "write the catch-all default server (nginx.reject_unknown_hosts)"

// defaultServerData is the catch-all's render input. internal/templates
// renders its goldens from a test-local mirror (defaultServerData in
// templates_test.go): keep the two in step.
type defaultServerData struct{ QUIC bool }

// renderDefaultServer renders the catch-all. With any HTTP/3 site it carries
// the QUIC listeners and is then the one listener on that socket with
// `reuseport` (nginxRenderData drops it from every vhost while the knob is on).
func renderDefaultServer(s *config.Server) ([]byte, error) {
	return templates.Render("nginx_default_server.conf.tmpl", defaultServerData{QUIC: anySiteHTTP3(s)})
}

// renderSiteNginx renders a site's whole vhost file, cert-aware per cert unit:
// a unit's HTTPS blocks once its certificate is installed, otherwise its
// HTTP-only block — so the ACME webroot challenge can complete on the first
// issuance, and later runs keep the HTTPS blocks rather than reverting them.
func renderSiteNginx(ctx context.Context, r bssh.Runner, s *config.Server, site config.Site) ([]byte, error) {
	return renderSiteNginxWith(s, site, func(u config.CertUnit) (bool, error) {
		return fileExists(ctx, r, unitFullchainPath(u))
	})
}

// renderSiteNginxWith composes a site's vhost file from its cert units in
// CertUnits order: the primary's blocks first via Render (so the file's one
// managed marker leads it), then each alias group's via RenderFragment, joined
// by a blank line. A unit gets the HTTPS template iff the site uses SSL and
// ready(u) reports its certificate installed; ready is never called for a
// non-SSL site. The site step and the tls swap both render through here and
// differ only in ready, which keeps the file byte-identical when a site re-run
// follows a swap. A site without aliases renders exactly its primary unit.
func renderSiteNginxWith(s *config.Server, site config.Site, ready func(config.CertUnit) (bool, error)) ([]byte, error) {
	var blocks [][]byte
	for i, u := range site.CertUnits() {
		name := "nginx_http.conf.tmpl"
		if site.SSL {
			ok, err := ready(u)
			if err != nil {
				return nil, err
			}
			if ok {
				name = "nginx_https.conf.tmpl"
			}
		}
		render := templates.RenderFragment
		if i == 0 {
			render = templates.Render
		}
		b, err := render(name, nginxRenderData(s, site, u))
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, b)
	}
	return bytes.Join(blocks, []byte("\n")), nil
}

// nginxData is the render input for both nginx server-block templates; one
// value renders one cert unit's blocks. ServerNames is the server_name value
// (the unit's names joined by one space). Socket is the site's own PHP-FPM
// socket so each domain proxies to its own pool/user; ACMEWebroot and
// CertPath/KeyPath are the unit's own (LE or self-signed). HTTP3 adds the QUIC
// listeners + Alt-Svc; QUICReuseport marks the one block that owns the
// `reuseport` flag on the shared :443 QUIC socket. HSTS is set only for real
// (non-self-signed) certificates to avoid bricking a domain in browsers.
// BodyMax becomes client_max_body_size; like HSTS it derives purely from static
// config (tuning.php_upload_max + headroom), so site re-render and tls swap stay
// byte-identical.
type nginxData struct {
	ServerNames, DeployPath, ACMEWebroot, Socket, CertPath, KeyPath, BodyMax string
	HTTP3, QUICReuseport, HSTS, CloudflareOnly                               bool
}

// nginxRenderData derives one cert unit's render input. Everything but the
// names, the ACME webroot, the certificate paths and HSTS is the site's: an
// alias group shares the deploy path, FPM socket, http3, cloudflare_only and
// body cap.
func nginxRenderData(s *config.Server, site config.Site, u config.CertUnit) nginxData {
	return nginxData{
		ServerNames: strings.Join(u.Names, " "), DeployPath: site.DeployPath,
		ACMEWebroot: acmeWebroot(u.Key), Socket: fpmSocket(site.Domain),
		CertPath: unitFullchainPath(u), KeyPath: unitKeyPath(u),
		HTTP3: site.HTTP3,
		// reuseport: on the primary blocks of the alphabetically first HTTP/3
		// site (quicReuseportOwner). With reject_unknown_hosts on, the catch-all
		// (parsed before every vhost) carries it instead and no vhost does.
		// Alias blocks never do: they follow their site's primary blocks in the
		// same file, and a config where no listener has it is still valid.
		QUICReuseport: !u.Alias && site.HTTP3 && !s.Nginx.RejectUnknownHosts && quicReuseportOwner(s) == site.Domain,
		// HSTS is derived purely from static config (SSL + the unit's effective
		// cert mode), never cert presence, so site re-render and tls swap stay
		// byte-identical. Self-signed is excluded: pinning a browser to an
		// untrusted cert would brick the name.
		HSTS: site.SSL && u.Mode != "selfsigned",
		// CloudflareOnly is derived purely from static config (like HSTS), never
		// from cert presence, so the site re-render and the tls swap stay
		// byte-identical.
		CloudflareOnly: s.CloudflareOnlyEnabled(site),
		// BodyMax mirrors the FPM drop-in's post_max_size (one derived cap for
		// the whole upload path); static config only, never remote state, so
		// the site↔tls byte-identical re-render invariant holds.
		BodyMax: s.Tuning.PHPPostBodyMaxEff(),
	}
}

// quicReuseportOwner returns the HTTP/3 site domain that owns the `reuseport`
// flag on the shared :443 QUIC socket. nginx permits `reuseport` only once per
// address:port and must see it on the FIRST `listen` it parses for that socket.
// berth enables vhosts via `include /etc/nginx/sites-enabled/*;`, a wildcard
// nginx expands in LEXICOGRAPHIC order — so the owner must be the alphabetically
// smallest HTTP/3 domain (the block nginx parses first), independent of the order
// the sites appear in the config. Empty when none enable HTTP/3. With
// nginx.reject_unknown_hosts on, the catch-all default server carries the flag
// instead (nginxRenderData).
func quicReuseportOwner(s *config.Server) string {
	owner := ""
	for _, site := range s.Sites {
		if site.HTTP3 && (owner == "" || site.Domain < owner) {
			owner = site.Domain
		}
	}
	return owner
}

// anySiteHTTP3 reports whether any site enables HTTP/3, so the firewall must also
// open UDP/443 for QUIC.
func anySiteHTTP3(s *config.Server) bool { return quicReuseportOwner(s) != "" }

// renderNginxHTTP and renderNginxHTTPS render the site's PRIMARY unit alone:
// the HTTP-only block, or the HTTPS blocks (HTTP redirect + TLS). For a site
// without aliases that is the whole vhost file renderSiteNginxWith composes;
// vhost writes always go through renderSiteNginxWith.
func renderNginxHTTP(s *config.Server, site config.Site) ([]byte, error) {
	return templates.Render("nginx_http.conf.tmpl", nginxRenderData(s, site, site.CertUnits()[0]))
}

func renderNginxHTTPS(s *config.Server, site config.Site) ([]byte, error) {
	return templates.Render("nginx_https.conf.tmpl", nginxRenderData(s, site, site.CertUnits()[0]))
}

func renderFPMPool(s *config.Server, site config.Site) ([]byte, error) {
	// PHP-FPM pool files are INI; their parser rejects '#' comment lines, so the
	// managed marker must use ';' (RenderINI). The pool runs as the site user and
	// listens on the site's own socket (isolation). pm.max_children comes from
	// tuning.php_fpm_max_children (one global value, every pool; default 10);
	// the pm siblings stay static, so validation floors the knob at 4
	// (pm.max_spare_servers must not exceed pm.max_children).
	return templates.RenderINI("fpm_pool.conf.tmpl", struct {
		PoolName, User, Socket, DeployPath string
		MaxChildren                        int
	}{
		PoolName: poolName(site.Domain), User: s.SiteUser(site),
		Socket: fpmSocket(site.Domain), DeployPath: site.DeployPath,
		MaxChildren: s.Tuning.PHPFPMMaxChildrenEff(),
	})
}

// queueCommand builds the worker command line. The default (no queue block) is
// byte-identical to berth's historical worker; tuning appends flags in a stable
// order. Horizon replaces queue:work entirely.
func queueCommand(_ *config.Server, site config.Site) string {
	base := "php " + site.DeployPath + "/current/artisan "
	q := site.Queue
	if q != nil && q.Driver == "horizon" {
		return base + "horizon"
	}
	sleep, tries := 3, 3
	cmd := base + "queue:work"
	if q != nil {
		if q.Connection != "" {
			cmd += " " + q.Connection
		}
		if q.Queue != "" {
			cmd += " --queue=" + q.Queue
		}
		if q.Sleep != 0 {
			sleep = q.Sleep
		}
		if q.Tries != 0 {
			tries = q.Tries
		}
	}
	cmd += fmt.Sprintf(" --sleep=%d --tries=%d --max-time=3600", sleep, tries)
	if q != nil {
		if q.Timeout != 0 {
			cmd += fmt.Sprintf(" --timeout=%d", q.Timeout)
		}
		if q.MaxMemory != 0 {
			cmd += fmt.Sprintf(" --memory=%d", q.MaxMemory)
		}
	}
	return cmd
}

// queueNumprocs is the worker process count (default 1; horizon forces 1).
func queueNumprocs(site config.Site) int {
	if q := site.Queue; q != nil && q.Driver != "horizon" && q.Processes > 0 {
		return q.Processes
	}
	return 1
}

func daemonNumprocs(d config.Daemon) int {
	if d.Processes > 0 {
		return d.Processes
	}
	return 1
}

// renderSupervisorProgram renders one Supervisor program (worker or daemon).
// autostart=false is the dormant default and renders byte-for-byte what every
// host carried before workers: running existed; autostart=true makes
// supervisord start the program whenever it loads it — at `update` and at
// every boot.
func renderSupervisorProgram(programName, command string, numprocs int, user, deployPath string, autostart bool) ([]byte, error) {
	return templates.Render("supervisor.conf.tmpl", struct {
		ProgramName, Command, DeployPath, User string
		Numprocs                               int
		Autostart                              bool
	}{ProgramName: programName, Command: command, DeployPath: deployPath, User: user, Numprocs: numprocs, Autostart: autostart})
}

// currentReleasePath is the deployer's pointer to the active release — the
// directory every program runs in (the template's directory=) and the
// artisan path the worker command composes.
func currentReleasePath(site config.Site) string { return site.DeployPath + "/current" }

// programsAutostart is THE autostart decision for a site's Supervisor
// programs, shared by Check (the rendered bytes and the running verdict) and
// Apply (the write and the start): workers: running AND a release in place.
// Without current/ there is no code to run — autostart=true would only
// spin the program into FATAL — so the programs stay dormant until the first
// deploy. The dormant default and a site without programs return before any
// probe, so every existing host issues exactly the commands it did before.
func programsAutostart(ctx context.Context, r bssh.Runner, s *config.Server, site config.Site) (bool, error) {
	if !s.WorkersRunning(site) || len(s.SiteProgramNames(site)) == 0 {
		return false, nil
	}
	return fileExists(ctx, r, currentReleasePath(site))
}

// supervisorStatusCmd is the per-program state query. The group glob is
// shell-quoted so the sudo `/bin/sh -c` wrapper passes "<prog>:*" to
// supervisorctl literally instead of pathname-expanding it.
func supervisorStatusCmd(prog string) string { return "supervisorctl status " + shQuote(prog+":*") }

// parseProgramStates returns the second column (the process state) of every
// non-blank line of `supervisorctl status` output.
func parseProgramStates(out string) []string {
	var states []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			states = append(states, f[1])
		}
	}
	return states
}

// programStatus is one `supervisorctl status '<prog>:*'` answer: the parsed
// process states, plus the raw lines (description column included — "Exited
// too quickly", "can't find command …") that a failure report quotes.
type programStatus struct {
	states []string
	lines  []string
}

// unloaded reports whether supervisord has no such program at all (its conf
// was never added, or supervisorctl update rejected it) — the case where the
// program has no process and therefore no output of its own.
func (p programStatus) unloaded() bool {
	for _, l := range p.lines {
		if strings.Contains(l, "no such") {
			return true
		}
	}
	return false
}

// readProgramStatus runs the per-program status query. The exit code of
// `supervisorctl status` is ignored on purpose: it is 3 whenever a process
// is not RUNNING, so it carries no information the states do not. A
// transport error still propagates.
func readProgramStatus(ctx context.Context, r bssh.Runner, prog string) (programStatus, error) {
	res, err := r.Run(ctx, supervisorStatusCmd(prog), nil)
	if err != nil {
		return programStatus{}, err
	}
	var lines []string
	for _, l := range strings.Split(res.Stdout+"\n"+res.Stderr, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return programStatus{states: parseProgramStates(res.Stdout), lines: lines}, nil
}

// programStates reads the state of every process of one program.
func programStates(ctx context.Context, r bssh.Runner, prog string) ([]string, error) {
	st, err := readProgramStatus(ctx, r, prog)
	return st.states, err
}

// supervisorLogDir holds both logs a failing program report names: each
// program's own stdout_logfile (supervisor.conf.tmpl) and supervisord's log.
const (
	supervisorLogDir   = "/var/log/supervisor"
	supervisordLogPath = supervisorLogDir + "/supervisord.log"
)

func supervisorProgramLogPath(prog string) string { return supervisorLogDir + "/" + prog + ".log" }

// programNotRunningError reports a workers: running program that did not
// reach RUNNING. It quotes supervisorctl's raw status lines — their
// description column is the first place that says why — and names BOTH logs:
// a command supervisord cannot spawn ("can't find command") never forks, so
// the program's own log stays empty and the reason lands in supervisord.log.
// A program supervisord never loaded has no process and no output at all, so
// that hint leads to supervisord.log and the conf alone.
func programNotRunningError(prog string, st programStatus, startSaid string) error {
	said := ""
	if startSaid != "" {
		said = "; supervisorctl start said: " + startSaid
	}
	status := strings.Join(st.lines, "; ")
	if st.unloaded() {
		return fmt.Errorf("%s is not loaded in supervisord (workers: running; supervisorctl status: %s%s) — see %s for why supervisorctl update did not add %s",
			prog, status, said, supervisordLogPath, supervisorProgramConfPath(prog))
	}
	return fmt.Errorf("%s did not reach RUNNING (workers: running; supervisorctl status: %s%s) — see %s for its output and %s for spawn errors such as \"can't find command\"",
		prog, status, said, supervisorProgramLogPath(prog), supervisordLogPath)
}

// allRunning reports whether a program has processes and every one of them
// is RUNNING. STARTING is not converged yet: supervisord promotes it only
// after startsecs, and a crashing program passes through it on its way to
// FATAL.
func allRunning(states []string) bool {
	if len(states) == 0 {
		return false
	}
	for _, st := range states {
		if st != "RUNNING" {
			return false
		}
	}
	return true
}

// anyActive reports whether any process is running or on its way there —
// the states supervisorctl update ends when it re-adds a changed group.
func anyActive(states []string) bool {
	for _, st := range states {
		if st == "RUNNING" || st == "STARTING" || st == "BACKOFF" {
			return true
		}
	}
	return false
}

// inTransition reports whether any process is still settling: STARTING
// (waiting out startsecs) or BACKOFF (between supervisord's start retries).
func inTransition(states []string) bool {
	for _, st := range states {
		if st == "STARTING" || st == "BACKOFF" {
			return true
		}
	}
	return false
}

// programSettleSleep is the pause between state re-reads while a program is
// in transition; a package var so tests stub it to return immediately.
var programSettleSleep = func() { time.Sleep(time.Second) }

// programSettleAttempts bounds that wait (~30 s at one second each): enough
// for supervisord's default startsecs (1 s) plus its whole default retry
// schedule (startretries=3, backing off 1+2+3 s) to end in RUNNING or FATAL.
const programSettleAttempts = 30

// ensureProgramRunning brings one workers: running program to RUNNING and
// proves it, or fails with supervisorctl's raw status and both logs (see
// programNotRunningError). supervisorctl update starts an autostart=true
// group asynchronously, and `supervisorctl start '<prog>:*'` skips processes
// already STARTING or in BACKOFF, so after the start the states are re-read
// until they leave the transition states. The start's exit code is not the
// verdict either — the states are.
func ensureProgramRunning(ctx context.Context, r bssh.Runner, prog string) error {
	st, err := readProgramStatus(ctx, r, prog)
	if err != nil {
		return err
	}
	if allRunning(st.states) {
		return nil
	}
	start, err := r.Run(ctx, "supervisorctl start "+shQuote(prog+":*"), nil)
	if err != nil {
		return err
	}
	if st, err = readProgramStatus(ctx, r, prog); err != nil {
		return err
	}
	for i := 0; i < programSettleAttempts && inTransition(st.states); i++ {
		programSettleSleep()
		if st, err = readProgramStatus(ctx, r, prog); err != nil {
			return err
		}
	}
	if allRunning(st.states) {
		return nil
	}
	return programNotRunningError(prog, st, strings.TrimSpace(start.Stdout+start.Stderr))
}

// writeSupervisorProgram writes one program conf under the managed-file
// policy, reading the path once for both the policy and the change test. A
// conf rendered with autostart=false that REPLACES different bytes has its
// processes probed first: supervisorctl update removes and re-adds a changed
// group, and with autostart=false the re-added group stays STOPPED — so a
// program the deployer started would silently stop. Only an existing conf
// that is about to change is probed (never an absent or unchanged one), so a
// fresh or converged dormant host issues exactly the commands it did before.
func writeSupervisorProgram(ctx context.Context, rc provision.RunCtx, r bssh.Runner, domain, prog, path string, body []byte, autostart bool) error {
	prior, exists, err := readManagedForWrite(ctx, r, rc.Force, path)
	if err != nil {
		return err
	}
	if exists && !autostart && prior != string(body) {
		states, err := programStates(ctx, r, prog)
		if err != nil {
			return err
		}
		if anyActive(states) {
			rc.Warnf("%s: %s is running and its conf changes — supervisorctl update leaves %s STOPPED (the new conf has autostart=false); start it again with your deployer", domain, prog, prog)
		}
	}
	return r.WriteFile(ctx, bssh.FileSpec{Path: path, Content: body, Owner: "root", Group: "root", Mode: 0o644, Sudo: true})
}

// daemonProgramName / daemonProgramPath name a site's daemon program file.
func daemonProgramName(domain, name string) string { return config.SiteDaemonProgram(domain, name) }
func daemonProgramPath(domain, name string) string {
	return supervisorProgramConfPath(daemonProgramName(domain, name))
}

// desiredProgramPaths is the set of supervisor program file paths every site
// desires (worker iff QueueEnabled, plus each daemon) across the WHOLE server.
func desiredProgramPaths(s *config.Server) map[string]bool {
	desired := map[string]bool{}
	for _, site := range s.Sites {
		for _, name := range s.SiteProgramNames(site) {
			desired[supervisorProgramConfPath(name)] = true
		}
	}
	return desired
}

// listSupervisorPrograms lists berth's supervisor program files on the host.
func listSupervisorPrograms(ctx context.Context, r bssh.Runner) ([]string, error) {
	res, err := r.Run(ctx, "ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null", nil)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		if p := strings.TrimSpace(line); p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// findRegularFiles lists the immediate REGULAR files of dir (optionally
// matching namePattern). find, not ls: a foreign subdirectory must not spill
// its contents into the listing, and symlinks/special files must never reach
// the marker probe (cat follows symlinks and can block on a FIFO) nor rm.
// A nonzero find exit (permission, I/O) is a loud error: empty output would
// otherwise read as "no candidates" and every orphan would be silently
// skipped forever. A MISSING directory is the one legitimate quiet case
// (guarded by [ -d ]: exit 0, no output): on a fresh minimal image
// /etc/cron.d does not exist until site.Apply's own ensureCron installs
// cron, and a Check error here would fail-fast the engine before that Apply
// ever ran. Filenames with embedded newlines or edge whitespace stay as-is:
// a mangled path fails safe through the marker re-probe (its cat finds no
// berth marker), never through rm.
func findRegularFiles(ctx context.Context, r bssh.Runner, dir, namePattern string) ([]string, error) {
	cmd := "find " + shQuote(dir) + " -maxdepth 1 -type f"
	if namePattern != "" {
		cmd += " -name " + shQuote(namePattern)
	}
	cmd = "if [ -d " + shQuote(dir) + " ]; then " + cmd + "; fi"
	res, err := r.Run(ctx, cmd, nil)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("list %s for orphan discovery: find exited %d: %s", dir, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	var paths []string
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		if p := strings.TrimSpace(line); p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// findDirectories lists the immediate subdirectories of dir. A missing dir is
// simply an empty result (mirrors findRegularFiles); a failing find is an
// error — orphan discovery must never mistake "could not look" for "nothing
// there".
func findDirectories(ctx context.Context, r bssh.Runner, dir string) ([]string, error) {
	cmd := "if [ -d " + shQuote(dir) + " ]; then find " + shQuote(dir) + " -mindepth 1 -maxdepth 1 -type d; fi"
	res, err := r.Run(ctx, cmd, nil)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("list %s for orphan discovery: find exited %d: %s", dir, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	var dirs []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			dirs = append(dirs, line)
		}
	}
	return dirs, nil
}

// orphanSiteFiles returns remove-entries for berth-managed vhosts, FPM pools
// and scheduler crons whose site is no longer in the config. Discovery is the
// proven sweep pattern (supervisor/backups/valkey): list candidates, skip the
// desired set, and remove ONLY files carrying the berth managed marker — a
// foreign vhost/pool/cron is never touched. Without this, removing a site from
// the YAML left its vhost publicly served, its pool running and its cron
// executing schedule:run of removed code, forever, with every run green.
// Only the CONFIGURED PHP version's pool dir is swept: cleaning up after a
// php.version change is a separate (documented) manual step.
func orphanSiteFiles(ctx context.Context, r bssh.Runner, s *config.Server) ([]siteFile, error) {
	desired := map[string]bool{}
	for _, site := range s.Sites {
		desired[nginxAvailablePath(site.Domain)] = true
		desired[fpmPoolPath(s.PHP.Version, site.Domain)] = true
		desired[cronPath(site.Domain)] = true
	}
	var files []siteFile
	for _, k := range []struct{ dir, pattern string }{
		{"/etc/nginx/sites-available", ""},
		{fpmPoolDir(s.PHP.Version), "*.conf"},
		{"/etc/cron.d", "berth-site-*"},
	} {
		paths, err := findRegularFiles(ctx, r, k.dir, k.pattern)
		if err != nil {
			return nil, err
		}
		for _, p := range paths {
			if desired[p] {
				continue
			}
			managed, err := managedFilePresent(ctx, r, p)
			if err != nil {
				return nil, err
			}
			if managed {
				files = append(files, siteFile{path: p, remove: true})
			}
		}
	}
	return files, nil
}

// supervisorReload registers berth's program set with the running supervisord
// (reread then update). update does NOT start an autostart=false program, so
// dormant workers stay STOPPED; an autostart=true (workers: running) group
// is started by supervisord itself. This is what makes the deployer's
// `supervisorctl start/restart berth-<pool>:*` work — otherwise the conf is on
// disk but supervisord never loaded it ("no such process").
func supervisorReload(ctx context.Context, r bssh.Runner) error {
	for _, cmd := range []string{"supervisorctl reread", "supervisorctl update"} {
		if res, err := r.Run(ctx, cmd, nil); err != nil {
			return err
		} else if res.ExitCode != 0 {
			return fmt.Errorf("%s: %s", cmd, res.Stderr)
		}
	}
	return nil
}

func renderCron(s *config.Server, site config.Site) ([]byte, error) {
	return templates.Render("scheduler.cron.tmpl", struct {
		DeployPath, User string
	}{DeployPath: site.DeployPath, User: s.SiteUser(site)})
}

type site struct{}

// Site renders and installs, per site, the web server block (validated before any
// reload), the FPM pool (own user + socket), the Supervisor worker and daemons
// (dormant by default; started and kept up under workers: running), and the
// guarded scheduler cron (design §6.4).
func Site() provision.Step { return site{} }

func (site) Name() string       { return "site" }
func (site) Requires() []string { return []string{"php", "nginx", "appdirs", "database"} }

func (st site) Check(ctx context.Context, rc provision.RunCtx, s *config.Server, r bssh.Runner) (provision.CheckResult, error) {
	mfs, err := managedSiteFiles(ctx, r, s)
	if err != nil {
		return provision.CheckResult{}, err
	}
	// Enforce the managed-marker policy for the global Cloudflare snippet
	// regardless of loop position: an earlier drifted file (e.g. a vhost that just
	// gained the guard) would otherwise short-circuit Check before this entry's
	// unmanaged-conflict check ran, letting Apply overwrite a foreign
	// berth-cloudflare.conf without --force. (Mirrors systembase's unconditional pre-check.)
	if s.AnyCloudflareOnly() {
		cf, err := renderCloudflareConf()
		if err != nil {
			return provision.CheckResult{}, err
		}
		state, err := checkManagedFile(ctx, r, cloudflareConfPath, cf)
		if err != nil {
			return provision.CheckResult{}, err
		}
		if _, err := managedFileSatisfied(state, cloudflareConfPath, rc.Force); err != nil {
			return provision.CheckResult{}, err
		}
	}
	// Same unconditional pre-check for the catch-all default server: a foreign
	// file at its path refuses without --force, whatever drifted before it.
	if s.Nginx.RejectUnknownHosts {
		ds, err := renderDefaultServer(s)
		if err != nil {
			return provision.CheckResult{}, err
		}
		state, err := checkManagedFile(ctx, r, nginxDefaultServerPath, ds)
		if err != nil {
			return provision.CheckResult{}, err
		}
		if _, err := managedFileSatisfied(state, nginxDefaultServerPath, rc.Force); err != nil {
			return provision.CheckResult{}, err
		}
	}
	for _, mf := range mfs {
		var reason string
		if mf.remove {
			present, err := managedFilePresent(ctx, r, mf.path)
			if err != nil {
				return provision.CheckResult{}, err
			}
			if !present {
				continue
			}
			reason = mf.path + " should be removed (feature disabled or site removed)"
		} else {
			state, err := checkManagedFile(ctx, r, mf.path, mf.content)
			if err != nil {
				return provision.CheckResult{}, err
			}
			ok, err := managedFileSatisfied(state, mf.path, rc.Force)
			if err != nil {
				return provision.CheckResult{}, err
			}
			if ok {
				continue
			}
			reason = mf.path + " not up to date"
		}
		// First unsatisfied hit, whatever tripped it: Apply will ALSO perform
		// every planned removal, so the destructive dry-run preview must ride
		// along on EVERY unsatisfied result of this loop — a content drift
		// used to short-circuit before the preview was computed, silently
		// omitting deletions from --dry-run. Computed lazily (read-only cat
		// probes) so a satisfied run never pays for it.
		removals, err := plannedRemovals(ctx, r, mfs)
		if err != nil {
			return provision.CheckResult{}, err
		}
		return provision.CheckResult{Satisfied: false, Reason: reason, Changes: append(removals, st.changes(s)...)}, nil
	}
	// The active nginx and PHP-FPM configurations must validate.
	if res, err := r.Run(ctx, "nginx -t", nil); err != nil {
		return provision.CheckResult{}, err
	} else if res.ExitCode != 0 {
		return provision.CheckResult{Satisfied: false, Reason: "nginx -t fails", Changes: st.changes(s)}, nil
	}
	if res, err := r.Run(ctx, "php-fpm"+s.PHP.Version+" -t", nil); err != nil {
		return provision.CheckResult{}, err
	} else if res.ExitCode != 0 {
		return provision.CheckResult{Satisfied: false, Reason: "php-fpm -t fails", Changes: st.changes(s)}, nil
	}
	// The RUNNING nginx/FPM must postdate every managed vhost/pool: a crash
	// between a write and its reload otherwise serves the old config forever
	// (e.g. a just-enabled cloudflare_only lockdown not actually enforced)
	// while the bytes on disk read converged. The enabled symlink and the
	// absence of the stock www pool are probed too — Apply converges both
	// every run, but nothing re-triggered it when only they drifted.
	var vhosts, pools []string
	if s.AnyCloudflareOnly() {
		vhosts = append(vhosts, cloudflareConfPath)
	}
	if s.Nginx.RejectUnknownHosts {
		vhosts = append(vhosts, nginxDefaultServerPath)
	}
	for _, site := range s.Sites {
		vhosts = append(vhosts, nginxAvailablePath(site.Domain))
		pools = append(pools, fpmPoolPath(s.PHP.Version, site.Domain))
		res, err := r.Run(ctx, "[ "+shQuote(nginxEnabledPath(site.Domain))+" -ef "+shQuote(nginxAvailablePath(site.Domain))+" ]", nil)
		if err != nil {
			return provision.CheckResult{}, err
		}
		if res.ExitCode != 0 {
			return provision.CheckResult{Satisfied: false, Reason: "site " + site.Domain + " not enabled (sites-enabled link missing or wrong)", Changes: st.changes(s)}, nil
		}
	}
	// The governing directories join the probes: a directory newer than the
	// stamp means links/files were added or removed after the last reload
	// (out-of-band link recreation, a recreated stock file) — invisible to the
	// per-file probes above — so one reconciling reload is scheduled.
	vhosts = append(vhosts, nginxEnabledDir)
	pools = append(pools, fpmPoolDir(s.PHP.Version))
	stock, err := fileExists(ctx, r, defaultFPMPoolPath(s))
	if err != nil {
		return provision.CheckResult{}, err
	}
	if stock {
		return provision.CheckResult{Satisfied: false, Reason: "stock FPM pool present (must be disabled)", Changes: st.changes(s)}, nil
	}
	// Liveness for these units lives in the nginx and php steps (site's
	// Requires()), whose serviceUp/serviceActive probes satisfy the
	// reloadedSince pairing contract at pipeline level.
	nginxLoaded, err := reloadedSince(ctx, r, "nginx", vhosts...)
	if err != nil {
		return provision.CheckResult{}, err
	}
	if !nginxLoaded {
		return provision.CheckResult{Satisfied: false, Reason: "running nginx predates a managed vhost (reload pending)", Changes: st.changes(s)}, nil
	}
	fpmLoaded, err := reloadedSince(ctx, r, fpmService(s), pools...)
	if err != nil {
		return provision.CheckResult{}, err
	}
	if !fpmLoaded {
		return provision.CheckResult{Satisfied: false, Reason: "running php-fpm predates a managed pool (reload pending)", Changes: st.changes(s)}, nil
	}
	// /etc/cron.d drop-ins are inert without a running cron daemon; the
	// scheduler promise depends on it, so probe it (Apply heals via ensureCron).
	if anySchedulerEnabled(s) {
		cronUp, err := serviceUp(ctx, r, "cron")
		if err != nil {
			return provision.CheckResult{}, err
		}
		if !cronUp {
			return provision.CheckResult{Satisfied: false, Reason: "cron daemon not active/enabled (scheduler crons are inert)", Changes: st.changes(s)}, nil
		}
	}
	// Every desired supervisor program must be LOADED in supervisord (not just on
	// disk), or the deployer's start/restart fails. A box whose conf predates this
	// enforcement reports "no such" here -> unsatisfied -> Apply reread/updates it.
	if s.NeedsSupervisor() {
		// One status query per program serves both verdicts: loaded here,
		// and running below (the parsed states are kept for it).
		states := map[string][]string{}
		for _, site := range s.Sites {
			for _, prog := range s.SiteProgramNames(site) {
				res, err := r.Run(ctx, supervisorStatusCmd(prog), nil)
				if err != nil {
					return provision.CheckResult{}, err
				}
				if strings.Contains(res.Stdout+res.Stderr, "no such") {
					return provision.CheckResult{Satisfied: false, Reason: prog + " not loaded in supervisord", Changes: st.changes(s)}, nil
				}
				states[prog] = parseProgramStates(res.Stdout)
			}
		}
		// workers: running is declarative: a program rendered with
		// autostart=true must have every process RUNNING (STARTING is not
		// converged yet), or Apply starts it. A dormant program's state is
		// the deployer's business and never drift.
		for _, mf := range mfs {
			if mf.autostart && !allRunning(states[mf.program]) {
				return provision.CheckResult{Satisfied: false, Reason: mf.program + " not running (workers: running)", Changes: st.changes(s)}, nil
			}
		}
	}
	return provision.CheckResult{Satisfied: true, Reason: "site config in place; nginx and php-fpm valid"}, nil
}

// plannedRemovals probes every remove-entry in mfs and returns a
// "remove: <path>" line for each berth-managed file actually present — the
// deletions Apply will really perform (an absent or foreign file is skipped
// by Apply's guards, so previewing it would lie to the operator).
func plannedRemovals(ctx context.Context, r bssh.Runner, mfs []siteFile) ([]string, error) {
	var out []string
	for _, mf := range mfs {
		if !mf.remove {
			continue
		}
		present, err := managedFilePresent(ctx, r, mf.path)
		if err != nil {
			return nil, err
		}
		if present {
			out = append(out, "remove: "+mf.path)
		}
	}
	return out, nil
}

// changes is the plan site.Check reports when unsatisfied. Starting
// programs is listed only when some site resolves to workers: running — on
// a dormant host berth never starts one, so the line would misdescribe the
// run.
func (site) changes(s *config.Server) []string {
	out := []string{
		"write per-site nginx server block + enable it",
		"write per-site FPM pool (own user + socket)",
		"write per-site supervisor programs (worker + daemons) and remove orphans",
	}
	if s.AnyWorkersRunning() {
		out = append(out, "start workers: running programs that are not RUNNING")
	}
	out = append(out,
		"reconcile per-site scheduler cron (install or remove)",
		"remove orphan vhosts/pools/scheduler crons of sites no longer in the config",
		"write global logrotate fragment",
		"reconcile the global Cloudflare origin-lockdown snippet (write or remove)",
	)
	// A lingering catch-all with the knob off is previewed by plannedRemovals.
	if s.Nginx.RejectUnknownHosts {
		out = append(out, defaultServerChange)
	}
	return out
}

func (st site) Apply(ctx context.Context, rc provision.RunCtx, s *config.Server, r bssh.Runner) error {
	// Discover the removed-site orphans up front (read-only, so it may precede
	// the stamp invalidation) and classify them by owning unit: each class is
	// deleted inside its unit's invalidate→mutate→validate→reload→mark window.
	// The managedFilePresent guard already ran inside discovery this same call —
	// removal goes by the discovered absolute paths only.
	orphans, err := orphanSiteFiles(ctx, r, s)
	if err != nil {
		return err
	}
	var orphanVhosts, orphanPools, orphanCrons []string
	for _, o := range orphans {
		switch {
		case strings.HasPrefix(o.path, "/etc/nginx/sites-available/"):
			orphanVhosts = append(orphanVhosts, o.path)
		case strings.HasPrefix(o.path, fpmPoolDir(s.PHP.Version)+"/"):
			orphanPools = append(orphanPools, o.path)
		default:
			orphanCrons = append(orphanCrons, o.path)
		}
	}

	// Invalidate nginx's reload stamp before the first nginx-config mutation
	// (the cloudflare snippet, the catch-all or a vhost): from here until
	// markReloaded after the successful reload in step 3, a crash leaves no
	// stamp and the next run reconciles with one reload.
	if err := invalidateReloaded(ctx, r, "nginx"); err != nil {
		return err
	}

	// 0) When cloudflare_only is active, write the global geo/realip snippet BEFORE
	//    the per-site vhosts so $berth_cloudflare is defined when nginx -t validates a
	//    guarded vhost. (The disabled-state removal happens AFTER the vhosts are
	//    rewritten unguarded — step 2 below — so the geo outlives the last vhost
	//    that references it.)
	if s.AnyCloudflareOnly() {
		cf, err := renderCloudflareConf()
		if err != nil {
			return err
		}
		if err := writeManagedFile(ctx, r, rc.Force, bssh.FileSpec{
			Path: cloudflareConfPath, Content: cf, Owner: "root", Group: "root", Mode: 0o644, Sudo: true,
		}); err != nil {
			return fmt.Errorf("write %s: %w", cloudflareConfPath, err)
		}
	}

	// 0b) nginx.reject_unknown_hosts off: drift-remove a berth-managed catch-all
	//     (never a foreign conf.d file, even with --force) BEFORE the vhosts are
	//     rewritten: the owner vhost regains the QUIC `reuseport` below, and the
	//     two must never sit on disk together — a restart before the next run
	//     would fail on the duplicate listen option.
	if !s.Nginx.RejectUnknownHosts {
		present, err := managedFilePresent(ctx, r, nginxDefaultServerPath)
		if err != nil {
			return err
		}
		if present {
			if res, err := r.Run(ctx, "rm -f "+shQuote(nginxDefaultServerPath), nil); err != nil {
				return err
			} else if res.ExitCode != 0 {
				return fmt.Errorf("remove %s: %s", nginxDefaultServerPath, res.Stderr)
			}
		}
	}

	// 1) Per-site nginx server blocks (cert-aware per cert unit) + enable.
	for _, site := range s.Sites {
		conf, err := renderSiteNginx(ctx, r, s, site)
		if err != nil {
			return fmt.Errorf("render nginx config for %s: %w", site.Domain, err)
		}
		if err := writeManagedFile(ctx, r, rc.Force, bssh.FileSpec{
			Path: nginxAvailablePath(site.Domain), Content: conf,
			Owner: "root", Group: "root", Mode: 0o644, Sudo: true,
		}); err != nil {
			return fmt.Errorf("write nginx config for %s: %w", site.Domain, err)
		}
		link := fmt.Sprintf("ln -sfn %s %s", shQuote(nginxAvailablePath(site.Domain)), shQuote(nginxEnabledPath(site.Domain)))
		if res, err := r.Run(ctx, link, nil); err != nil {
			return err
		} else if res.ExitCode != 0 {
			return fmt.Errorf("enable nginx site %s: %s", site.Domain, res.Stderr)
		}
	}

	// 2) cloudflare_only disabled: the vhosts above are already rewritten
	//    without the guard, so validation passes without the geo — drift-remove
	//    a lingering berth-managed snippet (guarded so a foreign conf.d file is
	//    never clobbered) BEFORE the validate+reload: under the transactional
	//    reload stamp no nginx-config mutation may follow the mark in step 3.
	//    The geo still outlives every vhost that referenced it — the removal
	//    runs only after step 1 rewrote them all unguarded.
	if !s.AnyCloudflareOnly() {
		present, err := managedFilePresent(ctx, r, cloudflareConfPath)
		if err != nil {
			return err
		}
		if present {
			if res, err := r.Run(ctx, "rm -f "+shQuote(cloudflareConfPath), nil); err != nil {
				return err
			} else if res.ExitCode != 0 {
				return fmt.Errorf("remove %s: %s", cloudflareConfPath, res.Stderr)
			}
		}
	}

	// Orphan vhosts: the site left the config. The disposition check runs
	// FIRST and deletes NOTHING when the enabled entry exists but is not
	// berth's symlink to this vhost (a foreign file, hardlink or repointed
	// link — exit 3): nginx -t is perfectly happy with such a leftover, so it
	// would keep serving the removed site silently forever. Because the
	// berth-marked available file SURVIVES that refusal, discovery re-finds
	// the orphan on every later run and both Check and Apply repeat the same
	// actionable error — a stable loud failure, not a one-shot one. When the
	// entry is ours (or absent/dangling), link and file are removed together.
	for _, p := range orphanVhosts {
		link := nginxEnabledPath(strings.TrimPrefix(p, "/etc/nginx/sites-available/"))
		cmd := "if [ -e " + shQuote(link) + " ] && ! { [ -L " + shQuote(link) + " ] && [ " + shQuote(link) + " -ef " + shQuote(p) + " ]; }; then exit 3; fi; if [ -L " + shQuote(link) + " ]; then rm -f " + shQuote(link) + "; fi; rm -f " + shQuote(p)
		if res, err := r.Run(ctx, cmd, nil); err != nil {
			return err
		} else if res.ExitCode == 3 {
			return fmt.Errorf("orphan vhost %s: enabled entry %s is a foreign file or hardlink, not berth's symlink — remove it manually; nginx keeps serving the removed site otherwise (the berth-marked vhost file is kept so every run repeats this error)", p, link)
		} else if res.ExitCode != 0 {
			return fmt.Errorf("remove orphan vhost %s: %s", p, res.Stderr)
		}
	}

	// 2b) nginx.reject_unknown_hosts on: write the catch-all LAST in the nginx
	//     write set — after every vhost (and orphan vhost) gave up the QUIC
	//     `reuseport`, so the disk never holds two listeners claiming it — and
	//     before the single nginx -t that validates the coordinated change.
	if s.Nginx.RejectUnknownHosts {
		ds, err := renderDefaultServer(s)
		if err != nil {
			return err
		}
		if err := writeManagedFile(ctx, r, rc.Force, bssh.FileSpec{
			Path: nginxDefaultServerPath, Content: ds, Owner: "root", Group: "root", Mode: 0o644, Sudo: true,
		}); err != nil {
			return fmt.Errorf("write %s: %w", nginxDefaultServerPath, err)
		}
	}

	// 3) Validate the whole nginx configuration BEFORE reloading, then stamp:
	//    the running nginx now postdates every vhost written above.
	if res, err := r.Run(ctx, "nginx -t", nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		// Terminal diagnosis: php/nginx defer unit-validation failures here
		// (P13), and this step just re-rendered every site-owned vhost — the
		// validator's path points at an unmanaged file, unit config owned by
		// an earlier berth step, certificate state, or a berth template bug.
		return fmt.Errorf("nginx -t failed, refusing to reload: %s — berth just re-rendered every site-owned vhost, so inspect the file the validator names (an unmanaged file, unit config owned by an earlier berth step, certificate state, or a berth template bug); fix or remove it", res.Stderr)
	}
	if res, err := r.Run(ctx, "systemctl reload nginx", nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("reload nginx: %s", res.Stderr)
	}
	if err := markReloaded(ctx, r, "nginx"); err != nil {
		return err
	}

	// 4) Per-site FPM pools (each its own user + socket), a separate unit with
	//    its own invalidate/mark pair. Disable the stock www pool first so it
	//    cannot answer on a shared socket.
	if err := invalidateReloaded(ctx, r, fpmService(s)); err != nil {
		return err
	}
	disableWWW := fmt.Sprintf("test -f %[1]s && mv -f %[1]s %[1]s.disabled || true", shQuote(defaultFPMPoolPath(s)))
	if _, err := r.Run(ctx, disableWWW, nil); err != nil {
		return err
	}
	for _, site := range s.Sites {
		pool, err := renderFPMPool(s, site)
		if err != nil {
			return fmt.Errorf("render FPM pool for %s: %w", site.Domain, err)
		}
		if err := writeManagedFile(ctx, r, rc.Force, bssh.FileSpec{
			Path: fpmPoolPath(s.PHP.Version, site.Domain), Content: pool,
			Owner: "root", Group: "root", Mode: 0o644, Sudo: true,
		}); err != nil {
			return fmt.Errorf("write FPM pool for %s: %w", site.Domain, err)
		}
	}
	// Orphan pools (removed sites): deleted inside the FPM window so the
	// validate+reload below stop the orphan's workers in the same transaction.
	for _, p := range orphanPools {
		if res, err := r.Run(ctx, "rm -f "+shQuote(p), nil); err != nil {
			return err
		} else if res.ExitCode != 0 {
			return fmt.Errorf("remove orphan FPM pool %s: %s", p, res.Stderr)
		}
	}
	if res, err := r.Run(ctx, "php-fpm"+s.PHP.Version+" -t", nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		// Terminal diagnosis — same contract as the nginx -t failure above.
		return fmt.Errorf("php-fpm%s -t failed, refusing to reload: %s — berth just re-rendered every site-owned pool, so inspect the file the validator names (an unmanaged file, unit config owned by an earlier berth step, or a berth template bug); fix or remove it", s.PHP.Version, res.Stderr)
	}
	if res, err := r.Run(ctx, "systemctl reload "+fpmService(s), nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("reload %s: %s", fpmService(s), res.Stderr)
	}
	// No FPM-config mutation follows (supervisor/cron/logrotate below belong
	// to other units), so the stamp may bless the running pools.
	if err := markReloaded(ctx, r, fpmService(s)); err != nil {
		return err
	}

	// Scheduler crons are inert without the daemon; ensure it before writing them.
	if anySchedulerEnabled(s) {
		if err := ensureCron(ctx, r); err != nil {
			return err
		}
	}

	// 5) Per-site Supervisor worker (iff queue enabled) + daemons, then
	//    6) guarded scheduler cron. startProgs collects the workers: running
	//    programs Apply must see RUNNING once supervisord has loaded them.
	var startProgs []string
	for _, site := range s.Sites {
		autostart, err := programsAutostart(ctx, r, s, site)
		if err != nil {
			return err
		}
		if s.WorkersRunning(site) && len(s.SiteProgramNames(site)) > 0 && !autostart {
			rc.Warnf("%s: workers: running is set, but %s/current does not exist yet — programs stay dormant; run provision again after the first deploy", site.Domain, site.DeployPath)
		}
		if autostart {
			startProgs = append(startProgs, s.SiteProgramNames(site)...)
		}
		if s.QueueEnabled(site) {
			prog := programName(site.Domain)
			worker, err := renderSupervisorProgram(prog, queueCommand(s, site), queueNumprocs(site), s.SiteUser(site), site.DeployPath, autostart)
			if err != nil {
				return fmt.Errorf("render supervisor worker for %s: %w", site.Domain, err)
			}
			if err := writeSupervisorProgram(ctx, rc, r, site.Domain, prog, supervisorProgramPath(site.Domain), worker, autostart); err != nil {
				return fmt.Errorf("write supervisor worker for %s: %w", site.Domain, err)
			}
		}
		for _, d := range site.Daemons {
			prog := daemonProgramName(site.Domain, d.Name)
			body, err := renderSupervisorProgram(prog, d.Command, daemonNumprocs(d), s.SiteUser(site), site.DeployPath, autostart)
			if err != nil {
				return fmt.Errorf("render daemon %s for %s: %w", d.Name, site.Domain, err)
			}
			if err := writeSupervisorProgram(ctx, rc, r, site.Domain, prog, daemonProgramPath(site.Domain, d.Name), body, autostart); err != nil {
				return fmt.Errorf("write daemon %s for %s: %w", d.Name, site.Domain, err)
			}
		}
		if s.SchedulerEnabled(site) {
			cron, err := renderCron(s, site)
			if err != nil {
				return fmt.Errorf("render scheduler cron for %s: %w", site.Domain, err)
			}
			if err := writeManagedFile(ctx, r, rc.Force, bssh.FileSpec{
				Path: cronPath(site.Domain), Content: cron,
				Owner: "root", Group: "root", Mode: 0o644, Sudo: true,
			}); err != nil {
				return fmt.Errorf("write scheduler cron for %s: %w", site.Domain, err)
			}
		} else {
			// Scheduler disabled: drift-remove a berth-managed cron (never a foreign file).
			present, err := managedFilePresent(ctx, r, cronPath(site.Domain))
			if err != nil {
				return err
			}
			if present {
				if res, err := r.Run(ctx, "rm -f "+shQuote(cronPath(site.Domain)), nil); err != nil {
					return err
				} else if res.ExitCode != 0 {
					return fmt.Errorf("remove scheduler cron for %s: %s", site.Domain, res.Stderr)
				}
			}
		}
	}

	// Orphan scheduler crons (removed sites): no unit window — /etc/cron.d
	// drop-ins take effect on removal by themselves.
	for _, p := range orphanCrons {
		if res, err := r.Run(ctx, "rm -f "+shQuote(p), nil); err != nil {
			return err
		} else if res.ExitCode != 0 {
			return fmt.Errorf("remove orphan scheduler cron %s: %s", p, res.Stderr)
		}
	}

	// Global orphan removal: rm berth-managed supervisor program files no site
	// desires (never a foreign/unmanaged file). removedOrphan is declared at
	// function scope so the reload below can see it after the block closes.
	removedOrphan := false
	{
		desired := desiredProgramPaths(s)
		progs, err := listSupervisorPrograms(ctx, r)
		if err != nil {
			return err
		}
		for _, p := range progs {
			if desired[p] {
				continue
			}
			present, err := managedFilePresent(ctx, r, p)
			if err != nil {
				return err
			}
			if present {
				if res, err := r.Run(ctx, "rm -f "+shQuote(p), nil); err != nil {
					return err
				} else if res.ExitCode != 0 {
					return fmt.Errorf("remove orphan supervisor program %s: %s", p, res.Stderr)
				}
				removedOrphan = true
			}
		}
	}

	// Register/refresh the program set with the running supervisord so the deployer
	// can drive it (start/restart). Without this the conf is on disk but supervisord
	// never loaded it; update leaves autostart=false workers STOPPED, never started
	// (workers: running programs are brought up at the end of Apply).
	if s.NeedsSupervisor() {
		// No presence guard here (unlike the orphan branch below): when programs are
		// desired, the supervisor step runs before site on a full pipeline and has
		// already installed+enabled supervisord, so it is present. (`--only site` is
		// documented as not perfectly isolated; there a missing supervisord surfaces
		// as a loud Apply error, which is the correct signal for a partial run.)
		if err := supervisorReload(ctx, r); err != nil {
			return err
		}
	} else if removedOrphan {
		// No desired programs, but a stale one was removed: unload it from
		// supervisord too — whenever supervisord is RUNNING (an active but
		// boot-disabled daemon would otherwise keep executing the removed
		// site's worker; enablement stays the supervisor step's business).
		// A non-zero probe exit just means absent (skip); a transport error
		// propagates like any Apply command.
		up, err := serviceActive(ctx, r, "supervisor")
		if err != nil {
			return err
		}
		if up {
			if err := supervisorReload(ctx, r); err != nil {
				return err
			}
		}
	}

	// 7) Global logrotate fragment for FPM + supervisor logs (one file, globs).
	lr, err := renderLogrotate()
	if err != nil {
		return err
	}
	if err := writeManagedFile(ctx, r, rc.Force, bssh.FileSpec{
		Path: logrotatePath, Content: lr, Owner: "root", Group: "root", Mode: 0o644, Sudo: true,
	}); err != nil {
		return fmt.Errorf("write %s: %w", logrotatePath, err)
	}
	if res, err := r.Run(ctx, "logrotate -d "+shQuote(logrotatePath), nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("logrotate -d failed for %s: %s", logrotatePath, res.Stderr)
	}

	// 8) workers: running — every program supervisord loaded with
	//    autostart=true above must be RUNNING. Last on purpose: whether it
	//    stays up depends on the deployed application, so every file this
	//    step owns has converged before a broken release can fail the step.
	for _, prog := range startProgs {
		if err := ensureProgramRunning(ctx, r, prog); err != nil {
			return err
		}
	}
	return nil
}
