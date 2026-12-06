package steps

import (
	"context"
	"fmt"

	"github.com/robsonek/berth/internal/config"
	"github.com/robsonek/berth/internal/provision"
	bssh "github.com/robsonek/berth/internal/ssh"
	"github.com/robsonek/berth/internal/templates"
)

type nginx struct{}

func Nginx() provision.Step { return nginx{} }

func (nginx) Name() string       { return "nginx" }
func (nginx) Requires() []string { return []string{"base"} }

// nginxConfPath is nginx's main config. The nginx.org package ships it with
// `user nginx;`, but berth's permission model (deploy_path group www-data, FPM
// socket owned by www-data) assumes nginx workers run as www-data — as Debian's
// package does. For the nginx.org source berth reconciles the worker user back
// to www-data so nginx can traverse deploy_path and connect to the FPM socket.
const nginxConfPath = "/etc/nginx/nginx.conf"

// Stock catch-all server blocks berth disables so they cannot answer unmatched
// :80 traffic: Debian ships sites-enabled/default, nginx.org ships
// conf.d/default.conf.
const (
	debianDefaultSite   = "/etc/nginx/sites-enabled/default"
	nginxOrgDefaultConf = "/etc/nginx/conf.d/default.conf"
)

// nginxBridgePath/nginxBridgeContent are the managed conf.d include bridging
// nginx.org's layout to Debian's sites-enabled/ (single source for Check's
// drift probe and Apply's write, so they can never disagree).
const nginxBridgePath = "/etc/nginx/conf.d/berth-sites.conf"

func nginxBridgeContent() []byte {
	return []byte(managedMarker + "\ninclude /etc/nginx/sites-enabled/*;\n")
}

// nginxGzipPath is the managed http-context drop-in that compresses text
// responses — dynamic PHP output (HTML, JSON) included, not only the static
// /build/assets/ location the vhosts compress themselves. Written iff
// nginx.gzip is on (the default), drift-removed otherwise (guarded: a foreign
// file at the path is never clobbered). conf.d is included in the http
// context by both supported sources' nginx.conf, like the cloudflare snippet;
// its shape leaves out whatever nginx.conf already sets there (nginxconf.go).
const nginxGzipPath = "/etc/nginx/conf.d/berth-gzip.conf"

// nginxConfHTTPDirectives reads nginx.conf and returns the directives set
// directly in its http block (nginxHTTPDirectives): Debian's stock carries
// `gzip on;` there with the tuning commented out, nginx.org's ships `gzip`
// commented out. A missing nginx.conf (fresh host) reads as no directives;
// Apply reads only after the package install, so that answer never shapes
// a written file.
func nginxConfHTTPDirectives(ctx context.Context, r bssh.Runner) (map[string][]string, error) {
	res, err := r.Run(ctx, "cat "+shQuote(nginxConfPath), nil)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, nil
	}
	return nginxHTTPDirectives(res.Stdout), nil
}

// renderNginxGzip renders the gzip drop-in in the given shape.
func renderNginxGzip(shape nginxGzipShape) ([]byte, error) {
	return templates.Render("nginx_gzip.conf.tmpl", shape)
}

// desiredNginxGzip is the drop-in content for THIS host: nginx.conf's
// http-level directives decide the shape (nginxGzipShapeFor), so Check and
// Apply can never disagree about it, and the drop-in never repeats a
// directive nginx.conf already sets — a repeat is a duplicate nginx -t
// rejects, which would otherwise surface as a validator failure deferred to
// the site step. An operator's http-level `gzip off;` is refused here with
// the two ways out.
func desiredNginxGzip(ctx context.Context, r bssh.Runner) ([]byte, error) {
	http, err := nginxConfHTTPDirectives(ctx, r)
	if err != nil {
		return nil, err
	}
	shape, err := nginxGzipShapeFor(http)
	if err != nil {
		return nil, err
	}
	return renderNginxGzip(shape)
}

// checkNginxGzip classifies the gzip drop-in against the knob. On: the
// rendered content must be present (a foreign file refuses unless --force —
// the standard managed-file policy). Off: a lingering berth-managed file is
// drift for Apply to remove; a foreign file or none is converged, and
// nginx.conf is not read (nothing to render).
func checkNginxGzip(ctx context.Context, rc provision.RunCtx, s *config.Server, r bssh.Runner) (bool, error) {
	if !s.Nginx.GzipEnabled() {
		present, err := managedFilePresent(ctx, r, nginxGzipPath)
		if err != nil {
			return false, err
		}
		return !present, nil
	}
	want, err := desiredNginxGzip(ctx, r)
	if err != nil {
		return false, err
	}
	state, err := checkManagedFile(ctx, r, nginxGzipPath, want)
	if err != nil {
		return false, err
	}
	return managedFileSatisfied(state, nginxGzipPath, rc.Force)
}

// ensureNginxGzip is checkNginxGzip's write path: render-and-write under the
// drift policy when the knob is on, guarded removal of a berth-managed file
// when it is off. Runs after the package install (nginx.conf must exist for
// the shape read) and before the validate+reload.
func ensureNginxGzip(ctx context.Context, rc provision.RunCtx, s *config.Server, r bssh.Runner) error {
	if !s.Nginx.GzipEnabled() {
		present, err := managedFilePresent(ctx, r, nginxGzipPath)
		if err != nil {
			return err
		}
		if !present {
			return nil
		}
		if res, err := r.Run(ctx, "rm -f "+shQuote(nginxGzipPath), nil); err != nil {
			return err
		} else if res.ExitCode != 0 {
			return fmt.Errorf("remove %s: %s", nginxGzipPath, res.Stderr)
		}
		return nil
	}
	want, err := desiredNginxGzip(ctx, r)
	if err != nil {
		return err
	}
	if err := writeManagedFile(ctx, r, rc.Force, bssh.FileSpec{
		Path: nginxGzipPath, Content: want,
		Owner: "root", Group: "root", Mode: 0o644, Sudo: true,
	}); err != nil {
		return fmt.Errorf("write nginx gzip drop-in: %w", err)
	}
	return nil
}

// nginxOwnedConfigFiles are the config files this step's Apply lays down or
// rewrites, probed against the reload stamp: nginx.conf always (the package
// ships it; the worker-user sed rewrites it for source=nginx), plus the conf.d
// sites bridge for source=nginx and the gzip drop-in while nginx.gzip is on.
// The stock-default removals and the gzip-off sweep need no entry — a removed
// path can never be newer than the stamp.
func nginxOwnedConfigFiles(s *config.Server) []string {
	files := []string{nginxConfPath}
	if _, useOrg := nginxUpstream(s); useOrg {
		files = append(files, nginxBridgePath)
	}
	if s.Nginx.GzipEnabled() {
		files = append(files, nginxGzipPath)
	}
	return files
}

func (n nginx) Check(ctx context.Context, rc provision.RunCtx, s *config.Server, r bssh.Runner) (provision.CheckResult, error) {
	// The gzip drop-in is classified FIRST and unconditionally — ahead of the
	// installed/running probes — so a foreign file at its path refuses
	// (unless --force) on a fresh host too, before Apply could reach the
	// write. (Mirrors base's unconditional 20auto-upgrades pre-check.) The
	// nginx.conf read that shapes the render comes first of all.
	gzipOK, err := checkNginxGzip(ctx, rc, s, r)
	if err != nil {
		return provision.CheckResult{}, err
	}
	nginxRepo, useOrg := nginxUpstream(s)
	installed, err := pkgInstalled(ctx, r, "nginx")
	if err != nil {
		return provision.CheckResult{}, err
	}
	// The installed nginx must load OpenSSL 3.5+ (hybrid post-quantum TLS key
	// exchange, nginxtls.go). A shortfall is reported, not refused: Apply's
	// install may cure it, and Apply refuses whatever it cannot.
	opensslShortfall := ""
	if installed {
		if opensslShortfall, err = nginxOpenSSLShortfall(ctx, r); err != nil {
			return provision.CheckResult{}, err
		}
	}
	up, err := serviceUp(ctx, r, "nginx")
	if err != nil {
		return provision.CheckResult{}, err
	}
	// When nginx.org is the configured source, its repo must be converged
	// (managed byte-exact list + exact pinned keyring, so a source switch or
	// repo drift re-triggers Apply) and its worker user must be reconciled to
	// www-data (so berth's www-data-based permission model holds).
	sourceOK, userOK, bridgeOK, sweepOK := true, true, true, true
	if useOrg {
		sourceOK, err = ownRepoUpToDate(ctx, r, nginxRepo, rc.Force)
		if err != nil {
			return provision.CheckResult{}, err
		}
		userOK, err = nginxRunsAsWWWData(ctx, r)
		if err != nil {
			return provision.CheckResult{}, err
		}
		// The sites bridge must be the berth-managed one: without it nginx.org's
		// nginx never loads sites-enabled/, so a missing/drifted bridge is
		// unsatisfied drift and a foreign file aborts unless --force.
		state, err := checkManagedFile(ctx, r, nginxBridgePath, nginxBridgeContent())
		if err != nil {
			return provision.CheckResult{}, err
		}
		bridgeOK, err = managedFileSatisfied(state, nginxBridgePath, rc.Force)
		if err != nil {
			return provision.CheckResult{}, err
		}
	} else {
		// Stock source: a berth-owned nginx.org list lingering from an earlier
		// upstream provision is drift; Apply removes it (E1).
		lingers, err := ownRepoLingers(ctx, r, nginxRepo)
		if err != nil {
			return provision.CheckResult{}, err
		}
		sweepOK = !lingers
	}
	// The stock catch-all sites must be disabled.
	defaultsDisabled, err := stockDefaultsDisabled(ctx, r)
	if err != nil {
		return provision.CheckResult{}, err
	}
	if !(installed && up && sourceOK && userOK && bridgeOK && defaultsDisabled && sweepOK && gzipOK) || opensslShortfall != "" {
		reason := "nginx not installed, not running, not from the configured source, worker user not www-data, stock default site still enabled, a lingering nginx.org repo awaits removal, or the gzip drop-in is missing, stale or lingering"
		changes := n.changes(s)
		if opensslShortfall != "" {
			// Also in Changes: status --drift shows a step's Changes, not its
			// Reason, and the planned list alone reads the same as gzip drift.
			reason = opensslShortfall
			changes = append([]string{"fix: " + opensslShortfall}, changes...)
		}
		return provision.CheckResult{
			Satisfied: false,
			Reason:    reason,
			Changes:   changes,
		}, nil
	}
	// The RUNNING nginx must postdate the core config this step owns: a crash
	// between Apply's writes and its final reload leaves the daemon on the old
	// config forever while every byte-level probe above reads converged. Probed
	// only once everything else is satisfied — any drift above re-runs Apply,
	// which always ends with a reload + fresh stamp. serviceUp above is the
	// liveness probe reloadedSince requires.
	loaded, err := reloadedSince(ctx, r, "nginx", nginxOwnedConfigFiles(s)...)
	if err != nil {
		return provision.CheckResult{}, err
	}
	if !loaded {
		return provision.CheckResult{
			Satisfied: false,
			Reason:    "running nginx predates its managed core config (reload pending)",
			Changes:   n.changes(s),
		}, nil
	}
	gzipState := "; gzip drop-in in place"
	if !s.Nginx.GzipEnabled() {
		gzipState = "; gzip not managed (nginx.gzip: false)"
	}
	return provision.CheckResult{Satisfied: true, Reason: "nginx installed and running from the " + s.Nginx.Source + " source (worker user www-data); stock default sites disabled" + gzipState}, nil
}

func (nginx) changes(s *config.Server) []string {
	out := []string{"install nginx (" + s.Nginx.Source + ")", "require nginx to load OpenSSL 3.5+ (hybrid post-quantum TLS key exchange)", "run workers as www-data", "disable stock default site(s)"}
	if s.Nginx.GzipEnabled() {
		out = append(out, "write gzip drop-in "+nginxGzipPath)
	} else {
		out = append(out, "remove "+nginxGzipPath+" if berth-managed")
	}
	out = append(out, "systemctl enable nginx, then start or reload once nginx -t passes")
	if _, useOrg := nginxUpstream(s); !useOrg {
		out = append(out, "remove lingering nginx.org repo if berth-owned")
	}
	return out
}

// nginxRunsAsWWWData reports whether nginx.conf sets the worker user to www-data.
func nginxRunsAsWWWData(ctx context.Context, r bssh.Runner) (bool, error) {
	res, err := r.Run(ctx, "grep -qE '^[[:space:]]*user[[:space:]]+www-data;' "+nginxConfPath, nil)
	if err != nil {
		return false, err
	}
	return res.ExitCode == 0, nil
}

// stockDefaultsDisabled reports whether neither stock catch-all server block is
// present.
func stockDefaultsDisabled(ctx context.Context, r bssh.Runner) (bool, error) {
	for _, p := range []string{debianDefaultSite, nginxOrgDefaultConf} {
		exists, err := fileExists(ctx, r, p)
		if err != nil {
			return false, err
		}
		if exists {
			return false, nil
		}
	}
	return true, nil
}

func (nginx) Apply(ctx context.Context, rc provision.RunCtx, s *config.Server, r bssh.Runner) error {
	nginxRepo, useOrg := nginxUpstream(s)
	// The write path re-classifies via ensureOwnRepo (never a bare EnsureRepo:
	// Apply often runs for unrelated drift, and the raw call would overwrite a
	// foreign list without --force).
	if useOrg {
		if err := ensureOwnRepo(ctx, rc, r, nginxRepo); err != nil {
			return fmt.Errorf("add nginx.org repo: %w", err)
		}
	} else if err := removeOwnRepo(ctx, rc, r, nginxRepo); err != nil {
		return fmt.Errorf("remove lingering nginx.org repo: %w", err)
	}
	// Invalidate nginx's reload stamp before the package transaction, not just
	// before the config mutations this step performs itself (bridge write /
	// worker-user sed / stock-default removal): apt can mutate the unit's
	// config too (conffiles, maintainer scripts). From here until markReloaded
	// after the successful reload below, a crash leaves no stamp and the next
	// run reconciles with one reload.
	if err := invalidateReloaded(ctx, r, "nginx"); err != nil {
		return err
	}
	if err := upstreamInstall(s, useOrg)(ctx, r, "nginx"); err != nil {
		return fmt.Errorf("install nginx: %w", err)
	}
	// Right after the install and before any start/reload berth issues: an
	// nginx that does not load OpenSSL 3.5+ (no hybrid post-quantum key
	// exchange) is refused here, ahead of the P13 deferral and the stamp. The
	// package's own maintainer scripts may already have started or upgraded
	// it; the refusal stops the run before berth writes, validates or
	// (re)loads anything, and the error names the binary to replace.
	if err := requireNginxOpenSSL(ctx, r); err != nil {
		return err
	}
	if useOrg {
		if err := bridgeNginxSitesLayout(ctx, r, rc.Force); err != nil {
			return err
		}
		if err := ensureNginxWorkerUser(ctx, r); err != nil {
			return err
		}
	}
	if err := disableStockDefaults(ctx, r); err != nil {
		return err
	}
	if err := ensureNginxGzip(ctx, rc, s, r); err != nil {
		return err
	}
	// Enable WITHOUT starting: enablement does not depend on config validity,
	// while `enable --now` on a dead nginx with a broken vhost would fail on
	// the start before the validation below could defer the failure to the
	// site step (the unit-validation deadlock, P13). Start/reload happen only
	// after -t passes.
	if res, err := r.Run(ctx, "systemctl enable nginx", nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("enable nginx: %s", res.Stderr)
	}
	if res, err := r.Run(ctx, "nginx -t", nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		// -t validates the WHOLE unit while this step's own writes are fixed,
		// known-good content — the failure is a vhost owned by the later site
		// step or a foreign file. No blame differential here (unlike php):
		// removing the sites bridge would unload sites-enabled/* entirely and
		// misattribute a vhost fault to berth's own file. On a full run,
		// defer: skip start/reload/stamp (the stamp stays invalidated, so
		// Check keeps reporting honestly) and let site re-render its vhosts,
		// validate and reload — its shared unit stamp blesses this step's
		// files too. Under --only site never runs, so deferring would report
		// Applied with the old config still serving: fail hard instead.
		if !rc.FullRun {
			return fmt.Errorf("nginx -t failed after disabling stock defaults: %s — if the failure points at a vhost under /etc/nginx/sites-available/, fix or remove that file, or run a full provision (no --only) so the site step can re-render its vhosts", res.Stderr)
		}
		rc.Warnf("nginx -t fails (validator says: %s); berth's own nginx files are fixed content, so the failure is most likely a vhost under /etc/nginx/sites-available/ or a foreign conf.d file (or a gzip directive that nginx.conf and %s both set — a duplicate nginx rejects); skipping the nginx reload — the site step will re-render its vhosts, validate and reload", res.Stderr, nginxGzipPath)
		return nil
	}
	active, err := serviceActive(ctx, r, "nginx")
	if err != nil {
		return err
	}
	if !active {
		// A dead nginx cannot be reloaded; start it (config just validated).
		if res, err := r.Run(ctx, "systemctl start nginx", nil); err != nil {
			return err
		} else if res.ExitCode != 0 {
			return fmt.Errorf("start nginx: %s", res.Stderr)
		}
	} else {
		// Reload so a disabled default site stops answering on an
		// already-running nginx.
		if res, err := r.Run(ctx, "systemctl reload nginx", nil); err != nil {
			return err
		} else if res.ExitCode != 0 {
			return fmt.Errorf("reload nginx: %s", res.Stderr)
		}
	}
	// No nginx-config mutation follows (every write/removal above precedes the
	// validate+start/reload), so the stamp may bless the running config.
	return markReloaded(ctx, r, "nginx")
}

// disableStockDefaults idempotently removes the Debian default-site symlink and
// renames nginx.org's conf.d/default.conf (renamed, not deleted, so it is
// recoverable on a reused host).
func disableStockDefaults(ctx context.Context, r bssh.Runner) error {
	if res, err := r.Run(ctx, "rm -f "+shQuote(debianDefaultSite), nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("disable %s: %s", debianDefaultSite, res.Stderr)
	}
	rename := fmt.Sprintf("test -f %[1]s && mv -f %[1]s %[1]s.disabled || true", shQuote(nginxOrgDefaultConf))
	if _, err := r.Run(ctx, rename, nil); err != nil {
		return err
	}
	return nil
}

// bridgeNginxSitesLayout reconciles the two nginx config layouts: nginx.org's
// nginx.conf includes /etc/nginx/conf.d/*.conf but not Debian's sites-enabled/,
// where berth's site step writes server blocks. It ensures the sites dirs exist
// and drops a managed conf.d include so those server blocks are loaded.
func bridgeNginxSitesLayout(ctx context.Context, r bssh.Runner, force bool) error {
	if res, err := r.Run(ctx, "install -d /etc/nginx/sites-available /etc/nginx/sites-enabled", nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("create nginx sites dirs: %s", res.Stderr)
	}
	if err := writeManagedFile(ctx, r, force, bssh.FileSpec{
		Path: nginxBridgePath, Content: nginxBridgeContent(),
		Owner: "root", Group: "root", Mode: 0o644, Sudo: true,
	}); err != nil {
		return fmt.Errorf("write nginx sites bridge: %w", err)
	}
	return nil
}

// ensureNginxWorkerUser rewrites nginx.conf's `user` directive to www-data
// (idempotent). The nginx.org package defaults to `user nginx;`, which would
// leave workers unable to traverse deploy_path (group www-data) or connect to
// the FPM socket (owned by www-data). The subsequent nginx -t + reload applies
// the new worker credentials.
func ensureNginxWorkerUser(ctx context.Context, r bssh.Runner) error {
	cmd := `sed -ri 's|^[[:space:]]*user[[:space:]]+[^;]*;|user  www-data;|' ` + nginxConfPath
	if res, err := r.Run(ctx, cmd, nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("set nginx worker user to www-data: %s", res.Stderr)
	}
	return nil
}
