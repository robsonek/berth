package steps

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/robsonek/berth/internal/config"
	"github.com/robsonek/berth/internal/provision"
	bssh "github.com/robsonek/berth/internal/ssh"
	"github.com/robsonek/berth/internal/templates"
)

// certRenewWindow is the lead time before expiry within which a certificate is
// treated as needing renewal.
const certRenewWindow = 30 * 24 * time.Hour

// certbotDeployHookPath is the global certbot deploy hook. Certbot runs every
// executable in this directory after EACH successful renewal (of any cert), so
// one managed script covers all present and future certificates on the host.
const certbotDeployHookPath = "/etc/letsencrypt/renewal-hooks/deploy/berth-nginx-reload"

// tlsLineage is one berth-owned Let's Encrypt lineage slated for the orphan
// sweep: its certbot cert name, the berth-webroot DOMAIN names its renewal
// conf references, and the names its [[webroot_map]] lists.
type tlsLineage struct {
	name     string
	webroots []string
	domains  []string
}

// renewalConf is parseRenewalConf's verdict about one lineage. Ownership and
// protection are deliberately separate: only a berth-shaped conf may be swept
// (owned), but ANY webroot reference into berth's namespace — nested,
// trailing-slash or otherwise — still protects the top-level directory it
// lands in, because sweeping that directory would break the surviving
// lineage's next renewal. Retention wins every ambiguity: a false keep costs
// a lingering file, a false delete would destroy a live certificate.
type renewalConf struct {
	owned     bool     // berth-issued: webroot authenticator + >=1 webroot value, ALL exactly one clean level under acmeWebrootBase
	refs      []string // protection roots: first path component under acmeWebrootBase of ANY webroot value (deduped, order of appearance)
	domains   []string // identifiers the conf serves: [[webroot_map]] keys (deduped, order of appearance)
	unbounded bool     // some webroot value covers acmeWebrootBase itself: every webroot dir is potentially referenced
}

// parseRenewalConf classifies a certbot renewal conf. berth issues
// exclusively via `certbot certonly --webroot -w
// /var/www/berth-acme/<domain>`, so an owned conf has authenticator = webroot
// — with NO other authenticator line anywhere; duplicate or contradictory
// evidence reads as foreign — and every webroot value exactly one level under
// acmeWebrootBase after path.Clean (so `..`/`.`/trailing-slash spellings can
// neither smuggle a foreign path into the namespace nor a namespace path out
// of it). Only the authenticator/webroot_path keys and [[webroot_map]]
// entries are consulted — a hook line that merely MENTIONS the namespace
// (renew_hook = ...) must never count as ownership or protection.
func parseRenewalConf(conf string) renewalConf {
	var out renewalConf
	sawWebrootAuth := false // some authenticator line says webroot
	nonWebrootAuth := false // some authenticator line says anything else
	inWebrootMap := false
	sawWebroot := false
	foreignWebroot := false
	seenRef := map[string]bool{}
	seenDomain := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), ","))
		if v == "" {
			return
		}
		sawWebroot = true
		cleaned := path.Clean(v)
		if cleaned == acmeWebrootBase {
			// The namespace root itself: every webroot dir is potentially
			// referenced, so the caller must not sweep ANY of them.
			foreignWebroot = true
			out.unbounded = true
			return
		}
		d, ok := strings.CutPrefix(cleaned, acmeWebrootBase+"/")
		if !ok {
			foreignWebroot = true // fully outside the namespace: no protection root
			return
		}
		// path.Clean left no "."/".." components in the absolute path, so the
		// first component is a real directory name under the namespace.
		first, rest, _ := strings.Cut(d, "/")
		if !seenRef[first] {
			seenRef[first] = true
			out.refs = append(out.refs, first)
		}
		if rest != "" {
			foreignWebroot = true // nested: not berth-shaped, but the top-level dir IS protected
		}
	}
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "[[webroot_map]]":
			inWebrootMap = true
			continue
		case strings.HasPrefix(line, "["):
			inWebrootMap = false
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key = strings.TrimSpace(key); {
		case inWebrootMap:
			if key != "" && !seenDomain[key] {
				seenDomain[key] = true
				out.domains = append(out.domains, key)
			}
			add(val)
		case key == "authenticator":
			if strings.TrimSpace(val) == "webroot" {
				sawWebrootAuth = true
			} else {
				nonWebrootAuth = true
			}
		case key == "webroot_path":
			for _, v := range strings.Split(val, ",") {
				add(v)
			}
		}
	}
	out.owned = sawWebrootAuth && !nonWebrootAuth && sawWebroot && !foreignWebroot && !out.unbounded
	return out
}

// letsencryptArchiveBase roots certbot's archive directories, the
// versioned files every /etc/letsencrypt/live/<name>/*.pem links into.
const letsencryptArchiveBase = "/etc/letsencrypt/archive"

// parseLineageConf is parseRenewalConf for the renewal conf of the lineage
// named name, with one more ownership rule: certbot delete follows the paths
// a conf names, so a conf is berth's only while every path it names is its
// own lineage's — archive_dir = /etc/letsencrypt/archive/<name> and
// cert/privkey/chain/fullchain = /etc/letsencrypt/live/<name>/<file>.pem,
// exactly as certbot writes them. A conf naming another lineage's paths (a
// hand-copied one) is foreign, so the sweep keeps it — deleting it would
// delete that other lineage's files. A missing path line is no evidence
// either way. The rule only ever withdraws ownership: refs and domains are
// parseRenewalConf's, so a retained conf still protects what it references.
func parseLineageConf(name, conf string) renewalConf {
	pc := parseRenewalConf(conf)
	if pc.owned && !renewalPathsAreOwn(name, conf) {
		pc.owned = false
	}
	return pc
}

// renewalPathsAreOwn reports whether every lineage path a renewal conf names
// (outside [[webroot_map]], whose keys are domains, wherever it sits) is the
// one certbot writes for the lineage named name. Values are compared as
// written: any other spelling, even one resolving to the same file, reads as
// foreign — retention wins every ambiguity.
func renewalPathsAreOwn(name, conf string) bool {
	want := map[string]string{
		"archive_dir": letsencryptArchiveBase + "/" + name,
		"cert":        config.LetsEncryptLiveBase + "/" + name + "/cert.pem",
		"privkey":     config.LetsEncryptLiveBase + "/" + name + "/privkey.pem",
		"chain":       config.LetsEncryptLiveBase + "/" + name + "/chain.pem",
		"fullchain":   config.LetsEncryptLiveBase + "/" + name + "/fullchain.pem",
	}
	inWebrootMap := false
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "[[webroot_map]]":
			inWebrootMap = true
			continue
		case strings.HasPrefix(line, "["):
			inWebrootMap = false
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || inWebrootMap {
			continue
		}
		if exp, isPath := want[strings.TrimSpace(key)]; isPath && strings.TrimSpace(val) != exp {
			return false
		}
	}
	return true
}

const letsencryptRenewalDir = "/etc/letsencrypt/renewal"

// listRenewalConfs inventories certbot's renewal directory the way certbot
// itself does (a *.conf glob): -H follows a symlinked renewal dir and the
// listing deliberately has NO -type filter, so symlinked confs are included
// and any exotic *.conf entry that cat cannot read fails the run loudly —
// an invisible lineage must never cost a surviving renewal its webroot.
// Same contract as findRegularFiles otherwise: a missing directory is a
// quiet empty result, a failing find is a loud error.
func listRenewalConfs(ctx context.Context, r bssh.Runner) ([]string, error) {
	cmd := "if [ -d " + shQuote(letsencryptRenewalDir) + " ]; then find -H " +
		shQuote(letsencryptRenewalDir) + " -mindepth 1 -maxdepth 1 -name " + shQuote("*.conf") + "; fi"
	res, err := r.Run(ctx, cmd, nil)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("list %s for orphan discovery: find exited %d: %s", letsencryptRenewalDir, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	var paths []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		if p := strings.TrimSpace(line); p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// certNameBase returns name with certbot's numeric collision suffix stripped
// (kept.example.com-0001 -> kept.example.com); ok is false when the name
// carries no such suffix.
func certNameBase(name string) (base string, ok bool) {
	i := strings.LastIndexByte(name, '-')
	if i <= 0 || i == len(name)-1 {
		return "", false
	}
	for _, c := range name[i+1:] {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	return name[:i], true
}

// tlsOrphans holds the TLS artifacts of sites and alias groups no longer in
// the config: berth-owned Let's Encrypt lineages plus leftover ACME-webroot
// and self-signed directory names (site domains or group keys) in berth's
// namespaces.
type tlsOrphans struct {
	lineages []tlsLineage
	webroots []string
	sslDirs  []string
}

// changes lists the exact sweep actions in Apply's order. Appended to EVERY
// unsatisfied Check result, so a dry-run can never hide the destructive sweep
// behind an earlier certificate drift.
func (o tlsOrphans) changes() []string {
	var out []string
	for _, l := range o.lineages {
		out = append(out, "certbot delete --cert-name "+l.name)
	}
	for _, d := range o.webroots {
		out = append(out, "rm -rf "+acmeWebroot(d))
	}
	for _, d := range o.sslDirs {
		out = append(out, "rm -rf "+selfSignedCertDir(d))
	}
	return out
}

// deferredLineage is an orphan lineage the sweep keeps for now, and the alias
// group whose issuance it waits for.
type deferredLineage struct{ name, key string }

// deferFor withholds from the sweep every orphan lineage that may still be
// the only certificate of an alias group skipped for DNS this run: one whose
// [[webroot_map]] names or webroot references include a name of such a
// group (skipped maps every name of every skipped group to the group's key).
// That is the predecessor of a re-keyed group — reordered, or its first name
// dropped — while the new key cannot be issued yet. The webroots those
// lineages reference stay with them. Retention only: the sweep can only
// shrink, and a run that issues the new key sweeps them as before.
func (o tlsOrphans) deferFor(skipped map[string]string) (tlsOrphans, []deferredLineage) {
	if len(skipped) == 0 || len(o.lineages) == 0 {
		return o, nil
	}
	var deferred []deferredLineage
	keptRefs := map[string]bool{}
	out := tlsOrphans{sslDirs: o.sslDirs}
	for _, l := range o.lineages {
		key := ""
		for _, n := range slices.Concat(l.domains, l.webroots) {
			if k, ok := skipped[n]; ok {
				key = k
				break
			}
		}
		if key == "" {
			out.lineages = append(out.lineages, l)
			continue
		}
		deferred = append(deferred, deferredLineage{name: l.name, key: key})
		for _, d := range l.webroots {
			keptRefs[d] = true
		}
	}
	for _, d := range o.webroots {
		if !keptRefs[d] {
			out.webroots = append(out.webroots, d)
		}
	}
	return out, deferred
}

// tlsNameSets returns the two name sets the orphan sweep keys on. kept names
// what berth renders and creates on the host: every site domain plus every
// alias group's key (config.CertUnits), of every site — SSL or not, since
// appdirs creates a group's ACME webroot either way. Lineages, webroot dirs
// and self-signed dirs survive by a kept name. shield is every site domain
// only — exactly the one desired set the sweep used before alias groups: a
// lineage whose webroot references or [[webroot_map]] keys name a site
// domain stays. A group's later names are deliberately in neither, and a
// group key is not a shield name: nginx only ever reads
// /etc/letsencrypt/live/<key>, so a berth-owned lineage that is neither a
// current key nor a site domain serves nothing berth renders — that is what
// sweeps the old lineage after a group is removed, re-keyed by a reorder or
// by dropping its first name, or after a former site became a later name of
// a group. Without aliases both sets equal the old desired set.
func tlsNameSets(s *config.Server) (kept, shield map[string]bool) {
	kept = make(map[string]bool, len(s.Sites))
	shield = make(map[string]bool, len(s.Sites))
	for _, site := range s.Sites {
		shield[site.Domain] = true
		for _, u := range site.CertUnits() {
			kept[u.Key] = true // the primary unit's key is site.Domain
		}
	}
	return kept, shield
}

// discoverTLSOrphans finds the TLS artifacts left behind by sites and alias
// groups no longer in the config. Every renewal conf is read;
// parseLineageConf decides ownership and extracts berth-webroot references.
// A lineage is swept iff it is berth-owned, its cert name is not a kept name
// (tlsNameSets), the cert name minus certbot's collision suffix (-0001) is
// not a kept name, and no [[webroot_map]] key or webroot reference is a
// shield name. The webroot references of every SURVIVING lineage (kept name,
// shielded, or foreign-but-referencing) are protected from the directory
// sweep — a surviving renewal must keep the directory its challenge lands in
// — and a surviving conf whose webroot value covers the namespace root
// suppresses the webroot-dir sweep entirely (every dir is potentially
// referenced). A webroot dir survives by a kept name or that protection, a
// self-signed dir by a kept name. Directory classes are owned by their
// berth-only namespaces. Retention wins every ambiguity.
func discoverTLSOrphans(ctx context.Context, r bssh.Runner, s *config.Server) (tlsOrphans, error) {
	kept, shield := tlsNameSets(s)
	var o tlsOrphans
	protected := map[string]bool{}
	sweepWebroots := true
	confs, err := listRenewalConfs(ctx, r)
	if err != nil {
		return tlsOrphans{}, err
	}
	for _, p := range confs {
		name := strings.TrimSuffix(strings.TrimPrefix(p, letsencryptRenewalDir+"/"), ".conf")
		res, err := r.Run(ctx, "cat "+shQuote(p), nil)
		if err != nil {
			return tlsOrphans{}, err
		}
		if res.ExitCode != 0 {
			return tlsOrphans{}, fmt.Errorf("read %s for the orphan sweep: cat exited %d: %s", p, res.ExitCode, strings.TrimSpace(res.Stderr))
		}
		pc := parseLineageConf(name, res.Stdout)
		shielded := false
		for _, d := range pc.refs {
			if shield[d] {
				shielded = true
			}
		}
		for _, d := range pc.domains {
			if shield[d] {
				shielded = true
			}
		}
		if base, ok := certNameBase(name); ok && kept[base] {
			shielded = true
		}
		if pc.owned && !kept[name] && !shielded {
			o.lineages = append(o.lineages, tlsLineage{name: name, webroots: pc.refs, domains: pc.domains})
			continue
		}
		// The lineage stays (kept name, shielded, or foreign): the
		// directories it references stay with it. An unbounded reference
		// makes every webroot dir potentially served, so the whole webroot
		// sweep is off for this run. (An orphaned lineage can never be
		// unbounded: unbounded implies not owned, which implies surviving.)
		for _, d := range pc.refs {
			protected[d] = true
		}
		if pc.unbounded {
			sweepWebroots = false
		}
	}
	if sweepWebroots {
		webrootDirs, err := findDirectories(ctx, r, acmeWebrootBase)
		if err != nil {
			return tlsOrphans{}, err
		}
		for _, d := range webrootDirs {
			if name := strings.TrimPrefix(d, acmeWebrootBase+"/"); !kept[name] && !protected[name] {
				o.webroots = append(o.webroots, name)
			}
		}
	}
	sslDirs, err := findDirectories(ctx, r, selfSignedCertBase)
	if err != nil {
		return tlsOrphans{}, err
	}
	for _, d := range sslDirs {
		if name := strings.TrimPrefix(d, selfSignedCertBase+"/"); !kept[name] {
			o.sslDirs = append(o.sslDirs, name)
		}
	}
	return o, nil
}

// renderCertbotDeployHook renders the static nginx validate-then-reload hook.
func renderCertbotDeployHook() ([]byte, error) {
	return templates.Render("certbot_deploy_hook.sh.tmpl", nil)
}

// anyLetsEncrypt reports whether any site wants a Let's Encrypt certificate —
// the only cert mode that uses certbot and therefore needs the renewal hook.
func anyLetsEncrypt(s *config.Server) bool { return config.AnyLetsEncrypt(s) }

// resolveA resolves the A/AAAA records for a host. It is a package-level var so
// tests can stub DNS without a real lookup; production uses the system resolver.
var resolveA = net.LookupHost

type tls struct{}

// TLS obtains and installs a Let's Encrypt certificate via the dedicated ACME
// webroot, then swaps nginx to the 443 server block (design §4, §6.4). It is
// idempotent: a present, non-near-expiry certificate short-circuits Apply.
func TLS() provision.Step { return tls{} }

func (tls) Name() string       { return "tls" }
func (tls) Requires() []string { return []string{"site"} }

func (tls) Check(ctx context.Context, rc provision.RunCtx, s *config.Server, r bssh.Runner) (provision.CheckResult, error) {
	// Orphan discovery runs FIRST and its actions ride along every drift
	// result below: a dry-run must preview the sweep even when an earlier
	// certificate drift would otherwise short-circuit the report.
	orphans, err := discoverTLSOrphans(ctx, r, s)
	if err != nil {
		return provision.CheckResult{}, err
	}
	if len(orphans.lineages) > 0 {
		// Preview exactly the sweep Apply runs: a lineage it defers for a
		// group skipped for DNS (deferFor) is not shown as deleted.
		skipped, err := aliasDNSSkips(ctx, rc, s, r)
		if err != nil {
			return provision.CheckResult{}, err
		}
		orphans, _ = orphans.deferFor(skipped)
	}
	orphanChanges := orphans.changes()
	for _, site := range s.Sites {
		if !site.SSL {
			continue
		}
		// One certificate per cert unit: the site's own domain first (the
		// primary keeps today's probes and plan lines), then each alias group.
		for _, u := range site.CertUnits() {
			found, valid, expired, testCert, err := unitCertStatus(ctx, r, u)
			if err != nil {
				return provision.CheckResult{}, err
			}
			issue, needsReplace, err := unitIssue(rc, u, found, valid, expired, testCert)
			if err != nil {
				return provision.CheckResult{}, err
			}
			if !issue {
				continue
			}
			if u.Alias && u.Mode == "letsencrypt" {
				// Apply refuses to re-issue a lineage berth did not issue.
				refusal, err := foreignAliasLineage(ctx, r, u)
				if err != nil {
					return provision.CheckResult{}, err
				}
				if refusal != "" {
					return provision.CheckResult{Satisfied: false, Reason: refusal, Changes: append([]string{"fix: " + refusal}, orphanChanges...)}, nil
				}
			}
			reason := "no valid certificate for " + u.Key
			changes := []string{"issue " + u.Mode + " certificate for " + u.Key, "install 443 server block"}
			if needsReplace {
				reason = "staging certificate present for " + u.Key + "; will re-issue against production"
				changes = []string{"re-issue production certificate for " + u.Key + " (--force-renewal)", "install 443 server block"}
			}
			return provision.CheckResult{Satisfied: false, Reason: reason, Changes: append(changes, orphanChanges...)}, nil
		}
	}
	// Post-loop tail is ONE accumulator: orphan sweep actions and deploy-hook
	// drift merge into a single unsatisfied result. An orphan-only early
	// return would hide hook drift from a dry-run that Apply then converges.
	var reasons, hookChanges []string
	// Renewal deploy hook: without it a renewed cert lands on disk while nginx
	// keeps serving the old one from memory (expired at ~day 90). Same gate as
	// Apply — anyLetsEncrypt AND certbot installed — so a DNS-skipped box where
	// certbot never got installed cannot flap between the two.
	if anyLetsEncrypt(s) {
		installed, err := pkgInstalled(ctx, r, "certbot")
		if err != nil {
			return provision.CheckResult{}, err
		}
		if installed {
			hook, err := renderCertbotDeployHook()
			if err != nil {
				return provision.CheckResult{}, err
			}
			state, err := checkManagedFile(ctx, r, certbotDeployHookPath, hook)
			if err != nil {
				return provision.CheckResult{}, err
			}
			ok, err := managedFileSatisfied(state, certbotDeployHookPath, rc.Force)
			if err != nil {
				return provision.CheckResult{}, err
			}
			if !ok {
				reasons = append(reasons, "certbot renewal deploy hook missing or out of date")
				hookChanges = append(hookChanges, "install certbot renewal deploy hook (nginx validate + reload)")
			} else {
				// The renewal timer must actually be running, or a cert left
				// untouched (e.g. a near-expiry production cert under --ssl-staging,
				// which we deliberately do not reissue) will silently expire.
				active, err := r.Run(ctx, "systemctl is-active certbot.timer", nil)
				if err != nil {
					return provision.CheckResult{}, err
				}
				if strings.TrimSpace(active.Stdout) != "active" {
					reasons = append(reasons, "certbot.timer is not active; automatic Let's Encrypt renewal is disabled")
					hookChanges = append(hookChanges, "enable certbot.timer")
				}
			}
		}
	} else {
		present, err := managedFilePresent(ctx, r, certbotDeployHookPath)
		if err != nil {
			return provision.CheckResult{}, err
		}
		if present {
			reasons = append(reasons, "certbot deploy hook lingers but no site uses Let's Encrypt")
			hookChanges = append(hookChanges, "remove certbot renewal deploy hook")
		}
	}
	if len(orphanChanges) > 0 {
		reasons = append([]string{"TLS artifacts linger for sites no longer in the config"}, reasons...)
	}
	if len(orphanChanges) > 0 || len(hookChanges) > 0 {
		return provision.CheckResult{
			Satisfied: false,
			Reason:    strings.Join(reasons, "; "),
			// Apply's order: the sweep runs before hook convergence.
			Changes: append(orphanChanges, hookChanges...),
		}, nil
	}
	return provision.CheckResult{Satisfied: true, Reason: "TLS state converged"}, nil
}

// Apply converges every cert unit of every SSL site, then sweeps orphans and
// converges the deploy hook. One unit's failure never stops another unit: a
// failing unit (certbot, openssl, the vhost swap) is recorded and the loop
// goes on; if any failed, the step returns one error naming every failed
// unit, and the orphan sweep waits for a run without failures. The deploy
// hook and the renewal timer wait for it too in a config without alias
// groups — so a config with one site and no aliases behaves, and fails,
// exactly as it always did — but not in a config with alias groups: one
// group failing run after run must not keep every other certificate from
// being reloaded after its renewal. That hook error, if any, joins the unit
// errors.
func (st tls) Apply(ctx context.Context, rc provision.RunCtx, s *config.Server, r bssh.Runner) error {
	var fails []unitFailure
	skipped := map[string]string{} // every name of every group skipped for DNS -> its key
units:
	for _, site := range s.Sites {
		if !site.SSL {
			continue
		}
		for _, u := range site.CertUnits() {
			dnsSkipped, err := st.applyUnit(ctx, rc, s, site, u, r)
			if dnsSkipped {
				for _, n := range u.Names {
					skipped[n] = u.Key
				}
			}
			if err != nil {
				fails = append(fails, unitFailure{unit: u, err: err})
				if ctx.Err() != nil {
					// Cancelled (interrupt, or the host session lock was lost):
					// every later unit would fail the same way without a host
					// change, so stop here and report what failed.
					break units
				}
			}
		}
	}
	if len(fails) > 0 {
		unitsErr := joinUnitFailures(fails)
		if !hasAliasGroups(s) || ctx.Err() != nil {
			return unitsErr
		}
		if err := convergeDeployHook(ctx, rc, s, r); err != nil {
			return errors.Join(unitsErr, err)
		}
		return unitsErr
	}
	if err := st.sweepOrphans(ctx, rc, s, r, skipped); err != nil {
		return err
	}
	return convergeDeployHook(ctx, rc, s, r)
}

// hasAliasGroups reports whether any site of the config declares an alias
// group — the configs whose failed units no longer hold the deploy hook back.
func hasAliasGroups(s *config.Server) bool {
	for _, site := range s.Sites {
		if len(site.Aliases) > 0 {
			return true
		}
	}
	return false
}

// convergeDeployHook converges the renewal deploy hook and the certbot
// timer regardless of whether any cert was (re)issued this run — an
// already-provisioned LE host must pick them up — and drift-removes a
// berth hook once no site or group uses Let's Encrypt.
func convergeDeployHook(ctx context.Context, rc provision.RunCtx, s *config.Server, r bssh.Runner) error {
	if anyLetsEncrypt(s) {
		installed, err := pkgInstalled(ctx, r, "certbot")
		if err != nil {
			return err
		}
		if installed {
			hook, err := renderCertbotDeployHook()
			if err != nil {
				return err
			}
			if err := writeManagedFile(ctx, r, rc.Force, bssh.FileSpec{
				Path: certbotDeployHookPath, Content: hook,
				Owner: "root", Group: "root", Mode: 0o755, Sudo: true,
			}); err != nil {
				return fmt.Errorf("write certbot deploy hook: %w", err)
			}
			// Ensure automatic renewal is running even when no cert was issued
			// this run (issue() only reaches this for a freshly issued cert).
			if res, err := r.Run(ctx, "systemctl enable --now certbot.timer", nil); err != nil {
				return err
			} else if res.ExitCode != 0 {
				return fmt.Errorf("enable certbot.timer: %s", res.Stderr)
			}
		}
		return nil
	}
	// Drift-removal, marker-guarded: never delete a foreign file, even
	// with --force (same contract as the scheduler cron removal).
	present, err := managedFilePresent(ctx, r, certbotDeployHookPath)
	if err != nil {
		return err
	}
	if present {
		if res, err := r.Run(ctx, "rm -f "+shQuote(certbotDeployHookPath), nil); err != nil {
			return err
		} else if res.ExitCode != 0 {
			return fmt.Errorf("remove certbot deploy hook: %s", res.Stderr)
		}
	}
	return nil
}

// unitIssue decides from one cert unit's certificate state whether a run
// (re)issues it, and whether as the --force-renewal replacement of a
// staging certificate. A staging cert under a production run must be
// replaced. Conversely a production cert satisfies a --ssl-staging run (a
// staging run must never issue or replace it) — UNLESS it has already
// expired, which a staging run cannot repair, so that is a loud error. The
// same holds for an alias group's production lineage whose names changed:
// only a production run re-issues it. Check, Apply and the DNS-skip preview
// all decide through it.
func unitIssue(rc provision.RunCtx, u config.CertUnit, found, valid, expired, testCert bool) (issue, replace bool, err error) {
	needsReplace := testCert && !rc.SSLStaging
	prodCertUnderStagingRun := rc.SSLStaging && found && !testCert && u.Mode == "letsencrypt"
	if prodCertUnderStagingRun && expired {
		return false, false, fmt.Errorf("production certificate for %s has expired and a --ssl-staging run cannot renew it; re-run without --ssl-staging", u.Key)
	}
	if (valid && !needsReplace) || prodCertUnderStagingRun {
		return false, false, nil
	}
	return true, needsReplace, nil
}

// applyUnit converges one cert unit: nothing when its certificate is valid,
// otherwise a self-signed generation or a Let's Encrypt issuance followed by
// the site's vhost swap. The site's own domain (the primary unit) keeps
// today's DNS rules: skip with a warning only when no certificate exists
// yet, error otherwise. An alias group is skipped with a warning whenever
// aliasDNSGate refuses it, whether or not a certificate exists — alias names
// are customer-controlled DNS (a stray AAAA, a moved zone, a name added
// before its record), and a still-valid certificate keeps serving while
// Check keeps reporting the group; dnsSkipped reports that skip, so the
// sweep can keep the group's predecessor lineage. An alias group whose
// lineage exists but is not berth's (foreignAliasLineage) fails instead of
// being re-issued — whether or not certbot can list it.
func (st tls) applyUnit(ctx context.Context, rc provision.RunCtx, s *config.Server, site config.Site, u config.CertUnit, r bssh.Runner) (dnsSkipped bool, err error) {
	found, valid, expired, testCert, err := unitCertStatus(ctx, r, u)
	if err != nil {
		return false, err
	}
	issue, needsReplace, err := unitIssue(rc, u, found, valid, expired, testCert)
	if err != nil || !issue {
		return false, err
	}
	if u.Mode == "selfsigned" {
		// No DNS / ACME needed for a self-signed certificate.
		return false, st.issueSelfSigned(ctx, s, site, u, r)
	}
	// Let's Encrypt: every name must resolve to this host or certbot will
	// fail the ACME challenge.
	if u.Alias {
		gate := aliasDNSGate(u, s.Host)
		if gate.skip != "" {
			rc.Warnf("skipping TLS for alias group %s: %s", u.Key, gate.skip)
			rc.MarkUnconverged(fmt.Sprintf("tls skipped issuance for alias group %s: %s", u.Key, gate.skip))
			return true, nil
		}
		refusal, err := foreignAliasLineage(ctx, r, u)
		if err != nil {
			return false, err
		}
		if refusal != "" {
			return false, errors.New(refusal)
		}
		for _, note := range gate.notes {
			rc.Warnf("alias group %s: %s", u.Key, note)
		}
	} else if !dnsPointsAtHost(site.Domain, s.Host) {
		if found {
			// A certificate already exists (staging cert to replace, or a
			// production cert due for renewal): skipping would report
			// Applied while the host stays unconverged, drifting forever.
			// Only a genuine fresh box (no cert yet) may skip with a warning.
			return false, fmt.Errorf("cannot issue or renew the certificate for %s: it does not resolve to %s; point DNS at the host (or, for a staging cert, re-run with --ssl-staging to keep it)", site.Domain, s.Host)
		}
		// Fresh issue on a box without DNS yet: skip with a warning (the
		// operator may be staging behind a proxy); do not abort the run.
		// The run is now knowingly unconverged — the terminal manifest
		// step must withhold its "full pipeline completed" attestation.
		rc.Warnf("skipping TLS for %s: it does not resolve to %s", site.Domain, s.Host)
		rc.MarkUnconverged(fmt.Sprintf("tls skipped issuance for %s: it does not resolve to %s", site.Domain, s.Host))
		return false, nil
	}
	return false, st.issue(ctx, rc, s, site, u, r, needsReplace)
}

// foreignAliasLineage returns the refusal for an alias group whose Let's
// Encrypt lineage — the one named by its key — berth did not issue: its
// renewal conf is not berth-owned (parseLineageConf). Re-issuing it with the
// group's names would drop whatever names its owner put in it, so berth
// never does; the operator renames or removes that lineage, or makes another
// name the group's first. "" when the lineage is berth's or there is none.
// The lineage is looked up by its renewal conf, never by `certbot
// certificates`: with certbot removed and /etc/letsencrypt kept, that lists
// nothing while the conf — which the issuance would rewrite — is still
// there. The read is the same `cat` of the conf orphan discovery runs; a
// present conf that cannot be read is an error.
func foreignAliasLineage(ctx context.Context, r bssh.Runner, u config.CertUnit) (string, error) {
	conf := letsencryptRenewalDir + "/" + u.Key + ".conf"
	exists, err := fileExists(ctx, r, conf)
	if err != nil || !exists {
		return "", err
	}
	res, err := r.Run(ctx, "cat "+shQuote(conf), nil)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("read %s, the renewal conf of the existing lineage %s: cat exited %d: %s", conf, u.Key, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	if parseLineageConf(u.Key, res.Stdout).owned {
		return "", nil
	}
	return fmt.Sprintf("the Let's Encrypt lineage %s is not berth's (%s is not a berth webroot issuance), so berth will not re-issue it for the alias group; rename or remove that lineage, or make another name the group's first", u.Key, conf), nil
}

// aliasDNSSkips maps every name of every alias group a run skips for DNS to
// the group's key: a Let's Encrypt group of an SSL site that needs a
// certificate (unitIssue) while aliasDNSGate refuses it — exactly the groups
// Apply skips, so Check can preview the sweep Apply runs (deferFor). A group
// whose state is an error is no skip: Apply fails it, and a run with a
// failed unit sweeps nothing. The resolver is the workstation's, read-only.
func aliasDNSSkips(ctx context.Context, rc provision.RunCtx, s *config.Server, r bssh.Runner) (map[string]string, error) {
	skipped := map[string]string{}
	for _, site := range s.Sites {
		if !site.SSL {
			continue
		}
		for _, u := range site.CertUnits() {
			if !u.Alias || u.Mode != "letsencrypt" {
				continue
			}
			found, valid, expired, testCert, err := unitCertStatus(ctx, r, u)
			if err != nil {
				return nil, err
			}
			if issue, _, err := unitIssue(rc, u, found, valid, expired, testCert); err != nil || !issue {
				continue
			}
			if aliasDNSGate(u, s.Host).skip == "" {
				continue
			}
			for _, n := range u.Names {
				skipped[n] = u.Key
			}
		}
	}
	return skipped, nil
}

// unitFailure is one cert unit whose Apply failed, with its own error.
type unitFailure struct {
	unit config.CertUnit
	err  error
}

// joinUnitFailures folds Apply's failed units into the step's one error,
// one line per unit in processing order. Most unit errors already name the
// unit's key (certbot, openssl, the DNS and staging refusals); one that does
// not — a shared operation such as the certbot install or the swap's
// nginx -t — gains the key as a prefix, so every line says which unit
// failed. A lone failure of a site's own domain is returned untouched: that
// is the only failure a config without aliases could report before cert
// units existed, and its text stays byte-identical.
func joinUnitFailures(fails []unitFailure) error {
	if len(fails) == 1 && !fails[0].unit.Alias {
		return fails[0].err
	}
	errs := make([]error, 0, len(fails))
	for _, f := range fails {
		if mentionsName(f.err.Error(), f.unit.Key) {
			errs = append(errs, f.err)
			continue
		}
		errs = append(errs, fmt.Errorf("%s: %w", f.unit.Key, f.err))
	}
	if len(errs) == 1 {
		return errs[0]
	}
	return errors.Join(errs...)
}

// mentionsName reports whether msg contains name as a whole hostname — not
// as part of a longer one (example.net inside www.example.net does not
// count), so a group keyed by a parent domain is still named explicitly.
func mentionsName(msg, name string) bool {
	hostByte := func(c byte) bool {
		return c == '.' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	for from := 0; ; {
		i := strings.Index(msg[from:], name)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(name)
		if (start == 0 || !hostByte(msg[start-1])) && (end == len(msg) || !hostByte(msg[end])) {
			return true
		}
		from = start + 1
	}
}

// sweepOrphans removes the TLS artifacts of sites and alias groups no longer
// in the config (discoverTLSOrphans), minus the lineages deferred for the
// groups skipped for DNS this run (deferFor; skipped maps their names to
// their keys), each with a warning.
// Order: certbot deletes first (the lineage is the part that actively
// misbehaves, and it references the webroot), then the ACME webroots, then
// the self-signed dirs. Lineages go through certbot's own CLI only — never
// rm inside /etc/letsencrypt. If certbot itself was uninstalled, each orphan
// lineage is kept together with every webroot it references (warning +
// unconverged mark) and the rest is still swept; --force is deliberately not
// consulted — this is plain drift convergence like the site step's P6 sweep.
func (tls) sweepOrphans(ctx context.Context, rc provision.RunCtx, s *config.Server, r bssh.Runner, skipped map[string]string) error {
	orphans, err := discoverTLSOrphans(ctx, r, s)
	if err != nil {
		return err
	}
	orphans, deferred := orphans.deferFor(skipped)
	for _, d := range deferred {
		rc.Warnf("deletion of the orphan Let's Encrypt lineage %s is deferred until alias group %s is issued: it may still be that group's only certificate", d.name, d.key)
	}
	keptRefs := map[string]bool{}
	if len(orphans.lineages) > 0 {
		installed, err := pkgInstalled(ctx, r, "certbot")
		if err != nil {
			return err
		}
		for _, l := range orphans.lineages {
			if !installed {
				for _, d := range l.webroots {
					keptRefs[d] = true
				}
				rc.Warnf("cannot sweep the orphan Let's Encrypt lineage %s: certbot is not installed; reinstall certbot and re-run, or remove it manually (certbot delete --cert-name %s)", l.name, l.name)
				rc.MarkUnconverged("tls kept the orphan lineage " + l.name + ": certbot is not installed")
				continue
			}
			res, err := r.Run(ctx, "certbot delete --cert-name "+shQuote(l.name)+" -n", nil)
			if err != nil {
				return err
			}
			if res.ExitCode != 0 {
				return fmt.Errorf("certbot delete --cert-name %s: %s", l.name, strings.TrimSpace(res.Stderr))
			}
		}
	}
	for _, d := range orphans.webroots {
		if keptRefs[d] {
			continue // paired with a kept lineage: its renewal conf still points here
		}
		if res, err := r.Run(ctx, "rm -rf "+shQuote(acmeWebroot(d)), nil); err != nil {
			return err
		} else if res.ExitCode != 0 {
			return fmt.Errorf("remove orphan ACME webroot for %s: %s", d, strings.TrimSpace(res.Stderr))
		}
	}
	for _, d := range orphans.sslDirs {
		if res, err := r.Run(ctx, "rm -rf "+shQuote(selfSignedCertDir(d)), nil); err != nil {
			return err
		} else if res.ExitCode != 0 {
			return fmt.Errorf("remove orphan self-signed dir for %s: %s", d, strings.TrimSpace(res.Stderr))
		}
	}
	return nil
}

// certbotIssueCmd is the certonly command for one cert unit: the unit's ACME
// webroot, every name as -d, the unit's key as the lineage name. For the
// primary unit (one name, key = the site domain) this is exactly the string
// berth has always issued. An alias group whose lineage exists with another
// name set (names added, removed, or both) is re-issued by the same command:
// with --cert-name naming an existing lineage and a different -d list,
// certbot asks to confirm the update, that prompt defaults to yes, and
// --non-interactive takes the default — so it renews the lineage with the new
// list. --expand is not needed (it only covers the no --cert-name superset
// case).
func certbotIssueCmd(rc provision.RunCtx, site config.Site, u config.CertUnit, forceRenewal bool) string {
	var names strings.Builder
	for _, n := range u.Names {
		names.WriteString(" -d " + n)
	}
	certonly := fmt.Sprintf(
		"certbot certonly --webroot -w %s%s --cert-name %s --agree-tos -m %s --non-interactive",
		acmeWebroot(u.Key), names.String(), u.Key, shQuote(site.SSLEmail))
	if rc.SSLStaging {
		certonly += " --staging"
	} else {
		// Select the production CA explicitly: --force-renewal is not a CA
		// selector, and certbot derives TEST_CERT from the lineage's saved
		// server, so a replacement without this would stay staging and loop.
		certonly += " --server https://acme-v02.api.letsencrypt.org/directory"
	}
	if forceRenewal {
		// Replacing a still-valid staging certificate: without this, certbot
		// answers "not yet due for renewal" and exits 0 without re-issuing.
		certonly += " --force-renewal"
	}
	return certonly
}

// issue installs certbot, obtains one cert unit's certificate via its ACME
// webroot, swaps the site's vhost to include the unit's 443 server block,
// validates and reloads nginx, and ensures the renew timer.
func (tls) issue(ctx context.Context, rc provision.RunCtx, s *config.Server, site config.Site, u config.CertUnit, r bssh.Runner, forceRenewal bool) error {
	if err := aptInstall(ctx, r, "certbot"); err != nil {
		return fmt.Errorf("install certbot: %w", err)
	}
	if res, err := r.Run(ctx, certbotIssueCmd(rc, site, u, forceRenewal), nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("certbot certonly for %s: %s", u.Key, res.Stderr)
	}
	if err := swapToHTTPS(ctx, r, s, site, u); err != nil {
		return err
	}
	// Ensure automatic renewal is enabled.
	if res, err := r.Run(ctx, "systemctl enable --now certbot.timer", nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("enable certbot.timer: %s", res.Stderr)
	}
	return nil
}

// issueSelfSigned generates one cert unit's self-signed certificate (no DNS /
// ACME) in the unit's dir — CN = the unit's key, one DNS SAN per name — and
// swaps the site's vhost to include the unit's 443 block. For the primary
// unit (CN and only SAN = the site domain) the commands are exactly today's.
// Useful for staging or domains without public DNS.
func (tls) issueSelfSigned(ctx context.Context, s *config.Server, site config.Site, u config.CertUnit, r bssh.Runner) error {
	if err := aptInstall(ctx, r, "openssl"); err != nil {
		return fmt.Errorf("install openssl: %w", err)
	}
	dir := config.UnitCertDir(u)
	if res, err := r.Run(ctx, "install -d -m 0755 "+shQuote(dir), nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("create cert dir %s: %s", dir, res.Stderr)
	}
	sans := make([]string, len(u.Names))
	for i, n := range u.Names {
		sans[i] = "DNS:" + n
	}
	gen := fmt.Sprintf("openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout %s -out %s -subj %s -addext %s",
		shQuote(unitKeyPath(u)), shQuote(unitFullchainPath(u)),
		shQuote("/CN="+u.Key), shQuote("subjectAltName="+strings.Join(sans, ",")))
	if res, err := r.Run(ctx, gen, nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("openssl self-signed for %s: %s", u.Key, res.Stderr)
	}
	if res, err := r.Run(ctx, "chmod 600 "+shQuote(unitKeyPath(u)), nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("chmod key for %s: %s", u.Key, res.Stderr)
	}
	return swapToHTTPS(ctx, r, s, site, u)
}

// swapToHTTPS re-renders a site's whole vhost file after one of its cert
// units was issued — through the site step's renderer, so a re-run sees no
// drift — validates, and reloads nginx. The issued unit renders HTTPS without
// a probe (its certificate was just installed), so a site without aliases
// issues exactly the commands it always did; every other unit of the site
// stays cert-aware. It follows the transactional reload-stamp contract for
// the shared nginx unit: invalidate before the vhost write, mark only after
// the successful reload — without the stamp the vhost just written would be
// newer than the stamp and the next site.Check would schedule one spurious
// reload.
func swapToHTTPS(ctx context.Context, r bssh.Runner, s *config.Server, site config.Site, issued config.CertUnit) error {
	https, err := renderSiteNginxWith(s, site, func(u config.CertUnit) (bool, error) {
		if u.Key == issued.Key {
			return true, nil
		}
		return fileExists(ctx, r, unitFullchainPath(u))
	})
	if err != nil {
		return fmt.Errorf("render https config for %s: %w", site.Domain, err)
	}
	if err := invalidateReloaded(ctx, r, "nginx"); err != nil {
		return err
	}
	if err := r.WriteFile(ctx, bssh.FileSpec{
		Path: nginxAvailablePath(site.Domain), Content: https,
		Owner: "root", Group: "root", Mode: 0o644, Sudo: true,
	}); err != nil {
		return fmt.Errorf("write https config for %s: %w", site.Domain, err)
	}
	if res, err := r.Run(ctx, "nginx -t", nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("nginx -t failed after enabling TLS, refusing to reload: %s", res.Stderr)
	}
	if res, err := r.Run(ctx, "systemctl reload nginx", nil); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("reload nginx: %s", res.Stderr)
	}
	return markReloaded(ctx, r, "nginx")
}

// unitCertStatus reports one cert unit's certificate state (see certStatus
// for the four flags). The primary unit is exactly today's certStatus. An
// alias group must hold EXACTLY its names: its Let's Encrypt lineage (named
// by the key) is read with parseLineageStatus and is not valid while its
// Domains: set differs from the group's; its self-signed certificate is not
// valid while its DNS SANs differ (one more read-only probe, run only once
// -checkend passed). A changed name list therefore re-issues the group.
func unitCertStatus(ctx context.Context, r bssh.Runner, u config.CertUnit) (found, valid, expired, testCert bool, err error) {
	if !u.Alias {
		return certStatus(ctx, r, u)
	}
	if u.Mode == "selfsigned" {
		present, fresh, _, _, err := certStatus(ctx, r, u)
		if err != nil || !fresh {
			return present, false, false, false, err
		}
		path := unitFullchainPath(u)
		res, err := r.Run(ctx, fmt.Sprintf(sanProbeFmt, shQuote(path)), nil)
		if err != nil {
			return false, false, false, false, err
		}
		if res.ExitCode != 0 {
			return false, false, false, false, fmt.Errorf("read the names of %s: openssl exited %d: %s", path, res.ExitCode, strings.TrimSpace(res.Stderr))
		}
		return true, sameNameSet(parseSANs(res.Stdout), u.Names), false, false, nil
	}
	res, err := r.Run(ctx, "certbot certificates", nil)
	if err != nil {
		return false, false, false, false, err
	}
	if res.ExitCode != 0 {
		return false, false, false, false, nil // certbot not installed yet / no certs
	}
	expiry, testCert, namesMatch, ok := parseLineageStatus(res.Stdout, u)
	if !ok {
		return false, false, false, false, nil
	}
	return true, namesMatch && time.Until(expiry) > certRenewWindow, time.Until(expiry) <= 0, testCert, nil
}

// certStatus reports whether a cert unit's certificate exists (found), is
// valid beyond the renew window, is already expired, and is a certbot test
// (staging) certificate — by the rules a site's own domain has always used.
// valid and expired are distinct: a cert inside the renew window but not yet
// past its notAfter is (valid=false, expired=false). Let's Encrypt certs are
// read from `certbot certificates`; self-signed certs keep their direct
// `openssl x509 -checkend` probe, are never test certs, and report
// expired=false (the expired/staging distinction only gates the letsencrypt
// asymmetry, which never applies to self-signed). unitCertStatus adds the
// exact-name checks of an alias group on top.
func certStatus(ctx context.Context, r bssh.Runner, u config.CertUnit) (found, valid, expired, testCert bool, err error) {
	if u.Mode == "selfsigned" {
		exists, err := fileExists(ctx, r, unitFullchainPath(u))
		if err != nil || !exists {
			return false, false, false, false, err
		}
		secs := int(certRenewWindow.Seconds())
		res, err := r.Run(ctx, fmt.Sprintf("openssl x509 -checkend %d -noout -in %s", secs, shQuote(unitFullchainPath(u))), nil)
		if err != nil {
			return false, false, false, false, err
		}
		return true, res.ExitCode == 0, false, false, nil // exit 0 => valid beyond the window
	}
	res, err := r.Run(ctx, "certbot certificates", nil)
	if err != nil {
		return false, false, false, false, err
	}
	if res.ExitCode != 0 {
		return false, false, false, false, nil // certbot not installed yet / no certs
	}
	expiry, testCert, ok := parseCertStatus(res.Stdout, u.Key)
	if !ok {
		return false, false, false, false, nil
	}
	return true, time.Until(expiry) > certRenewWindow, time.Until(expiry) <= 0, testCert, nil
}

// parseLineageStatus scans `certbot certificates` output (layout: see
// parseCertStatus) for the lineage whose Certificate Name equals the group's
// key — the /live/<key> lineage nginx serves. ok reports that block was found
// with a parseable expiry; namesMatch reports that its Domains: set equals
// the group's names, order-insensitive: a missing name AND an extra name
// both mean the lineage must be re-issued with the full list (an extra name
// would keep failing renewal once its challenges stop reaching this host).
func parseLineageStatus(out string, u config.CertUnit) (expiry time.Time, testCert, namesMatch, ok bool) {
	const layout = "2006-01-02 15:04:05-07:00"
	inBlock := false // Certificate Name == u.Key
	var domains []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Certificate Name:"):
			inBlock = strings.TrimSpace(strings.TrimPrefix(line, "Certificate Name:")) == u.Key
			domains = nil
		case strings.HasPrefix(line, "Domains:") && inBlock:
			domains = strings.Fields(strings.TrimPrefix(line, "Domains:"))
		case strings.HasPrefix(line, "Expiry Date:") && inBlock:
			val := strings.TrimSpace(strings.TrimPrefix(line, "Expiry Date:"))
			if i := strings.Index(val, " ("); i >= 0 {
				testCert = strings.Contains(val[i:], "TEST_CERT")
				val = val[:i]
			}
			t, err := time.Parse(layout, strings.TrimSpace(val))
			if err != nil {
				return time.Time{}, false, false, false
			}
			return t, testCert, sameNameSet(domains, u.Names), true
		}
	}
	return time.Time{}, false, false, false
}

// sanProbeFmt reads a certificate's subjectAltName extension (read-only;
// %s is the shell-quoted certificate path). Only an alias group's
// self-signed certificate is probed with it.
const sanProbeFmt = "openssl x509 -noout -ext subjectAltName -in %s"

// parseSANs returns the DNS: entries of sanProbeFmt's output:
//
//	X509v3 Subject Alternative Name:
//	    DNS:shop.example.net, DNS:www.shop.example.net
//
// Entries of any other type (IP Address:, email:) are ignored; a certificate
// without the extension prints nothing and yields nil.
func parseSANs(out string) []string {
	var names []string
	inExt := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "X509v3 Subject Alternative Name:") {
			inExt = true
			continue
		}
		if !inExt {
			continue
		}
		for _, entry := range strings.Split(line, ",") {
			if n, ok := strings.CutPrefix(strings.TrimSpace(entry), "DNS:"); ok {
				names = append(names, n)
			}
		}
	}
	return names
}

// sameNameSet reports whether a and b hold the same names, ignoring order
// and repeats.
func sameNameSet(a, b []string) bool {
	set := func(names []string) map[string]bool {
		m := make(map[string]bool, len(names))
		for _, n := range names {
			m[n] = true
		}
		return m
	}
	sa, sb := set(a), set(b)
	if len(sa) != len(sb) {
		return false
	}
	for n := range sa {
		if !sb[n] {
			return false
		}
	}
	return true
}

// parseCertStatus scans `certbot certificates` output for the lineage whose
// Certificate Name equals domain — the /live/<domain> lineage nginx serves,
// NOT merely any lineage listing the SAN (certbot may keep app.example.com and
// app.example.com-0001). It additionally requires that block's Domains: to
// contain domain, so a hand-renamed lineage named app.example.com but issued
// for a different SAN is not accepted (the original parser kept this SAN
// check; the rename must not drop it). It returns the expiry and whether
// certbot flags it as a test (staging) certificate. The block layout is:
//
//	Certificate Name: <name>
//	  Domains: <domain> ...
//	  Expiry Date: 2026-08-01 12:00:00+00:00 (VALID: 60 days)
//
// Staging certificates carry TEST_CERT inside the parenthetical annotation
// (e.g. "(INVALID: TEST_CERT)", or combined "(INVALID: TEST_CERT, EXPIRED)").
func parseCertStatus(out, domain string) (expiry time.Time, testCert bool, ok bool) {
	const layout = "2006-01-02 15:04:05-07:00"
	inBlock := false // Certificate Name == domain
	sanOK := false   // Domains: within this block contains domain
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Certificate Name:"):
			inBlock = strings.TrimSpace(strings.TrimPrefix(line, "Certificate Name:")) == domain
			sanOK = false
		case strings.HasPrefix(line, "Domains:") && inBlock:
			for _, d := range strings.Fields(strings.TrimPrefix(line, "Domains:")) {
				if d == domain {
					sanOK = true
					break
				}
			}
		case strings.HasPrefix(line, "Expiry Date:") && inBlock && sanOK:
			val := strings.TrimSpace(strings.TrimPrefix(line, "Expiry Date:"))
			if i := strings.Index(val, " ("); i >= 0 {
				testCert = strings.Contains(val[i:], "TEST_CERT")
				val = val[:i]
			}
			t, err := time.Parse(layout, strings.TrimSpace(val))
			if err != nil {
				return time.Time{}, false, false
			}
			return t, testCert, true
		}
	}
	return time.Time{}, false, false
}

// dnsPointsAtHost reports whether domain resolves to the same address as host.
// host may itself be an IP literal or a hostname (config.Host validates as
// either), so both sides are resolved to their address sets and intersected.
// It returns true trivially when the domain literally equals the host.
func dnsPointsAtHost(domain, host string) bool {
	if domain == host {
		return true
	}
	domainAddrs, err := resolveA(domain)
	if err != nil {
		return false
	}
	hostAddrs, err := resolveA(host)
	if err != nil {
		return false
	}
	have := make(map[string]bool, len(hostAddrs))
	for _, a := range hostAddrs {
		have[a] = true
	}
	for _, a := range domainAddrs {
		if have[a] {
			return true
		}
	}
	return false
}

// aliasDNSVerdict is aliasDNSGate's answer for one alias group: skip names
// why the group is skipped this run ("" = it may be issued); notes are the
// addresses that could not be verified against the host, warned about only
// when the group is issued.
type aliasDNSVerdict struct {
	skip  string
	notes []string
}

// aliasDNSGate is the Let's Encrypt DNS gate of an alias group, stricter
// than the site domain's dnsPointsAtHost: when a name has an AAAA record,
// Let's Encrypt validates over IPv6 first, so a stray record beside a
// correct one still fails the challenge. Every name must resolve and at
// least one of its addresses must be the host's (the rule dnsPointsAtHost
// applies); every other address of a family the host resolves to (IPv4,
// IPv6) must be the host's as well — one elsewhere skips the group. An
// address of a family the host resolves to none of (an AAAA record while
// the config names the host by its IPv4 address, say) cannot be verified:
// the group is issued, with a note. A name equal to the host passes, as in
// dnsPointsAtHost.
func aliasDNSGate(u config.CertUnit, host string) aliasDNSVerdict {
	var hostAddrs, hostFamilies map[string]bool
	hostOK := false
	resolveHost := func() bool {
		if hostAddrs == nil {
			hostAddrs, hostFamilies = map[string]bool{}, map[string]bool{}
			addrs, err := resolveA(host)
			hostOK = err == nil
			for _, a := range addrs {
				hostAddrs[canonicalAddr(a)] = true
				if fam := addrFamily(a); fam != "" {
					hostFamilies[fam] = true
				}
			}
		}
		return hostOK
	}
	var v aliasDNSVerdict
	for _, name := range u.Names {
		if name == host {
			continue
		}
		addrs, err := resolveA(name)
		onHost := false
		if err == nil && resolveHost() {
			for _, a := range addrs {
				if hostAddrs[canonicalAddr(a)] {
					onHost = true
					break
				}
			}
		}
		if !onHost {
			return aliasDNSVerdict{skip: fmt.Sprintf("%s does not resolve to %s", name, host)}
		}
		for _, a := range addrs {
			if hostAddrs[canonicalAddr(a)] {
				continue
			}
			fam := addrFamily(a)
			if fam == "" || hostFamilies[fam] {
				return aliasDNSVerdict{skip: fmt.Sprintf("%s also resolves to %s, which is not an address of %s", name, a, host)}
			}
			note := fmt.Sprintf("the %s address %s of %s cannot be verified: %s resolves to no %s address to compare it with", fam, a, name, host, fam)
			if fam == "IPv6" {
				note += ", and Let's Encrypt validates over IPv6 first"
			}
			v.notes = append(v.notes, note+" — make sure the record points at this host")
		}
	}
	return v
}

// canonicalAddr is an address in one spelling (2001:0db8::0010 and
// 2001:db8::10 compare equal); a value that is no IP stays as it is.
func canonicalAddr(a string) string {
	if ip := net.ParseIP(a); ip != nil {
		return ip.String()
	}
	return a
}

// addrFamily names an address's family, IPv4 or IPv6; "" for a value that
// is no IP (never on the host, so it skips its group).
func addrFamily(a string) string {
	ip := net.ParseIP(a)
	switch {
	case ip == nil:
		return ""
	case ip.To4() != nil:
		return "IPv4"
	default:
		return "IPv6"
	}
}
