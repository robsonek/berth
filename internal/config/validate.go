package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/robsonek/berth/internal/version"
)

var (
	// Explicit a-zA-Z on purpose (NOT `(?i)`): Go's case-insensitive matching
	// uses Unicode simple folding, which lets non-ASCII letters that fold into
	// a-z (e.g. U+017F LONG S -> s) pass — and the lowercase guard in
	// Site.validate cannot catch them either (ToLower(U+017F) == U+017F).
	// Uppercase ASCII still matches here so that guard can keep its friendly
	// "must be lowercase" message.
	reHostname = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
	// reServerID keeps ids filename-safe (the secret cache is keyed by them)
	// and unambiguous: lowercase, no path separators, no leading/trailing
	// punctuation, 2-64 chars.
	reServerID     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}[a-z0-9]$`)
	reSQLIdent     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	rePHPVer       = regexp.MustCompile(`^\d+\.\d+$`)
	reEmail        = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
	reLinuxUser    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	reFail2banTime = regexp.MustCompile(`^[0-9]+[smhdw]?$`)
	reDaemonName   = regexp.MustCompile(`^[a-z0-9-]+$`)
	// reQueueToken constrains queue.connection / queue.queue: rendered unquoted
	// into the Supervisor command= line, which supervisord word-splits, so a
	// space (or shell metachar) would inject extra worker argv tokens. Commas
	// stay legal (`--queue=high,default` is Laravel's priority-list form), as do
	// braces (`{default}` — Redis Cluster hash-tagged queue names); supervisord
	// does not run a shell, so neither expands.
	reQueueToken  = regexp.MustCompile(`^[A-Za-z0-9_.,{}-]*$`)
	reValkeyMem   = regexp.MustCompile(`^(?i)[0-9]+(b|kb|mb|gb|k|m|g)?$`)
	reMariaDBSize = regexp.MustCompile(`^(?i)[0-9]+[kmg]?$`)
	// rePHPSize guards PHP ini shorthand sizes: positive digits + optional
	// K/M/G, NO leading zeros (PHP's shorthand parser reads 010M as octal
	// while nginx reads decimal — the two sides would diverge) and no sign
	// (so -1/unlimited is unrepresentable). "0" is likewise rejected: PHP
	// treats post_max_size=0 and nginx client_max_body_size 0 as unlimited.
	rePHPSize  = regexp.MustCompile(`^[1-9][0-9]*[KMGkmg]?$`)
	reSwapSize = regexp.MustCompile(`^[1-9][0-9]*[MmGg]$`)
	// reTimezone guards IANA zone names (UTC, Europe/Warsaw, Etc/GMT+8,
	// America/Argentina/Buenos_Aires — at most three segments). The value
	// reaches `timedatectl set-timezone` verbatim (config-injection defence);
	// existence is deliberately NOT validated locally — Windows berth binaries
	// ship no tzdb, and timedatectl rejects unknown zones loudly on the host.
	reTimezone = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$`)
	// reCronSchedule matches exactly five space-separated cron fields over a strict
	// character class (digits and * , - /). It rejects extra fields, embedded
	// newlines and any other shell/cron metacharacter — the value is rendered
	// verbatim into /etc/cron.d as root, so a loose value is injection. This is an
	// injection/shape guard, NOT a semantic cron validator: it accepts out-of-range-
	// but-harmless values like "99 99 * * *" (cron itself rejects those at run time).
	// Full per-field range checking is intentionally out of scope.
	reCronSchedule = regexp.MustCompile(`^[0-9*,/-]+( [0-9*,/-]+){4}$`)
)

// GROW-ONLY after the first real deployment: removing a value from any of
// these allow-lists hard-fails Load() for an existing pinned config of a
// live host that cannot migrate (php.version is immutable on a provisioned
// host). Add new values freely; deletions need a deprecation path.
var allowedPHPVersions = map[string]bool{"8.2": true, "8.3": true, "8.4": true, "8.5": true, "8.6": true}
var allowedPHPSources = map[string]bool{"auto": true, "sury": true, "debian": true}
var allowedNginxSources = map[string]bool{"debian": true, "nginx": true}

// allowedUpstreamUpdates and allowedWorkers list "" on purpose: the zero
// value IS the default (no SetDefault), so wizard ToServer() and
// literal-Server callers get the pre-knob behavior without seeding anything.
var allowedUpstreamUpdates = map[string]bool{"": true, "auto": true, "manual": true}
var allowedWorkers = map[string]bool{"": true, "dormant": true, "running": true}

// allowedValkeyPolicies are the maxmemory-policy values Valkey accepts.
var allowedValkeyPolicies = map[string]bool{
	"noeviction": true, "allkeys-lru": true, "allkeys-lfu": true, "allkeys-random": true,
	"volatile-lru": true, "volatile-lfu": true, "volatile-random": true, "volatile-ttl": true,
}

// reservedOSUsers are names berth refuses for a site OS user: stock Debian
// system accounts (whose homes are not /home/<user> and which own privileged
// resources) plus berth's own provisioning account. Using one would collide
// with an existing account and break berth's per-user home layout.
var reservedOSUsers = map[string]bool{
	"root": true, "daemon": true, "bin": true, "sys": true, "sync": true,
	"games": true, "man": true, "lp": true, "mail": true, "news": true,
	"uucp": true, "proxy": true, "www-data": true, "backup": true,
	"list": true, "irc": true, "gnats": true, "nobody": true, "_apt": true,
	"messagebus": true, "sshd": true,
	"systemd-network": true, "systemd-resolve": true, "systemd-timesync": true,
	"berth": true,
}

// IsValidSiteOSUser reports whether name could be configured as sites[].user:
// a valid Linux username that is not reserved by the system or berth. Steps
// use it to decide whether an error message may suggest pinning an
// encountered directory owner as the site user (stat's UNKNOWN placeholder,
// numeric uids and reserved accounts must never be suggested).
func IsValidSiteOSUser(name string) bool {
	return reLinuxUser.MatchString(name) && !reservedOSUsers[name]
}

// deniedDeployRoots are filesystem trees a deploy_path may never equal or
// enter. appdirs runs `install -d -o <user> -g www-data -m 00710 <deploy_path>`
// as root, and GNU install -d applies -o/-g/-m to an EXISTING directory (and
// follows a directory symlink to its target), so a deploy_path inside a
// system tree hands its ownership to the tenant (e.g. /etc -> replaceable
// /etc/pam.d -> root). /home is banned outright: a site user owns its own
// /home/<user> (0700), so a deploy_path under it (a) cannot be served — nginx
// as www-data cannot traverse the 0700 home — and (b) lets the tenant swap
// the directory for a symlink between runs. /var is handled separately (only
// /var/www is allowed) so the enumeration cannot silently miss a /var subtree.
var deniedDeployRoots = []string{
	"/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64",
	"/libx32", "/media", "/mnt", "/proc", "/root", "/run", "/sbin", "/sys",
	"/tmp", "/usr",
}

// ValidateDeployPath guards a single site's deploy_path. Exported so the
// wizard's per-field validation applies exactly the same rules as config
// loading. The path must be absolute, free of shell metacharacters, in
// canonical (clean) form, at least two components deep, and outside every
// denied tree; under /var only a per-site subdirectory of /var/www is allowed.
// Cross-site rules (duplicates, nesting) live in Server.Validate, which sees
// all sites at once.
func ValidateDeployPath(p string) error {
	if !path.IsAbs(p) || strings.ContainsAny(p, " ;&|$`\n\t\"'\\*?[]{}~") {
		return fmt.Errorf("deploy_path %q must be an absolute path without shell metacharacters", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("deploy_path %q is not in canonical form; write it clean (e.g. /var/www/app: no trailing slash, no . or .. segments)", p)
	}
	if strings.Count(p, "/") < 2 {
		return fmt.Errorf("deploy_path %q is a top-level directory; use a dedicated subdirectory (e.g. /var/www/app)", p)
	}
	// /var: only a per-site subdirectory of the web root is allowed. Denying
	// by allow-rule (not an enumeration of /var subtrees) means no future
	// /var/<x> tree can slip through.
	if p == "/var" || strings.HasPrefix(p, "/var/") {
		switch {
		case p == "/var/www":
			return fmt.Errorf("deploy_path %q is the shared web root itself; use a per-site subdirectory such as /var/www/<domain>", p)
		case p == "/var/www/berth-acme" || strings.HasPrefix(p, "/var/www/berth-acme/"):
			return fmt.Errorf("deploy_path %q is berth's ACME webroot (owned by www-data); use a dedicated directory such as /var/www/<domain>", p)
		case strings.HasPrefix(p, "/var/www/"):
			return nil
		default:
			return fmt.Errorf("deploy_path %q is under /var but outside /var/www; berth would chown it as root — use /var/www/<domain>", p)
		}
	}
	for _, root := range deniedDeployRoots {
		if p == root || strings.HasPrefix(p, root+"/") {
			return fmt.Errorf("deploy_path %q is inside the system tree %s; berth would chown it as root (install -d applies ownership to an existing directory, and a tenant-owned parent enables a symlink swap to root) — use a dedicated directory such as /var/www/<domain>", p, root)
		}
	}
	return nil
}

// dbEngineUpstreamSource maps each supported database engine to the non-"debian"
// value its database.source may take (its trusted producer repo).
var dbEngineUpstreamSource = map[string]string{"mariadb": "mariadb", "postgres": "pgdg"}

// DatabaseChoice is one selectable (engine, source) pair with a display label.
// It is the single source of truth the wizard's database picker builds from, so
// adding a 5th pair stays a one-line edit to dbEngineUpstreamSource (plus labels).
type DatabaseChoice struct {
	Engine string
	Source string
	Label  string
}

var dbEngineLabel = map[string]string{"mariadb": "MariaDB", "postgres": "PostgreSQL"}
var dbSourceLabel = map[string]string{"debian": "Debian", "mariadb": "mariadb.org", "pgdg": "pgdg"}

// DatabaseChoices returns every valid (engine, source) pair in deterministic
// order: engines sorted, each emitting its implicit "debian" source then its
// upstream source from dbEngineUpstreamSource.
func DatabaseChoices() []DatabaseChoice {
	engines := make([]string, 0, len(dbEngineUpstreamSource))
	for e := range dbEngineUpstreamSource {
		engines = append(engines, e)
	}
	sort.Strings(engines)
	out := make([]DatabaseChoice, 0, len(engines)*2)
	for _, e := range engines {
		el := dbEngineLabel[e]
		if el == "" {
			el = e
		}
		for _, src := range []string{"debian", dbEngineUpstreamSource[e]} {
			sl := dbSourceLabel[src]
			if sl == "" {
				sl = src
			}
			out = append(out, DatabaseChoice{
				Engine: e, Source: src,
				Label: el + " (" + sl + ")",
			})
		}
	}
	return out
}

// supportedEngines returns the sorted, comma-joined list of supported database
// engines, derived from dbEngineUpstreamSource so a new engine flows through to
// error messages automatically.
func supportedEngines() string {
	es := make([]string, 0, len(dbEngineUpstreamSource))
	for e := range dbEngineUpstreamSource {
		es = append(es, e)
	}
	sort.Strings(es)
	return strings.Join(es, ", ")
}

// ValidFingerprint reports whether fp is acceptable as ssh.fingerprint. Empty is
// allowed (host key trusted on first use). A non-empty value must mirror
// xssh.FingerprintSHA256 output: "SHA256:" + unpadded base64 decoding to exactly
// 32 bytes. The authoritative match against the live host key still happens in
// internal/ssh/hostkey.go; this only rejects impossible pins at config load.
func ValidFingerprint(fp string) error {
	if fp == "" {
		return nil
	}
	rest, ok := strings.CutPrefix(fp, "SHA256:")
	if !ok {
		return fmt.Errorf("ssh.fingerprint %q must be SHA256:<base64> (e.g. from ssh-keyscan)", fp)
	}
	raw, err := base64.RawStdEncoding.DecodeString(rest)
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("ssh.fingerprint %q is not a valid SHA256 fingerprint", fp)
	}
	return nil
}

// ParseSwapBytes converts a swap size ("2G", "512M", case-insensitive) to
// bytes. Units are binary (M = MiB, G = GiB) to match `fallocate -l` and
// `stat -c %s`. Authoritative for the whole program: System.validate calls it
// at config load, the wizard's per-field validator delegates to it, and the
// system step keeps only a thin defensive wrapper. Sizes above 1 TiB are
// rejected — reSwapSize does not bound the digit count, so an absurd size
// would otherwise overflow the multiplication (or reach fallocate and fail
// remotely instead of at validation).
func ParseSwapBytes(size string) (int64, error) {
	if !reSwapSize.MatchString(size) {
		return 0, fmt.Errorf("swap %q must be a positive number suffixed M or G (e.g. 2G)", size)
	}
	s := strings.ToUpper(size)
	num, err := strconv.ParseInt(s[:len(s)-1], 10, 64)
	if err != nil || num <= 0 {
		return 0, fmt.Errorf("invalid swap size %q", size)
	}
	const tib = int64(1) << 40
	var bytes int64
	switch s[len(s)-1] {
	case 'M':
		bytes = num * (1 << 20)
	case 'G':
		bytes = num * (1 << 30)
	}
	if num > (tib>>20) || bytes > tib || bytes <= 0 { // the num-cap alone suffices (no wrapping product is reachable below it); the byte checks are belt
		return 0, fmt.Errorf("swap %q exceeds the 1 TiB cap (and no realistic VPS wants more)", size)
	}
	return bytes, nil
}

// ValidateServerID guards the FORMAT of the top-level `id` (the secret-cache
// key: filename-safe, unambiguous). Exported so the wizard's per-field
// validation applies exactly the same rule as config loading. Empty passes
// HERE by design — the wizard validates the prompt before auto-generating an
// id, so blank means "generate one" at that layer; only Server.Validate
// requires a non-empty id.
func ValidateServerID(id string) error {
	if id != "" && !reServerID.MatchString(id) {
		return fmt.Errorf("id %q is not a valid server id (lowercase [a-z0-9._-], 2-64 chars, must start and end alphanumeric)", id)
	}
	return nil
}

// Validate checks every field that reaches a shell, SQL statement, or path.
func (s *Server) Validate() error {
	if s.ID == "" {
		return fmt.Errorf("id is required: it is the stable identity of the machine's local secret cache (a host rename must never silently re-key it) — run `berth init` to generate one, or add e.g. `id: prod-<name>-<4 random hex>`")
	}
	if err := ValidateServerID(s.ID); err != nil {
		return err
	}
	// Format only: Load already required the key in the file, while a
	// literal Server and the wizard's ToServer() may leave it empty.
	if s.RequiresBerth != "" {
		if _, err := version.ParseRelease(s.RequiresBerth); err != nil {
			return fmt.Errorf("requires_berth %q is not a release version (want vMAJOR.MINOR.PATCH)", s.RequiresBerth)
		}
	}
	if !reHostname.MatchString(s.Host) {
		return fmt.Errorf("host %q is not a valid hostname or IP", s.Host)
	}
	if s.SSH.Port < 1 || s.SSH.Port > 65535 {
		return fmt.Errorf("ssh.port %d out of range", s.SSH.Port)
	}
	if err := ValidFingerprint(s.SSH.Fingerprint); err != nil {
		return err
	}
	if !rePHPVer.MatchString(s.PHP.Version) || !allowedPHPVersions[s.PHP.Version] {
		return fmt.Errorf("php.version %q is not an allowed version", s.PHP.Version)
	}
	if !allowedPHPSources[s.PHP.Source] {
		return fmt.Errorf("php.source %q must be auto, sury, or debian", s.PHP.Source)
	}
	if !allowedNginxSources[s.Nginx.Source] {
		return fmt.Errorf("nginx.source %q must be debian or nginx", s.Nginx.Source)
	}
	if s.Fail2ban.Bantime != "" && !reFail2banTime.MatchString(s.Fail2ban.Bantime) {
		return fmt.Errorf("fail2ban.bantime %q must be a number optionally suffixed s/m/h/d/w", s.Fail2ban.Bantime)
	}
	if s.Fail2ban.Findtime != "" && !reFail2banTime.MatchString(s.Fail2ban.Findtime) {
		return fmt.Errorf("fail2ban.findtime %q must be a number optionally suffixed s/m/h/d/w", s.Fail2ban.Findtime)
	}
	if s.Fail2ban.Maxretry != 0 && (s.Fail2ban.Maxretry < 1 || s.Fail2ban.Maxretry > 100) {
		return fmt.Errorf("fail2ban.maxretry %d out of range (1-100)", s.Fail2ban.Maxretry)
	}
	// The firewall block is checked before the per-site loop so its errors
	// name the firewall entry, not a site; the HTTP/3 flag decides whether the
	// built-in 443/udp rule exists for an entry to collide with.
	anyHTTP3 := false
	for _, st := range s.Sites {
		if st.HTTP3 {
			anyHTTP3 = true
		}
	}
	if err := s.Firewall.validate(s.SSH.Port, anyHTTP3); err != nil {
		return err
	}
	if !allowedWorkers[s.Workers] {
		return fmt.Errorf("workers must be dormant or running (got %q)", s.Workers)
	}
	if s.ValkeyQueue && !s.Valkey {
		return fmt.Errorf("valkey_queue: true requires valkey: true (the queue instance is a second per-site Valkey beside the cache one)")
	}
	if err := s.Tuning.validate(); err != nil {
		return err
	}
	if err := s.System.validate(); err != nil {
		return err
	}
	if err := s.Backups.validate(); err != nil {
		return err
	}
	if s.Backups.Offsite != nil && !s.AnyBackupsEnabled() {
		return fmt.Errorf("backups.offsite requires backups to be enabled (there would be nothing to ship)")
	}
	if err := s.Apt.validate(); err != nil {
		return err
	}
	upstream, engineOK := dbEngineUpstreamSource[s.Database.Engine]
	if !engineOK {
		return fmt.Errorf("database.engine %q unsupported (supported: %s)", s.Database.Engine, supportedEngines())
	}
	if s.Database.Source != "debian" && s.Database.Source != upstream {
		return fmt.Errorf("database.source %q invalid for engine %q (use debian or %s)", s.Database.Source, s.Database.Engine, upstream)
	}
	if len(s.Sites) == 0 {
		return fmt.Errorf("at least one site is required")
	}
	seenDomain, seenUser, seenDBName, seenDBUser, seenPath := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	seenProgram := map[string]bool{}
	aliasOwner := map[string]string{} // alias name -> the group that claimed it, for error messages
	type sitePath struct{ domain, path string }
	var seenSitePaths []sitePath
	dup := func(seen map[string]bool, key, what string) error {
		if seen[key] {
			return fmt.Errorf("two sites share the same %s %q; each site must be distinct for isolation", what, key)
		}
		seen[key] = true
		return nil
	}
	for i := range s.Sites {
		site := s.Sites[i]
		// Checked before site.validate() so the default-letsencrypt case reports
		// the cloudflare_only pairing, not a missing ssl_email it would only
		// need after dropping cloudflare_only anyway. Every cert unit counts:
		// an alias group's effective mode is refused like the site's own.
		if site.SSL && s.CloudflareOnlyEnabled(site) {
			for _, u := range site.CertUnits() {
				if u.Mode != "letsencrypt" {
					continue
				}
				if !u.Alias {
					return fmt.Errorf("site %s: cloudflare_only cannot issue a Let's Encrypt certificate (a proxied DNS record never points at the origin); use ssl_mode: selfsigned (Cloudflare SSL mode %q) or disable cloudflare_only for this site", site.Domain, "Full")
				}
				return fmt.Errorf("site %s alias group %q: cloudflare_only cannot issue a Let's Encrypt certificate (a proxied DNS record never points at the origin); set ssl_mode: selfsigned on the group (Cloudflare SSL mode %q) or disable cloudflare_only for this site", site.Domain, u.Key, "Full")
			}
		}
		if err := site.validate(); err != nil {
			return fmt.Errorf("site %d: %w", i, err)
		}
		// With the queue instance on, a pool ending in "-queue" (reHostname
		// allows a hyphenated last label, e.g. app.example.com-queue) would
		// share its unit name and data dir with another site's queue
		// instance (berth-valkey-<pool>-queue): two renderings of one file.
		// Gated on the knob so configs without it are untouched.
		if s.ValkeyQueue && strings.HasSuffix(PoolName(site.Domain), "-queue") {
			return fmt.Errorf("site %s: with valkey_queue the pool name %q would collide with another site's queue instance name (berth-valkey-<pool>-queue); use a different domain", site.Domain, PoolName(site.Domain))
		}
		if !allowedWorkers[site.Workers] {
			return fmt.Errorf("sites[%d].workers must be dormant or running (got %q)", i, site.Workers)
		}
		// The key is installed as the site's git deploy key; without a
		// repository there is nothing for it to authenticate against.
		if site.RepositoryKey != "" && site.Repository == "" {
			return fmt.Errorf("sites[%d].repository_key requires sites[%d].repository", i, i)
		}
		if err := validateDaemonCommandPaths(i, site.Daemons); err != nil {
			return err
		}
		// Per-site database identity: every site carries its own block. Checked
		// before the SQL-identifier tests so the message names the real problem
		// instead of rejecting "" as an invalid identifier.
		if site.Database.Name == "" || site.Database.User == "" {
			return fmt.Errorf("site %d (%s): missing database block; every site needs database: {name, user}", i, site.Domain)
		}
		dbName, dbUser := s.SiteDBName(site), s.SiteDBUser(site)
		if !reSQLIdent.MatchString(dbName) {
			return fmt.Errorf("site %d (%s): database name %q is not a valid SQL identifier", i, site.Domain, dbName)
		}
		if !reSQLIdent.MatchString(dbUser) {
			return fmt.Errorf("site %d (%s): database user %q is not a valid SQL identifier", i, site.Domain, dbUser)
		}
		// The per-site OS user (explicit or derived) must be a valid Linux name.
		osUser := s.SiteUser(site)
		if !reLinuxUser.MatchString(osUser) {
			return fmt.Errorf("site %d (%s): os user %q is not a valid Linux username", i, site.Domain, osUser)
		}
		if reservedOSUsers[osUser] {
			return fmt.Errorf("site %d (%s): os user %q is reserved by the system; set sites[].user to a non-reserved name", i, site.Domain, osUser)
		}
		// HTTP/3 (QUIC) is always over TLS and needs an nginx built with the v3
		// module — berth only knows the nginx.org mainline package ships it.
		if site.HTTP3 {
			if !site.SSL {
				return fmt.Errorf("site %d (%s): http3 requires ssl: true (QUIC is always over TLS)", i, site.Domain)
			}
			if s.Nginx.Source != "nginx" {
				return fmt.Errorf("site %d (%s): http3 requires nginx.source: nginx (only that source ships the HTTP/3 module)", i, site.Domain)
			}
		}
		// Isolation requires a distinct domain, OS user, DB name, DB user and path.
		// Site domains and alias names share one namespace: a hostname may
		// name one site or one alias group, never two of anything.
		if owner, ok := aliasOwner[site.Domain]; ok {
			return fmt.Errorf("site %s: the domain is already an alias name in %s; every hostname may appear only once in the config", site.Domain, owner)
		}
		if err := dup(seenDomain, site.Domain, "domain"); err != nil {
			return err
		}
		for _, a := range site.Aliases {
			for _, n := range a.Names {
				if seenDomain[n] {
					why := "is already another site's domain"
					switch {
					case n == site.Domain:
						why = "is the site's own domain"
					case aliasOwner[n] != "":
						why = "is already listed in " + aliasOwner[n]
					}
					return fmt.Errorf("site %s alias group %q: %q %s; every hostname may appear only once in the config (site domains and alias names share one namespace)", site.Domain, a.Key(), n, why)
				}
				seenDomain[n] = true
				aliasOwner[n] = fmt.Sprintf("site %s alias group %q", site.Domain, a.Key())
			}
		}
		if err := dup(seenUser, osUser, "os user"); err != nil {
			return err
		}
		if err := dup(seenDBName, dbName, "database name"); err != nil {
			return err
		}
		if err := dup(seenDBUser, dbUser, "database user"); err != nil {
			return err
		}
		if err := dup(seenPath, site.DeployPath, "deploy_path"); err != nil {
			return err
		}
		// Nested deploy_paths break tenant isolation: appdirs would chown one
		// site's ancestor (or subtree) to another site's user. Paths are clean
		// here (ValidateDeployPath ran in site.validate above), so the
		// "/"-suffixed prefix test is exact — siblings sharing a string prefix
		// (/var/www/app-one, /var/www/app-two) do NOT match.
		for _, prev := range seenSitePaths {
			if strings.HasPrefix(site.DeployPath, prev.path+"/") || strings.HasPrefix(prev.path, site.DeployPath+"/") {
				return fmt.Errorf("site %s deploy_path %s and site %s deploy_path %s are nested; every deploy_path must be a disjoint directory for isolation", prev.domain, prev.path, site.Domain, site.DeployPath)
			}
		}
		seenSitePaths = append(seenSitePaths, sitePath{domain: site.Domain, path: site.DeployPath})
		for _, prog := range s.SiteProgramNames(site) {
			if err := dup(seenProgram, prog, "supervisor program"); err != nil {
				return err
			}
		}
	}
	return s.validateSiteDomainsBound()
}

// validateSiteDomainsBound holds every site domain to MaxAliasNameLen once the
// config uses alias groups or nginx.reject_unknown_hosts. nginx builds no
// server_names hash while a port has a single server; a group's server
// blocks or the catch-all add a second one, and from then on the site
// domains share the hash with the alias names — a domain over the bound
// overflows a bucket and nginx -t fails. A config without either key is
// untouched: its domains keep the 77-character cap alone.
func (s *Server) validateSiteDomainsBound() error {
	extraServers := s.Nginx.RejectUnknownHosts
	for _, site := range s.Sites {
		if len(site.Aliases) > 0 {
			extraServers = true
		}
	}
	if !extraServers {
		return nil
	}
	for _, site := range s.Sites {
		if len(site.Domain) > MaxAliasNameLen {
			return fmt.Errorf("site %s: the domain is %d characters; with alias groups or nginx.reject_unknown_hosts a site domain may have at most %d (another server on the same port makes nginx hash every server name, and a longer name overflows the default server_names_hash_bucket_size, so nginx -t fails)", site.Domain, len(site.Domain), MaxAliasNameLen)
		}
	}
	return nil
}

// phpMaxExecutionCeiling caps tuning.php_max_execution_time at 300 s — an
// opinionated sanity bound (long-running work belongs in queue workers), the
// same domain the wizard input enforces. Note it is NOT a wall-clock pact
// with nginx: fastcgi_read_timeout 300 is a between-reads timeout and PHP's
// limit excludes I/O wait.
const phpMaxExecutionCeiling = 300

// phpMaxInputVarsCeiling caps tuning.php_max_input_vars, matching the wizard
// input's domain so both public config paths accept the same values.
const phpMaxInputVarsCeiling = 1000000

// validatePHPSize guards a PHP ini shorthand size knob: grammar first, then a
// parse-and-bound check so accepted values can never overflow PHP's signed
// 64-bit ini parser into the -1 "unlimited" sentinel.
func validatePHPSize(field, v string) error {
	if !rePHPSize.MatchString(v) {
		return fmt.Errorf("%s %q must be a positive number optionally suffixed K/M/G, no leading zeros (e.g. 256M)", field, v)
	}
	b, err := phpSizeBytes(v)
	if err != nil {
		return fmt.Errorf("%s %q: %w", field, v, err)
	}
	if b > phpSizeMaxBytes {
		return fmt.Errorf("%s %q exceeds the 64G bound", field, v)
	}
	return nil
}

// validate checks the tuning knobs that reach a config / unit file. Empty values
// mean "use the default" and pass; non-empty values are format-/allow-list-guarded
// (config-injection defence — the values are rendered verbatim into config files).
func (t Tuning) validate() error {
	if t.ValkeyMaxmemory != "" && !reValkeyMem.MatchString(t.ValkeyMaxmemory) {
		return fmt.Errorf("tuning.valkey_maxmemory %q must be a number optionally suffixed b/kb/mb/gb (e.g. 256mb)", t.ValkeyMaxmemory)
	}
	if t.ValkeyMaxmemoryPolicy != "" && !allowedValkeyPolicies[t.ValkeyMaxmemoryPolicy] {
		return fmt.Errorf("tuning.valkey_maxmemory_policy %q is not a valid Valkey eviction policy", t.ValkeyMaxmemoryPolicy)
	}
	if t.ValkeyQueueMaxmemory != "" && !reValkeyMem.MatchString(t.ValkeyQueueMaxmemory) {
		return fmt.Errorf("tuning.valkey_queue_maxmemory %q must be a number optionally suffixed b/kb/mb/gb (e.g. 256mb)", t.ValkeyQueueMaxmemory)
	}
	if t.MariaDBBufferPool != "" && !reMariaDBSize.MatchString(t.MariaDBBufferPool) {
		return fmt.Errorf("tuning.mariadb_innodb_buffer_pool %q must be a number optionally suffixed K/M/G (e.g. 256M)", t.MariaDBBufferPool)
	}
	if t.MariaDBLogFileSize != "" {
		if !reMariaDBSize.MatchString(t.MariaDBLogFileSize) {
			return fmt.Errorf("tuning.mariadb_log_file_size %q must be a number optionally suffixed K/M/G (e.g. 1G)", t.MariaDBLogFileSize)
		}
		b, err := phpSizeBytes(t.MariaDBLogFileSize)
		if err != nil {
			return fmt.Errorf("tuning.mariadb_log_file_size %q: %w", t.MariaDBLogFileSize, err)
		}
		if b < mariadbLogFileSizeMin {
			return fmt.Errorf("tuning.mariadb_log_file_size %q is below MariaDB's 4M minimum", t.MariaDBLogFileSize)
		}
		if b > mariadbLogFileSizeMax {
			return fmt.Errorf("tuning.mariadb_log_file_size %q exceeds MariaDB's 512G maximum", t.MariaDBLogFileSize)
		}
		if b%mariadbLogFileSizeBlock != 0 {
			return fmt.Errorf("tuning.mariadb_log_file_size %q must be a multiple of 4096 (the redo-log block size)", t.MariaDBLogFileSize)
		}
	}
	if t.MariaDBTmpTableSize != "" && !reMariaDBSize.MatchString(t.MariaDBTmpTableSize) {
		return fmt.Errorf("tuning.mariadb_tmp_table_size %q must be a number optionally suffixed K/M/G (e.g. 128M)", t.MariaDBTmpTableSize)
	}
	if t.MariaDBMaxAllowedPacket != "" {
		if !reMariaDBSize.MatchString(t.MariaDBMaxAllowedPacket) {
			return fmt.Errorf("tuning.mariadb_max_allowed_packet %q must be a number optionally suffixed K/M/G (e.g. 64M)", t.MariaDBMaxAllowedPacket)
		}
		b, err := phpSizeBytes(t.MariaDBMaxAllowedPacket)
		if err != nil {
			return fmt.Errorf("tuning.mariadb_max_allowed_packet %q: %w", t.MariaDBMaxAllowedPacket, err)
		}
		if b > mariadbMaxAllowedPacketCeiling {
			return fmt.Errorf("tuning.mariadb_max_allowed_packet %q exceeds MariaDB's 1G ceiling (the server silently truncates larger values)", t.MariaDBMaxAllowedPacket)
		}
		if b < mariadbMaxAllowedPacketFloor {
			return fmt.Errorf("tuning.mariadb_max_allowed_packet %q is below MariaDB's 1024-byte floor (the server silently clamps it up)", t.MariaDBMaxAllowedPacket)
		}
		if b%mariadbMaxAllowedPacketFloor != 0 {
			return fmt.Errorf("tuning.mariadb_max_allowed_packet %q must be a multiple of 1024 (MariaDB silently rounds down)", t.MariaDBMaxAllowedPacket)
		}
	}
	if t.MariaDBMaxConnections != 0 && (t.MariaDBMaxConnections < 10 || t.MariaDBMaxConnections > 100000) {
		return fmt.Errorf("tuning.mariadb_max_connections %d out of range (10-100000)", t.MariaDBMaxConnections)
	}
	if t.PHPMemoryLimit != "" {
		if err := validatePHPSize("tuning.php_memory_limit", t.PHPMemoryLimit); err != nil {
			return err
		}
	}
	if t.PHPUploadMax != "" {
		if err := validatePHPSize("tuning.php_upload_max", t.PHPUploadMax); err != nil {
			return err
		}
	}
	if t.PHPMaxExecutionTime < 0 || t.PHPMaxExecutionTime > phpMaxExecutionCeiling {
		return fmt.Errorf("tuning.php_max_execution_time %d out of range (0-%d s; 0 = default, long-running work belongs in queue workers)", t.PHPMaxExecutionTime, phpMaxExecutionCeiling)
	}
	if t.PHPMaxInputVars < 0 || t.PHPMaxInputVars > phpMaxInputVarsCeiling {
		return fmt.Errorf("tuning.php_max_input_vars %d out of range (0-%d; 0 = default)", t.PHPMaxInputVars, phpMaxInputVarsCeiling)
	}
	if t.PHPFPMMaxChildren != 0 && (t.PHPFPMMaxChildren < 4 || t.PHPFPMMaxChildren > 10000) {
		return fmt.Errorf("tuning.php_fpm_max_children %d out of range (4-10000; the static pm.max_spare_servers = 4 must not exceed it)", t.PHPFPMMaxChildren)
	}
	if t.MariaDBLongQueryTime != 0 && (t.MariaDBLongQueryTime < 1 || t.MariaDBLongQueryTime > 86400) {
		return fmt.Errorf("tuning.mariadb_long_query_time %d out of range (1-86400 s)", t.MariaDBLongQueryTime)
	}
	if t.MariaDBLongQueryTime != 0 && !t.MariaDBSlowQueryLog {
		return fmt.Errorf("tuning.mariadb_long_query_time is set but tuning.mariadb_slow_query_log is false; enable the slow log or remove the threshold")
	}
	return nil
}

// validate guards the system knobs. Empty Swap / false Sysctl mean "off" and pass.
// A non-empty Swap must be a positive integer suffixed M (MiB) or G (GiB); the value
// reaches `fallocate -l` verbatim, so reject anything else (config-injection defence).
// A non-empty Timezone must match reTimezone; the value reaches timedatectl
// set-timezone verbatim.
func (sy System) validate() error {
	if sy.Swap != "" {
		if _, err := ParseSwapBytes(sy.Swap); err != nil {
			return fmt.Errorf("system.swap: %w", err)
		}
	}
	if sy.Timezone != "" && !reTimezone.MatchString(sy.Timezone) {
		return fmt.Errorf("system.timezone %q must be an IANA zone name like Europe/Warsaw (letters, digits, _ + -, at most two /)", sy.Timezone)
	}
	if sy.Hostname != "" {
		if len(sy.Hostname) > 64 {
			return fmt.Errorf("system.hostname %q exceeds 64 characters (the kernel HOST_NAME_MAX)", sy.Hostname)
		}
		if !reHostname.MatchString(sy.Hostname) {
			return fmt.Errorf("system.hostname %q is not a valid hostname", sy.Hostname)
		}
	}
	return nil
}

// validate guards the backup knobs. Zero/empty values mean "use the default" and
// pass (the *Eff accessors supply them). A non-empty schedule must be exactly five
// strict cron fields with no control characters — it is written verbatim into a
// root /etc/cron.d file, so a loose value is command injection. Retention, when
// set, must be a sane positive number of days.
func (b Backups) validate() error {
	if b.Schedule != "" && (hasControlChars(b.Schedule) || !reCronSchedule.MatchString(b.Schedule)) {
		return fmt.Errorf("backups.schedule %q must be 5 cron fields over [0-9*,/-] (e.g. \"30 3 * * *\")", b.Schedule)
	}
	if b.Retention != 0 && (b.Retention < 1 || b.Retention > 3650) {
		return fmt.Errorf("backups.retention_days %d out of range (1-3650)", b.Retention)
	}
	if b.Offsite != nil {
		if err := b.Offsite.validate(); err != nil {
			return err
		}
	}
	return nil
}

var allowedOffsiteBackends = map[string]bool{"s3": true, "sftp": true}

// reOffsiteHost accepts a lowercase DNS hostname or IPv4 literal — the only
// shapes that may reach the root-executed ssh command line (IPv6 literals
// are deliberately out: they would need [] quoting in three syntaxes).
var reOffsiteHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// reOffsiteUser bounds the sftp login to a safe account name: it lands as the
// "<user>@<host>" token in a root-executed ssh command, so it must never start
// with '-' (OpenSSH would parse it as an option — a ProxyCommand injection).
// No leading/trailing punctuation guarantees that.
var reOffsiteUser = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)

// validate checks the offsite target fields. Every value lands single-quoted
// inside root-executed files (offsite.env, the offsite script), so quotes,
// whitespace and control characters are rejected as injection, and the
// composed repository string must stay one shell-safe word. Lenient zero
// handling follows the Fail2ban pattern: unset optional values fall back to
// the *Eff accessors.
func (o *Offsite) validate() error {
	if !allowedOffsiteBackends[o.Backend] {
		return fmt.Errorf("backups.offsite.backend %q unsupported (supported: s3, sftp)", o.Backend)
	}
	plain := func(name, v string) error {
		if v != "" && (hasControlChars(v) || strings.ContainsAny(v, "'\"\\ \t")) {
			return fmt.Errorf("backups.offsite.%s %q must not contain whitespace, quotes, backslashes or control characters", name, v)
		}
		return nil
	}
	for _, f := range []struct{ name, v string }{
		{"endpoint", o.Endpoint}, {"bucket", o.Bucket}, {"prefix", o.Prefix},
		{"user", o.User}, {"path", o.Path},
	} {
		if err := plain(f.name, f.v); err != nil {
			return err
		}
	}
	// Range-check the port BEFORE the per-backend switch: the sftp host_key
	// pin is compared against a canonical token derived from the port, and a
	// nonsense port must be reported as a port error, not a pin mismatch.
	if o.Port != 0 && (o.Port < 1 || o.Port > 65535) {
		return fmt.Errorf("backups.offsite.port %d out of range (1-65535)", o.Port)
	}
	switch o.Backend {
	case "s3":
		if o.Endpoint == "" || o.Bucket == "" {
			return fmt.Errorf("backups.offsite with backend s3 requires endpoint and bucket")
		}
		if o.Host != "" || o.User != "" || o.Path != "" || o.HostKey != "" || o.Port != 0 {
			return fmt.Errorf("backups.offsite: host/port/user/path/host_key are only valid for backend sftp")
		}
	case "sftp":
		if o.Host == "" || o.User == "" || o.Path == "" || o.HostKey == "" {
			return fmt.Errorf("backups.offsite with backend sftp requires host, user, path and host_key")
		}
		// The host reaches a root-executed ssh command line: only a strict
		// hostname/IPv4 literal is acceptable — never trust plain() alone
		// with a value that could carry sed/shell metacharacters.
		if !reOffsiteHost.MatchString(o.Host) {
			return fmt.Errorf("backups.offsite.host %q must be a lowercase hostname or IPv4 literal", o.Host)
		}
		// The user lands as the "<user>@<host>" token on the same root-executed
		// ssh command line — a leading '-' would be parsed as an ssh option.
		if !reOffsiteUser.MatchString(o.User) {
			return fmt.Errorf("backups.offsite.user %q must be a plain login name (letters, digits, dot, underscore, hyphen; no leading or trailing punctuation) — it lands in a root-executed ssh command", o.User)
		}
		if !strings.HasPrefix(o.Path, "/") {
			return fmt.Errorf("backups.offsite.path %q must be absolute", o.Path)
		}
		if o.Endpoint != "" || o.Bucket != "" || o.Prefix != "" {
			return fmt.Errorf("backups.offsite: endpoint/bucket/prefix are only valid for backend s3")
		}
		if hasControlChars(o.HostKey) || strings.ContainsAny(o.HostKey, "'\"") {
			return fmt.Errorf("backups.offsite.host_key must not contain quotes or control characters")
		}
		fields := strings.Fields(o.HostKey)
		if len(fields) < 3 {
			return fmt.Errorf("backups.offsite.host_key %q must be one ssh-keyscan line (host keytype key)", o.HostKey)
		}
		if fields[0] != o.KnownHostsToken() {
			return fmt.Errorf("backups.offsite.host_key must pin %q — the canonical token OpenSSH looks up (bare host on port 22, [host]:port otherwise); its first field is %q", o.KnownHostsToken(), fields[0])
		}
	}
	if o.Schedule != "" && (hasControlChars(o.Schedule) || !reCronSchedule.MatchString(o.Schedule)) {
		return fmt.Errorf("backups.offsite.schedule %q must be 5 cron fields over [0-9*,/-] (e.g. \"15 4 * * *\")", o.Schedule)
	}
	for _, k := range []struct {
		name string
		v    int
	}{{"last", o.Keep.Last}, {"hourly", o.Keep.Hourly}, {"daily", o.Keep.Daily}, {"weekly", o.Keep.Weekly}, {"monthly", o.Keep.Monthly}} {
		if k.v != 0 && (k.v < 1 || k.v > 3650) {
			return fmt.Errorf("backups.offsite.keep.%s %d out of range (1-3650)", k.name, k.v)
		}
	}
	return nil
}

var (
	reAptRepoName    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	reAptSuite       = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
	reAptComponent   = regexp.MustCompile(`^[a-z0-9-]+$`)
	reAptFingerprint = regexp.MustCompile(`^[0-9A-Fa-f]{40}$`)
	// reAptPackage is dpkg naming policy (lowercase alnum + "+.-", min 2 chars).
	reAptPackage = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)
)

// reservedAptRepoNames are berth's own upstream repo names: a user repo may
// not claim them even though the berth- filename prefix would prevent an
// actual path collision — the duplication would only confuse the operator.
var reservedAptRepoNames = map[string]bool{
	"sury-php": true, "nginx-org": true, "pgdg": true, "mariadb-org": true,
}

// ValidateAptRepoName is exported so the wizard's field validator and the
// authoritative config validation can never diverge (single source).
func ValidateAptRepoName(name string) error {
	if !reAptRepoName.MatchString(name) {
		return fmt.Errorf("apt.repos name %q must match ^[a-z0-9][a-z0-9-]{0,31}$", name)
	}
	if strings.HasPrefix(name, "berth-") {
		return fmt.Errorf("apt.repos name %q must not start with \"berth-\" (berth adds that prefix on the host)", name)
	}
	if reservedAptRepoNames[name] {
		return fmt.Errorf("apt.repos name %q is reserved for berth's own upstream repos", name)
	}
	return nil
}

// ValidateAptURL accepts only absolute https URLs (key download and package
// transport are trust decisions; pin-everything). Userinfo is rejected — the
// URI lands in a world-readable 0644 source list and on command lines, so
// embedded credentials would leak (private repos would need an
// /etc/apt/auth.conf.d design, not inline secrets). '#' is rejected anywhere:
// apt treats it as a comment-start in a one-line .list entry, truncating the
// suite/components silently. NOTE: this validation is UX only — the shell
// safety boundary is sink-quoting in internal/apt (shQuote around the URL).
func ValidateAptURL(field, raw string) error {
	if strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("%s %q must not contain whitespace", field, raw)
	}
	if strings.Contains(raw, "#") {
		return fmt.Errorf("%s %q must not contain '#' (apt parses it as a comment in one-line source entries)", field, raw)
	}
	// Checked on the RAW string, not the parsed URL: url.Parse lowercases
	// Scheme (so "HTTPS://…" would pass the scheme test below), but the raw
	// value is what berth writes into the .list file and the curl command.
	if !strings.HasPrefix(raw, "https://") {
		return fmt.Errorf("%s %q must be a valid https:// URL (lowercase scheme; the raw string is used verbatim)", field, raw)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%s %q must be a valid https:// URL", field, raw)
	}
	if u.User != nil {
		return fmt.Errorf("%s %q must not embed credentials (the URL is written world-readable and appears on command lines)", field, raw)
	}
	return nil
}

func ValidateAptSuite(s string) error {
	if s == "" || !reAptSuite.MatchString(s) {
		return fmt.Errorf("apt.repos suite %q must be non-empty and match ^[A-Za-z0-9._/-]+$ (fields in a one-line .list are space-separated)", s)
	}
	// An exact-path suite (trailing '/') requires the components field to be
	// EMPTY in the one-line format, but berth always renders components
	// (default "main") — reject rather than emit an entry apt cannot parse.
	if strings.HasSuffix(s, "/") {
		return fmt.Errorf("apt.repos suite %q: exact-path suites (trailing '/') are not supported — use a named suite plus components", s)
	}
	return nil
}

func ValidateAptComponent(c string) error {
	if !reAptComponent.MatchString(c) {
		return fmt.Errorf("apt.repos component %q must match ^[a-z0-9-]+$", c)
	}
	return nil
}

func ValidateAptFingerprint(fp string) error {
	if !reAptFingerprint.MatchString(fp) {
		return fmt.Errorf("apt.repos fingerprint %q must be the full 40-hex signing-key fingerprint (berth pins every repo key)", fp)
	}
	return nil
}

func ValidateAptPackage(p string) error {
	if !reAptPackage.MatchString(p) {
		return fmt.Errorf("apt.packages entry %q is not a valid Debian package name", p)
	}
	// apt-get's `pkgname-` removal syntax: on an install command line a
	// trailing '-' means REMOVE the package, so a config typo would silently
	// uninstall — the opposite of the block's install-only contract. Trailing
	// '+' stays legal (real names like g++; 'pkg+' on an install line just
	// means install).
	if strings.HasSuffix(p, "-") {
		return fmt.Errorf("apt.packages entry %q must not end with '-' (apt-get treats a trailing '-' on the install line as a request to remove the package)", p)
	}
	return nil
}

func (a Apt) validate() error {
	if !allowedUpstreamUpdates[a.UpstreamUpdates] {
		return fmt.Errorf("apt.upstream_updates must be auto or manual (got %q)", a.UpstreamUpdates)
	}
	seen := map[string]bool{}
	for _, repo := range a.Repos {
		if err := ValidateAptRepoName(repo.Name); err != nil {
			return err
		}
		if seen[repo.Name] {
			return fmt.Errorf("duplicate apt.repos name %q", repo.Name)
		}
		seen[repo.Name] = true
		if err := ValidateAptURL("apt.repos["+repo.Name+"].uri", repo.URI); err != nil {
			return err
		}
		if err := ValidateAptURL("apt.repos["+repo.Name+"].key_url", repo.KeyURL); err != nil {
			return err
		}
		if err := ValidateAptSuite(repo.Suite); err != nil {
			return err
		}
		for _, c := range repo.Components {
			if err := ValidateAptComponent(c); err != nil {
				return err
			}
		}
		if err := ValidateAptFingerprint(repo.Fingerprint); err != nil {
			return err
		}
	}
	seenPkg := map[string]bool{}
	for _, p := range a.Packages {
		if err := ValidateAptPackage(p); err != nil {
			return err
		}
		if seenPkg[p] {
			return fmt.Errorf("duplicate apt.packages entry %q", p)
		}
		seenPkg[p] = true
	}
	return nil
}

// maxSiteDomainLen caps a site domain so every on-host artifact name berth
// derives from it fits the kernel limits. poolName only swaps dots for
// underscores, so len(pool) == len(domain). The binding budgets today:
//
//	unix sockets (sun_path, 107 usable bytes):
//	  /run/berth-valkey/<pool>/valkey.sock -> 30 + len -> len <= 77 (tightest)
//	  /run/berth-valkey/<pool>/queue.sock  -> 29 + len -> len <= 78
//	  /run/php/berth-<pool>.sock           -> 20 + len -> len <= 87
//	filenames (NAME_MAX, 255 bytes):
//	  berth-valkey-<pool>.service          -> 21 + len -> len <= 234
//	  berth-valkey-<pool>-queue.service    -> 27 + len -> len <= 228
//	  berth-backup-<pool> (cron + script)  -> 13 + len
//	  berth-site-<pool> (scheduler cron)   -> 11 + len
//
// The cap is the TRUE universal hard bound, 77 — every accepted domain works
// with every feature, and every longer one breaks something. The Valkey
// budget applies unconditionally (never gate this on valkey being enabled: a
// domain valid only while valkey is off would blow up the day the knob is
// switched on). TestDomainCapMatchesPrefixArithmetic recomputes this bound
// from the live prefix constants (ValkeyRunBase, FPMSocketPrefix), so growing
// a prefix fails the build's tests instead of silently shrinking the budget.
// There is deliberately no headroom, because headroom rejects working domains.
// Without the guard a longer (still RFC-valid, up to 253 chars) domain passed
// validation and then EVERY Apply failed creating the derived artifact,
// permanently, after services were already reloaded.
const maxSiteDomainLen = 77

func (st *Site) validate() error {
	if !reHostname.MatchString(st.Domain) {
		return fmt.Errorf("domain %q is not a valid hostname", st.Domain)
	}
	if st.Domain != strings.ToLower(st.Domain) {
		return fmt.Errorf("domain %q must be lowercase: certbot lowercases DNS names while nginx and certificate file paths are case-sensitive", st.Domain)
	}
	if len(st.Domain) > maxSiteDomainLen {
		return fmt.Errorf("domain %q is %d characters; berth derives per-site artifact names from it (unix sockets, systemd units, cron files) that must fit kernel path limits — use a domain of at most %d characters", st.Domain, len(st.Domain), maxSiteDomainLen)
	}
	if err := ValidateDeployPath(st.DeployPath); err != nil {
		return err
	}
	if st.Repository != "" && !validGitURL(st.Repository) {
		return fmt.Errorf("repository %q must be an SSH git URL (scp-like or ssh://); HTTPS is out of v1 scope", st.Repository)
	}
	if st.SSLMode != "" && st.SSLMode != "letsencrypt" && st.SSLMode != "selfsigned" {
		return fmt.Errorf("ssl_mode %q must be letsencrypt or selfsigned", st.SSLMode)
	}
	if st.SSL && st.CertMode() == "letsencrypt" {
		// Let's Encrypt needs a contact email; self-signed does not.
		if st.SSLEmail == "" {
			return fmt.Errorf("ssl_email is required when ssl is true with letsencrypt")
		}
		if !reEmail.MatchString(st.SSLEmail) {
			return fmt.Errorf("ssl_email %q is not a valid email address", st.SSLEmail)
		}
	}
	if err := validateAliases(*st); err != nil {
		return err
	}
	if err := st.validateQueueDaemons(); err != nil {
		return err
	}
	return nil
}

// validateAliases checks a site's alias groups on their own. The config-wide
// rule that every hostname appears once (site domains and alias names share
// one namespace) lives in Server.Validate, which sees every site, and so does
// the cloudflare_only refusal. Errors name the site domain and the group key.
// Alias names are not held to the 77-character domain cap: that cap protects
// per-site artifact names derived from the domain, which aliases never feed.
func validateAliases(site Site) error {
	units := site.CertUnits()
	for i, a := range site.Aliases {
		if len(a.Names) == 0 {
			return fmt.Errorf("%s aliases[%d]: names must list at least one hostname (the first one is the group's key)", site.Domain, i)
		}
		fail := func(format string, args ...any) error {
			return fmt.Errorf("%s alias group %q: %s", site.Domain, a.Key(), fmt.Sprintf(format, args...))
		}
		if len(a.Names) > MaxAliasNames {
			return fail("%d names, at most %d allowed per group (Let's Encrypt's limit of names per certificate); split it into several groups", len(a.Names), MaxAliasNames)
		}
		seen := make(map[string]bool, len(a.Names))
		for _, n := range a.Names {
			switch {
			case !reHostname.MatchString(n):
				return fail("%q is not a valid hostname", n)
			case n != strings.ToLower(n):
				return fail("%q must be lowercase: certbot lowercases DNS names while nginx and certificate file paths are case-sensitive", n)
			case net.ParseIP(n) != nil:
				return fail("%q is an IP address; an alias must be a DNS name (Let's Encrypt validates and nginx matches hostnames)", n)
			case len(n) > MaxAliasNameLen:
				return fail("%q is %d characters; an alias name may have at most %d (longer names overflow nginx's default server_names_hash_bucket_size, and nginx -t fails)", n, len(n), MaxAliasNameLen)
			case seen[n]:
				return fail("%q is listed twice in the group", n)
			}
			seen[n] = true
		}
		if a.SSLMode != "" {
			if a.SSLMode != "letsencrypt" && a.SSLMode != "selfsigned" {
				return fail("ssl_mode %q must be letsencrypt or selfsigned", a.SSLMode)
			}
			if !site.SSL {
				return fail("ssl_mode is set but the site has ssl: false (a non-SSL site's aliases are plain HTTP, like the site); remove ssl_mode or enable ssl")
			}
		}
		// The site's own Let's Encrypt check covers a group inheriting that
		// mode; this one covers a Let's Encrypt group on a selfsigned site.
		if site.SSL && units[i+1].Mode == "letsencrypt" {
			if site.SSLEmail == "" {
				return fail("a Let's Encrypt group needs the site's ssl_email (certbot's contact address)")
			}
			if !reEmail.MatchString(site.SSLEmail) {
				return fail("ssl_email %q is not a valid email address", site.SSLEmail)
			}
			// Let's Encrypt issues only for fully qualified names; a local
			// single-label name can still be served self-signed.
			for _, n := range a.Names {
				if !strings.Contains(n, ".") {
					return fail("%q is a single-label name; Let's Encrypt issues certificates only for names with at least two labels — use ssl_mode: selfsigned for a local name", n)
				}
			}
		}
	}
	return nil
}

// validGitURL accepts only SSH git URLs in v1 (scp-like git@host:path or
// ssh://…), because berth generates an SSH deploy key for the repository.
// HTTPS repositories are out of v1 scope (no deploy key would be generated).
func validGitURL(s string) bool {
	if strings.HasPrefix(s, "ssh://") {
		u, err := url.Parse(s)
		return err == nil && u.Host != "" && strings.Trim(u.Path, "/") != ""
	}
	// scp-like: user@host:path
	return regexp.MustCompile(`^[\w.-]+@[\w.-]+:[\w./~-]+$`).MatchString(s)
}

// GitEndpoint returns the SSH host and optional port of a repository URL.
// port is "" for scp-style URLs (git@host:path) and for ssh:// URLs without
// an explicit port; an explicit :22 also normalizes to "" — OpenSSH stores
// default-port entries under the bare hostname (ssh-keygen -F "[host]:22"
// never matches them and ssh-keyscan -p 22 emits bare-host lines), so
// treating 22 as a "custom" port could never converge. known_hosts stores
// non-default-port entries under the "[host]:port" token and ssh-keyscan
// needs -p, so callers that manage known_hosts must use both values —
// GitHost alone silently loses the port.
func GitEndpoint(repo string) (host, port string, err error) {
	if strings.HasPrefix(repo, "http") || strings.HasPrefix(repo, "ssh://") {
		u, err := url.Parse(repo)
		if err != nil {
			return "", "", err
		}
		port := u.Port()
		if port == "22" {
			port = ""
		}
		return u.Hostname(), port, nil
	}
	at := strings.Index(repo, "@")
	colon := strings.Index(repo, ":")
	if at < 0 || colon < 0 || colon < at {
		return "", "", fmt.Errorf("cannot parse host from %q", repo)
	}
	return repo[at+1 : colon], "", nil
}

// GitHost is a thin host-only convenience over GitEndpoint. Callers that
// manage known_hosts must use GitEndpoint instead — this drops the port.
func GitHost(repo string) (string, error) {
	host, _, err := GitEndpoint(repo)
	return host, err
}

// hasControlChars reports whether s contains a newline, carriage return, NUL, or
// other ASCII control character — rejected for any value rendered onto a single
// Supervisor/command line (config injection guard).
func hasControlChars(s string) bool {
	for _, r := range s {
		if r == 0 || r == '\n' || r == '\r' || r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// validateDaemonCommandPaths refuses a daemon command whose program token is
// a relative path containing '/'. supervisord resolves that token against
// its OWN working directory (/ under systemd) before it chdirs to the
// program's directory=, so "scripts/x.sh" is never found: the program goes
// FATAL without forking and its log stays empty. A bare name is looked up in
// PATH (php, bash, sleep) and stays valid, and so does an interpreter
// running a relative script, which resolves it after the chdir. The token
// is the one supervisord execs — the first shell-like word, unquoted
// (supervisordArgv0) — so "/usr/bin/php" in quotes is absolute and
// 'scripts/x.sh' in quotes is still relative. Runs after Site.validate, so
// the command is known non-blank and single-line.
func validateDaemonCommandPaths(siteIdx int, daemons []Daemon) error {
	for j, d := range daemons {
		tok := supervisordArgv0(d.Command)
		if strings.Contains(tok, "/") && !strings.HasPrefix(tok, "/") {
			return fmt.Errorf("sites[%d].daemons[%d].command: %q is a relative path; supervisord cannot find it from directory= — use an absolute path or run it through an interpreter, e.g. %q",
				siteIdx, j, tok, "bash "+shellWordForSuggestion(tok))
		}
	}
	return nil
}

// supervisordArgv0 returns the first word of command as supervisord splits
// it: shlex.split in POSIX mode (supervisor's get_execv_args), whose first
// word is the program it stats or looks up in PATH. Words end at an unquoted
// space or tab; a '…' run is literal; a "…" run is literal except that a
// backslash escapes '"' or '\'; outside quotes a backslash escapes the next
// character; quoted and unquoted runs touching each other join into one
// word, all with the quotes removed. An unterminated quote (shlex refuses
// the line; supervisord then marks the program FATAL) runs to the end of the
// input, so the word is still judged by what it encloses.
func supervisordArgv0(command string) string {
	var b strings.Builder
	i := 0
	for i < len(command) && (command[i] == ' ' || command[i] == '\t') {
		i++
	}
	for ; i < len(command); i++ {
		switch c := command[i]; {
		case c == ' ' || c == '\t':
			return b.String()
		case c == '\'':
			end := strings.IndexByte(command[i+1:], '\'')
			if end < 0 {
				b.WriteString(command[i+1:])
				return b.String()
			}
			b.WriteString(command[i+1 : i+1+end])
			i += end + 1
		case c == '"':
			for i++; i < len(command) && command[i] != '"'; i++ {
				if command[i] == '\\' && i+1 < len(command) && (command[i+1] == '"' || command[i+1] == '\\') {
					i++
				}
				b.WriteByte(command[i])
			}
		case c == '\\' && i+1 < len(command):
			i++
			b.WriteByte(command[i])
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// shellWordForSuggestion returns word as it must be written to stay ONE word
// on a supervisord command line: unchanged when it holds no space, tab,
// quote or backslash, else single-quoted, an embedded single quote written
// as close-quote, backslash-quote, reopen-quote.
func shellWordForSuggestion(word string) string {
	if !strings.ContainsAny(word, " \t'\"\\") {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

func (st *Site) validateQueueDaemons() error {
	if q := st.Queue; q != nil {
		switch q.Driver {
		case "", "work", "horizon", "none":
		default:
			return fmt.Errorf("queue.driver %q must be work, horizon or none", q.Driver)
		}
		if q.Driver == "none" {
			if q.Connection != "" || q.Queue != "" || q.Processes != 0 || q.Sleep != 0 || q.Tries != 0 || q.Timeout != 0 || q.MaxMemory != 0 {
				return fmt.Errorf("queue: none disables the worker; remove the other queue settings")
			}
		}
		for _, kv := range []struct {
			name string
			v    int
		}{{"processes", q.Processes}, {"sleep", q.Sleep}, {"tries", q.Tries}, {"timeout", q.Timeout}, {"max_memory", q.MaxMemory}} {
			if kv.v < 0 {
				return fmt.Errorf("queue.%s must not be negative", kv.name)
			}
		}
		if q.Processes > 64 {
			return fmt.Errorf("queue.processes %d exceeds the cap of 64", q.Processes)
		}
		if !reQueueToken.MatchString(q.Connection) || !reQueueToken.MatchString(q.Queue) {
			return fmt.Errorf("queue.connection/queue may contain only letters, digits and _ . , - (they are word-split on the supervisor command line)")
		}
		if q.Driver == "horizon" {
			if q.Connection != "" || q.Queue != "" || q.Sleep != 0 || q.Tries != 0 || q.Timeout != 0 || q.MaxMemory != 0 {
				return fmt.Errorf("queue: horizon manages its own workers; remove connection/queue/sleep/tries/timeout/max_memory")
			}
			if q.Processes > 1 {
				return fmt.Errorf("queue: horizon forces numprocs=1; remove processes > 1")
			}
		}
	}
	seen := map[string]bool{}
	for i := range st.Daemons {
		d := st.Daemons[i]
		if !reDaemonName.MatchString(d.Name) {
			return fmt.Errorf("daemon %d: name %q must match [a-z0-9-]+", i, d.Name)
		}
		if seen[d.Name] {
			return fmt.Errorf("daemon name %q is duplicated within the site", d.Name)
		}
		seen[d.Name] = true
		if strings.TrimSpace(d.Command) == "" {
			return fmt.Errorf("daemon %q: command is required", d.Name)
		}
		if hasControlChars(d.Command) {
			return fmt.Errorf("daemon %q: command must be single-line (no control characters)", d.Name)
		}
		if d.Processes < 0 || d.Processes > 64 {
			return fmt.Errorf("daemon %q: processes %d out of range (0-64)", d.Name, d.Processes)
		}
	}
	return nil
}

var (
	reFirewallRuleName    = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	allowedFirewallProtos = map[string]bool{"": true, "tcp": true, "udp": true}
)

// ipv4CompatibleIPv6 reports whether ip is an IPv6 address glibc's inet_ntop
// (hence ufw) prints with a dotted-quad tail, "::a.b.c.d": the first 96 bits
// zero and the seventh 16-bit word non-zero (a zero seventh word makes the
// zero run swallow it — "::1" and "::" print as themselves). Go prints these in
// hex, so the two spellings could never agree.
func ipv4CompatibleIPv6(ip net.IP) bool {
	ip = ip.To16()
	if ip == nil || ip.To4() != nil { // IPv4 and IPv4-mapped print as dotted quads in Go too
		return false
	}
	for _, b := range ip[:12] {
		if b != 0 {
			return false
		}
	}
	return ip[12] != 0 || ip[13] != 0
}

// ValidateFirewallFrom accepts "" (any source, both address families), a
// canonical IP address or a canonical CIDR network — the spelling ufw prints
// back from `show added`, so any other spelling would read as drift on every
// run. Refused with the reason: /0 (ufw prints the short form; use no from),
// /32 and /128 (ufw drops them), host bits set, non-canonical text, and the
// IPv4-compatible IPv6 forms glibc prints with a dotted tail.
func ValidateFirewallFrom(from string) error {
	if from == "" {
		return nil
	}
	if strings.Contains(from, "/") {
		ip, ipnet, err := net.ParseCIDR(from)
		if err != nil {
			return fmt.Errorf("%q is not an IP address or CIDR network", from)
		}
		ones, bits := ipnet.Mask.Size()
		if ones == 0 {
			return fmt.Errorf("%q matches every address; omit `from` to allow from any source", from)
		}
		if ones == bits {
			return fmt.Errorf("%q: write a single host as the bare address %s (ufw drops the /%d)", from, ip, ones)
		}
		if ipv4CompatibleIPv6(ipnet.IP) {
			return fmt.Errorf("%q is an IPv4-compatible IPv6 network, which ufw prints differently; use the IPv4 network instead", from)
		}
		if ipnet.String() != from {
			return fmt.Errorf("%q is not in canonical form; use %s (ufw normalizes addresses and berth compares the spelling it prints)", from, ipnet)
		}
		return nil
	}
	ip := net.ParseIP(from)
	if ip == nil {
		return fmt.Errorf("%q is not an IP address or CIDR network", from)
	}
	if ipv4CompatibleIPv6(ip) {
		return fmt.Errorf("%q is an IPv4-compatible IPv6 address, which ufw prints differently; use the IPv4 address instead", from)
	}
	if ip.String() != from {
		return fmt.Errorf("%q is not in canonical form; use %s (ufw normalizes addresses and berth compares the spelling it prints)", from, ip)
	}
	return nil
}

// validate checks the firewall block. sshPort and http3 identify the built-in
// rules an entry may not duplicate: ufw keeps one rule per port/proto/source,
// so berth's comment would land on the built-in rule and a later removal of
// the entry would delete it (locking SSH out, or closing QUIC).
func (f Firewall) validate(sshPort int, http3 bool) error {
	if !f.IsEnabled() && len(f.Allow) > 0 {
		return fmt.Errorf("firewall.allow lists %d rule(s) but firewall.enabled is false; remove the rules or enable the firewall", len(f.Allow))
	}
	seenName := map[string]bool{}
	seenTuple := map[string]string{}
	for i, r := range f.Allow {
		if !reFirewallRuleName.MatchString(r.Name) {
			return fmt.Errorf("firewall.allow[%d].name %q must match ^[a-z0-9-]{1,32}$ (it becomes the ufw comment %s<name>)", i, r.Name, FirewallCommentPrefix)
		}
		if seenName[r.Name] {
			return fmt.Errorf("duplicate firewall.allow name %q", r.Name)
		}
		seenName[r.Name] = true
		if r.Port < 1 || r.Port > 65535 {
			return fmt.Errorf("firewall.allow[%s].port %d out of range (1-65535)", r.Name, r.Port)
		}
		if !allowedFirewallProtos[r.Proto] {
			return fmt.Errorf("firewall.allow[%s].proto %q must be tcp or udp", r.Name, r.Proto)
		}
		if err := ValidateFirewallFrom(r.From); err != nil {
			return fmt.Errorf("firewall.allow[%s].from: %w", r.Name, err)
		}
		tuple := FirewallRuleCommandBare(r)
		if other, dup := seenTuple[tuple]; dup {
			return fmt.Errorf("firewall.allow[%s] and [%s] describe the same rule (%s); ufw keeps one rule per port/proto/source", other, r.Name, tuple)
		}
		seenTuple[tuple] = r.Name
		if r.From == "" && r.ProtoEff() == "tcp" && r.Port == sshPort {
			return fmt.Errorf("firewall.allow[%s] duplicates berth's built-in SSH rule (%d/tcp); it is always open and must not carry a %s<name> comment (deleting it later would lock you out)", r.Name, sshPort, FirewallCommentPrefix)
		}
		if r.From == "" && r.ProtoEff() == "udp" && r.Port == 443 && http3 {
			return fmt.Errorf("firewall.allow[%s] duplicates berth's built-in HTTP/3 rule (443/udp, opened for the http3 sites); drop the entry", r.Name)
		}
	}
	return nil
}
