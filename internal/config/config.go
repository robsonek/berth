// Package config loads and validates per-server berth configuration.
package config

import (
	"fmt"
	"hash/fnv"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/viper"
)

type SSH struct {
	User        string `mapstructure:"user" yaml:"user"`
	Port        int    `mapstructure:"port" yaml:"port"`
	Key         string `mapstructure:"key" yaml:"key"`
	Fingerprint string `mapstructure:"fingerprint" yaml:"fingerprint,omitempty"`
}

type PHP struct {
	Version string `mapstructure:"version" yaml:"version"`
	Source  string `mapstructure:"source" yaml:"source"` // auto | sury | debian
}

type Nginx struct {
	Source string `mapstructure:"source" yaml:"source"` // debian | nginx (nginx.org mainline)
	// Gzip gates the managed /etc/nginx/conf.d/berth-gzip.conf drop-in that
	// compresses text responses (HTML, JSON, CSS, JS, SVG, XML, plain text),
	// including dynamic PHP output. nil = on (the default lives in
	// GzipEnabled, NOT in Load() via SetDefault, so wizard ToServer() and
	// literal Server callers see the same default); false = berth does not
	// manage gzip (the drop-in is removed, stock nginx.conf behaviour stays:
	// Debian's package enables gzip for text/html, nginx.org's does not).
	Gzip *bool `mapstructure:"gzip" yaml:"gzip,omitempty"`
	// RejectUnknownHosts adds a catch-all default server that refuses a
	// request whose Host/SNI names no configured site domain or alias,
	// without presenting any certificate. Plain bool, default false = no
	// default_server (nginx falls through to its first vhost, as before).
	RejectUnknownHosts bool `mapstructure:"reject_unknown_hosts" yaml:"reject_unknown_hosts,omitempty"`
}

// GzipEnabled reports whether berth writes its conf.d gzip drop-in: unset
// means on.
func (n Nginx) GzipEnabled() bool { return n.Gzip == nil || *n.Gzip }

// Composer holds the knobs for the system-wide Composer berth installs into
// /usr/local/bin.
type Composer struct {
	// AutoUpdate gates the managed /etc/cron.d/berth-composer-update that
	// runs `composer self-update --stable` daily, keeping the host on the
	// newest stable Composer between provisions. nil = on (the default lives
	// in AutoUpdateEnabled, NOT in Load() via SetDefault — the Nginx.Gzip
	// precedent — so wizard ToServer() and literal Server callers see the
	// same default); false = berth does not manage Composer updates (the
	// cron is removed, the installed binary is left as it is).
	AutoUpdate *bool `mapstructure:"auto_update" yaml:"auto_update,omitempty"`
}

// AutoUpdateEnabled reports whether berth writes its daily self-update cron:
// unset means on.
func (c Composer) AutoUpdateEnabled() bool { return c.AutoUpdate == nil || *c.AutoUpdate }

// Fail2ban holds the tunable knobs for berth's managed jail.d drop-in.
// bantime and findtime are a number optionally suffixed s/m/h/d/w (e.g. "1h",
// "10m"); compound forms like "1h30m" are not supported. Zero/empty values
// mean "use the default"; defaults live in the *Eff accessors (NOT in Load()
// via SetDefault) so wizard ToServer() and literal Server callers that bypass
// Load() still render valid, non-empty values into the jail drop-in.
type Fail2ban struct {
	Bantime  string `mapstructure:"bantime" yaml:"bantime,omitempty"`
	Findtime string `mapstructure:"findtime" yaml:"findtime,omitempty"`
	Maxretry int    `mapstructure:"maxretry" yaml:"maxretry,omitempty"`
}

const (
	defaultFail2banBantime  = "1h"
	defaultFail2banFindtime = "10m"
	defaultFail2banMaxretry = 5
)

// BantimeEff returns the configured bantime or the default ("1h").
func (f Fail2ban) BantimeEff() string {
	if f.Bantime == "" {
		return defaultFail2banBantime
	}
	return f.Bantime
}

// FindtimeEff returns the configured findtime or the default ("10m").
func (f Fail2ban) FindtimeEff() string {
	if f.Findtime == "" {
		return defaultFail2banFindtime
	}
	return f.Findtime
}

// MaxretryEff returns the configured maxretry or the default (5).
func (f Fail2ban) MaxretryEff() int {
	if f.Maxretry <= 0 {
		return defaultFail2banMaxretry
	}
	return f.Maxretry
}

// Firewall is the declarative firewall block. Enabled nil (the default) keeps
// today's behaviour: ufw on with the built-in rules (ssh.port/tcp, 80,443/tcp,
// 443/udp with HTTP/3); false keeps ufw DISABLED on the host — fail2ban and the
// sshd hardening stay. Allow lists extra inbound rules berth OWNS: each becomes
// one ufw rule tagged with the comment "berth:<name>", and a rule dropped from
// the list is deleted from the host on the next run. The default lives in
// IsEnabled, NOT in Load() via SetDefault (the Nginx.Gzip precedent), so
// wizard ToServer() and literal Server callers see the same default.
type Firewall struct {
	Enabled *bool          `mapstructure:"enabled" yaml:"enabled,omitempty"`
	Allow   []FirewallRule `mapstructure:"allow" yaml:"allow,omitempty"`
}

// IsEnabled reports whether berth manages ufw as ON: unset means on.
func (f Firewall) IsEnabled() bool { return f.Enabled == nil || *f.Enabled }

// FirewallRule is one berth-owned inbound ufw rule.
type FirewallRule struct {
	Name  string `mapstructure:"name" yaml:"name"`             // ^[a-z0-9-]{1,32}$, unique — the ufw comment is berth:<name>
	Port  int    `mapstructure:"port" yaml:"port"`             // 1-65535, one port
	Proto string `mapstructure:"proto" yaml:"proto,omitempty"` // tcp (default) | udp
	From  string `mapstructure:"from" yaml:"from,omitempty"`   // IPv4/IPv6 address or CIDR, canonical; empty = any source, both families
}

// ProtoEff returns the configured protocol or the default tcp.
func (r FirewallRule) ProtoEff() string {
	if r.Proto == "" {
		return "tcp"
	}
	return r.Proto
}

// FirewallCommentPrefix tags every ufw rule berth owns. FROZEN by
// TestDerivationsAreFrozen: changing it orphans every owned rule on every host
// (it would read as foreign and never be reconciled again).
const FirewallCommentPrefix = "berth:"

// FirewallRuleComment is the ufw comment of the rule named name.
func FirewallRuleComment(name string) string { return FirewallCommentPrefix + name }

// FirewallRuleCommand is the ufw command (without the leading "ufw ") that
// adds the rule, spelled EXACTLY as `ufw show added` prints it back (ufw's
// UFWCommandRule.get_command: the short form when the source is any, the full
// form otherwise). One builder serves the add, the hardening Check's expected
// line and the delete (through the printed line). FROZEN by
// TestDerivationsAreFrozen.
func FirewallRuleCommand(r FirewallRule) string {
	return FirewallRuleCommandBare(r) + " comment '" + FirewallRuleComment(r.Name) + "'"
}

// FirewallRuleCommandBare is the same command without its comment: the
// spelling a pre-existing rule for the same port/proto/source prints with.
func FirewallRuleCommandBare(r FirewallRule) string {
	if r.From == "" {
		return fmt.Sprintf("allow %d/%s", r.Port, r.ProtoEff())
	}
	return fmt.Sprintf("allow from %s to any port %d proto %s", r.From, r.Port, r.ProtoEff())
}

// Tuning holds optional, conservative performance-tuning overrides. The Valkey
// knobs render into the per-site instance units (`berth-valkey-<pool>.service`;
// the cap is per instance), the MariaDB ones into a managed mariadb.conf.d
// drop-in. Empty fields
// fall back to the defaults returned by the *Eff accessors. The defaults live in
// the accessors (NOT in Load() via SetDefault) so wizard ToServer() and literal
// Server callers that bypass Load() still render valid, non-empty values — an
// empty value would otherwise produce a broken directive (e.g. "maxmemory ").
// PHP fields render into the php step's FPM-only conf.d drop-in; PHPUploadMax
// is the max single-file size, from which post_max_size and nginx
// client_max_body_size are derived (PHPPostBodyMaxEff).
// The four MariaDB parity knobs (log file size, tmp table size, max
// connections, max allowed packet) are unset-by-default: an empty knob
// renders no directive at all and the engine's stock default stays in
// force, so they deliberately have no *Eff accessors. PHPFPMMaxChildren is
// the exception (default 10): the pool file renders pm.max_children
// unconditionally, so the default must reproduce today's bytes.
type Tuning struct {
	ValkeyMaxmemory         string `mapstructure:"valkey_maxmemory" yaml:"valkey_maxmemory,omitempty"`
	ValkeyMaxmemoryPolicy   string `mapstructure:"valkey_maxmemory_policy" yaml:"valkey_maxmemory_policy,omitempty"`
	ValkeyQueueMaxmemory    string `mapstructure:"valkey_queue_maxmemory" yaml:"valkey_queue_maxmemory,omitempty"` // cap of the valkey_queue instance; its policy is a fixed noeviction
	MariaDBBufferPool       string `mapstructure:"mariadb_innodb_buffer_pool" yaml:"mariadb_innodb_buffer_pool,omitempty"`
	MariaDBSlowQueryLog     bool   `mapstructure:"mariadb_slow_query_log" yaml:"mariadb_slow_query_log,omitempty"`
	MariaDBLongQueryTime    int    `mapstructure:"mariadb_long_query_time" yaml:"mariadb_long_query_time,omitempty"`
	MariaDBLogFileSize      string `mapstructure:"mariadb_log_file_size" yaml:"mariadb_log_file_size,omitempty"`
	MariaDBTmpTableSize     string `mapstructure:"mariadb_tmp_table_size" yaml:"mariadb_tmp_table_size,omitempty"`
	MariaDBMaxConnections   int    `mapstructure:"mariadb_max_connections" yaml:"mariadb_max_connections,omitempty"`
	MariaDBMaxAllowedPacket string `mapstructure:"mariadb_max_allowed_packet" yaml:"mariadb_max_allowed_packet,omitempty"`
	PHPMemoryLimit          string `mapstructure:"php_memory_limit" yaml:"php_memory_limit,omitempty"`
	PHPUploadMax            string `mapstructure:"php_upload_max" yaml:"php_upload_max,omitempty"`
	PHPMaxExecutionTime     int    `mapstructure:"php_max_execution_time" yaml:"php_max_execution_time,omitempty"`
	PHPMaxInputVars         int    `mapstructure:"php_max_input_vars" yaml:"php_max_input_vars,omitempty"`
	PHPFPMMaxChildren       int    `mapstructure:"php_fpm_max_children" yaml:"php_fpm_max_children,omitempty"`
}

const (
	defaultValkeyMaxmemory       = "256mb"
	defaultValkeyMaxmemoryPolicy = "allkeys-lru"
	defaultValkeyQueueMaxmemory  = "256mb"
	defaultMariaDBBufferPool     = "256M"
	defaultMariaDBLongQueryTime  = 2
	defaultPHPMemoryLimit        = "256M"
	defaultPHPUploadMax          = "32M"
	defaultPHPMaxExecutionTime   = 30
	defaultPHPMaxInputVars       = 1000
	defaultPHPFPMMaxChildren     = 10
)

// phpSizeMaxBytes bounds the PHP size knobs (64 GiB — far above any sane VPS
// value). It keeps every accepted value representable in PHP's signed 64-bit
// ini parser: past that, PHP's shorthand parse wraps to the -1 "unlimited"
// sentinel, silently removing the limit.
const phpSizeMaxBytes = 64 << 30

// mariadbMaxAllowedPacketCeiling is MariaDB's hard upper bound for
// max_allowed_packet (1 GiB). The server silently truncates larger configured
// values, so berth rejects them loudly instead.
const mariadbMaxAllowedPacketCeiling = 1 << 30

// mariadbMaxAllowedPacketFloor is MariaDB's lower bound and block size for
// max_allowed_packet (1024 bytes). The server silently clamps smaller values
// up to it and rounds non-multiples down to the nearest 1024-byte block, so
// the effective value would differ from the configured one; berth rejects
// both loudly instead.
const mariadbMaxAllowedPacketFloor = 1 << 10

// mariadbLogFileSize{Min,Max,Block} pin innodb_log_file_size to MariaDB's
// documented domain: 4 MiB to 512 GiB in 4096-byte redo-log blocks. An
// out-of-domain value risks a poison drop-in — mariadbd failing at startup
// poisons every subsequent run (the same failure mode the buffer-pool RAM
// guard exists for) — so berth rejects it before it reaches the host.
const (
	mariadbLogFileSizeMin   = 4 << 20
	mariadbLogFileSizeMax   = 512 << 30
	mariadbLogFileSizeBlock = 4096
)

// phpPostHeadroomMinBytes is the minimum multipart-envelope allowance added
// to php_upload_max when deriving post_max_size / client_max_body_size
// (boundaries, form fields and metadata all count toward the request body).
const phpPostHeadroomMinBytes = 2 << 20

// ValkeyMaxmemoryEff returns the configured maxmemory or the conservative default.
func (t Tuning) ValkeyMaxmemoryEff() string {
	if t.ValkeyMaxmemory == "" {
		return defaultValkeyMaxmemory
	}
	return t.ValkeyMaxmemory
}

// ValkeyMaxmemoryPolicyEff returns the configured eviction policy or the default.
func (t Tuning) ValkeyMaxmemoryPolicyEff() string {
	if t.ValkeyMaxmemoryPolicy == "" {
		return defaultValkeyMaxmemoryPolicy
	}
	return t.ValkeyMaxmemoryPolicy
}

// ValkeyQueueMaxmemoryEff returns the queue instance's maxmemory or its
// default. The queue instance has no policy knob: a queue must never evict
// jobs, so its unit always renders maxmemory-policy noeviction.
func (t Tuning) ValkeyQueueMaxmemoryEff() string {
	if t.ValkeyQueueMaxmemory == "" {
		return defaultValkeyQueueMaxmemory
	}
	return t.ValkeyQueueMaxmemory
}

// MariaDBBufferPoolEff returns the configured innodb_buffer_pool_size or the default.
func (t Tuning) MariaDBBufferPoolEff() string {
	if t.MariaDBBufferPool == "" {
		return defaultMariaDBBufferPool
	}
	return t.MariaDBBufferPool
}

// MariaDBLongQueryTimeEff returns the slow-query threshold in seconds or the
// default (2). Non-positive means "unset" (the MaxretryEff precedent). Only
// rendered when MariaDBSlowQueryLog is true.
func (t Tuning) MariaDBLongQueryTimeEff() int {
	if t.MariaDBLongQueryTime <= 0 {
		return defaultMariaDBLongQueryTime
	}
	return t.MariaDBLongQueryTime
}

// phpSizeBytes converts a PHP ini shorthand size — digits with an optional
// K/M/G suffix (1024-based, case-insensitive) — to bytes. Inputs are normally
// pre-guarded by rePHPSize; the error path covers literal-Server callers
// that bypass validation.
func phpSizeBytes(v string) (uint64, error) {
	num, mult := v, uint64(1)
	if len(v) > 0 {
		switch v[len(v)-1] {
		case 'K', 'k':
			num, mult = v[:len(v)-1], 1<<10
		case 'M', 'm':
			num, mult = v[:len(v)-1], 1<<20
		case 'G', 'g':
			num, mult = v[:len(v)-1], 1<<30
		}
	}
	n, err := strconv.ParseUint(num, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("size %q is not a number with an optional K/M/G suffix", v)
	}
	if n > math.MaxUint64/mult {
		return 0, fmt.Errorf("size %q overflows", v)
	}
	return n * mult, nil
}

// PHPMemoryLimitEff returns the configured FPM memory_limit or the default.
func (t Tuning) PHPMemoryLimitEff() string {
	if t.PHPMemoryLimit == "" {
		return defaultPHPMemoryLimit
	}
	return t.PHPMemoryLimit
}

// PHPUploadMaxEff returns the configured max single-file upload size or the
// default. It renders verbatim as upload_max_filesize; the request-body caps
// (post_max_size, nginx client_max_body_size) derive from it via
// PHPPostBodyMaxEff so a file of exactly this size fits its multipart envelope.
func (t Tuning) PHPUploadMaxEff() string {
	if t.PHPUploadMax == "" {
		return defaultPHPUploadMax
	}
	return t.PHPUploadMax
}

// PHPPostBodyMaxEff returns the derived request-body cap (post_max_size and
// nginx client_max_body_size) as an exact byte count — valid size syntax for
// both PHP ini shorthand and nginx: bytes(upload) + max(2 MiB, 5%).
// Unparsable or out-of-bound values (possible only for literal-Server callers
// that bypass validation) fall back to the default derivation, keeping the
// accessor total and deterministic.
func (t Tuning) PHPPostBodyMaxEff() string {
	b, err := phpSizeBytes(t.PHPUploadMaxEff())
	if err != nil || b == 0 || b > phpSizeMaxBytes {
		b, _ = phpSizeBytes(defaultPHPUploadMax)
	}
	head := b / 20
	if head < phpPostHeadroomMinBytes {
		head = phpPostHeadroomMinBytes
	}
	return strconv.FormatUint(b+head, 10)
}

// PHPMaxExecutionTimeEff returns the configured max_execution_time (seconds)
// or the default. Non-positive means "unset" (the Fail2ban.MaxretryEff precedent).
func (t Tuning) PHPMaxExecutionTimeEff() int {
	if t.PHPMaxExecutionTime <= 0 {
		return defaultPHPMaxExecutionTime
	}
	return t.PHPMaxExecutionTime
}

// PHPMaxInputVarsEff returns the configured max_input_vars or the default.
func (t Tuning) PHPMaxInputVarsEff() int {
	if t.PHPMaxInputVars <= 0 {
		return defaultPHPMaxInputVars
	}
	return t.PHPMaxInputVars
}

// PHPFPMMaxChildrenEff returns the configured per-pool pm.max_children or the
// default (10). Non-positive means unset.
func (t Tuning) PHPFPMMaxChildrenEff() int {
	if t.PHPFPMMaxChildren <= 0 {
		return defaultPHPFPMMaxChildren
	}
	return t.PHPFPMMaxChildren
}

// System holds optional, opt-in host-level OS provisioning knobs. All default
// off: an empty Swap, a false Sysctl and empty Timezone/Hostname mean berth
// never touches swap, kernel sysctl, the system timezone or the hostname.
// Values are constants in the step (no SetDefault), so wizard ToServer() and
// literal-Server callers that bypass Load() need nothing seeded. Unlike Swap,
// clearing Timezone or Hostname drift-removes nothing — both are plain system
// state, so empty means "stop managing", never "revert". BreakGlass, by
// contrast, reconciles BOTH ways (the berth account's posture is fully
// berth-owned): on gives the account a generated console password (cached in
// ~/.berth/<host>.secrets.json — sshd keeps PasswordAuthentication off, so it
// works only at the provider's console/VNC), off locks the password again.
type System struct {
	Swap       string `mapstructure:"swap"        yaml:"swap,omitempty"`        // e.g. "2G"; empty = no swap
	Sysctl     bool   `mapstructure:"sysctl"      yaml:"sysctl,omitempty"`      // default false = no sysctl drop-in
	Timezone   string `mapstructure:"timezone"    yaml:"timezone,omitempty"`    // IANA zone (e.g. Europe/Warsaw); empty = leave untouched
	Hostname   string `mapstructure:"hostname"    yaml:"hostname,omitempty"`    // static hostname; empty = leave untouched
	BreakGlass bool   `mapstructure:"break_glass" yaml:"break_glass,omitempty"` // console password for the berth account; default off = locked
}

// Backups holds the opt-in scheduled-backup knobs. Enabled is off by default
// (a server-wide switch; a per-site sites[].backups *bool overrides it). When
// on, the backups step installs one managed cron + script per site that dumps
// the site database and tars its shared/ dir locally, pruning by age. Retention
// and Schedule fall back to the *Eff accessors' defaults (NOT SetDefault) so
// wizard ToServer() / literal-Server callers that bypass Load() still render
// valid values — an empty schedule would otherwise produce a broken cron line.
type Backups struct {
	Enabled   bool     `mapstructure:"enabled"        yaml:"enabled,omitempty"`
	Retention int      `mapstructure:"retention_days" yaml:"retention_days,omitempty"` // age cutoff for pruning; default 7
	Schedule  string   `mapstructure:"schedule"       yaml:"schedule,omitempty"`       // 5-field cron; default "30 3 * * *"
	Offsite   *Offsite `mapstructure:"offsite"        yaml:"offsite,omitempty"`        // nil = no offsite target
}

const (
	defaultBackupRetentionDays = 7
	defaultBackupSchedule      = "30 3 * * *"
)

// RetentionDaysEff returns the configured retention in days or the default (7).
func (b Backups) RetentionDaysEff() int {
	if b.Retention <= 0 {
		return defaultBackupRetentionDays
	}
	return b.Retention
}

// ScheduleEff returns the configured cron schedule or the default (03:30 daily).
func (b Backups) ScheduleEff() string {
	if b.Schedule == "" {
		return defaultBackupSchedule
	}
	return b.Schedule
}

// Offsite holds the opt-in offsite-backup target (restic). Nil = offsite off.
// The typed per-backend fields keep the YAML secret-free: cloud credentials
// live in the local secret cache (`berth secret set`) and, on the host, in
// root-owned /etc/berth/offsite.env — never in this struct.
type Offsite struct {
	Backend  string      `mapstructure:"backend"  yaml:"backend"`            // s3 | sftp
	Endpoint string      `mapstructure:"endpoint" yaml:"endpoint,omitempty"` // s3: endpoint host
	Bucket   string      `mapstructure:"bucket"   yaml:"bucket,omitempty"`   // s3
	Prefix   string      `mapstructure:"prefix"   yaml:"prefix,omitempty"`   // s3: default <id>
	Host     string      `mapstructure:"host"     yaml:"host,omitempty"`     // sftp
	Port     int         `mapstructure:"port"     yaml:"port,omitempty"`     // sftp: default 22
	User     string      `mapstructure:"user"     yaml:"user,omitempty"`     // sftp
	Path     string      `mapstructure:"path"     yaml:"path,omitempty"`     // sftp: absolute repo dir
	HostKey  string      `mapstructure:"host_key" yaml:"host_key,omitempty"` // sftp: one ssh-keyscan line
	Schedule string      `mapstructure:"schedule" yaml:"schedule,omitempty"` // default "15 4 * * *" — after the local 03:30 backups
	Keep     OffsiteKeep `mapstructure:"keep"     yaml:"keep,omitempty"`
}

// OffsiteKeep is the remote retention policy (restic forget --keep-*).
type OffsiteKeep struct {
	Last    int `mapstructure:"last"    yaml:"last,omitempty"`   // keep the N most recent snapshots (0 = off)
	Hourly  int `mapstructure:"hourly"  yaml:"hourly,omitempty"` // keep one snapshot for each of the last N hours that contain one (0 = off)
	Daily   int `mapstructure:"daily"   yaml:"daily,omitempty"`
	Weekly  int `mapstructure:"weekly"  yaml:"weekly,omitempty"`
	Monthly int `mapstructure:"monthly" yaml:"monthly,omitempty"`
}

const (
	defaultOffsiteSchedule    = "15 4 * * *"
	defaultOffsitePort        = 22
	defaultOffsiteKeepDaily   = 7
	defaultOffsiteKeepWeekly  = 4
	defaultOffsiteKeepMonthly = 6
)

// OffsiteEnabled reports whether an offsite target is configured. Validation
// guarantees an enabled offsite always rides on enabled backups.
func (s *Server) OffsiteEnabled() bool { return s.Backups.Offsite != nil }

// PrefixEff returns the configured repo prefix or, unset, the server id — the
// repo already lands inside the operator's chosen bucket, so the id alone
// keeps each host in its own path without a redundant leading segment (set an
// explicit prefix to namespace a shared bucket differently).
func (o *Offsite) PrefixEff(id string) string {
	if o.Prefix != "" {
		return o.Prefix
	}
	return id
}

// Repository composes the restic repository string from the typed fields.
func (o *Offsite) Repository(id string) string {
	if o.Backend == "sftp" {
		return "sftp:" + o.User + "@" + o.Host + ":" + o.Path
	}
	return "s3:https://" + o.Endpoint + "/" + o.Bucket + "/" + o.PrefixEff(id)
}

// PortEff returns the configured sftp port or 22.
func (o *Offsite) PortEff() int {
	if o.Port == 0 {
		return defaultOffsitePort
	}
	return o.Port
}

// KnownHostsToken is the canonical first field OpenSSH looks up in a
// known_hosts file for this target: the bare host on port 22,
// "[host]:port" otherwise. host_key must pin exactly this token, or the
// pin would not match the actual connection.
func (o *Offsite) KnownHostsToken() string {
	if o.PortEff() == defaultOffsitePort {
		return o.Host
	}
	return fmt.Sprintf("[%s]:%d", o.Host, o.PortEff())
}

// ScheduleEff returns the configured cron schedule or the default (04:15
// daily — deliberately after the local backups' 03:30 default).
func (o *Offsite) ScheduleEff() string {
	if o.Schedule == "" {
		return defaultOffsiteSchedule
	}
	return o.Schedule
}

// DailyEff / WeeklyEff / MonthlyEff return the keep policy or its defaults.
func (k OffsiteKeep) DailyEff() int {
	if k.Daily <= 0 {
		return defaultOffsiteKeepDaily
	}
	return k.Daily
}

func (k OffsiteKeep) WeeklyEff() int {
	if k.Weekly <= 0 {
		return defaultOffsiteKeepWeekly
	}
	return k.Weekly
}

func (k OffsiteKeep) MonthlyEff() int {
	if k.Monthly <= 0 {
		return defaultOffsiteKeepMonthly
	}
	return k.Monthly
}

// OffsiteEnvPath, OffsiteSSHKeyPath and OffsiteKnownHostsPath are the on-host
// paths the offsite step manages. They live here because the restic option
// string that references the key and pin paths is built here, and the status
// probe's command sources the env file; steps delegates so there is one
// definition.
const (
	// OffsiteEnvPath is the env file (root:root 0600) holding the restic
	// repository, password and S3 credentials; the managed backup script and
	// the status probe both source it on the host so no secret ever leaves it.
	OffsiteEnvPath = "/etc/berth/offsite.env"

	OffsiteSSHKeyPath = "/root/.ssh/berth_offsite"
	// OffsiteKnownHostsPath is a DEDICATED, fully berth-managed pin file —
	// the shared /root/.ssh/known_hosts is never touched, no config value is
	// ever composed into a sed/grep program (root-injection surface), and
	// key rotation is ordinary managed-file drift.
	OffsiteKnownHostsPath = "/root/.ssh/berth_offsite_known_hosts"
)

// OffsiteResticOpts renders the extra restic CLI flags for the backend:
// empty for s3 (credentials ride the env file); for sftp one fully-pinned
// sftp.command — -F /dev/null + IdentitiesOnly + StrictHostKeyChecking +
// GlobalKnownHostsFile=/dev/null (-F /dev/null does NOT neutralize the
// default /etc/ssh/ssh_known_hosts, which could widen or break the pin) +
// the dedicated UserKnownHostsFile mean root's personal ssh config, agent
// identities and TOFU can neither widen nor bypass the pin; BatchMode
// keeps cron from ever prompting, and ServerAliveInterval/CountMax kill
// the transport when a hung-but-TCP-alive peer stops answering (restic
// would otherwise wedge forever holding the shared artifacts lock).
// Values are config-validated to be quote- and whitespace-free, so the
// single-quoted composition is sound. Always empty or leading-space so
// "restic"+opts composes.
func OffsiteResticOpts(o *Offsite) string {
	if o.Backend != "sftp" {
		return ""
	}
	return fmt.Sprintf(" -o sftp.command='ssh -F /dev/null -o BatchMode=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=%s -i %s -p %d %s@%s -s sftp'",
		OffsiteKnownHostsPath, OffsiteSSHKeyPath, o.PortEff(), o.User, o.Host)
}

// OffsiteEnvLoadName is the shell function OffsiteEnvLoader defines. Call
// sites compose "<definition>; <name> && restic …" (or call the name inside
// an if) — the name is exported so no call site hardcodes it and a rename
// cannot leave a script calling an undefined function.
const OffsiteEnvLoadName = "berth_load_offsite_env"

// offsiteEnvKeys are the exact environment keys offsite_env.tmpl renders —
// the loader's allowlist. Adding a key to the template without adding it here
// makes every loader call site fail LOUDLY on the new line (cron backup, the
// provisioning repository probe, the status probe), never silently: keep the
// two lists in sync.
var offsiteEnvKeys = []string{"RESTIC_REPOSITORY", "RESTIC_PASSWORD", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}

// OffsiteEnvLoader returns a one-line POSIX-sh function definition that loads
// /etc/berth/offsite.env by PARSING it, never by dot-sourcing: sourcing the
// file as shell meant a drifted or hand-edited copy executed arbitrary
// commands as root (external adversarial review finding). The grammar is
// exactly what berth writes: the managed marker (`# managed by berth` —
// templates.Render prepends it to EVERY rendered file, this one included)
// followed by offsiteEnvKeys lines in the KEY='value' form, where validation
// guarantees no value can contain a single quote, a newline or a control
// character (secret.ValidateSecretValue; Offsite.validate for the repository
// components) — so for every berth-written file the exported environment is
// byte-identical to what `set -a; . file; set +a` produced.
//
// Inert lines are SKIPPED, not rejected: a line whose first non-blank
// character is '#', and empty or whitespace-only lines. Under a parser a
// comment cannot execute anything, so rejecting it would buy no safety — and
// would reject berth's own rendered file, whose first line IS a comment.
// The KEY='value' match stays strict on the RAW line (no leading whitespace
// tolerated there).
//
// Anything else fails CLOSED with exit status 2 and a message that names at
// most the offending key, never a value: a half-loaded environment could
// point restic at the wrong repository, which is worse than refusing to run.
// Every call site gates on the function's status (set -e in the cron script,
// && in the provisioning probe, if in the status probe), so nothing runs on
// a partial load. The parser strips the one layer of single quotes and
// exports the value literally — no eval, no expansion, so `$(…)`, backticks
// and backslashes in a legal value survive exactly as sourcing kept them.
func OffsiteEnvLoader() string { return offsiteEnvLoaderFor(OffsiteEnvPath) }

// offsiteEnvLoaderFor exists so tests can point the loader at a temp file;
// production always goes through OffsiteEnvLoader (the on-host path).
func offsiteEnvLoaderFor(path string) string {
	pats := make([]string, len(offsiteEnvKeys))
	for i, k := range offsiteEnvKeys {
		pats[i] = k + `=\'*\'`
	}
	// The catch-all arm trims leading whitespace into t only to classify the
	// line as inert (''|'#'*) or unexpected; ${line%%[![:space:]]*} is the
	// leading-whitespace run (POSIX character classes work in dash's fnmatch).
	return OffsiteEnvLoadName + `() { while IFS= read -r line || [ -n "$line" ]; do case $line in ` +
		strings.Join(pats, "|") +
		`) key=${line%%=*}; val=${line#*=\'}; val=${val%\'}; case $val in *\'*) echo "berth: $key in ` + path + ` has an embedded quote; refusing to load it" >&2; return 2;; esac; export "$key=$val";; *) t=${line#"${line%%[![:space:]]*}"}; case $t in ''|'#'*) ;; *) echo "berth: unexpected line in ` + path + `; refusing to load it" >&2; return 2;; esac;; esac; done < ` + path + `; }`
}

// Apt declares extra third-party apt repositories and extra packages beyond
// what berth's own steps install. Repos are fully declarative (removed from
// the config -> swept from the host); packages are INSTALL-ONLY by design —
// removing one stops managing it, berth never uninstalls (no ledger, no
// apt-get remove cascade risk). UpstreamUpdates decides whether
// unattended-upgrades may update packages from berth's own upstream repos
// (Sury, nginx.org, MariaDB, PGDG): "" or "auto" (default) = yes, "manual" =
// only the operator upgrades them. The zero value is the default, so it has
// no SetDefault.
type Apt struct {
	Repos           []AptRepo `mapstructure:"repos" yaml:"repos,omitempty"`
	Packages        []string  `mapstructure:"packages" yaml:"packages,omitempty"`
	UpstreamUpdates string    `mapstructure:"upstream_updates" yaml:"upstream_updates,omitempty"` // auto (default) | manual
}

// UpstreamAutoUpdates reports whether unattended-upgrades may update packages
// from berth's upstream repos: true unless upstream_updates is "manual".
func (a Apt) UpstreamAutoUpdates() bool { return a.UpstreamUpdates != "manual" }

// AptRepo is one pinned third-party repository. The on-host artifacts live in
// the berth- namespace (/etc/apt/sources.list.d/berth-<name>.list and the
// matching keyring), so user repos can never collide with berth's own four
// upstream repos. Fingerprint is REQUIRED — pin-everything, like the built-in
// upstreams.
type AptRepo struct {
	Name        string   `mapstructure:"name" yaml:"name"`
	URI         string   `mapstructure:"uri" yaml:"uri"`
	Suite       string   `mapstructure:"suite" yaml:"suite"`
	Components  []string `mapstructure:"components" yaml:"components,omitempty"`
	KeyURL      string   `mapstructure:"key_url" yaml:"key_url"`
	Fingerprint string   `mapstructure:"fingerprint" yaml:"fingerprint"`
}

// ComponentsEff returns the configured components or the default ("main").
// Accessor, not SetDefault: per-array-element defaults don't exist in viper,
// and the accessor also serves wizard ToServer() and literal-Server callers.
func (r AptRepo) ComponentsEff() []string {
	if len(r.Components) == 0 {
		return []string{"main"}
	}
	return r.Components
}

type Database struct {
	Engine string `mapstructure:"engine" yaml:"engine"` // mariadb | postgres (server-wide)
	Source string `mapstructure:"source" yaml:"source"` // debian | mariadb | pgdg
}

// SiteDatabase is a per-site database name + user (each domain its own DB).
type SiteDatabase struct {
	Name string `mapstructure:"name" yaml:"name"`
	User string `mapstructure:"user" yaml:"user"`
}

// QueueConfig tunes a site's queue worker. nil => the server-default worker
// (when Server.Queue) or none. Driver "" / "work" => queue:work; "horizon" =>
// `artisan horizon` (Horizon manages its own workers; queue:work-only knobs are
// rejected by validation and numprocs is forced to 1); "none" => no worker for
// this site even under a server-wide queue: true (every other knob rejected).
type QueueConfig struct {
	Driver     string `mapstructure:"driver" yaml:"driver,omitempty"`
	Processes  int    `mapstructure:"processes" yaml:"processes,omitempty"`
	Connection string `mapstructure:"connection" yaml:"connection,omitempty"`
	Queue      string `mapstructure:"queue" yaml:"queue,omitempty"`
	Sleep      int    `mapstructure:"sleep" yaml:"sleep,omitempty"`
	Tries      int    `mapstructure:"tries" yaml:"tries,omitempty"`
	Timeout    int    `mapstructure:"timeout" yaml:"timeout,omitempty"`
	MaxMemory  int    `mapstructure:"max_memory" yaml:"max_memory,omitempty"`
}

// Daemon is an arbitrary long-running Supervisor program (Horizon/Reverb/custom).
// Command is the FULL command, run from <deploy_path>/current.
type Daemon struct {
	Name      string `mapstructure:"name" yaml:"name"`
	Command   string `mapstructure:"command" yaml:"command"`
	Processes int    `mapstructure:"processes" yaml:"processes,omitempty"`
}

type Site struct {
	Domain         string       `mapstructure:"domain" yaml:"domain"`
	DeployPath     string       `mapstructure:"deploy_path" yaml:"deploy_path"`
	User           string       `mapstructure:"user" yaml:"user,omitempty"` // OS user that owns/runs the site; derived from the domain when empty
	Repository     string       `mapstructure:"repository" yaml:"repository,omitempty"`
	RepositoryKey  string       `mapstructure:"repository_key" yaml:"repository_key,omitempty"` // local path (~ allowed) to the private deploy key to install instead of generating one; requires repository
	SSL            bool         `mapstructure:"ssl" yaml:"ssl"`
	SSLMode        string       `mapstructure:"ssl_mode" yaml:"ssl_mode,omitempty"` // letsencrypt (default) | selfsigned
	SSLEmail       string       `mapstructure:"ssl_email" yaml:"ssl_email,omitempty"`
	HTTP3          bool         `mapstructure:"http3" yaml:"http3"` // HTTP/3 (QUIC); requires ssl + nginx.source: nginx
	Database       SiteDatabase `mapstructure:"database" yaml:"database"`
	Scheduler      *bool        `mapstructure:"scheduler" yaml:"scheduler,omitempty"`             // per-site override; nil = inherit server default
	CloudflareOnly *bool        `mapstructure:"cloudflare_only" yaml:"cloudflare_only,omitempty"` // per-site override; nil = inherit server default
	Backups        *bool        `mapstructure:"backups" yaml:"backups,omitempty"`                 // per-site override; nil = inherit server default
	Queue          *QueueConfig `mapstructure:"queue" yaml:"queue,omitempty"`
	Daemons        []Daemon     `mapstructure:"daemons" yaml:"daemons,omitempty"`
	Workers        string       `mapstructure:"workers" yaml:"workers,omitempty"` // dormant | running; empty = inherit server default
	Aliases        []SiteAlias  `mapstructure:"aliases" yaml:"aliases,omitempty"` // extra hostnames served by this site, one certificate per group
}

// SiteAlias is one alias group of a site: extra hostnames served by the same
// deploy path, OS user, FPM pool and database, with a certificate and server
// blocks of their own (never shared with another group or the site domain).
// SSLMode "" inherits the site's mode; it may be set only on an SSL site.
type SiteAlias struct {
	Names   []string `mapstructure:"names" yaml:"names"`
	SSLMode string   `mapstructure:"ssl_mode" yaml:"ssl_mode,omitempty"` // letsencrypt | selfsigned; empty = the site's ssl_mode
}

// Key is the group's identity, its FIRST name: it names the certbot lineage,
// the ACME webroot and the self-signed dir. FROZEN (TestDerivationsAreFrozen):
// later binaries read these paths back in the orphan sweep. Reordering names
// therefore re-keys the group (a new lineage, the old one swept). Empty for a
// group without names, which validation refuses.
func (a SiteAlias) Key() string {
	if len(a.Names) == 0 {
		return ""
	}
	return a.Names[0]
}

// MaxAliasNameLen bounds one alias name. nginx keeps exact server names in a
// hash whose buckets are server_names_hash_bucket_size bytes, by default the
// CPU cache line (64 on x86_64); berth does not manage that directive, since
// managing it would change every host. An entry takes 8 (value pointer) +
// align(len+2, 8) bytes, and a bucket also needs an 8-byte terminator, so
// 46 characters fill 8+48+8 = 64 bytes exactly and 47 need 72: `nginx -t`
// then fails with "could not build server_names_hash". Site domains keep
// their own, older 77-character cap.
const MaxAliasNameLen = 46

// MaxAliasNames bounds the names in one alias group: Let's Encrypt issues at
// most 100 names per certificate, and each group is one certificate.
const MaxAliasNames = 100

// CertUnit is one certificate a site serves: the site's own domain (the
// primary unit, Alias false) or one alias group. Key names the certificate
// on the host (UnitCertDir, certbot's --cert-name); Mode is the effective
// cert mode.
type CertUnit struct {
	Key   string
	Names []string
	Mode  string
	Alias bool
}

// CertUnits lists a site's certificates: the primary first, then one unit
// per alias group in config order. A group without ssl_mode takes the site's
// CertMode(). A site without aliases has exactly its primary unit.
func (st Site) CertUnits() []CertUnit {
	units := make([]CertUnit, 0, 1+len(st.Aliases))
	units = append(units, CertUnit{Key: st.Domain, Names: []string{st.Domain}, Mode: st.CertMode()})
	for _, a := range st.Aliases {
		mode := a.SSLMode
		if mode == "" {
			mode = st.CertMode()
		}
		units = append(units, CertUnit{Key: a.Key(), Names: slices.Clone(a.Names), Mode: mode, Alias: true})
	}
	return units
}

// CertMode returns the certificate mode for a site, defaulting to "letsencrypt".
func (st Site) CertMode() string {
	if st.SSLMode == "" {
		return "letsencrypt"
	}
	return st.SSLMode
}

// SiteUser returns the OS user that owns and runs a site. An explicit
// sites[].user wins; otherwise the name is derived from the domain, so every
// site is isolated under its own account regardless of how many sites the
// config lists. (Before v0.18 a lone site implicitly kept a shared "deploy"
// account; pin sites[].user: deploy to keep that identity.)
// CacheKey is the local secret-cache key: the declared server ID when set,
// else the host. The host branch is unreachable for Load-validated configs
// (Validate requires id) and survives for step-level tests and as defense in
// depth against a literal Server that bypassed validation. Every LockCache/
// LoadEnvelope/SaveEnvelope call must go through this — never s.Host directly.
func (s *Server) CacheKey() string {
	if s.ID != "" {
		return s.ID
	}
	return s.Host
}

func (s *Server) SiteUser(site Site) string {
	if site.User != "" {
		return site.User
	}
	return DerivedSiteUser(site.Domain)
}

// SchedulerEnabled reports whether the Laravel scheduler cron should be installed
// for a site: an explicit per-site sites[].scheduler wins; otherwise the
// server-level scheduler default (true by default) applies.
func (s *Server) SchedulerEnabled(site Site) bool {
	if site.Scheduler != nil {
		return *site.Scheduler
	}
	return s.Scheduler
}

// WorkersRunning reports whether a site's Supervisor programs (queue worker
// and daemons) should be running: an explicit per-site sites[].workers wins;
// otherwise the server-level workers default applies. Only "running" is true —
// the empty default keeps the programs dormant, as before the knob existed.
func (s *Server) WorkersRunning(site Site) bool {
	w := site.Workers
	if w == "" {
		w = s.Workers
	}
	return w == "running"
}

// AnyWorkersRunning reports whether at least one site resolves to
// workers: running, which drives whether the supervisor step orders
// supervisord after the database and Valkey (vs drift-removing that order).
func (s *Server) AnyWorkersRunning() bool {
	for _, site := range s.Sites {
		if s.WorkersRunning(site) {
			return true
		}
	}
	return false
}

// CloudflareOnlyEnabled reports whether origin lockdown applies to a site: an
// explicit per-site sites[].cloudflare_only wins; otherwise the server-level
// default applies. Twin of SchedulerEnabled.
func (s *Server) CloudflareOnlyEnabled(site Site) bool {
	if site.CloudflareOnly != nil {
		return *site.CloudflareOnly
	}
	return s.CloudflareOnly
}

// AnyCloudflareOnly reports whether at least one site resolves to enabled, which
// drives whether the global nginx http-context snippet is written or removed.
func (s *Server) AnyCloudflareOnly() bool {
	for _, site := range s.Sites {
		if s.CloudflareOnlyEnabled(site) {
			return true
		}
	}
	return false
}

// BackupsEnabled reports whether scheduled backups are installed for a site: an
// explicit per-site sites[].backups wins; otherwise the server-level
// backups.enabled default applies. Twin of SchedulerEnabled.
func (s *Server) BackupsEnabled(site Site) bool {
	if site.Backups != nil {
		return *site.Backups
	}
	return s.Backups.Enabled
}

// AnyBackupsEnabled reports whether at least one site resolves to enabled, which
// drives whether the backups step installs prerequisites and the global
// logrotate fragment (vs drift-removing them).
func (s *Server) AnyBackupsEnabled() bool {
	for _, site := range s.Sites {
		if s.BackupsEnabled(site) {
			return true
		}
	}
	return false
}

// FROZEN FOREVER (see TestDerivationsAreFrozen): this slug names FPM pools,
// sockets, supervisor programs and systemd units on every live host.
// PoolName derives the FPM pool / supervisor program slug from a domain
// (filesystem-safe: dots -> underscores). Single source of truth shared by the
// steps package and validation so program names never diverge.
func PoolName(domain string) string { return strings.ReplaceAll(domain, ".", "_") }

// FPMServiceName is the systemd unit of the shared per-version PHP-FPM master.
func FPMServiceName(phpVersion string) string { return "php" + phpVersion + "-fpm" }

// DatabaseUnit is the systemd unit of the configured database engine's
// server, with its suffix (unit-file directives such as After= need it).
// For postgres it is Debian's umbrella postgresql.service, which every
// cluster unit (postgresql@<ver>-<name>.service) is ordered Before=, so
// ordering after it waits for the clusters.
func DatabaseUnit(engine string) string {
	if engine == "postgres" {
		return "postgresql.service"
	}
	return "mariadb.service"
}

// ValkeyInstanceUnit is the systemd unit of a site's dedicated valkey instance.
func ValkeyInstanceUnit(domain string) string {
	return "berth-valkey-" + PoolName(domain) + ".service"
}

// ValkeyQueueInstanceUnit is the systemd unit of a site's second valkey
// instance, the application queue one (valkey_queue: true). The "-queue"
// suffix sits INSIDE the berth-valkey-* namespace so the valkey step's
// global orphan glob lists it; the step matches desired units by full path.
func ValkeyQueueInstanceUnit(domain string) string {
	return "berth-valkey-" + PoolName(domain) + "-queue.service"
}

// AnyLetsEncrypt reports whether any SSL site will hold a Let's Encrypt
// certificate, for its own domain or for an alias group — the only cert mode
// that uses certbot, and therefore what decides whether the certbot renewal
// timer is a required unit. The equality against "letsencrypt" is EXACT
// rather than `!= "selfsigned"` so a future third cert mode does not silently
// claim it needs certbot.
func AnyLetsEncrypt(s *Server) bool {
	for _, site := range s.Sites {
		if !site.SSL {
			continue
		}
		for _, u := range site.CertUnits() {
			if u.Mode == "letsencrypt" {
				return true
			}
		}
	}
	return false
}

// SelfSignedCertBase and LetsEncryptLiveBase are the two roots a site's
// certificate can live under, chosen by Site.CertMode().
const (
	SelfSignedCertBase  = "/etc/ssl/berth"
	LetsEncryptLiveBase = "/etc/letsencrypt/live"
)

// CertDir is the directory holding a site's own certificate material (its
// primary cert unit).
func CertDir(site Site) string { return UnitCertDir(site.CertUnits()[0]) }

// UnitCertDir is the directory holding one cert unit's material, named by
// the unit's key under the root its mode selects.
func UnitCertDir(u CertUnit) string {
	if u.Mode == "selfsigned" {
		return SelfSignedCertBase + "/" + u.Key
	}
	return LetsEncryptLiveBase + "/" + u.Key
}

// FROZEN FOREVER: the on-host name prefixes below root every per-site socket
// and directory berth derives. They live here — not in the steps that write
// them — because validation's domain-length cap is computed from their byte
// lengths (TestDomainCapMatchesPrefixArithmetic) and steps->config is the only
// legal import direction.

// FPMSocketPrefix roots the per-site PHP-FPM unix sockets. Deliberately PHP
// version-independent: the sockets survive a php.version migration, which is
// also why assertPHPVersionExclusive must keep two masters from fighting over
// them.
const FPMSocketPrefix = "/run/php/berth-"

// FPMSocketPath is the per-site PHP-FPM unix socket for a pool slug (one per
// site, each pool running as its own user).
func FPMSocketPath(pool string) string { return FPMSocketPrefix + pool + ".sock" }

// ValkeyRunBase / ValkeyStateBase root every per-site Valkey instance's
// runtime (socket) and state (data) directories. The systemd unit template
// embeds both as literals (RuntimeDirectory=/StateDirectory= plus the
// --unixsocket/--dir arguments) — render-pin tests hold it to these constants.
const (
	ValkeyRunBase   = "/run/berth-valkey"
	ValkeyStateBase = "/var/lib/berth-valkey"
)

// ValkeySocketPath is the per-site Valkey unix socket for a pool slug. Its
// byte length under sun_path is the TIGHTEST budget behind maxSiteDomainLen.
func ValkeySocketPath(pool string) string { return ValkeyRunBase + "/" + pool + "/valkey.sock" }

// ValkeyQueueSocketPath is the queue instance's unix socket: the SAME 0700
// runtime dir as the cache socket (one owner, one isolation boundary) with a
// shorter leaf, so it never tightens the domain-length budget.
func ValkeyQueueSocketPath(pool string) string { return ValkeyRunBase + "/" + pool + "/queue.sock" }

// ValkeyQueueDataDir is the queue instance's state dir (its RDB + AOF): a
// sibling of the cache instance's dir, never nested in it.
func ValkeyQueueDataDir(pool string) string { return ValkeyStateBase + "/" + pool + "-queue" }

// DeployKeyPath is the site user's git deploy private key, generated by the
// accounts step; `berth site key` prints the .pub beside it.
func DeployKeyPath(user string) string { return "/home/" + user + "/.ssh/id_ed25519" }

// QueueEnabled reports whether a site gets a queue worker: an explicit
// per-site queue block (driver "none" opts OUT — the only per-site off
// switch against a server-wide queue: true), else the server-wide default.
func (s *Server) QueueEnabled(site Site) bool {
	if site.Queue != nil {
		return site.Queue.Driver != "none"
	}
	return s.Queue
}

// NeedsSupervisor reports whether the supervisor step must run: any site has a
// queue worker or any daemons.
func (s *Server) NeedsSupervisor() bool {
	for _, site := range s.Sites {
		if s.QueueEnabled(site) || len(site.Daemons) > 0 {
			return true
		}
	}
	return false
}

// SiteWorkerProgram / SiteDaemonProgram derive one program's Supervisor name:
// "berth-<pool>" for the queue worker, "berth-<pool>-<daemon>" per daemon.
// The per-name halves of SiteProgramNames, exported so the steps that render
// and path a SINGLE program (site.go) share the exact derivation the
// list-consuming surfaces (sweep, Check, sudoers) get from the list.
func SiteWorkerProgram(domain string) string { return "berth-" + PoolName(domain) }

func SiteDaemonProgram(domain, daemon string) string {
	return SiteWorkerProgram(domain) + "-" + daemon
}

// SiteProgramNames returns the Supervisor program names a site owns, worker
// first: SiteWorkerProgram iff QueueEnabled, then SiteDaemonProgram per daemon.
// THE single source of truth for program naming.
func (s *Server) SiteProgramNames(site Site) []string {
	var names []string
	if s.QueueEnabled(site) {
		names = append(names, SiteWorkerProgram(site.Domain))
	}
	for _, d := range site.Daemons {
		names = append(names, SiteDaemonProgram(site.Domain, d.Name))
	}
	return names
}

// SiteDBName / SiteDBUser return the per-site database name and user. Every
// site carries its own database block; the pre-release top-level
// database.name/user fallback was removed before the first real deployment.
func (s *Server) SiteDBName(site Site) string { return site.Database.Name }

func (s *Server) SiteDBUser(site Site) string { return site.Database.User }

// FROZEN FOREVER (see TestDerivationsAreFrozen): this name is the OS user
// owning every implicitly-named tenant's files, DB role and dump contents.
// DerivedSiteUser builds a Linux-valid, collision-resistant username from a
// domain: "b_" + a sanitized domain prefix + "_" + an 8-hex fnv hash, lowercased
// and capped at 32 characters. Stable across runs (deterministic hash).
func DerivedSiteUser(domain string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(domain))
	suffix := fmt.Sprintf("%08x", h.Sum32())
	var b strings.Builder
	for _, c := range strings.ToLower(domain) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
		}
	}
	slug := b.String()
	if maxSlugLen := 32 - len("b_") - len("_") - len(suffix); len(slug) > maxSlugLen {
		slug = slug[:maxSlugLen]
	}
	return "b_" + slug + "_" + suffix
}

type Server struct {
	// ID is the operator-declared stable identity of the MACHINE (not a
	// display name): the local secret cache is keyed by it, so different
	// machines behind one hostname get separate credential caches and one
	// machine addressed by several configs shares a single cache (give every
	// config of that machine the same id — and, in v1, the same current
	// host:port). Required by Server.Validate (`berth init` generates one);
	// CacheKey's host fallback survives only for pre-id tombstone handling.
	// Immutable once set — the identity step refuses a renamed id (the host
	// tombstone records the owning id) instead of orphaning the cache.
	ID string `mapstructure:"id" yaml:"id,omitempty"`
	// RequiresBerth is the oldest berth release this config works with
	// ("v1.0.0" or "1.0.0"). Required in the FILE — Load refuses a config
	// without it, and one naming a newer release than this binary, before
	// decoding the rest. Validate checks the format only: a literal Server
	// and the wizard's ToServer() never pass through Load.
	RequiresBerth  string   `mapstructure:"requires_berth" yaml:"requires_berth,omitempty"`
	Host           string   `mapstructure:"host" yaml:"host"`
	SSH            SSH      `mapstructure:"ssh" yaml:"ssh"`
	PHP            PHP      `mapstructure:"php" yaml:"php"`
	Nginx          Nginx    `mapstructure:"nginx" yaml:"nginx"`
	Composer       Composer `mapstructure:"composer" yaml:"composer,omitempty"`
	Database       Database `mapstructure:"database" yaml:"database"`
	Valkey         bool     `mapstructure:"valkey" yaml:"valkey"`
	ValkeyQueue    bool     `mapstructure:"valkey_queue" yaml:"valkey_queue,omitempty"` // second per-site instance for the app queue (requires valkey)
	Queue          bool     `mapstructure:"queue" yaml:"queue"`
	Scheduler      bool     `mapstructure:"scheduler" yaml:"scheduler"`
	Workers        string   `mapstructure:"workers" yaml:"workers,omitempty"` // dormant (default) | running; sites[].workers overrides
	CloudflareOnly bool     `mapstructure:"cloudflare_only" yaml:"cloudflare_only"`
	Fail2ban       Fail2ban `mapstructure:"fail2ban" yaml:"fail2ban,omitempty"`
	Firewall       Firewall `mapstructure:"firewall" yaml:"firewall,omitempty"`
	Tuning         Tuning   `mapstructure:"tuning" yaml:"tuning,omitempty"`
	System         System   `mapstructure:"system" yaml:"system,omitempty"`
	Backups        Backups  `mapstructure:"backups" yaml:"backups,omitempty"`
	Apt            Apt      `mapstructure:"apt" yaml:"apt,omitempty"`
	Sites          []Site   `mapstructure:"sites" yaml:"sites"`
}

// Load reads a YAML config file, applies defaults, and validates it.
func Load(path string) (*Server, error) {
	v := viper.New()
	v.SetConfigFile(path)
	v.SetConfigType("yaml")
	v.SetDefault("ssh.port", 22)
	v.SetDefault("ssh.user", "root")
	v.SetDefault("php.source", "auto")
	v.SetDefault("nginx.source", "debian")
	v.SetDefault("database.source", "debian")
	v.SetDefault("scheduler", true)

	if err := v.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := checkRequiresBerth(path, v.Get("requires_berth")); err != nil {
		return nil, err
	}
	var s Server
	// UnmarshalExact, not Unmarshal: an unknown key must be an error, never a
	// silent default. A typo in a safety-relevant key — cloudflare_only, a
	// backup setting, a per-site policy — would otherwise leave the operator
	// convinced they configured something berth never read. The strictness is
	// cheap while only test configs exist and becomes a breaking change once
	// real ones do, which is why it lands before the first deployment.
	// Exactly one custom hook: the queue string shorthand. No schema field is
	// a time.Duration or []string, and keeping the stock hooks for those
	// types would silently grant any FUTURE such field an alias spelling from
	// day one (comma-split strings for []string, "5s"-style strings for
	// time.Duration).
	if err := v.UnmarshalExact(&s, viper.DecodeHook(stringToQueueConfigHook)); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return &s, nil
}

// stringToQueueConfigHook lets a bare string (e.g. `queue: horizon`) decode into
// a QueueConfig{Driver: <string>}. It fires only for string sources whose target
// is QueueConfig or *QueueConfig; map sources (`queue: {…}`) fall through.
func stringToQueueConfigHook(f reflect.Type, t reflect.Type, data interface{}) (interface{}, error) {
	if f.Kind() != reflect.String {
		return data, nil
	}
	if t == reflect.TypeOf(QueueConfig{}) || t == reflect.TypeOf(&QueueConfig{}) {
		return map[string]interface{}{"driver": data}, nil
	}
	return data, nil
}
