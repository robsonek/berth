package steps

import (
	"regexp"
	"strings"
	"testing"
)

// rePHPFpmVerb is the exact grammar of the one variable verb: Debian's
// version-numbered FPM binary, php-fpm<major>.<minor>. classifySimple matches
// the whole name against it before the -t shape is even considered.
var rePHPFpmVerb = regexp.MustCompile(`^php-fpm[0-9]+\.[0-9]+$`)

// TestClassifyCommandPolicy is the policy, stated as a table. Rows are either
// shapes this package's Checks issue today, or shapes that could hide a write.
//
// The design has NO shell parser on purpose: a command is judged by the tables
// only when it contains no shell metacharacter. Anything with one must match the
// audited-script registry exactly. A review of the first draft found four
// fail-open bypasses in a hand-rolled scanner, so the scanner is gone.
func TestClassifyCommandPolicy(t *testing.T) {
	tests := []struct {
		cmd  string
		want cmdVerdict
	}{
		// Metacharacter-free reads, judged by the tables.
		{"cat '/etc/nginx/sites-available/app.example.com'", cmdReadOnly},
		// supervisor.Check's one probe of the boot-ordering drop-in (both
		// modes: managed-file classify / managedFilePresent).
		{"cat '/etc/systemd/system/supervisor.service.d/berth-after.conf'", cmdReadOnly},
		{"test -e '/var/www/app/shared'", cmdReadOnly},
		{"stat -c '%U %u %F' '/var/www/app'", cmdReadOnly},
		{"stat -c %Y '/usr/share/keyrings/sury-php.gpg'", cmdReadOnly}, // keyRefreshDue (aptrepo.go): the keyring's mtime
		{"dpkg -s nginx", cmdReadOnly},
		{"systemctl is-active nginx", cmdReadOnly},
		{"systemctl is-enabled php8.4-fpm", cmdReadOnly},
		{"systemctl show -p NeedDaemonReload --value berth-valkey-x.service", cmdReadOnly},
		{"getent passwd appuser", cmdReadOnly},
		{"id -u appuser", cmdReadOnly},

		// The named exceptions, all evidence-backed (spec §4.2; certbot
		// measured 2026-07, see its shape entry). Exact shapes.
		{"nginx -t", cmdException},
		// nginx.Check's OpenSSL-floor probe (nginxtls.go): the bare -V only.
		// Any other nginx shape — a signal, a config path, -T, the lowercase
		// -v — is not something Check issues.
		{"nginx -V", cmdReadOnly},
		{"nginx -v", cmdRejected},
		{"nginx -T", cmdRejected},
		{"nginx -V -t", cmdRejected},
		{"nginx -V -c /tmp/x.conf", cmdRejected},
		{"nginx -s reload", cmdRejected},
		{"nginx", cmdRejected},
		{"php-fpm8.4 -t", cmdException},
		{"certbot certificates", cmdException},
		// The verb grammar is part of the pin: a bare prefix match blessed
		// ANY executable name starting with php-fpm as the audited validator,
		// so the name must be the version-numbered binary exactly.
		{"php-fpm-wiper -t", cmdRejected},
		{"php-fpm -t", cmdRejected},
		{"php-fpm8 -t", cmdRejected},
		// Every other certbot subcommand drives issuance/renewal state and
		// must reject — pinned the way mariadb's and setpriv's mutating
		// siblings were. Extra arguments on the listing reject too: only the
		// bare inventory was measured.
		{"certbot certonly --webroot -w /var/www/berth-acme/app.example.com -d app.example.com", cmdRejected},
		{"certbot renew", cmdRejected},
		{"certbot delete --cert-name app.example.com -n", cmdRejected},
		{"certbot revoke --cert-name app.example.com", cmdRejected},
		{"certbot certificates --cert-name app.example.com", cmdRejected},
		{"certbot", cmdRejected},

		// Mutations, metacharacter-free — the tables must reject each one.
		{"rm -f '/etc/cron.d/berth-site-x'", cmdRejected},
		{"install -d -m 0755 /var/log/php", cmdRejected},
		{"systemctl start nginx", cmdRejected},
		{"systemctl daemon-reload", cmdRejected},
		// supervisor.Apply's drop-in writes and removal stay out of Check.
		{"install -d -o root -g root -m 0755 '/etc/systemd/system/supervisor.service.d'", cmdRejected},
		{"rm -f '/etc/systemd/system/supervisor.service.d/berth-after.conf'", cmdRejected},
		{"useradd -m appuser", cmdRejected},
		{"apt-get update", cmdRejected},

		// Verb-only allowlisting was unsafe; these are the shapes that proved it.
		{"date -u +%s", cmdReadOnly},
		{"date -s @0", cmdRejected},
		{"hostname", cmdReadOnly},
		{"hostname changed.example", cmdRejected},
		{"hostname -F /etc/hostname", cmdRejected},
		{"sort /etc/hosts", cmdReadOnly},
		{"sort -o /tmp/out /etc/hosts", cmdRejected},

		// Getopt spellings — glued values (--set=@0, -F/path), short-option
		// bundles (-bF, -us) and abbreviated long options (--se) — are WHY the
		// predicates are allowlists: a denylist of writing flags lost to every
		// one of these spellings, so each verb now accepts only the exact
		// shapes berth issues and every other spelling falls out by default.
		{"date --set=@0", cmdRejected},
		{"date --se=@0", cmdRejected},
		{"date -us @0", cmdRejected},
		{"hostname --file=/etc/hostname", cmdRejected},
		{"hostname -F/etc/hostname", cmdRejected},
		{"hostname -bF /etc/hostname", cmdRejected},
		{"hostname -y example", cmdRejected},
		{"sort --output=/tmp/x /etc/hosts", cmdRejected},
		{"tail -n 5 /var/log/x", cmdReadOnly},
		{"tail -F /var/log/x", cmdRejected},
		{"logrotate -d /etc/logrotate.d/berth", cmdReadOnly},
		{"logrotate -f /etc/logrotate.conf", cmdRejected},
		{"fail2ban-client -t", cmdReadOnly},
		{"fail2ban-client set sshd banip 203.0.113.9", cmdRejected},
		{"visudo -cf /etc/sudoers", cmdReadOnly},
		{"visudo -f /tmp/new-sudoers", cmdRejected},
		{"sshd -T", cmdReadOnly},
		{"sshd", cmdRejected},
		{"sed -n 1p /etc/x", cmdReadOnly},
		{"sed -i s/a/b/ /etc/x", cmdRejected},
		{"sed -n w/tmp/x /etc/hosts", cmdRejected},

		// The 2026-07 adversarial review: the denylist predicates failed open
		// on each of these writing shapes. The predicates are allowlists now
		// (pinned to the shapes berth issues, named per entry), so every one
		// must reject — none was ever issued by a Check; they are the "a
		// future Check could do this and pass" class the contract exists for.
		{"sort --compress-program=sh -S1K /tmp/payload", cmdRejected},
		{"openssl x509 -noout -in /etc/ssl/cert.pem -writerand /tmp/rand", cmdRejected},
		{"gpg --no-options --no-keyring --trust-model always --show-keys --with-colons --status-file /tmp/status /usr/share/keyrings/example.gpg", cmdRejected},
		{"sshd -T -ddd -E /tmp/sshd.log", cmdRejected},
		{"logrotate -d --log /tmp/check.log /etc/logrotate.conf", cmdRejected},
		{"fail2ban-client -t --logtarget=/tmp/f2b.log", cmdRejected},
		// GNU sed's UPPERCASE W writes too; the lowercase letter-scan missed
		// it, so the script is now pinned by equality (`1p`), never scanned.
		{"sed -n W/tmp/x /etc/hosts", cmdRejected},

		// The read shapes the allowlists are pinned to, each named at its
		// issuing site — plus the nearest spellings that must NOT ride along.
		{"swapon --show=NAME --noheadings", cmdReadOnly}, // swapActive (system.go)
		{"swapon --show", cmdRejected},                   // a read, but not the shape production issues
		{"swapon /swapfile", cmdRejected},
		{"timedatectl show -p Timezone --value", cmdReadOnly}, // checkTimezone (system.go)
		{"timedatectl status", cmdRejected},
		{"timedatectl set-timezone UTC", cmdRejected},
		{"hostnamectl --static", cmdReadOnly}, // checkHostname (system.go)
		{"hostnamectl", cmdRejected},
		{"openssl x509 -checkend 2592000 -noout -in '/etc/ssl/berth/app.example.com/fullchain.pem'", cmdReadOnly}, // selfsigned validity (tls.go)
		{"grep -m1 '^VERSION_CODENAME=' /etc/os-release", cmdReadOnly},                                            // preflight's codename probe
		{"grep -r /etc", cmdRejected},        // grep is pinned to the -m1 '^KEY=' probes
		{"command -v composer", cmdReadOnly}, // composer.Check
		{"command -v -v", cmdRejected},
		{"systemctl show -p FragmentPath --value nginx", cmdRejected}, // only the NeedDaemonReload read is issued (valkey.go)
		{"systemctl status nginx", cmdRejected},
		{"systemctl cat nginx", cmdRejected},
		{"systemctl is-active --now nginx", cmdRejected},
		{"passwd -S -u", cmdRejected}, // getopt would parse the operand as -u (unlock); the user may not be an option
		{"dpkg --status nginx", cmdRejected},
		{"visudo -c -f /tmp/x", cmdRejected}, // production spells it -cf (accounts.go)
		{"date -u", cmdRejected},
		{"tail -n5 /var/log/x", cmdRejected}, // production shape separates the count
		{"find /etc/apt/sources.list.d -maxdepth 1 -type f -print0", cmdRejected},

		// The locale pin berth's parsers use (stat %F and id output are
		// localized). Only the exact LC_ALL=C token is stripped; the rest is
		// judged normally, so the pin can never bless a mutation — and no other
		// assignment is stripped, because a variable like PATH changes WHAT
		// runs, not how it prints.
		{"LC_ALL=C stat -c '%U %u %F' '/var/www/app.example.com'", cmdReadOnly},
		{"LC_ALL=C id -nG appuser", cmdReadOnly},
		{"LC_ALL=C rm -f /x", cmdRejected},
		{"LC_ALL=C", cmdRejected},
		{"PATH=/tmp cat /etc/hosts", cmdRejected},

		// ufw: the bare status query and the `show added` rule listing read;
		// every other subcommand (allow, delete, enable, disable…) rewrites
		// rules, so the shapes are pinned to exactly ["status"] and
		// ["show", "added"].
		{"ufw status", cmdReadOnly},
		{"ufw show added", cmdReadOnly},
		// The production spellings carry the locale pin PAIR (ufw translates
		// through Python's gettext, which reads LANGUAGE first), which the
		// classifier strips before judging the rest (firewall.go). Only that
		// exact pair in that order: a bare LANGUAGE=C, another language or
		// the pair in front of a mutation are rejected.
		{"LC_ALL=C LANGUAGE=C ufw status", cmdReadOnly},
		{"LC_ALL=C LANGUAGE=C ufw show added", cmdReadOnly},
		{"LC_ALL=C ufw status", cmdReadOnly},
		{"LANGUAGE=C ufw status", cmdRejected},
		{"LC_ALL=C LANGUAGE=pl ufw status", cmdRejected},
		{"LC_ALL=C LANGUAGE=C rm -f /x", cmdRejected},
		{"LC_ALL=C LANGUAGE=C", cmdRejected},
		{"ufw status verbose", cmdRejected},
		{"ufw show raw", cmdRejected},
		{"ufw show added verbose", cmdRejected},
		{"ufw allow 80,443/tcp", cmdRejected},
		{"ufw delete allow 10050/tcp comment 'berth:zabbix'", cmdRejected},
		{"ufw --force enable", cmdRejected},
		{"ufw --force disable", cmdRejected},

		// passwd: -S prints status metadata (never a hash); everything else —
		// including the bare form, -l and -u — changes credentials.
		{"passwd -S berth", cmdReadOnly},
		{"passwd -l berth", cmdRejected},
		{"passwd berth", cmdRejected},
		{"passwd -S", cmdRejected},

		// Subcommand matching must be POSITIONAL, not "any argument token".
		{"systemctl start cat", cmdRejected},
		{"hostnamectl set-hostname status", cmdRejected},
		{"sysctl -w vm.swappiness=1", cmdRejected},
		{"sysctl -n vm.swappiness", cmdReadOnly},
		{"sysctl -n -w vm.swappiness=1", cmdRejected},
		{"sysctl vm.swappiness=1", cmdRejected},
		{"sysctl -n -p /etc/sysctl.conf", cmdRejected},
		{"sysctl -n --system", cmdRejected},
		{"sysctl -n --load=/etc/sysctl.conf", cmdRejected},
		{"openssl x509 -noout -in /etc/ssl/cert.pem", cmdReadOnly},
		// openssl accepts an option with one or two dashes and a separate or
		// glued '=' value, and every such spelling of -out creates and
		// truncates its file even under -noout (verified on 3.6.3). All four
		// must reject — two rounds of enumerating exact tokens each missed
		// one, so the predicate now matches the normalized option NAME.
		{"openssl x509 -noout -out /tmp/x -in /etc/ssl/cert.pem", cmdRejected},
		{"openssl x509 -noout --out /tmp/x -in /etc/ssl/cert.pem", cmdRejected},
		{"openssl x509 -noout -out=/tmp/x -in /etc/ssl/cert.pem", cmdRejected},
		{"openssl x509 -noout --out=/tmp/x -in /etc/ssl/cert.pem", cmdRejected},
		// An alias group's self-signed name read (sanProbeFmt, tls.go): the
		// one subjectAltName extension of exactly one certificate. An -out in
		// the -in slot or after the operand, an extension LIST, and a second
		// certificate operand are not the shape and must reject.
		{"openssl x509 -noout -ext subjectAltName -in '/etc/ssl/berth/shop.example.net/fullchain.pem'", cmdReadOnly},
		{"openssl x509 -noout -ext subjectAltName -out /tmp/x", cmdRejected},
		{"openssl x509 -noout -ext subjectAltName -in '/etc/ssl/berth/shop.example.net/fullchain.pem' -out /tmp/x", cmdRejected},
		{"openssl x509 -noout -ext subjectAltName,keyUsage -in '/etc/ssl/berth/shop.example.net/fullchain.pem'", cmdRejected},
		{"openssl x509 -noout -ext subjectAltName -in '/etc/ssl/berth/shop.example.net/fullchain.pem' '/etc/ssl/berth/test.example.org/fullchain.pem'", cmdRejected},
		{"openssl x509 -noout -ext subjectAltName -in -out", cmdRejected},
		// The database step's information_schema probes (probeSQL,
		// internal/database/mariadb.go): only the pinned
		// `--protocol=socket -N -e "SELECT 1 FROM information_schema.…"`
		// shape reads. Everything else the client could be told to run —
		// DDL/DML, a second ;-separated statement, INTO OUTFILE (which
		// writes files as the server), an extra option smuggling its own
		// statement — must reject.
		{`mariadb --protocol=socket -N -e "SELECT 1 FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='app'"`, cmdReadOnly},
		{`mariadb --protocol=socket -N -e "SELECT 1 FROM information_schema.SCHEMA_PRIVILEGES WHERE TABLE_SCHEMA='app' AND GRANTEE='''app''@''localhost''' LIMIT 1"`, cmdReadOnly},
		{`mariadb --protocol=socket -N -e "DROP DATABASE app"`, cmdRejected},
		{`mariadb --protocol=socket -N -e "SELECT 1 FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='app' INTO OUTFILE '/tmp/x'"`, cmdRejected},
		{`mariadb --protocol=socket -N -e "SELECT 1 FROM information_schema.SCHEMATA; DROP DATABASE app"`, cmdRejected},
		{`mariadb --protocol=socket -N -e "SELECT 1 FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='app'" --init-command="DROP DATABASE app"`, cmdRejected},
		{`mariadb --protocol=socket`, cmdRejected},
		{`mariadb -N -e "SELECT 1 FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='app'"`, cmdRejected},
		// The deprecated compatibility name is no longer the client berth
		// issues, so it is no longer table-judged at all: even the probe
		// shape rejects as an unknown verb.
		{`mysql --protocol=socket -N -e "SELECT 1 FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='app'"`, cmdRejected},

		// The postgres engine's catalog probes (probePSQL,
		// internal/database/postgres.go): sudo is THE privilege wrapper, so
		// only the exact peer-auth `psql -X -tAc "<statement>"` shape reads —
		// and the statement is pinned by ANCHORED GRAMMAR, not prefix: a
		// prefix pin ("SELECT 1 FROM pg_") blessed a trailing FOR UPDATE,
		// which takes row locks (tuple-header writes plus WAL) — the same
		// prefix-not-shape weakness that broke the denylists. DDL/DML, a
		// ;-chain, SELECT INTO (creates a table), COPY (writes files as the
		// server), the locking clauses, a smuggled second -c, a different
		// target user, the -X-less spelling (without -X psql reads
		// ~postgres/.psqlrc, whose \! escapes execute — the pre-review
		// production shape, pinned so a regression fails loudly), Apply's
		// stdin-fed psql and pg_dump, and any other program behind sudo must
		// all reject. Function calls and psql backslash commands never even
		// reach the predicate — parentheses and backslashes are
		// metacharacters, and none of that text is registered.
		{`sudo -u postgres psql -X -tAc "SELECT 1 FROM pg_database WHERE datname='app'"`, cmdReadOnly},
		{`sudo -u postgres psql -X -tAc "SELECT 1 FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba WHERE d.datname='app' AND r.rolname='app'"`, cmdReadOnly},
		{`sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='app'"`, cmdRejected},
		{`sudo -u postgres psql -X -tAc "SELECT 1 FROM pg_catalog.pg_class FOR UPDATE"`, cmdRejected},
		{`sudo -u postgres psql -X -tAc "SELECT 1 FROM pg_database WHERE datname='app' FOR UPDATE"`, cmdRejected},
		{`sudo -u postgres psql -X -tAc "SELECT 1 FROM pg_database WHERE datname='app' FOR SHARE"`, cmdRejected},
		{`sudo -u postgres psql -X -tAc "DROP DATABASE app"`, cmdRejected},
		{`sudo -u postgres psql -X -tAc "SELECT 1 FROM pg_database; DROP DATABASE app"`, cmdRejected},
		{`sudo -u postgres psql -X -tAc "SELECT 1 FROM pg_database INTO scratch"`, cmdRejected},
		{`sudo -u postgres psql -X -tAc "COPY pg_database TO '/tmp/x'"`, cmdRejected},
		{`sudo -u postgres psql -X -tAc "SELECT 1 FROM pg_database" -c "DROP DATABASE app"`, cmdRejected},
		{`sudo -u postgres psql -f /tmp/script.sql`, cmdRejected},
		{`sudo -u postgres psql -X -v ON_ERROR_STOP=1`, cmdRejected},
		{`sudo -u postgres pg_dump 'app'`, cmdRejected},
		{`sudo -u root psql -X -tAc "SELECT 1 FROM pg_database WHERE datname='app'"`, cmdRejected},
		{`sudo rm -rf /var/www`, cmdRejected},
		{`sudo -i`, cmdRejected},
		{`sudo -u postgres psql -X -tAc "SELECT 1 FROM pg_stat_file('/etc/shadow')"`, cmdRejected}, // parens: the metachar route, unregistered

		// valkey's per-site liveness probe (valkeyPingOver, valkey.go): PING
		// over the tenant's own socket mutates nothing on the valkey side,
		// and setpriv changes credentials without PAM, so — unlike the
		// runuser wrapper it replaced — nothing reaches the journal (measured
		// 2026-07 on a provisioned Debian 13 host: setpriv 0 lines, runuser 2)
		// and the probe is a plain read again. Any other valkey-cli verb
		// (FLUSHALL, SHUTDOWN, SET…), a socket outside berth's runtime base,
		// a dropped --init-groups, a uid/gid mismatch, or any other program
		// behind setpriv is arbitrary code under another uid and must reject.
		{`setpriv --reuid 'appuser' --regid 'appuser' --init-groups -- valkey-cli -s '/run/berth-valkey/app_example_com/valkey.sock' ping`, cmdReadOnly},
		{`setpriv --reuid 'appuser' --regid 'appuser' --init-groups -- valkey-cli -s '/run/berth-valkey/app_example_com/valkey.sock' flushall`, cmdRejected},
		{`setpriv --reuid 'appuser' --regid 'appuser' --init-groups -- valkey-cli -s '/run/berth-valkey/app_example_com/valkey.sock' shutdown`, cmdRejected},
		{`setpriv --reuid 'appuser' --regid 'appuser' --init-groups -- valkey-cli -s '/tmp/evil.sock' ping`, cmdRejected},
		// The socket slot is the FULL valkeySocketPath form, not a prefix: a
		// prefix pin accepted a dot-dot walk out of the runtime base, and a
		// leaf other than valkey.sock is not a socket berth composes.
		{`setpriv --reuid 'appuser' --regid 'appuser' --init-groups -- valkey-cli -s '/run/berth-valkey/../../etc/x' ping`, cmdRejected},
		{`setpriv --reuid 'appuser' --regid 'appuser' --init-groups -- valkey-cli -s '/run/berth-valkey/app_example_com/other.sock' ping`, cmdRejected},
		// The queue instance (valkey_queue) answers on queue.sock in the same
		// runtime dir: the second and only other leaf berth composes
		// (valkeyPingOver); the verb pin applies to it unchanged.
		{`setpriv --reuid 'appuser' --regid 'appuser' --init-groups -- valkey-cli -s '/run/berth-valkey/app_example_com/queue.sock' ping`, cmdReadOnly},
		{`setpriv --reuid 'appuser' --regid 'appuser' --init-groups -- valkey-cli -s '/run/berth-valkey/app_example_com/queue.sock' flushall`, cmdRejected},
		{`setpriv --reuid 'appuser' --regid 'appuser' --init-groups -- valkey-cli -s '/run/berth-valkey/app_example_com-queue/valkey.sock' ping`, cmdReadOnly}, // a pool may legitimately end in -queue; still one component, the valkey.sock leaf
		// The identity operands are the shQuote'd site user, nothing else:
		// production always quotes, so the unquoted spelling is not a shape
		// berth issues (safe direction, as with swapon --show).
		{`setpriv --reuid appuser --regid appuser --init-groups -- valkey-cli -s '/run/berth-valkey/app_example_com/valkey.sock' ping`, cmdRejected},
		{`setpriv --reuid 'appuser' --regid 'appuser' --init-groups -- rm -rf /var/www`, cmdRejected},
		{`setpriv --reuid 'appuser' --regid 'appuser' -- valkey-cli -s '/run/berth-valkey/app_example_com/valkey.sock' ping`, cmdRejected},
		{`setpriv --reuid 'appuser' --regid 'root' --init-groups -- valkey-cli -s '/run/berth-valkey/app_example_com/valkey.sock' ping`, cmdRejected},
		{`setpriv --reuid root -- sh`, cmdRejected},
		// runuser is rejected ENTIRELY now: no Check issues it any more, and
		// it is a privilege-changing wrapper that writes (the PAM session
		// pair). The exact old ping form is pinned so a regression back to it
		// fails loudly instead of riding a stale allowance.
		{`runuser -u 'x' -- valkey-cli -s '/run/berth-valkey/a/valkey.sock' ping`, cmdRejected},
		{`runuser -u 'appuser' -- valkey-cli -s '/run/berth-valkey/app_example_com/valkey.sock' ping`, cmdRejected},
		{`runuser -l root`, cmdRejected},

		// The test builtin's -ef comparison (site.Check probes that the
		// sites-enabled entry IS berth's symlink to the vhost): an inode
		// identity read. [ and ] are filename-expansion metacharacters now,
		// so the probe routes through the audited registry (sameFileProbeCmd
		// mirrors site.go's composition) instead of a table entry; every
		// other [ expression stays unregistered and rejects.
		{`[ '/etc/nginx/sites-enabled/app.example.com' -ef '/etc/nginx/sites-available/app.example.com' ]`, cmdAudited},
		{`[ -e '/var/lib/berth/nginx.reloaded' ]`, cmdRejected},
		{`[ '/a' -nt '/b' ]`, cmdRejected},
		{`[ -w '/etc' ]`, cmdRejected},

		// supervisorctl: only the single-program status query reads (a state
		// dump over supervisord's RPC socket). Its ':*' program glob routes it
		// through the audited registry now (supervisorStatusProbeCmd mirrors
		// site.go's composition). start/stop/restart/reread/update all mutate
		// the process set, and the bare all-programs status is not a shape
		// berth issues, so every one of them stays rejected (safe direction).
		{`supervisorctl status 'berth-app_example_com:*'`, cmdAudited},
		{`supervisorctl status`, cmdRejected},
		{`supervisorctl reread`, cmdRejected},
		{`supervisorctl update`, cmdRejected},
		{`supervisorctl restart 'berth-app_example_com:*'`, cmdRejected},
		{`supervisorctl start status`, cmdRejected},

		// The keyring probe's exact read shape as issued by
		// apt.KeyringHoldsExactly (internal/apt/apt.go), and proof that
		// dropping --trust-model always — the flag that suppresses
		// trustdb.gpg creation — breaks the match.
		{"gpg --no-options --no-keyring --trust-model always --show-keys --with-colons /usr/share/keyrings/example.gpg", cmdReadOnly},
		{"gpg --no-options --no-keyring --show-keys --with-colons /usr/share/keyrings/example.gpg", cmdRejected},

		// An untrusted executable path must never inherit a trusted basename.
		{"/tmp/cat /etc/hosts", cmdRejected},
		{"/tmp/php-fpm-wiper -t", cmdRejected},

		// Every metacharacter forces the audited registry. None of these is
		// registered, so all are rejected — including ones that only READ.
		{"cat /x && cat /y", cmdRejected},
		{"cat /x; cat /y", cmdRejected},
		{"cat /x | head -1", cmdRejected},
		{"cat /x > /var/log/y", cmdRejected},
		{"cat /x 2>/dev/null", cmdRejected},
		{"printf '%s' \"$(rm -rf /x)\"", cmdRejected},
		{"cat /dev/null & rm -f /x", cmdRejected},
		{"cat <> /tmp/created", cmdRejected},
		{"{ test -e /x; }", cmdRejected},
		{"echo `rm x`", cmdRejected},
		{". /etc/os-release && echo $VERSION_CODENAME", cmdRejected},

		// Filename expansion is argv rewriting, so the glob characters are
		// metacharacters too: unregistered, each of these rejects even though
		// its verb-and-flags shape would have read cleanly.
		{"sort *", cmdRejected},
		{"cat /etc/cron.d/berth-?", cmdRejected},
		{"stat -c %s /var/backups/berth/[a-z]/manifest", cmdRejected},
		// The one metacharacter-free find berth used to table-judge carries a
		// glob, so it lives in the registry now (aptUserListsPasted).
		{"find /etc/apt/sources.list.d -maxdepth 1 -name 'berth-*.list' -print0", cmdAudited},

		// The swapfile-size probe carries a redirection, so it rides the
		// registry (swapfileSizeProbePasted); the same script aimed anywhere
		// else — or any other redirection-bearing stat — stays unregistered
		// and rejects, exact-text discipline as everywhere.
		{`stat -c %s '/swapfile' 2>/dev/null`, cmdAudited},
		{`stat -c %s '/etc/shadow' 2>/dev/null`, cmdRejected},

		// The known-host lookup rides the registry too (its redirections
		// force it there). Its in-place-rewriting siblings -R (remove) and
		// -H (hash) must never pass, nor a lookup in a file the audit never
		// covered — and ssh-keygen's ONE table entry is pinned to the
		// `-y -f <path>` public-half read, so a redirection-free respelling
		// of any other mode rejects by not matching that shape.
		{`ssh-keygen -F 'git.example.com' -f '/home/appuser/.ssh/known_hosts' >/dev/null 2>&1`, cmdAudited},
		// The non-default-port endpoint's "[host]:port" token — the other
		// branch of the same composition — and proof the registry is exact on
		// the port: a token nobody audited rejects.
		{`ssh-keygen -F '[git.example.com]:2222' -f '/home/appuser/.ssh/known_hosts' >/dev/null 2>&1`, cmdAudited},
		{`ssh-keygen -F '[git.example.com]:2200' -f '/home/appuser/.ssh/known_hosts' >/dev/null 2>&1`, cmdRejected},
		{`ssh-keygen -R 'git.example.com' -f '/home/appuser/.ssh/known_hosts' >/dev/null 2>&1`, cmdRejected},
		{`ssh-keygen -H -f '/home/appuser/.ssh/known_hosts' >/dev/null 2>&1`, cmdRejected},
		{`ssh-keygen -F 'git.example.com' -f '/etc/ssh/ssh_known_hosts' >/dev/null 2>&1`, cmdRejected},
		{`ssh-keygen -F git.example.com`, cmdRejected},
		{`ssh-keygen -t ed25519 -N x -f /tmp/key`, cmdRejected},
		// hostDeployKey's repository_key comparison (deploykey.go): -y prints
		// the public half of the one key file named by -f. Only that exact
		// shape reads — a bare -y, a second operand, and the other modes
		// (-p rewrites the key file's passphrase in place) all reject.
		{`ssh-keygen -y -f '/home/appuser/.ssh/id_ed25519'`, cmdReadOnly},
		{`ssh-keygen -y`, cmdRejected},
		{`ssh-keygen -y -f a b`, cmdRejected},
		{`ssh-keygen -p -f '/home/appuser/.ssh/id_ed25519'`, cmdRejected},

		// Unknown verbs are rejected, not assumed safe.
		{"sometool --probe /etc/x", cmdRejected},
	}

	for _, tc := range tests {
		t.Run(tc.cmd, func(t *testing.T) {
			got, detail := classifyCommand(tc.cmd, nil)
			if got != tc.want {
				t.Errorf("classifyCommand(%q) = %s (%s), want %s", tc.cmd, got, detail, tc.want)
			}
		})
	}
}

// TestAuditedScriptMustMatchExactly: the registry is the reason this design is
// stronger than parsing. A registered script passes; the same script with one
// character changed does NOT, so editing a helper forces a fresh audit.
func TestAuditedScriptMustMatchExactly(t *testing.T) {
	const script = `for f in /x/*; do [ -e "$f" ] || continue; printf '%s\n' "$f"; done`
	auditedScripts[script] = "test entry: read-only glob walk"
	t.Cleanup(func() { delete(auditedScripts, script) })

	if got, _ := classifyCommand(script, nil); got != cmdAudited {
		t.Errorf("registered script = %s, want audited", got)
	}
	if got, _ := classifyCommand(script+" ", nil); got != cmdRejected {
		t.Errorf("a one-character change still passed as %s — the registry must be exact", got)
	}
}

// TestAuditedStdinMustMatchExactly: the stdin registry carries the same
// one-character-drift property as the script registry, on BOTH halves of the
// pair — a changed script or a changed payload each force a fresh audit.
func TestAuditedStdinMustMatchExactly(t *testing.T) {
	cmd := envValueMatchProbeCmd(fixtureSharedEnv, "DB_PASSWORD")
	stdin := "DB_PASSWORD=" + fixtureDBValue + "\n"
	if got, _ := classifyCommand(cmd, []byte(stdin)); got != cmdAudited {
		t.Errorf("registered (cmd, stdin) pair = %s, want audited", got)
	}
	if got, _ := classifyCommand(cmd, []byte(stdin+" ")); got != cmdRejected {
		t.Errorf("a one-character stdin change still passed as %s — the pair must be exact", got)
	}
	if got, _ := classifyCommand(cmd+" ", []byte(stdin)); got != cmdRejected {
		t.Errorf("a one-character command change still passed as %s — the pair must be exact", got)
	}
	// The path is part of the audited key: the same script aimed at a file the
	// audit never covered must reject, not ride the fixture's registration.
	if got, _ := classifyCommand(envValueMatchProbeCmd("/etc/shadow", "DB_PASSWORD"), []byte(stdin)); got != cmdRejected {
		t.Errorf("an unregistered path still passed as %s — the pair must be exact", got)
	}
	// The berth-key probe's pairs bind the path the same way: its audited
	// accept set aimed at another file is a new pair, not a registered one.
	lineStdin := envValueFormsStdin("DB_USERNAME", "app")
	if got, _ := classifyCommand(envLineInSetProbeCmd(fixtureSharedEnv, "DB_USERNAME"), []byte(lineStdin)); got != cmdAudited {
		t.Errorf("registered berth-key pair = %s, want audited", got)
	}
	if got, _ := classifyCommand(envLineInSetProbeCmd("/etc/shadow", "DB_USERNAME"), []byte(lineStdin)); got != cmdRejected {
		t.Errorf("an unregistered berth-key path still passed as %s — the pair must be exact", got)
	}
}

// TestStdinIsDefaultDenied: a program can arrive on stdin rather than in the
// command (`sed -n -f - file`), so a metacharacter-free command with a payload
// is not safe by virtue of its verb.
func TestStdinIsDefaultDenied(t *testing.T) {
	if got, _ := classifyCommand("sed -n -f - /etc/hosts", []byte("w /tmp/x\n")); got != cmdRejected {
		t.Errorf("stdin payload = %s, want rejected — a program on stdin is invisible to the tables", got)
	}
	// The same command with no stdin is judged normally (and rejected anyway,
	// because `-f -` reads a program from somewhere).
	if got, _ := classifyCommand("sed -n -f - /etc/hosts", nil); got != cmdRejected {
		t.Errorf("sed -f - = %s, want rejected", got)
	}
}

// cmdVerdict is how the read-only contract judges one command.
type cmdVerdict int

const (
	cmdReadOnly  cmdVerdict = iota // a pure read, judged by the tables
	cmdException                   // allowed, but known to write (the nginx -t and certbot certificates table entries and the php-fpm branch in classifySimple)
	cmdAudited                     // a generated script whose exact text a human signed off
	cmdRejected                    // everything else — mutating, unknown, or unparsed
)

func (v cmdVerdict) String() string {
	switch v {
	case cmdReadOnly:
		return "read-only"
	case cmdException:
		return "exception"
	case cmdAudited:
		return "audited-script"
	default:
		return "REJECTED"
	}
}

// shellMetachars force a command into the audited registry. The set is
// deliberately broad: anything that can compose, redirect, substitute, group
// or escape is beyond what the tables can honestly judge — and so are the
// filename-expansion characters * ? [ ] (] kept conservatively for symmetry):
// the shell rewrites argv BEFORE the verb sees it, so `sort *` in a directory
// holding a file named `-o` becomes `sort -o …`, and no argument table can
// see that coming. All of it needs a human's signature instead of a parser's
// guess.
const shellMetachars = "&|;<>$`(){}\\\n*?[]"

// auditedScripts maps the EXACT text of a generated script to the note
// recording what was audited about it. Task 5 fills this from the first real
// run; each entry must name the helper that produces the script and why every
// command inside it only reads.
//
// Exactness is the whole point: editing a helper breaks its entry, the contract
// fails, and somebody re-reads the new script. That is stronger than parsing,
// which would silently bless whatever the edit produced. The parameterized
// keys are built by the test-local generators below — deliberate COPIES of the
// production composition, never calls into the helpers themselves, so a
// production edit still breaks the match and forces a fresh audit.
var auditedScripts = map[string]string{
	// assertPHPVersionExclusive's probe, generated by phpPoolConflictProbeCmd
	// (phpversion.go) for the fixture's php.version 8.4 and issued first by
	// accounts.Check and php.Check. Audited command by command: a for-loop
	// over the pool.d globs; `[ -e "$f" ]` (existence test); a `case` pattern
	// skip of the configured version's own directory; `head -n 1` (reads one
	// line); a string comparison; `grep -Eq` (reads); `printf` to stdout.
	// Nothing writes, nothing executes file content.
	phpPoolConflictProbe84: "phpPoolConflictProbeCmd (phpversion.go): glob loop of [ -e ], case, head -n 1, grep -Eq, printf — reads only",

	// bssh.AssertRootControlledAncestry's probe (internal/ssh/ancestry.go),
	// issued by accounts.Check via assertSafeAncestry("/home/x") and by
	// appdirs.Check for the deploy path + ACME webroot ancestry. Audited:
	// `export LC_ALL=C` (locale pin, process-local); `[ -e ]`/`[ -L ]`
	// existence tests; `stat -c '%n %u %a %F'` (reads metadata); `exit 91`.
	// Nothing writes.
	ancestryProbeCmd("/", "/home"):                                   "AssertRootControlledAncestry (ssh/ancestry.go) for accounts' /home/x pattern: export + test + stat — reads only",
	ancestryProbeCmd("/", "/var", "/var/www", "/var/www/berth-acme"): "AssertRootControlledAncestry (ssh/ancestry.go) for appdirs' deploy path + ACME webroot: export + test + stat — reads only",

	// noSymlinkInPath's walk (appdirs.go), issued by accounts.Check and
	// appdirs.Check over the deploy tree and by appdirs.Check over the ACME
	// webroot. Audited: brace-grouped `test ! -e || { test ! -L && test -d; }`
	// chains joined with && — existence/type tests only, nothing writes.
	noSymlinkWalkCmd("/var/www/app.example.com/shared/tmp"): "noSymlinkInPath (appdirs.go) over the fixture deploy tree: test -e/-L/-d chains — reads only",
	noSymlinkWalkCmd("/var/www/berth-acme/app.example.com"): "noSymlinkInPath (appdirs.go) over the fixture ACME webroot: test -e/-L/-d chains — reads only",
	// The same walk over each alias group's webroot (siteACMEWebroots,
	// appdirs.go — the maximal variant's Let's Encrypt and self-signed
	// groups): identical composition, one more path each.
	noSymlinkWalkCmd("/var/www/berth-acme/shop.example.net"): "noSymlinkInPath (appdirs.go) over the fixture Let's Encrypt alias group's webroot: test -e/-L/-d chains — reads only",
	noSymlinkWalkCmd("/var/www/berth-acme/test.example.org"): "noSymlinkInPath (appdirs.go) over the fixture self-signed alias group's webroot: test -e/-L/-d chains — reads only",

	// assertOwnSSHDir's probe (accounts.go), one per managed account. Audited:
	// `export LC_ALL=C`; `[ -e ]`/`[ -L ]` existence tests; `stat -c '%U %F'`
	// (reads owner and type); `exit 91`/`exit 92` as signals. Nothing writes.
	sshDirProbeCmd("/home/berth/.ssh"):   "assertOwnSSHDir (accounts.go) for the berth account: test + stat + exit signals — reads only",
	sshDirProbeCmd("/home/appuser/.ssh"): "assertOwnSSHDir (accounts.go) for the fixture site user: test + stat + exit signals — reads only",

	// sshdOptsProbe (hardening.go), pasted literally — never referencing the
	// production const, which would let an edit re-bless itself. Audited:
	// `test ! -e` (existence test) short-circuiting into `cat --` (reads the
	// file; `--` ends option parsing). Nothing writes.
	`test ! -e /etc/default/ssh || cat -- /etc/default/ssh`: "sshdOptsProbe (hardening.go): test short-circuit into cat — reads only",

	// reloadedSince's stamp comparisons (reloadstamp.go), issued by
	// hardening.Check for the ssh and fail2ban units. Audited: `[ -e ]`
	// existence test and `[ ! … -nt … ]` mtime comparisons — reads only.
	reloadedSinceCmd("ssh", "/etc/ssh/sshd_config.d/00-berth.conf"):     "reloadedSince (reloadstamp.go) for ssh vs the sshd drop-in: [ -e ] + [ -nt ] — reads only",
	restartedSinceCmd("ssh", "/etc/ssh/sshd_config.d/00-berth.conf"):    "restartedSince (reloadstamp.go), the fallback for ssh vs the sshd drop-in: systemctl show + tr + [ -n ] + [ -e ] + systemctl is-active --quiet + stat %Y + [ -le ] — reads only",
	reloadedSinceCmd("fail2ban", "/etc/fail2ban/jail.d/99-berth.conf"):  "reloadedSince (reloadstamp.go) for fail2ban vs the managed jail: [ -e ] + [ -nt ] — reads only",
	restartedSinceCmd("fail2ban", "/etc/fail2ban/jail.d/99-berth.conf"): "restartedSince (reloadstamp.go), the fallback for fail2ban vs the managed jail: systemctl show + tr + [ -n ] + [ -e ] + systemctl is-active --quiet + stat %Y + [ -le ] — reads only",

	// Wave 3 (nginx, php, valkey, tuning, database), same discipline: pasted
	// literals for production consts, test-local mirror generators for the
	// parameterized compositions — never the production helpers themselves.

	// reloadedSince's stamp comparisons for the two units whose core config
	// nginx.Check and php.Check own. Audited: `[ -e ]` existence test and
	// `[ ! … -nt … ]` mtime comparisons — reads only.
	reloadedSinceCmd("nginx", "/etc/nginx/nginx.conf"):                                                                             "reloadedSince (reloadstamp.go) for nginx vs its core config: [ -e ] + [ -nt ] — reads only",
	restartedSinceCmd("nginx", "/etc/nginx/nginx.conf"):                                                                            "restartedSince (reloadstamp.go), the fallback for nginx vs its core config: systemctl show + tr + [ -n ] + [ -e ] + systemctl is-active --quiet + stat %Y + [ -le ] — reads only",
	reloadedSinceCmd("php8.4-fpm", "/etc/php/8.4/fpm/conf.d/99-berth-opcache.ini", "/etc/php/8.4/fpm/conf.d/99-berth-tuning.ini"):  "reloadedSince (reloadstamp.go) for php8.4-fpm vs the two managed drop-ins: [ -e ] + [ -nt ] — reads only",
	restartedSinceCmd("php8.4-fpm", "/etc/php/8.4/fpm/conf.d/99-berth-opcache.ini", "/etc/php/8.4/fpm/conf.d/99-berth-tuning.ini"): "restartedSince (reloadstamp.go), the fallback for php8.4-fpm vs the two managed drop-ins: systemctl show + tr + [ -n ] + [ -e ] + systemctl is-active --quiet + stat %Y + [ -le ] — reads only",

	// The same comparison over nginx.org's owned set (nginxOwnedConfigFiles,
	// nginx.go): with nginx.source=nginx (the upstream variant) the managed
	// conf.d sites bridge joins the core config. Audited: one more
	// `[ ! … -nt … ]` mtime comparison in the same && chain — reads only.
	reloadedSinceCmd("nginx", "/etc/nginx/nginx.conf", "/etc/nginx/conf.d/berth-sites.conf"):  "reloadedSince (reloadstamp.go) for nginx vs its core config + the nginx.org sites bridge: [ -e ] + [ -nt ] — reads only",
	restartedSinceCmd("nginx", "/etc/nginx/nginx.conf", "/etc/nginx/conf.d/berth-sites.conf"): "restartedSince (reloadstamp.go), the fallback for nginx vs its core config + the nginx.org sites bridge: systemctl show + tr + [ -n ] + [ -e ] + systemctl is-active --quiet + stat %Y + [ -le ] — reads only",

	// With nginx.gzip on (the default) the gzip drop-in joins the core config
	// (nginxOwnedConfigFiles, nginx.go) — after the bridge under the upstream
	// variant, alone with nginx.conf otherwise; the two shapes above are what
	// a gzip: false config still issues. Audited: one more `[ ! … -nt … ]`
	// mtime comparison in the same && chain — reads only.
	reloadedSinceCmd("nginx", "/etc/nginx/nginx.conf", "/etc/nginx/conf.d/berth-gzip.conf"):                                        "reloadedSince (reloadstamp.go) for nginx vs its core config + the gzip drop-in: [ -e ] + [ -nt ] — reads only",
	restartedSinceCmd("nginx", "/etc/nginx/nginx.conf", "/etc/nginx/conf.d/berth-gzip.conf"):                                       "restartedSince (reloadstamp.go), the fallback for nginx vs its core config + the gzip drop-in: systemctl show + tr + [ -n ] + [ -e ] + systemctl is-active --quiet + stat %Y + [ -le ] — reads only",
	reloadedSinceCmd("nginx", "/etc/nginx/nginx.conf", "/etc/nginx/conf.d/berth-sites.conf", "/etc/nginx/conf.d/berth-gzip.conf"):  "reloadedSince (reloadstamp.go) for nginx vs its core config + the nginx.org sites bridge + the gzip drop-in: [ -e ] + [ -nt ] — reads only",
	restartedSinceCmd("nginx", "/etc/nginx/nginx.conf", "/etc/nginx/conf.d/berth-sites.conf", "/etc/nginx/conf.d/berth-gzip.conf"): "restartedSince (reloadstamp.go), the fallback for nginx vs its core config + the nginx.org sites bridge + the gzip drop-in: systemctl show + tr + [ -n ] + [ -e ] + systemctl is-active --quiet + stat %Y + [ -le ] — reads only",

	// nginxRunsAsWWWData's worker-user probe (nginx.go), reached only under
	// nginx.source=nginx (the upstream variant), pasted literally — the
	// production composition is a fixed pattern plus the const nginxConfPath,
	// so the literal IS the issued text. Audited: `grep -qE` over one fixed
	// file prints nothing (-q) and answers by exit code; the brackets, star
	// and semicolon sit inside single quotes, so they reach grep as its ERE
	// and never reach the shell as a glob or separator. Nothing writes.
	nginxWorkerUserProbePasted: "nginxRunsAsWWWData (nginx.go): grep -qE over nginx.conf for the www-data worker user, exit-code verdict — reads only",

	// valkey's instance-unit discovery (valkeyListUnitsCmd, valkey.go), a
	// production const pasted literally. Audited: `ls -1` over a fixed glob
	// prints matching paths (reads directory entries only); `2>/dev/null`
	// discards diagnostics into the null device, which is not host state.
	// Nothing writes.
	valkeyListUnitsPasted: "valkeyListUnitsCmd (valkey.go): ls -1 over the berth-valkey unit glob, stderr discarded — reads only",

	// valkeyExecCmd's binary-staleness probe (valkey.go) for the fixture
	// instance. Audited: `systemctl show -p MainPID --value` (reads a unit
	// property) captured into a shell variable; two `stat -Lc %i` inode reads
	// (of /proc/<pid>/exe and the packaged binary — -L follows the
	// valkey-server → valkey-check-rdb symlink, the live-found lesson);
	// a `[ … = … ]` string comparison. Nothing writes.
	valkeyExecProbeCmd(fixtureValkeyUnit): "valkeyExecCmd (valkey.go): systemctl show MainPID + two stat -L inode reads compared with [ = ] — reads only",

	// serviceConfigLoaded's mtime-vs-activation probes (tuning.go), issued by
	// tuning.Check for mariadb and by valkey.Check for each instance unit.
	// Audited: `stat -c %Y` (mtime read), `systemctl show -p
	// ActiveEnterTimestamp --value --timestamp=unix` (property read), `tr -d @`
	// (stream filter on the substitution output), integer `[ -le ]`. Nothing
	// writes.
	serviceLoadedProbeCmd(fixtureMariaDBTuning, "mariadb.service"):  "serviceConfigLoaded (tuning.go) for mariadb vs the tuning drop-in: stat %Y + systemctl show + tr + [ -le ] — reads only",
	serviceLoadedProbeCmd(fixtureValkeyUnitPath, fixtureValkeyUnit): "serviceConfigLoaded (tuning.go) for the fixture valkey instance vs its unit file: stat %Y + systemctl show + tr + [ -le ] — reads only",

	// The same two probes for the fixture's queue instance (valkey_queue in
	// the maximal variant): identical shapes over the -queue unit and path.
	valkeyExecProbeCmd(fixtureValkeyQueueUnit):                                "valkeyExecCmd (valkey.go) for the fixture queue instance: systemctl show MainPID + two stat -L inode reads compared with [ = ] — reads only",
	serviceLoadedProbeCmd(fixtureValkeyQueueUnitPath, fixtureValkeyQueueUnit): "serviceConfigLoaded (tuning.go) for the fixture queue instance vs its unit file: stat %Y + systemctl show + tr + [ -le ] — reads only",

	// tuning's RAM probe (memTotalCmd, tuning.go), a production const pasted
	// literally. Audited: awk reads /proc/meminfo and prints field 2 of the
	// MemTotal line — the program text contains no output-redirect, no
	// system() and no getline into a command. Nothing writes.
	memTotalPasted: "memTotalCmd (tuning.go): awk prints MemTotal's field 2 from /proc/meminfo — reads only",

	// database's shared/.env presence probes (database.go). Audited,
	// command by command: the C-locale pin (assignment + export, process-local);
	// `grep -m1` selects the first KEY= line; the shape verdict rides a second
	// `grep -Eq` (envCredentialPresentScript) or a `printf | sed | grep -Eq`
	// pipeline (envBerthAppKeyScript) whose sed script only trims trailing
	// whitespace (s///, no w, no e); verdicts travel as exit codes so the
	// secret never reaches stdout. Nothing writes.
	envCredentialProbeCmd(fixtureSharedEnv): "envCredentialPresentScript (database.go): locale pin + grep -m1 | grep -Eq, exit-code verdict — reads only",
	envAppKeyProbeCmd(fixtureSharedEnv):     "envBerthAppKeyScript (database.go): locale pin + grep -m1 capture + printf|sed|grep -Eq shape test, exit-code signals — reads only",

	// assertEnvBerthKeys' per-key probe (envLineInSetScript, database.go),
	// one per key berthOwnedEnv lists for the fixture site (Valkey on: the
	// DB pair plus the redis trio). Audited command by command: the C-locale
	// pin (assignment + export, process-local); `grep -cE` counts the lines
	// assigning KEY in any phpdotenv form (an ERE anchored at ^ with optional
	// leading space, `export` and a quoted name — the single quotes close and
	// reopen the shell's single-quoted pattern via '\'', which only splices a
	// literal quote into grep's argument; reads its file operand only, explicit exit
	// mapping); `grep -c` counts the canonical KEY= lines of the same file;
	// numeric `[ -lt ]`/`[ -gt ]` tests — fewer canonical lines than
	// assignments exits 5 printing nothing — and, for a duplicated key,
	// `printf` of the COUNT to stdout (a number, never a value) before exit
	// 4; `grep -m1` captures the single KEY= line; a printf|sed
	// trailing-whitespace trim (s///, no w, no e); a `while IFS= read -r
	// want` loop over stdin whose only body
	// is a quoted [ "$line" = "$want" ] string equality — no eval, no sh, no
	// `-f -`, no grep over the accepted lines. Verdicts travel as exit codes;
	// no line content is printed. Registered here on its own text (a
	// stdin-less run would read no accepted line and exit 1); the payloads it
	// is actually issued with are bound pair by pair in auditedStdin.
	envLineInSetProbeCmd(fixtureSharedEnv, "DB_DATABASE"):    "envLineInSetScript (database.go), DB_DATABASE: locale pin + grep -cE/grep -c counts (exit 5 on a non-canonical form, count printf on duplicate) + grep -m1 capture + printf|sed trim + read loop of [ = ] comparisons, exit-code verdict — reads only",
	envLineInSetProbeCmd(fixtureSharedEnv, "DB_USERNAME"):    "envLineInSetScript (database.go), DB_USERNAME: locale pin + grep -cE/grep -c counts (exit 5 on a non-canonical form, count printf on duplicate) + grep -m1 capture + printf|sed trim + read loop of [ = ] comparisons, exit-code verdict — reads only",
	envLineInSetProbeCmd(fixtureSharedEnv, "REDIS_HOST"):     "envLineInSetScript (database.go), REDIS_HOST: locale pin + grep -cE/grep -c counts (exit 5 on a non-canonical form, count printf on duplicate) + grep -m1 capture + printf|sed trim + read loop of [ = ] comparisons, exit-code verdict — reads only",
	envLineInSetProbeCmd(fixtureSharedEnv, "REDIS_PORT"):     "envLineInSetScript (database.go), REDIS_PORT: locale pin + grep -cE/grep -c counts (exit 5 on a non-canonical form, count printf on duplicate) + grep -m1 capture + printf|sed trim + read loop of [ = ] comparisons, exit-code verdict — reads only",
	envLineInSetProbeCmd(fixtureSharedEnv, "REDIS_PASSWORD"): "envLineInSetScript (database.go), REDIS_PASSWORD: locale pin + grep -cE/grep -c counts (exit 5 on a non-canonical form, count printf on duplicate) + grep -m1 capture + printf|sed trim + read loop of [ = ] comparisons, exit-code verdict — reads only",
	envLineInSetProbeCmd(fixtureSharedEnv, "DB_URL"):         "envLineInSetScript (database.go), DB_URL: locale pin + grep -cE/grep -c counts (exit 5 on a non-canonical form, count printf on duplicate) + grep -m1 capture + printf|sed trim + read loop of [ = ] comparisons, exit-code verdict — reads only",
	envLineInSetProbeCmd(fixtureSharedEnv, "REDIS_URL"):      "envLineInSetScript (database.go), REDIS_URL: locale pin + grep -cE/grep -c counts (exit 5 on a non-canonical form, count printf on duplicate) + grep -m1 capture + printf|sed trim + read loop of [ = ] comparisons, exit-code verdict — reads only",
	envLineInSetProbeCmd(fixtureSharedEnv, "REDIS_CLIENT"):   "envLineInSetScript (database.go), REDIS_CLIENT: locale pin + grep -cE/grep -c counts (exit 5 on a non-canonical form, count printf on duplicate) + grep -m1 capture + printf|sed trim + read loop of [ = ] comparisons, exit-code verdict — reads only",
	// assertEnvEngineMatch probes DB_CONNECTION with the same script (the
	// engine's accept set instead of berthOwnedEnv's), so the same audit holds.
	envLineInSetProbeCmd(fixtureSharedEnv, "DB_CONNECTION"): "envLineInSetScript (database.go), DB_CONNECTION (assertEnvEngineMatch): locale pin + grep -cE/grep -c counts (exit 5 on a non-canonical form, count printf on duplicate) + grep -m1 capture + printf|sed trim + read loop of [ = ] comparisons, exit-code verdict — reads only",

	// Wave 4 (site, tls, backups, offsite), same discipline: pasted literals
	// for production consts and const-composed commands, test-local mirror
	// generators for the parameterized compositions.

	// site's supervisor-program discovery (listSupervisorPrograms, site.go),
	// a const-composed command pasted literally. Audited: `ls -1` prints the
	// paths matching a fixed glob (reads directory entries only);
	// `2>/dev/null` discards the no-match diagnostic into the null device.
	// Nothing writes.
	supervisorListPasted: "listSupervisorPrograms (site.go): ls -1 over the berth-*.conf program glob, stderr discarded — reads only",

	// backups' three orphan-discovery listings (lsGlob over backupScriptGlob /
	// backupCronGlob / backupManifestGlob, backups.go). Same two commands as
	// the supervisor listing above: ls -1 over a fixed glob, stderr to the
	// null device. Reads only.
	backupScriptListPasted:   "lsGlob(backupScriptGlob) (backups.go): ls -1 over /usr/local/sbin/berth-backup-*, stderr discarded — reads only",
	backupCronListPasted:     "lsGlob(backupCronGlob) (backups.go): ls -1 over /etc/cron.d/berth-backup-*, stderr discarded — reads only",
	backupManifestListPasted: "lsGlob(backupManifestGlob) (backups.go): ls -1 over /var/backups/berth/*/manifest, stderr discarded — reads only",

	// commandExists' PATH probe (backups.go), issued for the engine's dump
	// binary. Audited: `command -v` resolves a name against PATH without
	// executing anything; both redirections aim at the null device and the
	// caller reads only the exit code. Nothing writes. One entry per engine
	// binary the variants reach (dumpClientBinary: mariadb → mariadb-dump,
	// postgres → pg_dump).
	commandVProbeCmd("mariadb-dump"): "commandExists (backups.go) for the mariadb dump client: command -v with output discarded — reads only",
	commandVProbeCmd("pg_dump"):      "commandExists (backups.go) for the postgres dump client: command -v with output discarded — reads only",

	// findRegularFiles' guarded listings (site.go), issued by orphanSiteFiles
	// over the three orphan namespaces. Audited: `[ -d ]` existence test
	// short-circuiting the whole listing; `find -maxdepth 1 -type f` (with an
	// optional -name filter) has NO action predicate, so it defaults to
	// -print — it only reads directory entries. Nothing writes.
	findRegularProbeCmd("/etc/nginx/sites-available", ""):    "findRegularFiles (site.go) over sites-available: [ -d ] + find -type f -print — reads only",
	findRegularProbeCmd("/etc/php/8.4/fpm/pool.d", "*.conf"): "findRegularFiles (site.go) over the 8.4 pool dir: [ -d ] + find -type f -name — reads only",
	findRegularProbeCmd("/etc/cron.d", "berth-site-*"):       "findRegularFiles (site.go) over the scheduler-cron namespace: [ -d ] + find -type f -name — reads only",

	// findDirectories' guarded listings (site.go), issued by
	// discoverTLSOrphans over berth's two TLS directory namespaces. Same
	// shape as above with -type d. Reads only.
	findDirsProbeCmd("/var/www/berth-acme"): "findDirectories (site.go) over the ACME webroot namespace: [ -d ] + find -type d -print — reads only",
	findDirsProbeCmd("/etc/ssl/berth"):      "findDirectories (site.go) over the self-signed namespace: [ -d ] + find -type d -print — reads only",

	// listRenewalConfs' inventory (tls.go), a const-composed command pasted
	// literally. Audited: `[ -d ]` guard; `find -H` follows a symlinkED
	// ARGUMENT only (no directory traversal through links) and carries no
	// action predicate — print only, deliberately no -type filter. Nothing
	// writes.
	renewalConfListPasted: "listRenewalConfs (tls.go): [ -d ] + find -H -name '*.conf' -print — reads only",

	// reloadedSince's stamp comparisons for site.Check's two unit windows:
	// nginx vs the fixture vhost + the sites-enabled DIRECTORY (its mtime
	// covers link topology drift), php-fpm vs the fixture pool + the pool.d
	// directory. Audited: `[ -e ]` existence test and `[ ! … -nt … ]` mtime
	// comparisons — reads only.
	reloadedSinceCmd("nginx", "/etc/nginx/sites-available/app.example.com", "/etc/nginx/sites-enabled"):        "reloadedSince (reloadstamp.go) for nginx vs the fixture vhost + sites-enabled dir: [ -e ] + [ -nt ] — reads only",
	restartedSinceCmd("nginx", "/etc/nginx/sites-available/app.example.com", "/etc/nginx/sites-enabled"):       "restartedSince (reloadstamp.go), the fallback for nginx vs the fixture vhost + sites-enabled dir: systemctl show + tr + [ -n ] + [ -e ] + systemctl is-active --quiet + stat %Y + [ -le ] — reads only",
	reloadedSinceCmd("php8.4-fpm", "/etc/php/8.4/fpm/pool.d/app_example_com.conf", "/etc/php/8.4/fpm/pool.d"):  "reloadedSince (reloadstamp.go) for php8.4-fpm vs the fixture pool + pool.d dir: [ -e ] + [ -nt ] — reads only",
	restartedSinceCmd("php8.4-fpm", "/etc/php/8.4/fpm/pool.d/app_example_com.conf", "/etc/php/8.4/fpm/pool.d"): "restartedSince (reloadstamp.go), the fallback for php8.4-fpm vs the fixture pool + pool.d dir: systemctl show + tr + [ -n ] + [ -e ] + systemctl is-active --quiet + stat %Y + [ -le ] — reads only",

	// With nginx.reject_unknown_hosts (the maximal variant) the catch-all
	// default server joins the nginx window ahead of the vhosts (site.go):
	// the same two compositions over one more path.
	reloadedSinceCmd("nginx", "/etc/nginx/conf.d/berth-default-server.conf", "/etc/nginx/sites-available/app.example.com", "/etc/nginx/sites-enabled"):  "reloadedSince (reloadstamp.go) for nginx vs the catch-all default server + the fixture vhost + sites-enabled dir: [ -e ] + [ -nt ] — reads only",
	restartedSinceCmd("nginx", "/etc/nginx/conf.d/berth-default-server.conf", "/etc/nginx/sites-available/app.example.com", "/etc/nginx/sites-enabled"): "restartedSince (reloadstamp.go), the fallback for nginx vs the catch-all default server + the fixture vhost + sites-enabled dir: systemctl show + tr + [ -n ] + [ -e ] + systemctl is-active --quiet + stat %Y + [ -le ] — reads only",

	// The glob-gate cascade (2026-07 remediation): filename expansion rewrites
	// argv before the verb sees it, so * ? [ ] became metacharacters and the
	// three probes that carry one moved here from the tables. Same discipline
	// as every entry above: pasted literals for production consts, test-local
	// mirror generators for the parameterized compositions.

	// discoverUserLists' namespace listing (aptUserListsCmd, aptextras.go), a
	// production const pasted literally. Audited: find over the fixed
	// sources.list.d directory with -maxdepth 1 and a -name filter, and
	// -print0 as the only action — it prints matching paths NUL-separated and
	// nothing more (the acting predicates -delete/-exec/-fprintf are absent).
	// The glob is quoted, so the remote shell hands it to find unexpanded.
	// Nothing writes.
	aptUserListsPasted: "discoverUserLists (aptextras.go): find -maxdepth 1 -name 'berth-*.list' -print0 over the sources.list.d namespace — reads only",

	// site.Check's enabled-symlink probe (site.go), mirrored by
	// sameFileProbeCmd for the fixture vhost pair. Audited: the [ … -ef … ]
	// builtin compares the inode identity of its two path operands and writes
	// nothing; both paths are shQuote'd, so the brackets reach the builtin as
	// its own argv, never as a glob.
	sameFileProbeCmd("/etc/nginx/sites-enabled/app.example.com", "/etc/nginx/sites-available/app.example.com"): "site.Check's enabled-symlink probe (site.go): [ … -ef … ] inode comparison — reads only",

	// site.Check's per-program worker query (site.go), mirrored by
	// supervisorStatusProbeCmd for the fixture worker. Audited: `status` is a
	// state dump over supervisord's RPC socket and mutates nothing; the ':*'
	// program glob is supervisor's own group syntax, shQuote'd so the shell
	// never expands it. The mutating siblings (start/stop/restart/reread/
	// update) stay unregistered.
	supervisorStatusProbeCmd("berth-app_example_com"): "site.Check's worker query (site.go): supervisorctl status <program>:* over the RPC socket — reads only",

	// swapfileSize's existence + size probe (system.go), reached only with
	// system.swap declared (the maximal variant), pasted literally — the
	// production composition is a const path through shQuote, so the literal
	// IS the issued text. Audited: `stat -c %s` reads one metadata field;
	// `2>/dev/null` discards the missing-file diagnostic into the null
	// device, which is not host state; the caller reads the exit code and
	// parses the decimal size. Nothing writes. Any other `stat … 2>…`
	// spelling stays unregistered and rejects.
	swapfileSizeProbePasted: "swapfileSize (system.go): stat -c %s of /swapfile, stderr discarded — reads only",

	// restarts.Check's one probe (restarts.go), a const pasted literally.
	// Audited: `systemctl list-units` and `systemctl show -p ControlGroup`
	// read unit state; `cut` filters; `cat` reads the cgroup's process list;
	// `awk` reads /proc/<pid>/maps and prints one field; `[ -n ]`, `[ -e ]`
	// test; `printf`/`echo` write to stdout only (one printf feeds the unit
	// list into `cut` through a pipe); both `2>/dev/null` discard
	// diagnostics into the null device; `exit 3` ends the script when a
	// systemctl query fails; the two assignments set shell variables. No file is created, no
	// service is touched — the restart lives in Apply.
	staleUnitsProbePasted: "probeStaleUnits (restarts.go): list running services, read each one's cgroup process list and /proc/<pid>/maps for replaced executable mappings, test /run/reboot-required — reads only",

	// accounts.Check's git known-host lookup (accounts.go), reached only when
	// a site declares a repository (the maximal variant), mirrored by
	// sshKnownHostProbeCmd for the fixture endpoint. Audited: `ssh-keygen -F`
	// is the find mode — it SEARCHES the file named by -f for the host token
	// and prints any matching entries, unlike its rewriting siblings -R
	// (removes entries in place) and -H (hashes the file in place), both of
	// which stay unregistered; both streams aim at the null device and only
	// the exit code answers. Nothing writes — note Apply's healing sibling
	// (`ssh-keygen -F … || ssh-keyscan …>>…`) is a DIFFERENT text and never
	// rides this entry. TWO tokens, one per branch of the composition:
	// known_hosts stores a non-22 endpoint under "[host]:port", a default-
	// port one under the bare hostname. The fixture repository carries a
	// non-default port, so the port-bearing form is the exercised one; the
	// bare form stays registered as the default-port sibling of the same
	// composition, held by its policy row.
	sshKnownHostProbeCmd("git.example.com", "/home/appuser/.ssh/known_hosts"):        "accounts.Check's known-host lookup (accounts.go), default-port token: ssh-keygen -F find mode over the site user's known_hosts, output discarded — reads only",
	sshKnownHostProbeCmd("[git.example.com]:2222", "/home/appuser/.ssh/known_hosts"): "accounts.Check's known-host lookup (accounts.go), the [host]:port token of the fixture's non-default-port endpoint: same find-mode read as the bare form",
}

// phpPoolConflictProbe84 is the EXACT text phpPoolConflictProbeCmd("8.4")
// produces today, pasted as a literal so an edit to the production helper
// breaks the registry match and forces a fresh audit.
const phpPoolConflictProbe84 = `for f in /etc/php/*/fpm/pool.d/*.conf; do [ -e "$f" ] || continue; case "$f" in /etc/php/8.4/fpm/pool.d/*) continue;; esac; if [ "$(head -n 1 "$f" 2>/dev/null)" = '; managed by berth' ]; then printf 'M %s\n' "$f"; elif grep -Eq '^[[:space:]]*listen[[:space:]]*=[[:space:]]*"?/run/php/berth-' "$f" 2>/dev/null; then printf 'S %s\n' "$f"; fi; done`

// ancestryProbeCmd mirrors the composition in ssh/ancestry.go's
// AssertRootControlledAncestry — a copy on purpose (see auditedScripts).
func ancestryProbeCmd(paths ...string) string {
	q := make([]string, 0, len(paths))
	for _, p := range paths {
		q = append(q, shQuote(p))
	}
	return "export LC_ALL=C; for p in " + strings.Join(q, " ") +
		"; do if [ -e \"$p\" ] || [ -L \"$p\" ]; then stat -c '%n %u %a %F' \"$p\" || exit 91; fi; done"
}

// noSymlinkWalkCmd mirrors noSymlinkInPath's composition (appdirs.go) — a copy
// on purpose (see auditedScripts).
func noSymlinkWalkCmd(p string) string {
	cur := ""
	var tests []string
	for _, part := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		cur += "/" + part
		q := shQuote(cur)
		tests = append(tests, "{ test ! -e "+q+" || { test ! -L "+q+" && test -d "+q+"; }; }")
	}
	return strings.Join(tests, " && ")
}

// sshDirProbeCmd mirrors assertOwnSSHDir's probe composition (accounts.go) —
// a copy on purpose (see auditedScripts).
func sshDirProbeCmd(dir string) string {
	q := shQuote(dir)
	return "export LC_ALL=C; if [ -e " + q + " ] || [ -L " + q + " ]; then stat -c '%U %F' " + q + " || exit 91; else exit 92; fi"
}

// valkeyListUnitsPasted / memTotalPasted are the EXACT texts of the
// production consts valkeyListUnitsCmd (valkey.go) and memTotalCmd
// (tuning.go), pasted as literals — never referencing the consts, which
// would let an edit re-bless itself.
const (
	valkeyListUnitsPasted = `ls -1 /etc/systemd/system/berth-valkey-*.service 2>/dev/null`
	memTotalPasted        = `awk '/^MemTotal:/{print $2}' /proc/meminfo`
)

// valkeyExecProbeCmd mirrors valkeyExecCmd's composition (valkey.go) — a copy
// on purpose (see auditedScripts).
func valkeyExecProbeCmd(unit string) string {
	return `p="$(systemctl show -p MainPID --value ` + unit + `)"; [ "$(stat -Lc %i /proc/$p/exe 2>/dev/null)" = "$(stat -Lc %i /usr/bin/valkey-server 2>/dev/null)" ]`
}

// serviceLoadedProbeCmd mirrors serviceConfigLoaded's composition (tuning.go)
// — a copy on purpose (see auditedScripts).
func serviceLoadedProbeCmd(path, unit string) string {
	return `[ "$(stat -c %Y ` + shQuote(path) + ` 2>/dev/null)" -le "$(systemctl show -p ActiveEnterTimestamp --value --timestamp=unix ` + unit + ` 2>/dev/null | tr -d @)" ]`
}

// envCredentialProbeCmd mirrors envCredentialPresentScript's composition
// (database.go) — a copy on purpose (see auditedScripts).
func envCredentialProbeCmd(path string) string {
	return "LC_ALL=C; export LC_ALL; grep -m1 '^DB_PASSWORD=' " + shQuote(path) +
		" | grep -Eq '^DB_PASSWORD=[A-Za-z0-9]+[[:space:]]*$'"
}

// envAppKeyProbeCmd mirrors envBerthAppKeyScript's composition (database.go)
// — a copy on purpose (see auditedScripts).
func envAppKeyProbeCmd(path string) string {
	return "LC_ALL=C; export LC_ALL; line=$(grep -m1 '^APP_KEY=' " + shQuote(path) + "); s=$?; " +
		"if [ $s -eq 1 ]; then exit 1; elif [ $s -ne 0 ]; then exit 2; fi; " +
		`printf '%s' "$line" | sed 's/[[:space:]]*$//' | grep -Eq '^APP_KEY=base64:[A-Za-z0-9+/]{43}=$' && exit 0; exit 3`
}

// supervisorListPasted / backupScriptListPasted / backupCronListPasted /
// backupManifestListPasted / renewalConfListPasted are the EXACT texts of the
// const-composed listings in listSupervisorPrograms (site.go), lsGlob's three
// backups.Check call sites (backups.go) and listRenewalConfs (tls.go), pasted
// as literals — never referencing the production consts, which would let an
// edit re-bless itself.
const (
	supervisorListPasted     = `ls -1 /etc/supervisor/conf.d/berth-*.conf 2>/dev/null`
	backupScriptListPasted   = `ls -1 /usr/local/sbin/berth-backup-* 2>/dev/null`
	backupCronListPasted     = `ls -1 /etc/cron.d/berth-backup-* 2>/dev/null`
	backupManifestListPasted = `ls -1 /var/backups/berth/*/manifest 2>/dev/null`
	renewalConfListPasted    = `if [ -d '/etc/letsencrypt/renewal' ]; then find -H '/etc/letsencrypt/renewal' -mindepth 1 -maxdepth 1 -name '*.conf'; fi`
)

// commandVProbeCmd mirrors commandExists' composition (backups.go) — a copy
// on purpose (see auditedScripts).
func commandVProbeCmd(bin string) string {
	return "command -v " + bin + " >/dev/null 2>&1"
}

// nginxWorkerUserProbePasted is the EXACT text nginxRunsAsWWWData (nginx.go)
// issues — a fixed pattern over the const nginxConfPath, pasted as a literal
// (see aptUserListsPasted for why never the production helper).
const nginxWorkerUserProbePasted = `grep -qE '^[[:space:]]*user[[:space:]]+www-data;' /etc/nginx/nginx.conf`

// aptUserListsPasted is the EXACT text of the production const
// aptUserListsCmd (aptextras.go), pasted as a literal — never referencing the
// const, which would let an edit re-bless itself.
const aptUserListsPasted = `find /etc/apt/sources.list.d -maxdepth 1 -name 'berth-*.list' -print0`

// staleUnitsProbePasted is the EXACT text of the production const
// staleUnitsCmd (restarts.go), pasted as a literal (see aptUserListsPasted
// for why never the production const).
const staleUnitsProbePasted = `units="$(systemctl list-units --type=service --state=running --no-legend --plain)" || exit 3; for u in $(printf '%s\n' "$units" | cut -d' ' -f1); do cg="$(systemctl show -p ControlGroup --value "$u")" || exit 3; [ -n "$cg" ] || continue; for p in $(cat "/sys/fs/cgroup$cg/cgroup.procs" 2>/dev/null); do f="$(awk '$2 ~ /x/ && $7 == "(deleted)" && $6 ~ "^/(usr/)?(lib|lib64|bin|sbin|libexec)/" {print $6; exit}' "/proc/$p/maps" 2>/dev/null)"; if [ -n "$f" ]; then printf '%s\t%s\n' "$u" "$f"; break; fi; done; done; if [ -e /run/reboot-required ]; then echo reboot-required; fi`

// swapfileSizeProbePasted is the EXACT text swapfileSize (system.go) issues —
// a const composition over the const swapfile path, pasted as a literal (see
// aptUserListsPasted for why never the production helper).
const swapfileSizeProbePasted = `stat -c %s '/swapfile' 2>/dev/null`

// sshKnownHostProbeCmd mirrors accounts.Check's known-host lookup composition
// (accounts.go) — a copy on purpose (see auditedScripts).
func sshKnownHostProbeCmd(token, knownHosts string) string {
	return "ssh-keygen -F " + shQuote(token) + " -f " + shQuote(knownHosts) + " >/dev/null 2>&1"
}

// sameFileProbeCmd mirrors site.Check's enabled-symlink probe composition
// (site.go) — a copy on purpose (see auditedScripts).
func sameFileProbeCmd(enabled, available string) string {
	return "[ " + shQuote(enabled) + " -ef " + shQuote(available) + " ]"
}

// supervisorStatusProbeCmd mirrors site.Check's worker query composition
// (site.go) — a copy on purpose (see auditedScripts).
func supervisorStatusProbeCmd(prog string) string {
	return "supervisorctl status " + shQuote(prog+":*")
}

// findRegularProbeCmd mirrors findRegularFiles' composition (site.go) — a
// copy on purpose (see auditedScripts).
func findRegularProbeCmd(dir, namePattern string) string {
	cmd := "find " + shQuote(dir) + " -maxdepth 1 -type f"
	if namePattern != "" {
		cmd += " -name " + shQuote(namePattern)
	}
	return "if [ -d " + shQuote(dir) + " ]; then " + cmd + "; fi"
}

// findDirsProbeCmd mirrors findDirectories' composition (site.go) — a copy
// on purpose (see auditedScripts).
func findDirsProbeCmd(dir string) string {
	return "if [ -d " + shQuote(dir) + " ]; then find " + shQuote(dir) + " -mindepth 1 -maxdepth 1 -type d; fi"
}

// envValueMatchProbeCmd mirrors envValueMatchScript's composition
// (database.go) — a copy on purpose (see auditedStdin).
func envValueMatchProbeCmd(path, key string) string {
	return "LC_ALL=C; export LC_ALL; IFS= read -r want; " +
		"line=$(grep -m1 '^" + key + "=' " + shQuote(path) + "); s=$?; " +
		"if [ $s -eq 1 ]; then exit 3; elif [ $s -ne 0 ]; then exit 2; fi; " +
		`line=$(printf '%s' "$line" | sed 's/[[:space:]]*$//'); ` +
		`[ "$line" = "$want" ] && exit 0; exit 1`
}

// envLineInSetProbeCmd mirrors envLineInSetScript's composition
// (database.go) — a copy on purpose (see auditedScripts and auditedStdin).
func envLineInSetProbeCmd(path, key string) string {
	return "LC_ALL=C; export LC_ALL; t=$(grep -cE '^[[:space:]]*(export[[:space:]]+)?(" + key + `|"` + key + `"|'\''` + key + `'\'')[[:space:]]*(=|$)' ` + shQuote(path) + "); s=$?; " +
		"if [ $s -eq 1 ]; then exit 3; elif [ $s -ne 0 ]; then exit 2; fi; " +
		"n=$(grep -c '^" + key + "=' " + shQuote(path) + "); s=$?; " +
		"if [ $s -gt 1 ]; then exit 2; fi; " +
		`if [ "$n" -lt "$t" ]; then exit 5; fi; ` +
		`if [ "$n" -gt 1 ]; then printf '%s\n' "$n"; exit 4; fi; ` +
		"line=$(grep -m1 '^" + key + "=' " + shQuote(path) + ") || exit 2; " +
		`line=$(printf '%s' "$line" | sed 's/[[:space:]]*$//'); ` +
		`while IFS= read -r want; do [ "$line" = "$want" ] && exit 0; done; exit 1`
}

// envValueFormsStdin mirrors the stdin envLineInSet sends for one of
// berthOwnedEnv's plain-value expectations (envValueForms + envAcceptStdin,
// database.go): the unquoted, double- and single-quoted lines, each
// newline-terminated — a copy on purpose, so a production change to the
// accept set or its serialization forces a fresh audit of the pair.
func envValueFormsStdin(key, value string) string {
	return key + "=" + value + "\n" + key + `="` + value + `"` + "\n" + key + "='" + value + "'\n"
}

// fixtureValkeySocket is the fixture site's per-site Valkey socket — the
// REDIS_HOST value berth provisions for it (valkeySocketPath, valkey.go).
const fixtureValkeySocket = "/run/berth-valkey/app_example_com/valkey.sock"

// redisPasswordUnsetStdin is the exact REDIS_PASSWORD accept set envLineInSet
// sends (berthOwnedEnv, database.go), pasted literally.
const redisPasswordUnsetStdin = "REDIS_PASSWORD=\n" + `REDIS_PASSWORD=""` + "\n" + "REDIS_PASSWORD=''\n" + "REDIS_PASSWORD=null\n" + "REDIS_PASSWORD=(null)\n"

// envUnsetStdin mirrors the stdin envLineInSet sends for an absent-or-empty
// key (envUnsetForms + envAcceptStdin, database.go): the empty value in each
// quoting plus null and (null), each newline-terminated — a copy on purpose,
// like envValueFormsStdin.
func envUnsetStdin(key string) string {
	return key + "=\n" + key + `=""` + "\n" + key + "=''\n" + key + "=null\n" + key + "=(null)\n"
}

// classifyCommand judges one (command, stdin) pair. The detail string names the
// reason, so a contract failure is actionable rather than a riddle.
func classifyCommand(cmd string, stdin []byte) (cmdVerdict, string) {
	if len(stdin) > 0 {
		// A program can arrive on stdin (`sed -f -`, `awk -f -`), which the
		// tables cannot see. Default-deny; Task 5 registers the audited pairs
		// where stdin is genuinely data (the database comparison probes).
		if note, ok := auditedStdin[stdinKey{cmd: cmd, stdin: string(stdin)}]; ok {
			return cmdAudited, note
		}
		return cmdRejected, "non-empty stdin is default-denied: a program can hide there"
	}
	if strings.ContainsAny(cmd, shellMetachars) {
		if note, ok := auditedScripts[cmd]; ok {
			return cmdAudited, note
		}
		return cmdRejected, "contains a shell metacharacter and is not in auditedScripts"
	}
	return classifySimple(cmd)
}

// stdinKey identifies one audited (command, stdin) pair.
type stdinKey struct{ cmd, stdin string }

// auditedStdin registers the pairs where stdin carries DATA, not a program.
// Keyed by the EXACT (command, stdin) pair — the same one-character-drift
// discipline as auditedScripts, on both halves.
var auditedStdin = map[stdinKey]string{
	// envValueMatches' value-agreement probes (database.go), issued by
	// database.Check per site for DB_PASSWORD (always) and APP_KEY (when the
	// live key is berth-shaped). The stdin is the expected KEY=value line —
	// consumed by `IFS= read -r want` into a shell variable and used ONLY as
	// the right-hand side of a quoted [ "$line" = "$want" ] string equality:
	// data, never a program (no eval, no sh, no `-f -`). The script itself:
	// C-locale pin, read, grep -m1 capture with explicit exit mapping, a
	// printf|sed trailing-whitespace trim (s///, no w, no e), [ = ]. Reads
	// only; the verdict is the exit code, the secret never reaches stdout.
	{cmd: envValueMatchProbeCmd(fixtureSharedEnv, "DB_PASSWORD"), stdin: "DB_PASSWORD=" + fixtureDBValue + "\n"}: "envValueMatchScript (database.go), DB_PASSWORD agreement: stdin is the expected line, read into a variable and string-compared — data, not a program",
	{cmd: envValueMatchProbeCmd(fixtureSharedEnv, "APP_KEY"), stdin: "APP_KEY=" + fixtureAppKey + "\n"}:          "envValueMatchScript (database.go), APP_KEY agreement: stdin is the expected line, read into a variable and string-compared — data, not a program",
	// assertEnvBerthKeys' probes (envLineInSetScript, database.go), issued
	// by database.Check per site whenever shared/.env exists, one per key
	// berthOwnedEnv lists — the same for every variant (all keep Valkey on
	// and the fixture's app/app DB identity). The stdin is the accept set,
	// one KEY=value line each: consumed line by line by
	// `while IFS= read -r want` into a shell variable and used ONLY as the
	// right-hand side of a quoted [ "$line" = "$want" ] string equality —
	// data, never a program (no eval, no sh, no `-f -`, no grep pattern).
	// The values are config-derived and non-secret; the verdict is the exit
	// code (the duplicate verdict also prints the line count, a number).
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "DB_DATABASE"), stdin: envValueFormsStdin("DB_DATABASE", "app")}:             "envLineInSetScript (database.go), DB_DATABASE accept set: stdin lines are read into a variable and string-compared — data, not a program",
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "DB_USERNAME"), stdin: envValueFormsStdin("DB_USERNAME", "app")}:             "envLineInSetScript (database.go), DB_USERNAME accept set: stdin lines are read into a variable and string-compared — data, not a program",
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "REDIS_HOST"), stdin: envValueFormsStdin("REDIS_HOST", fixtureValkeySocket)}: "envLineInSetScript (database.go), REDIS_HOST accept set: stdin lines are read into a variable and string-compared — data, not a program",
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "REDIS_PORT"), stdin: envValueFormsStdin("REDIS_PORT", "0")}:                 "envLineInSetScript (database.go), REDIS_PORT accept set: stdin lines are read into a variable and string-compared — data, not a program",
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "REDIS_PASSWORD"), stdin: redisPasswordUnsetStdin}:                           "envLineInSetScript (database.go), REDIS_PASSWORD unset/empty accept set: stdin lines are read into a variable and string-compared — data, not a program",
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "DB_URL"), stdin: envUnsetStdin("DB_URL")}:                                   "envLineInSetScript (database.go), DB_URL unset/empty accept set: stdin lines are read into a variable and string-compared — data, not a program",
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "REDIS_URL"), stdin: envUnsetStdin("REDIS_URL")}:                             "envLineInSetScript (database.go), REDIS_URL unset/empty accept set: stdin lines are read into a variable and string-compared — data, not a program",
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "REDIS_CLIENT"), stdin: envValueFormsStdin("REDIS_CLIENT", "phpredis")}:      "envLineInSetScript (database.go), REDIS_CLIENT accept set: stdin lines are read into a variable and string-compared — data, not a program",
	// assertEnvEngineMatch's DB_CONNECTION accept set (envConnectionAccept):
	// every connection the engine accepts in the three quotings — MariaDB's
	// mariadb then mysql, the postgres variant's pgsql. Same data-only use.
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "DB_CONNECTION"), stdin: envValueFormsStdin("DB_CONNECTION", "mariadb") + envValueFormsStdin("DB_CONNECTION", "mysql")}: "envLineInSetScript (database.go), DB_CONNECTION accept set (mariadb engine): stdin lines are read into a variable and string-compared — data, not a program",
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "DB_CONNECTION"), stdin: envValueFormsStdin("DB_CONNECTION", "pgsql")}:                                                  "envLineInSetScript (database.go), DB_CONNECTION accept set (postgres engine): stdin lines are read into a variable and string-compared — data, not a program",
	// On a mismatch assertEnvEngineMatch names the connection the line selects
	// by re-running the probe once per Laravel connection (laravelConnections)
	// the engine does not accept, one connection's three quotings per stdin —
	// pgsql's set is the row above. Same data-only use.
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "DB_CONNECTION"), stdin: envValueFormsStdin("DB_CONNECTION", "sqlite")}:  "envLineInSetScript (database.go), DB_CONNECTION identification (sqlite): stdin lines are read into a variable and string-compared — data, not a program",
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "DB_CONNECTION"), stdin: envValueFormsStdin("DB_CONNECTION", "mysql")}:   "envLineInSetScript (database.go), DB_CONNECTION identification (mysql): stdin lines are read into a variable and string-compared — data, not a program",
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "DB_CONNECTION"), stdin: envValueFormsStdin("DB_CONNECTION", "mariadb")}: "envLineInSetScript (database.go), DB_CONNECTION identification (mariadb): stdin lines are read into a variable and string-compared — data, not a program",
	{cmd: envLineInSetProbeCmd(fixtureSharedEnv, "DB_CONNECTION"), stdin: envValueFormsStdin("DB_CONNECTION", "sqlsrv")}:  "envLineInSetScript (database.go), DB_CONNECTION identification (sqlsrv): stdin lines are read into a variable and string-compared — data, not a program",
}

// simpleShape is an exact predicate for one metacharacter-free command shape.
// verb is matched exactly (never by basename, so /tmp/cat is not cat), and
// allow decides on the remaining arguments.
type simpleShape struct {
	verb    string
	allow   func(args []string) bool
	verdict cmdVerdict
	why     string
}

// hasExact reports whether args contains tok.
func hasExact(args []string, tok string) bool {
	for _, a := range args {
		if a == tok {
			return true
		}
	}
	return false
}

// allDigits reports whether s is one or more ASCII digits — the shape of the
// count/seconds operands in the pinned tail and openssl shapes.
func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// simpleShapes is the whole table-judged surface. Every entry is an EXACT
// predicate rather than a bare verb: a review found that verb-only allowlisting
// blessed `date -s @0`, `hostname changed.example`, `sort -o /tmp/out`,
// `logrotate -f`, `fail2ban-client set … banip`, `visudo -f` and a bare `sshd`,
// all of which mutate. A second review found that DENYLISTS of writing flags
// fail open — `sort --compress-program`, `sshd -T -E`, `logrotate --log`,
// `fail2ban-client --logtarget`, `gpg --status-file`, `openssl -writerand` and
// GNU sed's uppercase W each slipped past one — so every predicate for a verb
// with any writing mode is an ALLOWLIST pinned to the exact shapes berth
// issues (named per entry). Only verbs with no writing mode at all keep a
// permissive predicate.
var simpleShapes = []simpleShape{
	// Intrinsically read-only: no option of theirs writes host state (checked
	// against the coreutils/glibc set Debian ships — their only output stream
	// is stdout/stderr, and no flag names a file to create or modify).
	{verb: "cat", allow: func([]string) bool { return true }, verdict: cmdReadOnly},
	{verb: "test", allow: func([]string) bool { return true }, verdict: cmdReadOnly},
	{verb: "stat", allow: func([]string) bool { return true }, verdict: cmdReadOnly},
	{verb: "getent", allow: func([]string) bool { return true }, verdict: cmdReadOnly},
	{verb: "id", allow: func([]string) bool { return true }, verdict: cmdReadOnly},
	{verb: "df", allow: func([]string) bool { return true }, verdict: cmdReadOnly},
	{verb: "wc", allow: func([]string) bool { return true }, verdict: cmdReadOnly},
	{verb: "head", allow: func([]string) bool { return true }, verdict: cmdReadOnly},
	{verb: "readlink", allow: func([]string) bool { return true }, verdict: cmdReadOnly},
	{verb: "basename", allow: func([]string) bool { return true }, verdict: cmdReadOnly},
	{verb: "dirname", allow: func([]string) bool { return true }, verdict: cmdReadOnly},
	{verb: "printf", allow: func([]string) bool { return true }, verdict: cmdReadOnly},
	{verb: "echo", allow: func([]string) bool { return true }, verdict: cmdReadOnly},

	// tail writes nothing either, but -f/-F would follow forever — a hang
	// rather than a write. Pinned to the one blessed shape instead of denying
	// the follow flags (no Check issues tail today; the policy row keeps the
	// shape honest).
	{verb: "tail", allow: func(a []string) bool {
		return len(a) == 3 && a[0] == "-n" && allDigits(a[1]) && !strings.HasPrefix(a[2], "-")
	}, verdict: cmdReadOnly,
		why: "pinned to `tail -n <count> <path>`"},

	// grep has no writing option either (its only output is stdout), but it is
	// pinned to the anchored first-match probes berth issues — preflight's
	// VERSION_CODENAME read and the database step's env reads — so `-f -`
	// (patterns from stdin), -r walks and -D device reads never enter the
	// blessed set for free.
	{verb: "grep", allow: grepIsEnvProbe, verdict: cmdReadOnly,
		why: "only the `grep -m1 '^KEY=' <path>` env probes are issued (preflight.go, database.go)"},

	// Verbs with a writing mode: pinned to the exact read shape berth issues.
	{verb: "date", allow: func(a []string) bool { return len(a) == 2 && a[0] == "-u" && strings.HasPrefix(a[1], "+") }, verdict: cmdReadOnly,
		why: "pinned to `date -u +<format>` (manifest.go's timestamp read); -s/--set and every getopt respelling fall out by not matching"},
	{verb: "hostname", allow: func(a []string) bool { return len(a) == 0 }, verdict: cmdReadOnly,
		why: "only the bare query reads: any operand sets the name, and -F/--file, -b/--boot, -y/--yp/--nis write too"},
	{verb: "sort", allow: func(a []string) bool { return len(a) == 1 && !strings.HasPrefix(a[0], "-") }, verdict: cmdReadOnly,
		why: "pinned to `sort <file>`: -o writes, --compress-program executes a program on spill, and no option is needed to read"},

	// sed embeds an interpreter, so the whole (option, script) pair is pinned:
	// -i writes in place, -e/-f load more program text, a value-taking option
	// would displace which token is the script, and the script language itself
	// writes via `w`, UPPERCASE `W` and s///'s w flag and executes via GNU
	// `e` — a letter-scan missed the uppercase W, so the script is matched by
	// equality, never scanned.
	{verb: "sed", allow: sedIsReadOnly, verdict: cmdReadOnly},

	// Validators, pinned to their check-only argv EXACTLY: their other modes
	// write (visudo -f edits, logrotate without -d rotates), and even the
	// check modes take flags that write elsewhere (sshd -E appends a debug
	// log, logrotate --log writes the named state log, fail2ban-client
	// --logtarget redirects logging into a file).
	{verb: "sshd", allow: func(a []string) bool { return len(a) == 1 && a[0] == "-T" }, verdict: cmdReadOnly,
		why: "pinned to `sshd -T` (sshdEffective, hardening.go)"},
	{verb: "visudo", allow: func(a []string) bool { return len(a) == 2 && a[0] == "-cf" && !strings.HasPrefix(a[1], "-") }, verdict: cmdReadOnly,
		why: "pinned to `visudo -cf <file>` (accounts.go)"},
	{verb: "logrotate", allow: func(a []string) bool { return len(a) == 2 && a[0] == "-d" && !strings.HasPrefix(a[1], "-") }, verdict: cmdReadOnly,
		why: "pinned to `logrotate -d <config>` (site.go, backups.go)"},
	{verb: "fail2ban-client", allow: func(a []string) bool { return len(a) == 1 && a[0] == "-t" }, verdict: cmdReadOnly,
		why: "pinned to the bare `fail2ban-client -t` (hardening.go)"},

	// nginx -V prints the build information and exits before nginx opens a
	// log or reads its config — no write. Pinned to the bare form nginx.Check
	// issues (requireNginxOpenSSL, nginxtls.go); -t, which does write, is the
	// exception entry below.
	{verb: "nginx", allow: func(a []string) bool { return len(a) == 1 && a[0] == "-V" }, verdict: cmdReadOnly,
		why: "pinned to the bare `nginx -V` (nginxtls.go) or the `nginx -t` exception"},

	// The named exceptions: allowed, but they WRITE (spec §4.2; php-fpm's
	// lives in classifySimple because its verb carries the version).
	{verb: "nginx", allow: func(a []string) bool { return hasExact(a, "-t") && len(a) == 1 }, verdict: cmdException,
		why: "as root may create a missing log file"},

	// The third exception, measurement-backed like the first two (spec
	// §4.2.1 method, two passes, on a provisioned Debian 13 host with
	// certbot 4.0.0): `certbot certificates` appends its full certificate
	// inventory — serial, key type, domains, expiry, paths — to
	// /var/log/letsencrypt/letsencrypt.log on EVERY invocation (+1068 bytes
	// per run, deterministic across both passes) and touches lock files
	// under /etc/letsencrypt and /var/lib/letsencrypt (mtime changes). That
	// is over ten times php-fpm -t's 99-byte notice. Pinned to exactly the
	// bare inventory listing: certonly/renew/delete/revoke change issuance
	// state, and an argument-carrying listing was never measured.
	{verb: "certbot", allow: func(a []string) bool { return len(a) == 1 && a[0] == "certificates" }, verdict: cmdException,
		why: "appends its certificate inventory to /var/log/letsencrypt/letsencrypt.log (~1068 bytes/run) and touches its lock files (measured: certbot 4.0.0, Debian 13)"},

	// The [ … -ef … ] inode probe and the supervisorctl ':*' status query used
	// to live here; both carry bracket/glob characters, which are
	// metacharacters now, so they route through the audited registry
	// (sameFileProbeCmd / supervisorStatusProbeCmd) and the table holds no
	// entry for either verb — any other spelling of them rejects as unknown.

	// Subcommand verbs, matched POSITIONALLY (`systemctl start cat` must not
	// pass by containing the token "cat") and pinned to the exact query
	// shapes the steps issue.
	{verb: "systemctl", allow: systemctlIsReadOnly, verdict: cmdReadOnly,
		why: "pinned to is-active/is-enabled <unit> (common.go, valkey.go, tls.go) and show -p NeedDaemonReload --value <unit> (valkey.go)"},
	{verb: "dpkg", allow: func(a []string) bool { return len(a) == 2 && a[0] == "-s" && !strings.HasPrefix(a[1], "-") }, verdict: cmdReadOnly,
		why: "pinned to `dpkg -s <pkg>` (pkgInstalled, common.go)"},
	{verb: "timedatectl", allow: func(a []string) bool {
		return len(a) == 4 && a[0] == "show" && a[1] == "-p" && a[2] == "Timezone" && a[3] == "--value"
	}, verdict: cmdReadOnly,
		why: "pinned to `timedatectl show -p Timezone --value` (checkTimezone, system.go)"},
	{verb: "hostnamectl", allow: func(a []string) bool { return len(a) == 1 && a[0] == "--static" }, verdict: cmdReadOnly,
		why: "pinned to `hostnamectl --static` (checkHostname, system.go)"},
	{verb: "swapon", allow: func(a []string) bool { return len(a) == 2 && a[0] == "--show=NAME" && a[1] == "--noheadings" }, verdict: cmdReadOnly,
		why: "pinned to `swapon --show=NAME --noheadings` (swapActive, system.go); an operand would ENABLE that path as swap"},
	{verb: "sysctl", allow: sysctlIsReadOnly, verdict: cmdReadOnly},
	{verb: "ufw", allow: func(a []string) bool {
		return (len(a) == 1 && a[0] == "status") || (len(a) == 2 && a[0] == "show" && a[1] == "added")
	}, verdict: cmdReadOnly,
		why: "only the bare status query and `show added` read (ufw prints its parsed rule list, firewall.go); allow/delete/enable/disable rewrite firewall rules"},
	{verb: "passwd", allow: func(a []string) bool { return len(a) == 2 && a[0] == "-S" && !strings.HasPrefix(a[1], "-") }, verdict: cmdReadOnly,
		why: "pinned to `passwd -S <user>` (consolePasswordUsable, accounts.go); the operand may not be an option — getopt would parse -l/-u there and change credentials"},
	{verb: "command", allow: func(a []string) bool { return len(a) == 2 && a[0] == "-v" && !strings.HasPrefix(a[1], "-") }, verdict: cmdReadOnly,
		why: "pinned to `command -v <name>` (composer.go): a PATH lookup, nothing executed"},
	{verb: "openssl", allow: opensslX509IsReadOnly, verdict: cmdReadOnly,
		why: "pinned to the x509 reads tls.go issues (the -checkend window, the subjectAltName read) and the plain -noout -in parse; -out and -writerand create files even under -noout, and every respelling falls out by not matching"},
	{verb: "gpg", allow: gpgIsReadOnly, verdict: cmdReadOnly,
		why: "pinned to KeyringHoldsExactly's exact argv (apt.go)"},
	// ssh-keygen has writing modes (-p rewrites a key's passphrase in place,
	// -t/-N generate, -R/-H rewrite known_hosts, -c changes a comment), so
	// only the one read berth issues in a Check is blessed: -y prints the
	// public half of the single key file named by -f, writing nothing. The
	// operand may not be an option. The -F known-host lookup is not here —
	// its redirections route it through auditedScripts.
	{verb: "ssh-keygen", allow: func(a []string) bool {
		return len(a) == 3 && a[0] == "-y" && a[1] == "-f" && !strings.HasPrefix(a[2], "-")
	}, verdict: cmdReadOnly,
		why: "pinned to `ssh-keygen -y -f <key>` (hostDeployKey, deploykey.go)"},
	{verb: "mariadb", allow: mariadbIsReadOnlyProbe, verdict: cmdReadOnly,
		why: "only probeSQL's -N -e information_schema SELECT reads; any other statement, a ;-chain, INTO OUTFILE or an extra option mutates"},
	// sudo is THE privilege wrapper — everything behind it is arbitrary code
	// as another uid unless the whole argv is pinned. The one shape a Check
	// issues in-text is postgres's peer-auth catalog probe (berth's own
	// root wrapping happens at the SSH transport, never in command text).
	// Adjudicated a READ, not a fourth exception, on a CATEGORICAL ground:
	// sudo's authentication logging is a record THAT berth was invoked,
	// kept by the auditing subsystem — not a change to anything the promise
	// covers (the server's configuration, data, packages, services,
	// certificates). It is unavoidable for any tool doing privileged work
	// and accompanies every command alike, whether the sudo was added by
	// the transport or written into the command text by a step — which is
	// why it sits outside the exception list rather than in it; see the
	// contract header in checkreadonly_test.go.
	{verb: "sudo", allow: sudoIsPostgresCatalogProbe, verdict: cmdReadOnly,
		why: "pinned to probePSQL's peer-auth catalog SELECTs (database/postgres.go); any other statement, option or program behind sudo mutates or executes arbitrarily"},
	// valkey's liveness probe, a plain read since it moved off runuser:
	// setpriv changes credentials directly, without PAM, so nothing reaches
	// the journal (measured 2026-07 on a provisioned Debian 13 host: setpriv
	// 0 lines, runuser 2 — the pam_unix session pair that made the old
	// wrapper the fourth exception). The shape stays pinned to the PING
	// probe; anything else behind setpriv is an arbitrary program under
	// another uid and rejects. runuser has NO table entry any more: no Check
	// issues it, so it rejects as an unknown verb — see its policy rows.
	{verb: "setpriv", allow: setprivIsValkeyPing, verdict: cmdReadOnly,
		why: "pinned to valkeyPingOver's shape (valkey.go): a credential change without PAM into valkey-cli PING on a berth socket"},
}

// sedIsReadOnly pins the one sed shape the policy table blesses:
// `sed -n 1p <file>` — print the first line of one file. sed embeds an
// interpreter (-i writes in place, -e/-f load more program text, a
// value-taking option would displace which token is the script, and the
// script language writes via `w`, UPPERCASE `W` and s///'s w flag and
// executes via GNU `e`), and the previous letter-scan for lowercase w/e
// missed the uppercase W — so the script token is matched by EQUALITY,
// never scanned. No Check issues sed today; the pin keeps the policy row
// honest.
func sedIsReadOnly(args []string) bool {
	return len(args) == 3 && args[0] == "-n" && args[1] == "1p" && !strings.HasPrefix(args[2], "-")
}

// grepIsEnvProbe pins the anchored first-match probes berth issues:
// `grep -m1 '^<KEY>=' <path>` — preflight's VERSION_CODENAME read
// (preflight.go) and the database step's env reads (database.go). grep has
// no writing option, but the pin keeps `-f -`, -r and -D out of the blessed
// set for free.
func grepIsEnvProbe(args []string) bool {
	return len(args) == 3 && args[0] == "-m1" &&
		strings.HasPrefix(args[1], "'^") && strings.HasSuffix(args[1], "='") &&
		!strings.HasPrefix(args[2], "-")
}

// sysctlIsReadOnly pins checkSysctl's probe (system.go): `sysctl -n <key>`,
// exactly one key. The length pin does the denying: -w/--write after -n,
// -p/--load/--system, and a second key all fail len==2; the bare `key=value`
// form writes even WITHOUT -w, so the key may not contain '=' either.
func sysctlIsReadOnly(args []string) bool {
	return len(args) == 2 && args[0] == "-n" &&
		!strings.HasPrefix(args[1], "-") && !strings.Contains(args[1], "=")
}

// systemctlIsReadOnly pins the three query shapes the steps issue: the
// is-active/is-enabled probes (serviceUp/serviceActive, common.go; also
// valkey.go and tls.go) and valkey's NeedDaemonReload read (unitCacheFresh,
// valkey.go). The subcommand is matched at position 0, so an allowed word
// can never pass as a unit name, and the unit operand may not itself be an
// option.
func systemctlIsReadOnly(args []string) bool {
	switch {
	case len(args) == 2 && (args[0] == "is-active" || args[0] == "is-enabled"):
		return !strings.HasPrefix(args[1], "-")
	case len(args) == 5 && args[0] == "show" && args[1] == "-p" &&
		args[2] == "NeedDaemonReload" && args[3] == "--value":
		return !strings.HasPrefix(args[4], "-")
	}
	return false
}

// opensslX509IsReadOnly pins the x509 reads: the two tls.go issues — the
// selfsigned validity window probe `x509 -checkend <seconds> -noout -in
// <cert>` and an alias group's self-signed name read `x509 -noout -ext
// subjectAltName -in <cert>` (sanProbeFmt; -ext prints the one named
// extension to stdout and takes no file) — and the plain `x509 -noout -in
// <cert>` parse, held as a policy shape. Two rounds of enumerating -out's
// spellings each missed one (--out, then the glued -out=FILE — every one of
// which creates and truncates its file even under -noout, probed on OpenSSL
// 3.6.3), and a third review found -writerand (creates a seed file), so the
// predicate accepts exact shapes instead of denying flag names: the -ext
// value is the one literal extension name, never a list, and each shape
// takes exactly one certificate operand, which may not itself be an option.
func opensslX509IsReadOnly(args []string) bool {
	switch {
	case len(args) == 4 && args[0] == "x509" && args[1] == "-noout" && args[2] == "-in":
		return !strings.HasPrefix(args[3], "-")
	case len(args) == 6 && args[0] == "x509" && args[1] == "-checkend" && allDigits(args[2]) &&
		args[3] == "-noout" && args[4] == "-in":
		return !strings.HasPrefix(args[5], "-")
	case len(args) == 6 && args[0] == "x509" && args[1] == "-noout" && args[2] == "-ext" &&
		args[3] == "subjectAltName" && args[4] == "-in":
		return !strings.HasPrefix(args[5], "-")
	}
	return false
}

// pgCatalogProbeStatements are the EXACT statement grammars probePSQL
// composes (internal/database/postgres.go) — DatabaseExists' pg_database
// lookup and UserGranted's ownership join — anchored end-to-end, double
// quotes included. The value slots accept exactly config.Validate's
// SQL-identifier shape (reSQLIdent: [A-Za-z_][A-Za-z0-9_]{0,63}); an
// identifier can carry no quote, space or keyword, so no clause fits in a
// slot and nothing can follow the closing quote. The previous pin was a
// PREFIX ("SELECT 1 FROM pg_"), and a prefix blessed a trailing FOR UPDATE
// — row locks write tuple-header state and WAL — the same prefix-not-shape
// weakness that let nine denylists fail open. With anchored grammars there
// is nowhere to append: FOR UPDATE/FOR SHARE, a second statement, INTO,
// COPY and a smuggled quote all fail the match, with no scan for any of
// them needed.
var pgCatalogProbeStatements = []*regexp.Regexp{
	regexp.MustCompile(`^"SELECT 1 FROM pg_database WHERE datname='[A-Za-z_][A-Za-z0-9_]{0,63}'"$`),
	regexp.MustCompile(`^"SELECT 1 FROM pg_database d JOIN pg_roles r ON r\.oid = d\.datdba WHERE d\.datname='[A-Za-z_][A-Za-z0-9_]{0,63}' AND r\.rolname='[A-Za-z_][A-Za-z0-9_]{0,63}'"$`),
}

// sudoIsPostgresCatalogProbe allows only probePSQL's two catalog probes
// (internal/database/postgres.go): `sudo -u postgres psql -X -tAc "<one of
// pgCatalogProbeStatements>"`. Every pin is load-bearing: the target user
// must be postgres (peer auth on the local cluster), the program psql with
// exactly -X -tAc — -X skips ~postgres/.psqlrc, whose \! escapes would
// execute a startup file's contents from inside a read-only Check, so the
// -X-less spelling is pinned rejected — and the statement must match one of
// the anchored grammars above. Function calls (pg_read_file, \gexec's DO
// blocks, dollar quoting) never even reach this predicate: parentheses,
// backslashes and '$' are shell metacharacters, and no such text is
// registered in auditedScripts.
func sudoIsPostgresCatalogProbe(args []string) bool {
	if len(args) < 6 || args[0] != "-u" || args[1] != "postgres" || args[2] != "psql" ||
		args[3] != "-X" || args[4] != "-tAc" {
		return false
	}
	q := strings.Join(args[5:], " ")
	for _, re := range pgCatalogProbeStatements {
		if re.MatchString(q) {
			return true
		}
	}
	return false
}

// mariadbIsReadOnlyProbe allows only probeSQL's shape
// (internal/database/mariadb.go): `mariadb --protocol=socket -N -e
// "SELECT 1 FROM information_schema.…"`. Every pin is load-bearing:
// --protocol=socket keeps the probe on the local server, -N -e is the exact
// spelling probeSQL composes, and the statement must be a single SELECT
// against information_schema. Rejected on top of that: a second statement
// (';'), INTO (OUTFILE/DUMPFILE write files as the SERVER process — matching
// the bare word over-rejects a column literally named INTO, the safe
// direction), LOAD_FILE (reads server-side files into the result — not a
// mutation, but nothing berth issues needs it), and any extra double quote
// (exactly one opening and one closing), so a trailing option such as
// --init-command="…" cannot smuggle its own statement past the prefix check.
func mariadbIsReadOnlyProbe(args []string) bool {
	if len(args) < 4 || args[0] != "--protocol=socket" || args[1] != "-N" || args[2] != "-e" {
		return false
	}
	q := strings.Join(args[3:], " ")
	if !strings.HasPrefix(q, `"SELECT 1 FROM information_schema.`) ||
		!strings.HasSuffix(q, `"`) || strings.Count(q, `"`) != 2 {
		return false
	}
	up := strings.ToUpper(q)
	return !strings.Contains(q, ";") && !strings.Contains(up, "INTO") && !strings.Contains(up, "LOAD_FILE")
}

// reValkeyPingSocket / reValkeyPingUser pin the two value slots of
// valkeyPingOver's shape (valkey.go), anchored end-to-end, quotes included.
// The socket is shQuote'd valkeySocketPath(domain): berth's runtime base,
// ONE pool component, the literal valkey.sock leaf. PoolName maps the
// domain's dots to underscores, so a pool component carries no dot at all —
// the slot's character class has none, and '..' cannot even be spelled (a
// bare prefix pin accepted '/run/berth-valkey/../../etc/x'). The identity
// operands are the shQuote'd site user: config.Validate's reLinuxUser shape,
// which DerivedSiteUser's b_<slug>_<8hex> form also fits.
var (
	// Two leaves, both composed by berth: valkey.sock (the cache instance)
	// and queue.sock (the valkey_queue instance) — an allowlist of the exact
	// names, not a wildcard leaf.
	reValkeyPingSocket = regexp.MustCompile(`^'/run/berth-valkey/[a-z0-9_-]+/(valkey|queue)\.sock'$`)
	reValkeyPingUser   = regexp.MustCompile(`^'[a-z_][a-z0-9_-]{0,31}'$`)
)

// setprivIsValkeyPing allows only valkeyPingOver's shape (valkey.go):
// `setpriv --reuid <user> --regid <user> --init-groups -- valkey-cli -s
// '/run/berth-valkey/<pool>/valkey.sock' ping`, argument by argument. The
// trailing verb is pinned to `ping` (a PONG probe — the valkey side mutates
// nothing), the socket and identity operands to the full forms above, and
// the uid/gid operands to the SAME value — production passes one site user
// to both. --init-groups is pinned by position: dropping it changes what
// the probe can reach, so the shorter spelling must not ride along.
func setprivIsValkeyPing(args []string) bool {
	return len(args) == 10 && args[0] == "--reuid" && args[2] == "--regid" &&
		args[1] == args[3] && args[4] == "--init-groups" && args[5] == "--" &&
		args[6] == "valkey-cli" && args[7] == "-s" && args[9] == "ping" &&
		reValkeyPingUser.MatchString(args[1]) &&
		reValkeyPingSocket.MatchString(args[8])
}

// gpgIsReadOnly pins KeyringHoldsExactly's EXACT argv (apt.go): six fixed
// tokens in order, then the keyring path. --trust-model always is
// load-bearing (without it gpg creates trustdb.gpg), and --status-file,
// --output and every other writing flag fall out by not matching — nothing
// here depends on enumerating them, which is how a denylist of them failed.
func gpgIsReadOnly(args []string) bool {
	fixed := []string{"--no-options", "--no-keyring", "--trust-model", "always", "--show-keys", "--with-colons"}
	if len(args) != len(fixed)+1 {
		return false
	}
	for i, w := range fixed {
		if args[i] != w {
			return false
		}
	}
	return !strings.HasPrefix(args[len(fixed)], "-")
}

// classifySimple judges a metacharacter-free command by the shape tables.
func classifySimple(cmd string) (cmdVerdict, string) {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return cmdRejected, "empty command"
	}
	verb, args := fields[0], fields[1:]
	// The locale pin berth's probes use so parsed output is stable (%F file
	// types and id's messages are localized). The assignment itself mutates
	// nothing; the command behind it is judged normally, so the pin can never
	// launder a mutation. ONLY this exact token is stripped: any other
	// assignment (PATH=…, IFS=…) changes what runs rather than how it prints,
	// and stays an unknown verb.
	if verb == "LC_ALL=C" && len(args) > 0 {
		// The ufw probes (firewall.go) add LANGUAGE=C right after the pin:
		// ufw translates through Python's gettext, which reads LANGUAGE
		// before LC_ALL. Only that exact token, only in this position — a
		// bare LANGUAGE=C, another language or any other assignment stays an
		// unknown verb.
		if args[0] == "LANGUAGE=C" && len(args) > 1 {
			args = args[1:]
		}
		return classifySimple(strings.Join(args, " "))
	}
	// An absolute or relative path is NOT trusted by its basename: /tmp/cat is
	// not cat. Only a bare verb name may match the tables.
	if strings.ContainsRune(verb, '/') {
		return cmdRejected, "executable given by path, not by name: " + verb
	}
	// php-fpm<version> is the one verb whose name varies, so it is matched by
	// pattern — the FULL version-numbered binary name Debian ships
	// (php-fpm<major>.<minor>), never a bare prefix: a prefix match blessed
	// any executable whose name merely STARTED with php-fpm
	// (`php-fpm-wiper -t` classified as the audited validator). It is an
	// EXCEPTION, not a read: it appends a "test is successful" notice to the
	// PHP-FPM log on every invocation (measured, spec §1.1).
	if strings.HasPrefix(verb, "php-fpm") {
		if !rePHPFpmVerb.MatchString(verb) {
			return cmdRejected, "not the version-numbered php-fpm binary (php-fpm<maj>.<min>): " + verb
		}
		if len(args) == 1 && args[0] == "-t" {
			return cmdException, "php-fpm -t appends a notice to the PHP-FPM log"
		}
		return cmdRejected, "only `php-fpm<ver> -t` is allowed"
	}
	// A verb may have more than one entry when its shapes carry different
	// verdicts (nginx: the read-only -V, the writing -t); the first entry
	// whose predicate allows the arguments wins, and a verb none of its
	// entries allow is rejected with the first entry's note.
	known, why := false, ""
	for _, sh := range simpleShapes {
		if sh.verb != verb {
			continue
		}
		if sh.allow(args) {
			return sh.verdict, sh.why
		}
		if !known {
			known, why = true, sh.why
		}
	}
	if known {
		return cmdRejected, verb + " in a shape the tables do not allow" + suffix(why)
	}
	return cmdRejected, "unknown verb: " + verb
}

func suffix(why string) string {
	if why == "" {
		return ""
	}
	return " (" + why + ")"
}
