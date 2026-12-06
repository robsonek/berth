//go:build integration

package integration

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/robsonek/berth/internal/config"
	bssh "github.com/robsonek/berth/internal/ssh"
)

// assertSwapSysctl verifies the live end state of the system step: when swap is
// configured, /swapfile is an active swap area and vm.swappiness is 10; when sysctl
// is enabled, each managed key's running value matches; when a timezone is set,
// the live system zone matches; when a hostname is set, the static hostname
// matches and /etc/hosts holds exactly one 127.0.1.1 alias naming it — berth's
// marked line or cloud-init's unmarked equivalent, the same rule the system
// step's Check applies. A no-op when all four are off.
func assertSwapSysctl(ctx context.Context, t *testing.T, c *bssh.Client, srv *config.Server) {
	t.Helper()

	if srv.System.Swap != "" {
		on, err := c.Run(ctx, "swapon --show=NAME --noheadings", nil)
		if err != nil {
			t.Fatalf("swapon --show: %v", err)
		}
		// Require an EXACT /swapfile line (so e.g. /swapfile-old never passes a substring).
		active := false
		for _, line := range strings.Split(on.Stdout, "\n") {
			if strings.TrimSpace(line) == "/swapfile" {
				active = true
				break
			}
		}
		if !active {
			t.Errorf("/swapfile not an active swap area:\n%s", on.Stdout)
		}
		// -F fixed-string, -x whole-line match, -q quiet: the fstab line must match exactly.
		fstab, err := c.Run(ctx, "grep -Fxq '/swapfile none swap sw 0 0 # managed by berth' /etc/fstab", nil)
		if err != nil {
			t.Fatalf("grep fstab: %v", err)
		}
		if fstab.ExitCode != 0 {
			t.Error("berth swap line missing from /etc/fstab")
		}
		sw, err := c.Run(ctx, "cat /proc/sys/vm/swappiness", nil)
		if err != nil {
			t.Fatalf("read swappiness: %v", err)
		}
		if strings.TrimSpace(sw.Stdout) != "10" {
			t.Errorf("vm.swappiness = %q, want 10", strings.TrimSpace(sw.Stdout))
		}
	}

	if srv.System.Sysctl {
		for _, kv := range []struct{ key, val string }{
			{"net.core.somaxconn", "4096"},
			{"net.ipv4.tcp_tw_reuse", "1"},
			{"fs.file-max", "1048576"},
			{"fs.inotify.max_user_watches", "524288"},
		} {
			res, err := c.Run(ctx, "sysctl -n "+kv.key, nil)
			if err != nil {
				t.Fatalf("sysctl -n %s: %v", kv.key, err)
			}
			if strings.TrimSpace(res.Stdout) != kv.val {
				t.Errorf("sysctl %s = %q, want %q", kv.key, strings.TrimSpace(res.Stdout), kv.val)
			}
		}
	}

	if srv.System.Timezone != "" {
		tz, err := c.Run(ctx, "timedatectl show -p Timezone --value", nil)
		if err != nil {
			t.Fatalf("timedatectl show: %v", err)
		}
		if tz.ExitCode != 0 {
			t.Fatalf("timedatectl show exit %d: %s", tz.ExitCode, strings.TrimSpace(tz.Stderr))
		}
		if got := strings.TrimSpace(tz.Stdout); got != srv.System.Timezone {
			t.Errorf("system timezone = %q, want %q", got, srv.System.Timezone)
		}
	}

	if srv.System.Hostname != "" {
		hn, err := c.Run(ctx, "hostnamectl --static", nil)
		if err != nil {
			t.Fatalf("hostnamectl --static: %v", err)
		}
		if hn.ExitCode != 0 {
			t.Fatalf("hostnamectl --static exit %d: %s", hn.ExitCode, strings.TrimSpace(hn.Stderr))
		}
		if got := strings.TrimSpace(hn.Stdout); got != srv.System.Hostname {
			t.Errorf("static hostname = %q, want %q", got, srv.System.Hostname)
		}
		// Exactly one 127.0.1.1 line — a foreign alias beside it would keep
		// resolving the image's old name (the takeover contract) — and it names
		// exactly the configured hostname. The marker is optional: a provider's
		// cloud-init (manage_etc_hosts) rewrites the line unmarked on every boot,
		// and the system step treats that line as converged.
		hosts, err := c.Run(ctx, "cat /etc/hosts", nil)
		if err != nil {
			t.Fatalf("cat /etc/hosts: %v", err)
		}
		if hosts.ExitCode != 0 {
			t.Fatalf("cat /etc/hosts exit %d: %s", hosts.ExitCode, strings.TrimSpace(hosts.Stderr))
		}
		if entries := hostsAliasEntries(hosts.Stdout); len(entries) != 1 {
			t.Errorf("127.0.1.1 alias lines in /etc/hosts = %d, want exactly 1", len(entries))
		} else if !hostsAliasConverged(hosts.Stdout, srv.System.Hostname) {
			t.Errorf("127.0.1.1 alias in /etc/hosts names %q, want %q (marker optional)",
				entries[0], hostsAliasNames(srv.System.Hostname))
		}
	}
}

// hostsAliasNames mirrors steps.hostsAliasNames (unexported): the FQDN first,
// then its short (first-label) alias.
func hostsAliasNames(hostname string) []string {
	if short, _, ok := strings.Cut(hostname, "."); ok && short != "" {
		return []string{hostname, short}
	}
	return []string{hostname}
}

// hostsAliasEntries returns the name list of every 127.0.1.1 line in an
// /etc/hosts body, comment lines and inline comments stripped (hosts(5): `#`
// runs to the end of the line) — the lines steps.hostsAliasConverged counts.
func hostsAliasEntries(content string) [][]string {
	var entries [][]string
	for _, line := range strings.Split(content, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "127.0.1.1" {
			continue
		}
		entries = append(entries, fields[1:])
	}
	return entries
}

// hostsAliasConverged mirrors steps.hostsAliasConverged (unexported): EXACTLY
// one 127.0.1.1 line whose names, in order and with repeats dropped, are
// hostsAliasNames(hostname) — with or without berth's marker.
func hostsAliasConverged(content, hostname string) bool {
	entries := hostsAliasEntries(content)
	return len(entries) == 1 && slices.Equal(slices.Compact(entries[0]), hostsAliasNames(hostname))
}
