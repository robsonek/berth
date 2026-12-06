//go:build integration

package integration

import (
	"context"
	"strings"
	"testing"

	"github.com/robsonek/berth/internal/config"
	dbpkg "github.com/robsonek/berth/internal/database"
	"github.com/robsonek/berth/internal/provision/steps"
	bssh "github.com/robsonek/berth/internal/ssh"
)

// parseEnv parses Laravel-style KEY=VALUE lines into a map (comments and blanks
// skipped; values are not unquoted — berth writes them unquoted).
func parseEnv(content string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

// trustedDBConn carries the engine-level connection identity every root
// probe is built from — the engine's EnvConnection(), never the
// tenant-writable .env. conns is the engine's EnvConnections(): the
// DB_CONNECTION values a live .env may carry (MariaDB accepts mariadb and
// mysql — the same server over the same socket).
type trustedDBConn struct {
	driver, host, port, socket string
	conns                      []string
}

// trustedDBConnFor resolves the configured engine's EnvConnection into a
// trustedDBConn; an unknown engine is fatal.
func trustedDBConnFor(t *testing.T, srv *config.Server) trustedDBConn {
	t.Helper()
	eng, err := dbpkg.Get(srv.Database.Engine)
	if err != nil {
		t.Fatalf("engine %q: %v", srv.Database.Engine, err)
	}
	driver, host, port, socket := eng.EnvConnection()
	return trustedDBConn{driver: driver, conns: eng.EnvConnections(), host: host, port: port, socket: socket}
}

// assertEnvIdentityFidelity proves a live shared/.env's non-secret DB fields
// agree with the trusted identities root probes are built from: shared/.env
// is seed-if-absent and never rewritten, so a pre-existing file's connection
// fields can legitimately differ from what the current config would seed.
// Every field is exit-code-verified through the production match script
// (nothing rides stdout); a mismatch is fatal — it means the app connects
// elsewhere than berth believes, so probing the trusted endpoint would prove
// nothing about the app. label prefixes every failure.
func assertEnvIdentityFidelity(ctx context.Context, t *testing.T, c *bssh.Client, label, envPath string, conn trustedDBConn, dbUser, dbName string) {
	t.Helper()
	// DB_CONNECTION may name any of the engine's connections, in any quoting
	// provisioning accepts — judged by the production probe itself, so a
	// duplicated or non-canonical line fails here exactly as it does there.
	cmd, stdin, err := steps.EnvConnectionProbe(envPath, conn.conns)
	if err != nil {
		t.Fatalf("%s: build the DB_CONNECTION probe: %v", label, err)
	}
	res, err := c.Run(ctx, cmd, stdin)
	if err != nil {
		t.Fatalf("%s: probe DB_CONNECTION in %s: %v", label, envPath, err)
	}
	switch res.ExitCode {
	case 0:
	case 2:
		t.Fatalf("%s: probing DB_CONNECTION in %s failed with an I/O error (exit 2) — the file could not be read, no fidelity verdict",
			label, envPath)
	default:
		t.Fatalf("%s: live DB_CONNECTION in %s is not one of the trusted connections %q (probe exit %d: %s) — the app connects elsewhere than berth believes",
			label, envPath, conn.conns, res.ExitCode, envConnectionExitMeaning(res.ExitCode))
	}
	for _, f := range [][2]string{
		{"DB_HOST", conn.host},
		{"DB_PORT", conn.port},
		{"DB_USERNAME", dbUser},
		{"DB_DATABASE", dbName},
	} {
		if exit := envFieldExit(ctx, t, c, envPath, f[0], f[1]); exit != 0 {
			fidelityFatal(t, label, f[0], envPath, f[1], exit)
		}
	}
	if conn.socket != "" {
		if exit := envFieldExit(ctx, t, c, envPath, "DB_SOCKET", conn.socket); exit != 0 {
			fidelityFatal(t, label, "DB_SOCKET", envPath, conn.socket, exit)
		}
	} else if exit := envFieldExit(ctx, t, c, envPath, "DB_SOCKET", ""); exit == 2 {
		t.Fatalf("%s: probing DB_SOCKET in %s failed with an I/O error (exit 2) — the file could not be read, no fidelity verdict",
			label, envPath)
	} else if exit != 3 {
		t.Fatalf("%s: %s carries a DB_SOCKET line but the engine connects over TCP (probe exit %d: %s, want 3 = key absent) — the app connects elsewhere than berth believes",
			label, envPath, exit, envExitMeaning(exit))
	}
}

// envConnectionExitMeaning names steps.EnvConnectionProbe's exit codes for
// failure messages, so an I/O failure never reads as a disagreement.
func envConnectionExitMeaning(exit int) string {
	switch exit {
	case 0:
		return "accepted"
	case 1:
		return "one line naming another connection"
	case 2:
		return "I/O error reading the file"
	case 3:
		return "no DB_CONNECTION line"
	case 4:
		return "DB_CONNECTION on more than one line"
	case 5:
		return "DB_CONNECTION assigned in a non-canonical form"
	default:
		return "undocumented exit"
	}
}

// fidelityFatal reports a failed fidelity probe with the exit-code contract
// spelled out: exits 1/3 prove the live file disagrees with the trusted
// identity, while exit 2 is an I/O failure that proves nothing about the
// value — the two must never read as the same diagnosis. Non-secret values
// only (the wording includes want).
func fidelityFatal(t *testing.T, label, key, envPath, want string, exit int) {
	t.Helper()
	if exit == 2 {
		t.Fatalf("%s: probing %s in %s failed with an I/O error (exit 2) — the file could not be read, no fidelity verdict",
			label, key, envPath)
	}
	t.Fatalf("%s: live %s in %s disagrees with the trusted value %q (probe exit %d: %s) — the app connects elsewhere than berth believes",
		label, key, envPath, want, exit, envExitMeaning(exit))
}

// dbServiceName maps a berth engine name to its systemd unit.
func dbServiceName(engine string) string {
	if engine == "postgres" {
		return "postgresql"
	}
	return "mariadb"
}
