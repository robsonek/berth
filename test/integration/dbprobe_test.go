//go:build integration

package integration

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/robsonek/berth/internal/provision/steps"
)

func TestParseEnv(t *testing.T) {
	m := parseEnv("# comment\nDB_HOST=localhost\nDB_SOCKET=/run/mysqld/mysqld.sock\n\nDB_USERNAME=sync\n")
	if m["DB_HOST"] != "localhost" || m["DB_SOCKET"] != "/run/mysqld/mysqld.sock" || m["DB_USERNAME"] != "sync" {
		t.Errorf("parseEnv = %+v", m)
	}
}

// dbProbeStdinCmd builds from TRUSTED identities (config + EnvConnection) and
// sqQuotes every token; these pins mirror the two engines' EnvConnection
// shapes the drill actually feeds it.
func TestDBProbeStdinCmdMariaDBSocket(t *testing.T) {
	got := dbProbeStdinCmd("mysql", "localhost", "3306", "/run/mysqld/mysqld.sock", "b_app_1234abcd", "app_db", "SELECT 1")
	want := `IFS= read -r pw; MYSQL_PWD="$pw" mariadb --socket='/run/mysqld/mysqld.sock' -u'b_app_1234abcd' 'app_db' -e 'SELECT 1'`
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// The seeded mariadb connection reaches the same server as mysql: the probe
// must be the same mariadb client command for both.
func TestDBProbeStdinCmdMariaDBConnectionMatchesMySQL(t *testing.T) {
	got := dbProbeStdinCmd("mariadb", "localhost", "3306", "/run/mysqld/mysqld.sock", "b_app_1234abcd", "app_db", "SELECT 1")
	want := dbProbeStdinCmd("mysql", "localhost", "3306", "/run/mysqld/mysqld.sock", "b_app_1234abcd", "app_db", "SELECT 1")
	if got != want || got == "false" {
		t.Errorf("mariadb probe = %q, want the mysql one %q", got, want)
	}
}

func TestDBProbeStdinCmdMySQLTCP(t *testing.T) {
	got := dbProbeStdinCmd("mysql", "127.0.0.1", "3306", "", "b_app_1234abcd", "app_db", "SELECT 1")
	want := `IFS= read -r pw; MYSQL_PWD="$pw" mariadb -h'127.0.0.1' -P'3306' -u'b_app_1234abcd' 'app_db' -e 'SELECT 1'`
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestDBProbeStdinCmdPostgresTCP(t *testing.T) {
	got := dbProbeStdinCmd("pgsql", "127.0.0.1", "5432", "", "b_app_1234abcd", "app_db", "SELECT 1")
	want := `IFS= read -r pw; PGPASSWORD="$pw" psql -h'127.0.0.1' -p'5432' -U'b_app_1234abcd' -d'app_db' -tAc 'SELECT 1'`
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestDBProbeStdinCmdUnknownDriver(t *testing.T) {
	if got := dbProbeStdinCmd("sqlite", "", "", "", "u", "d", "SELECT 1"); got != "false" {
		t.Errorf("got %q, want the always-failing command", got)
	}
}

func TestDBServiceName(t *testing.T) {
	if dbServiceName("postgres") != "postgresql" || dbServiceName("mariadb") != "mariadb" {
		t.Fatal("dbServiceName mapping wrong")
	}
}

// The fidelity guard judges DB_CONNECTION with the production probe through
// the bridge: these host-free runs of the bridged bytes under the local
// /bin/sh pin that it agrees with provisioning on quoting, duplicates,
// non-canonical forms, a missing key and an unreadable file.
func TestEnvConnectionProbeBridgeVerdicts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell required")
	}
	dir := t.TempDir()
	env := filepath.Join(dir, ".env")
	run := func(path string) int {
		cmd, stdin, err := steps.EnvConnectionProbe(path, []string{"mariadb", "mysql"})
		if err != nil {
			t.Fatal(err)
		}
		c := exec.Command("/bin/sh", "-c", cmd)
		c.Stdin = strings.NewReader(string(stdin))
		err = c.Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	}
	for _, tc := range []struct {
		name, file string
		exit       int
	}{
		{"seeded", "DB_CONNECTION=mariadb\n", 0},
		{"older-seed", "DB_CONNECTION=mysql\n", 0},
		{"double-quoted", `DB_CONNECTION="mysql"` + "\n", 0},
		{"single-quoted", "DB_CONNECTION='mariadb'\n", 0},
		{"other-engine", "DB_CONNECTION='pgsql'\n", 1},
		{"missing", "APP_ENV=production\n", 3},
		{"duplicate", "DB_CONNECTION=mysql\nDB_CONNECTION=mysql\n", 4},
		{"quoted-name", "DB_CONNECTION=mysql\n\"DB_CONNECTION\"=pgsql\n", 5},
		{"bare-name-clears-it", "DB_CONNECTION=mysql\nDB_CONNECTION\n", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(env, []byte(tc.file), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := run(env); got != tc.exit {
				t.Fatalf("exit = %d, want %d (%s)", got, tc.exit, envConnectionExitMeaning(tc.exit))
			}
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		if got := run(filepath.Join(dir, "missing")); got != 2 {
			t.Fatalf("exit = %d, want 2 (I/O error)", got)
		}
	})
}
