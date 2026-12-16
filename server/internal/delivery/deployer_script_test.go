package delivery

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/gtese/argus/server/internal/store"
)

func TestRootInstallScriptCopiesIntoPrivateStorageAndRollsBack(t *testing.T) {
	d := &SSHDeployer{Package: &Package{
		Release: Release{
			AgentSHA256:   strings.Repeat("a", 64),
			ServiceSHA256: strings.Repeat("b", 64),
			CASHA256:      strings.Repeat("c", 64),
		},
		ReleasePublicKey: []byte(strings.Repeat("d", 64) + "\n"),
	}}
	const id = "11111111-1111-4111-8111-111111111111"
	script := d.rootInstallScript(id, "/tmp/argus-deploy-"+id)
	for _, required := range []string{
		`mv -f -- "$stage/$name" "$private/source-$name"`,
		`cp --reflink=never -- "$private/source-$name" "$private/$name"`,
		`(cd "$private" && printf '%s  argus-agent\n'`,
		"release-signing-public.key",
		"/etc/argus/release-signing-public.key",
		"on_exit()",
		"rollback()",
		"rollback_state",
		"prepare_state",
		`reuse_installed=1`,
		`printf 'enrolled device %s already installed; retaining local state\n'`,
		"systemctl restart argus-agent",
		"was-active",
		"was-enabled",
	} {
		if !strings.Contains(script, required) {
			t.Errorf("root install script missing %q", required)
		}
	}
	if strings.Contains(script, `cd '/tmp/argus-deploy-`) {
		t.Fatal("script still verifies files in user-writable staging directory")
	}
	assertShellSyntax(t, script)
}

func TestDeploymentRestoresStaleStateAfterFailedRetry(t *testing.T) {
	backup := t.TempDir() + "/backup"
	state := t.TempDir() + "/state"
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state+"/original", []byte("from failed first install"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "set -Eeuo pipefail\nbackup=" + shellQuote(backup) + "\nstate_dir=" + shellQuote(state) + "\n" +
		prepareStateFunction() + "\n" + stateRollbackFunction() + `
prepare_state
mkdir -p "$state_dir"
printf 'new enrollment\n' > "$state_dir/new-key"
rollback_state
`
	if output, err := exec.Command("bash", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("state restore failed: %v: %s", err, output)
	}
	raw, err := os.ReadFile(state + "/original")
	if err != nil || string(raw) != "from failed first install" {
		t.Fatalf("restored state = %q, %v", raw, err)
	}
	if _, err := os.Stat(backup + "/preexisting-state"); !os.IsNotExist(err) {
		t.Fatalf("state backup remained after restore: %v", err)
	}
}

func TestDeploymentRemovesFreshStateAfterFailedFirstInstall(t *testing.T) {
	backup := t.TempDir() + "/backup"
	state := t.TempDir() + "/state"
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	script := "set -Eeuo pipefail\nbackup=" + shellQuote(backup) + "\nstate_dir=" + shellQuote(state) + "\n" +
		prepareStateFunction() + "\n" + stateRollbackFunction() + `
prepare_state
mkdir -p "$state_dir"
printf 'new enrollment\n' > "$state_dir/new-key"
rollback_state
`
	if output, err := exec.Command("bash", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("state cleanup failed: %v: %s", err, output)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("fresh state remained after rollback: %v", err)
	}
}

func TestDeploymentRejectsUnsafeJobID(t *testing.T) {
	d := &SSHDeployer{Package: &Package{ReleasePublicKey: []byte("release-key")}}
	if _, err := d.Deploy(context.Background(), store.DeploymentJob{ID: "../../escape"}, Credential{}, "token"); err == nil {
		t.Fatal("unsafe job ID was accepted")
	}
}

func assertShellSyntax(t *testing.T, script string) {
	t.Helper()
	path := t.TempDir() + "/script.sh"
	if err := os.WriteFile(path, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("bash", "-n", path).CombinedOutput(); err != nil {
		t.Fatalf("bash syntax error: %v: %s", err, output)
	}
}
