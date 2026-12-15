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
	}}
	const id = "11111111-1111-4111-8111-111111111111"
	script := d.rootInstallScript(id, "/tmp/argus-deploy-"+id)
	for _, required := range []string{
		`mv -f -- "$stage/$name" "$private/source-$name"`,
		`cp --reflink=never -- "$private/source-$name" "$private/$name"`,
		`(cd "$private" && printf '%s  argus-agent\n'`,
		"on_exit()",
		"rollback()",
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

func TestDeploymentRejectsUnsafeJobID(t *testing.T) {
	d := &SSHDeployer{Package: &Package{}}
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
