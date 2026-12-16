package inventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct {
	outputs map[string]string
}

func (f fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")
	if out, ok := f.outputs[key]; ok {
		return []byte(out), nil
	}
	if out, ok := f.outputs[name]; ok {
		if strings.Contains(out, "REBOOT_REQUIRED") {
			return []byte(strings.ReplaceAll(out, "REBOOT_REQUIRED", "")), errors.New("exit status 1")
		}
		return []byte(out), nil
	}
	return nil, errors.New("not found")
}

func TestCollectReadOnlyInventoryFromSyntheticFixtures(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(name, content string) string {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	osRelease := mustWrite("os-release", "NAME=\"Rocky Linux\"\nVERSION_ID=\"8.10\"\nPRETTY_NAME=\"Rocky Linux 8.10\"\n")
	kernel := mustWrite("kernel", "4.18.0-test\n")
	passwd := mustWrite("passwd", "root:x:0:0::/root:/bin/bash\nadmin:x:1000:10::/home/admin:/bin/bash\nnobody:x:65534:65534::/:/sbin/nologin\n")
	group := mustWrite("group", "root:x:0:\nwheel:x:10:admin,ops\nsudo:x:27:deploy\n")
	sudoers := mustWrite("sudoers", "root ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n")
	sudoersDir := filepath.Join(root, "sudoers.d")
	if err := os.Mkdir(sudoersDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sudoersDir, "ops"), []byte("ops ALL=(ALL) NOPASSWD: ALL\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	runner := fakeRunner{outputs: map[string]string{
		"systemctl is-active firewalld":               "active\n",
		"firewall-cmd --list-all":                     "public (active)\n  zone: public\n  services: ssh dhcpv6-client\n  ports: 8443/tcp\n  rich rules:\n    rule family=\"ipv4\" source address=\"10.0.0.0/8\" accept\n",
		"firewall-cmd --permanent --list-all":         "public (active)\n  zone: public\n  services: ssh dhcpv6-client\n  ports: 8443/tcp\n  rich rules:\n    rule family=\"ipv4\" source address=\"10.0.0.0/8\" accept\n",
		"ss -H -lntu":                                 "tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 [::]:8443 [::]:*\n",
		"findmnt -rn -o TARGET,FSTYPE":                "/ xfs\n/boot ext4\n",
		"timedatectl show -p NTPSynchronized --value": "yes\n",
		"rpm -qa": "bash-1\nkernel-4\nopenssl-3\n",
		"dnf -q --setopt=cachedir=/var/lib/argus-agent/dnf-cache --setopt=logdir=/var/lib/argus-agent --setopt=logfile=/var/lib/argus-agent/dnf.log --setopt=persistdir=/var/lib/argus-agent/dnf-persist --setopt=timeout=10 --setopt=retries=1 --disablerepo=* --enablerepo=baseos-local,appstream-local,extras-local,powertools-local,plus-local,epel-local check-update": "openssl.x86_64 1:3.0-1.el8 updates\nkernel.x86_64 4.18-2.el8 updates\n",
		"dnf needs-restarting -r": "No core libraries or services have been updated.\n",
	}}
	collector := &Collector{
		Hostname:      "trivm135",
		IP:            "172.16.50.135",
		OSReleasePath: osRelease,
		KernelPath:    kernel,
		PasswdPath:    passwd,
		GroupPath:     group,
		SudoersPath:   sudoers,
		SudoersDir:    sudoersDir,
		RebootMarkers: []string{filepath.Join(root, "missing-marker")},
		Runner:        runner,
		ReadFile:      os.ReadFile,
		Glob:          filepath.Glob,
		PrimaryIP:     func() (string, error) { return "172.16.50.135", nil },
		LookPath:      func(name string) (string, error) { return "/usr/bin/" + name, nil },
	}
	got, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.OSName != "Rocky Linux 8.10" || got.OSVersion != "8.10" || got.KernelVersion != "4.18.0-test" {
		t.Fatalf("unexpected OS info: %+v", got)
	}
	if !reflect.DeepEqual(got.UIDZeroAccounts, []string{"root"}) {
		t.Fatalf("UID 0 accounts = %#v", got.UIDZeroAccounts)
	}
	if !reflect.DeepEqual(got.SudoMembers, []string{"admin", "deploy", "ops"}) {
		t.Fatalf("sudo members = %#v", got.SudoMembers)
	}
	if got.SudoersFiles != 2 || len(got.SudoersDigest) != 64 {
		t.Fatalf("sudoers summary = files %d digest %q", got.SudoersFiles, got.SudoersDigest)
	}
	if got.Firewall.ServiceActive != "active" || got.Firewall.Zone != "public" || got.Firewall.RichRuleCount != 1 {
		t.Fatalf("firewall = %+v", got.Firewall)
	}
	if len(got.Firewall.RuleDigest) != 64 {
		t.Fatalf("firewall digest = %q", got.Firewall.RuleDigest)
	}
	if !reflect.DeepEqual(got.Firewall.ListenPorts, []string{"0.0.0.0:22", "127.0.0.1:8080", "::1:8443"}) &&
		!reflect.DeepEqual(got.Firewall.ListenPorts, []string{"0.0.0.0:22", "127.0.0.1:8080", "[::]:8443"}) {
		t.Fatalf("listeners = %#v", got.Firewall.ListenPorts)
	}
	if got.InstalledPackages != 3 || got.AvailableUpdates != 2 || got.UpdateCheck != "ok" {
		t.Fatalf("packages/updates = %d/%d/%s", got.InstalledPackages, got.AvailableUpdates, got.UpdateCheck)
	}
	if !got.NTPSynchronized || len(got.Mounts) != 2 || got.RebootRequired {
		t.Fatalf("unexpected status: %+v", got)
	}
}

func TestFirewallDigestDetectsContentChangeWithSameCounts(t *testing.T) {
	base := map[string]string{
		"systemctl is-active firewalld": "active\n",
		"firewall-cmd --list-all":       "public (active)\n  zone: public\n  services: ssh\n  ports: 443/tcp\n  rich rules:\n    rule family=\"ipv4\" source address=\"10.0.0.0/8\" accept\n",
		"ss -H -lntu":                   "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n",
	}
	collector := &Collector{
		Runner:   fakeRunner{outputs: base},
		LookPath: func(string) (string, error) { return "/usr/bin/command", nil },
	}
	cfg := collector.withDefaults()
	first := collectFirewall(context.Background(), cfg)
	base["firewall-cmd --list-all"] = "public (active)\n  zone: public\n  services: ssh\n  ports: 443/tcp\n  rich rules:\n    rule family=\"ipv4\" source address=\"192.168.0.0/16\" accept\n"
	second := collectFirewall(context.Background(), cfg)
	if first.RuleCount != 0 || first.RuleDigest == "" || first.RuleDigest == second.RuleDigest {
		t.Fatalf("rule digest did not reflect rich-rule content change: first=%+v second=%+v", first, second)
	}
}

func TestCollectDoesNotOpenBusinessDataPaths(t *testing.T) {
	source, err := os.ReadFile("inventory.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, forbidden := range []string{"/eda/apps", "/eda/workspace", "/nas_cifs/pdk/"} {
		// The production source may document the prohibition in comments, but
		// must never carry a path literal that can become a filesystem operand.
		if strings.Contains(text, `"`+forbidden+`"`) {
			t.Fatalf("production collector contains forbidden path literal %q", forbidden)
		}
	}
}

func TestSudoersDigestSkipsSymlinks(t *testing.T) {
	root := t.TempDir()
	sudoers := filepath.Join(root, "sudoers")
	if err := os.WriteFile(sudoers, []byte("root ALL=(ALL) ALL\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	sudoersDir := filepath.Join(root, "sudoers.d")
	if err := os.Mkdir(sudoersDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside")
	if err := os.WriteFile(outside, []byte("secret source outside sudoers\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(sudoersDir, "link")); err != nil {
		t.Fatal(err)
	}
	collector := Collector{
		SudoersPath: sudoers,
		SudoersDir:  sudoersDir,
		ReadFile:    os.ReadFile,
		Lstat:       os.Lstat,
		Glob:        filepath.Glob,
	}
	cfg := collector.withDefaults()
	count, digest := collectSudoersDigest(cfg, context.Background())
	if count != 1 || len(digest) != 64 {
		t.Fatalf("summary = count %d digest %q, want only the regular sudoers file", count, digest)
	}
}

type blockingDNFRunner struct {
	args     []string
	finished chan struct{}
}

func (r *blockingDNFRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name != "dnf" {
		return nil, errors.New("command unavailable")
	}
	r.args = append([]string(nil), args...)
	<-ctx.Done()
	if r.finished != nil {
		close(r.finished)
	}
	return nil, ctx.Err()
}

func TestUpdateCheckTimesOutThenReportsUnavailable(t *testing.T) {
	runner := &blockingDNFRunner{finished: make(chan struct{})}
	collector := &Collector{
		Runner:             runner,
		UpdateCheckTimeout: 25 * time.Millisecond,
	}
	cfg := collector.withDefaults()
	started := time.Now()
	count, status := collector.collectUpdates(context.Background(), cfg)
	elapsed := time.Since(started)
	if elapsed > time.Second {
		t.Fatalf("update check exceeded its bounded timeout: %s", elapsed)
	}
	if count != 0 || status != "unavailable" {
		t.Fatalf("update result = %d/%s, want 0/unavailable", count, status)
	}
	select {
	case <-runner.finished:
	case <-time.After(time.Second):
		t.Fatal("DNF command did not receive cancellation")
	}
	joined := strings.Join(runner.args, " ")
	for _, required := range []string{"--setopt=timeout=10", "--setopt=retries=1", "check-update"} {
		if !strings.Contains(joined, required) {
			t.Fatalf("DNF args missing %q: %s", required, joined)
		}
	}
	if collector.updateStatus != "unavailable" || collector.updateCheckedAt.IsZero() {
		t.Fatalf("unavailable baseline was not cached: %+v", collector)
	}
}

type delayedUpdateRunner struct {
	finished chan struct{}
}

func (r *delayedUpdateRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "dnf" && strings.Contains(strings.Join(args, " "), "check-update") {
		<-ctx.Done()
		close(r.finished)
		return nil, ctx.Err()
	}
	return nil, errors.New("optional command unavailable")
}

func TestCollectReturnsHeartbeatSnapshotWhenColdDNFRefreshHangs(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	runner := &delayedUpdateRunner{finished: make(chan struct{})}
	collector := &Collector{
		Hostname:                  "trivm134.tri.local",
		IP:                        "172.16.50.134",
		OSReleasePath:             write("os-release", "NAME=\"Rocky Linux\"\nVERSION_ID=\"8.10\"\n"),
		KernelPath:                write("kernel", "4.18.0-test\n"),
		PasswdPath:                write("passwd", "root:x:0:0::/root:/bin/bash\n"),
		GroupPath:                 write("group", "root:x:0:\n"),
		SudoersPath:               write("sudoers", "root ALL=(ALL) ALL\n"),
		SudoersDir:                root,
		RebootMarkers:             []string{filepath.Join(root, "missing-reboot-marker")},
		Runner:                    runner,
		PrimaryIP:                 func() (string, error) { return "172.16.50.134", nil },
		UpdateCheckTimeout:        25 * time.Millisecond,
		OptionalCollectionTimeout: 500 * time.Millisecond,
	}
	started := time.Now()
	snapshot, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("snapshot exceeded the deployment window: %s", elapsed)
	}
	if snapshot.Hostname != "trivm134.tri.local" || snapshot.IP != "172.16.50.134" || snapshot.UpdateCheck != "unavailable" {
		t.Fatalf("bounded snapshot = %+v", snapshot)
	}
	select {
	case <-runner.finished:
	case <-time.After(time.Second):
		t.Fatal("timed-out DNF refresh did not receive cancellation")
	}
}
