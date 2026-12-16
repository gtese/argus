package identity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

type recordingRunner struct {
	calls   [][]string
	outputs map[string]string
	block   bool
}

func (r *recordingRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	r.calls = append(r.calls, call)
	if r.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if output, ok := r.outputs[name+" "+joinArgs(args)]; ok {
		return []byte(output), nil
	}
	return nil, errors.New("account not found")
}

func joinArgs(args []string) string {
	value := ""
	for index, arg := range args {
		if index > 0 {
			value += " "
		}
		value += arg
	}
	return value
}

func TestResolverPrefersLocalPasswdAndClassifiesADDirectoryUsers(t *testing.T) {
	root := t.TempDir()
	passwd := filepath.Join(root, "passwd")
	nsswitch := filepath.Join(root, "nsswitch.conf")
	if err := os.WriteFile(passwd, []byte("root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nsswitch, []byte("passwd: files sss [NOTFOUND=return]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &recordingRunner{outputs: map[string]string{
		"getent passwd 1423602104": "linyiyao:x:1423602104:1423602104::/home/linyiyao:/bin/bash\n",
		"getent passwd linyiyao":   "linyiyao:x:1423602104:1423602104::/home/linyiyao:/bin/bash\n",
	}}
	resolver := NewResolver(Options{
		PasswdPath:   passwd,
		NSSwitchPath: nsswitch,
		Runner:       runner,
		Now:          func() time.Time { return time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC) },
	})

	rootAccount := resolver.ResolveUID(0)
	if rootAccount.Username != "root" || rootAccount.Source != SourceLocal || !rootAccount.Known {
		t.Fatalf("root account = %+v", rootAccount)
	}
	local := resolver.ResolveUsername("alice")
	if local.UID != 1000 || local.Source != SourceLocal || !local.Known {
		t.Fatalf("local username account = %+v", local)
	}
	directory := resolver.ResolveUID(1423602104)
	if directory.Username != "linyiyao" || directory.Source != SourceAD || directory.UID != 1423602104 || !directory.Known {
		t.Fatalf("AD account = %+v", directory)
	}
	if len(runner.calls) != 1 || !reflect.DeepEqual(runner.calls[0], []string{"getent", "passwd", "1423602104"}) {
		t.Fatalf("directory calls = %#v", runner.calls)
	}
	resolver.ResolveUID(1423602104)
	if len(runner.calls) != 1 {
		t.Fatalf("resolved directory account was not cached: %#v", runner.calls)
	}
	directoryByName := resolver.ResolveUsername("linyiyao")
	if directoryByName.UID != 1423602104 || directoryByName.Source != SourceAD || !directoryByName.Known {
		t.Fatalf("AD username account = %+v", directoryByName)
	}
}

func TestResolverClassifiesNonADDirectorySourceAsNSS(t *testing.T) {
	root := t.TempDir()
	passwd := filepath.Join(root, "passwd")
	nsswitch := filepath.Join(root, "nsswitch.conf")
	if err := os.WriteFile(passwd, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nsswitch, []byte("passwd: files nis\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &recordingRunner{outputs: map[string]string{
		"getent passwd 2000": "bob:x:2000:2000::/home/bob:/bin/bash\n",
	}}
	resolver := NewResolver(Options{PasswdPath: passwd, NSSwitchPath: nsswitch, Runner: runner})
	account := resolver.ResolveUID(2000)
	if account.Username != "bob" || account.UID != 2000 || account.Source != SourceNSS || !account.Known {
		t.Fatalf("NSS account = %+v", account)
	}
}

func TestResolverFallsBackToNumericUnknownWhenDirectoryFailsOrTimesOut(t *testing.T) {
	resolver := NewResolver(Options{
		PasswdPath: filepath.Join(t.TempDir(), "missing-passwd"),
		Runner:     &recordingRunner{block: true},
		Timeout:    20 * time.Millisecond,
	})
	started := time.Now()
	account := resolver.ResolveUID(987654)
	if time.Since(started) > time.Second {
		t.Fatalf("resolution did not honor timeout: %s", time.Since(started))
	}
	if account.Known || account.Username != "uid:987654" || account.Source != SourceUnknown {
		t.Fatalf("unknown account = %+v", account)
	}
	resolver.ResolveUID(987654)
	if len(resolver.options.Runner.(*recordingRunner).calls) != 1 {
		t.Fatal("negative UID lookup was not cached")
	}
	failedName := resolver.ResolveUsername("ghost")
	if failedName.Known || failedName.Username != "ghost" || failedName.Source != SourceUnknown {
		t.Fatalf("unknown username = %+v", failedName)
	}
}

func TestResolverAcceptsInlineSSSResultsCriteria(t *testing.T) {
	if !nsswitchUsesAD([]byte("passwd: files [SUCCESS=merge] sss[NOTFOUND=return] systemd\n")) {
		t.Fatal("inline sss criteria was not recognized as an AD-capable passwd database")
	}
	if nsswitchUsesAD([]byte("group: files sss\n")) {
		t.Fatal("non-passwd database selected AD classification")
	}
}

func TestResolverFollowsManagedNSSwitchSymlink(t *testing.T) {
	root := t.TempDir()
	passwd := filepath.Join(root, "passwd")
	target := filepath.Join(root, "authselect-nsswitch.conf")
	link := filepath.Join(root, "nsswitch.conf")
	if err := os.WriteFile(passwd, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("passwd: files sss systemd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(target), link); err != nil {
		t.Fatal(err)
	}
	runner := &recordingRunner{outputs: map[string]string{
		"getent passwd 1423602104": "linyiyao:x:1423602104:1423602104::/home/linyiyao:/bin/bash\n",
	}}
	resolver := NewResolver(Options{
		PasswdPath: passwd, NSSwitchPath: link, Runner: runner,
	})
	account := resolver.ResolveUID(1423602104)
	if account.Username != "linyiyao" || account.Source != SourceAD || !account.Known {
		t.Fatalf("AD account through managed nsswitch symlink = %+v", account)
	}
}

func TestResolverNeverPassesOptionLikeUsernamesToGetent(t *testing.T) {
	runner := &recordingRunner{}
	resolver := NewResolver(Options{
		PasswdPath: filepath.Join(t.TempDir(), "missing-passwd"),
		Runner:     runner,
	})
	for _, username := range []string{"--help", "-s", "../admin", "user name"} {
		account := resolver.ResolveUsername(username)
		if account.Known || account.Source != SourceUnknown {
			t.Fatalf("ResolveUsername(%q) = %+v", username, account)
		}
	}
	if len(runner.calls) != 0 {
		t.Fatalf("unsafe username reached getent: %#v", runner.calls)
	}
}
