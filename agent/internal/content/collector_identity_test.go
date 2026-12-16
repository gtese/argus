package content

import (
	"testing"

	"github.com/gtese/argus/agent/internal/identity"
)

type fixedAccountLookup struct {
	account identity.Account
}

func (f fixedAccountLookup) ResolveUID(uint32) identity.Account {
	return f.account
}

func (f fixedAccountLookup) ResolveUsername(string) identity.Account {
	return f.account
}

func TestResolvedActorPreservesDirectoryUsernameAndSource(t *testing.T) {
	actor := resolvedActor(1423602104, 1423602104, fixedAccountLookup{account: identity.Account{
		UID: 1423602104, Username: "linyiyao", Source: identity.SourceAD, Known: true,
	}})
	if actor.UID != 1423602104 || actor.Username != "linyiyao" || actor.AccountSource != identity.SourceAD {
		t.Fatalf("resolved actor = %+v", actor)
	}
}

func TestResolvedActorFallsBackToNumericUIDWhenUnknown(t *testing.T) {
	actor := resolvedActor(4242, 4242, fixedAccountLookup{account: identity.Account{
		UID: 4242, Username: "uid:4242", Source: identity.SourceUnknown,
	}})
	if actor.Username != "uid:4242" || actor.AccountSource != identity.SourceUnknown {
		t.Fatalf("unknown actor = %+v", actor)
	}
}
