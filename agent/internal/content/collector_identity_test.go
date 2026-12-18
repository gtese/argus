package content

import (
	"context"
	"testing"
	"time"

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

func TestCollectorDiagnosticCountersDoNotMarkCoverageDegraded(t *testing.T) {
	collector := &Collector{
		options: CollectorOptions{MaxQueue: 8},
		now:     time.Now,
	}
	collector.captured.Store(100)
	collector.dropUnsupported.Store(10)
	collector.dropLocal.Store(20)
	collector.dropNoFlow.Store(30)
	collector.dropNoMatch.Store(40)
	collector.truncated.Store(5)

	_, coverage, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Degraded {
		t.Fatalf("normal diagnostic counters marked coverage degraded: %+v", coverage)
	}
	if len(coverage.Diagnostics) == 0 {
		t.Fatalf("diagnostic counters were discarded: %+v", coverage)
	}
}

func TestCollectorActualLossMarksCoverageDegraded(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		setup func(*Collector)
	}{
		{
			name: "ready queue dropped",
			setup: func(collector *Collector) {
				collector.readyDropped.Store(2)
			},
		},
		{
			name: "perf ring lost samples",
			setup: func(collector *Collector) {
				collector.runtime = &probeRuntime{}
				collector.runtime.lost.Store(3)
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			collector := &Collector{
				options: CollectorOptions{MaxQueue: 8},
				now:     time.Now,
			}
			testCase.setup(collector)

			_, coverage, err := collector.Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if !coverage.Degraded || coverage.Dropped == 0 {
				t.Fatalf("actual collector loss was not reported: %+v", coverage)
			}
		})
	}
}

func TestCollectorHealthRecoversAfterLastObservedLoss(t *testing.T) {
	collector := &Collector{
		options: CollectorOptions{MaxQueue: 8},
		runtime: &probeRuntime{},
		now:     time.Now,
	}
	collector.runtime.lost.Store(3)

	_, first, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !first.Degraded || first.Dropped != 3 {
		t.Fatalf("first sample = %+v, want degraded with cumulative loss", first)
	}
	_, second, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if second.Degraded || second.Dropped != 3 {
		t.Fatalf("unchanged counters should recover while retaining total loss: %+v", second)
	}
	collector.runtime.lost.Store(5)
	_, third, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !third.Degraded || third.Dropped != 5 {
		t.Fatalf("new loss did not degrade coverage: %+v", third)
	}
}
