package agent

import (
	"testing"

	"github.com/gtese/argus/agent/internal/behavior"
)

func TestCoverageHealthReportsTransitionsAndNewLoss(t *testing.T) {
	runner := &Runner{}
	degraded := behavior.Coverage{
		Mode: "ebpf", Degraded: true,
		Reasons: []string{"event_buffer_overflow", "record_limit_truncated"},
		Dropped: 2,
	}
	if !runner.shouldReportDegraded(degraded) {
		t.Fatal("initial degraded state was not reported")
	}
	if runner.shouldReportDegraded(degraded) {
		t.Fatal("unchanged degraded state was reported again")
	}
	degraded.Dropped = 3
	if !runner.shouldReportDegraded(degraded) {
		t.Fatal("additional loss was not reported")
	}
	if runner.shouldReportDegraded(behavior.Coverage{Mode: "ebpf"}) {
		t.Fatal("healthy state produced a degraded report")
	}
	if !runner.shouldReportDegraded(degraded) {
		t.Fatal("re-entering degraded state was not reported")
	}
}
