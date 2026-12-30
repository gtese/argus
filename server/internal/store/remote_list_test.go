package store

import (
	"fmt"
	"os"
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestPostgresRemoteDrill(t *testing.T) {
	dsn := os.Getenv("ARGUS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("ARGUS_TEST_DATABASE_URL is not set")
	}
	ctx := t.Context()
	db, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Microsecond)
	suffix := fmt.Sprintf("%012x", now.UnixNano()&0xffffffffffff)
	admin := "drill_" + suffix
	if err := db.EnsureLocalAdmin(ctx, LocalAdmin{Username: admin, PasswordHash: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateEnrollmentToken(ctx, EnrollmentToken{TokenHash: suffix, Label: admin, CreatedBy: admin, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	device, err := db.EnrollDevice(ctx, suffix, Device{ID: "0190f5be-6c00-7000-8000-" + suffix, Hostname: admin, IP: "192.0.2.1", AgentVersion: "0.5.10", PublicKeyPEM: "test", CertificateFingerprint: suffix, EnrolledAt: now}, now)
	if err != nil {
		t.Fatal(err)
	}
	var events []v1.Event
	for i := 0; i < 680; i++ {
		a := map[string]string{"protocol": "ssh", "session_id": fmt.Sprintf("s%02d", i%85), "transfer_process": "sftp-server", "bytes_out_delta": "1024", "remote_ip": "192.0.2.2", "file_names": "a.txt|b.txt"}
		if i%85 == 84 {
			a["protocol"] = "rdp"
			a["transfer_process"] = "xrdp-chansrv"
		}
		events = append(events, v1.Event{ID: fmt.Sprintf("0190f5be-6c00-7001-%04x-%s", 0x8000+i, suffix), SchemaVersion: v1.SchemaVersion, DeviceID: device.ID, Sequence: uint64(i + 1), CollectedAt: now.Add(-time.Duration(i) * time.Second), ClockTrust: v1.ClockTrustReliable, Kind: v1.EventKindRemoteEgress, Host: v1.Host{Hostname: admin, IP: device.IP}, Actor: &v1.Actor{Username: "Alice@example.org"}, Attributes: a})
	}
	hash, err := v1.ChainHash("", events)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.AcceptBatch(ctx, device.ID, v1.Batch{BatchID: "drill-" + suffix, SchemaVersion: v1.SchemaVersion, DeviceID: device.ID, BatchHash: hash, Signature: "test", Events: events}, now); err != nil {
		t.Fatal(err)
	}
	scope := RemoteSummaryQuery{Until: now, Since: now.Add(-time.Hour), Risk: "high", DeviceID: device.ID, Search: "Alice"}
	summary, err := db.SummarizeRemoteTransfers(ctx, scope)
	if err != nil || summary.RawEvents != 680 || summary.Sessions != 85 || summary.Accounts != 1 || summary.SSHSessions != 84 || summary.RDPSessions != 1 {
		t.Fatalf("summary %+v: %v", summary, err)
	}
	q := RemoteListQuery{RemoteSummaryQuery: scope, Limit: 25}
	check := func(total, size int) RemoteRow {
		t.Helper()
		p, err := db.ListRemoteTransfers(ctx, q)
		if err != nil || p.Total != total || len(p.Items) != size {
			t.Fatalf("query %+v: total %d, rows %d: %v", q, p.Total, len(p.Items), err)
		}
		if size == 0 {
			return RemoteRow{}
		}
		return p.Items[0]
	}
	for i := 0; i < 85; i += 25 {
		q.Offset = i
		r := check(85, min(25, 85-i))
		if r.Key != fmt.Sprintf("s%02d", i) || r.Events != 8 || r.Bytes != 8192 || r.FileCount != 2 {
			t.Fatalf("session %+v", r)
		}
	}
	q.Offset = 0
	q.Group = "account"
	if r := check(1, 1); r.Key != "alice" || r.Sessions != 85 || r.Bytes != summary.BytesOutDelta {
		t.Fatalf("account %+v", r)
	}
	q.Group = "protocol"
	check(2, 2)
	minB, maxB := int64(8192), int64(9000)
	q.Group = "session"
	q.Account = "alice"
	q.Protocol = "rdp"
	q.MinBytes = &minB
	q.MaxBytes = &maxB
	q.File = "B.TXT"
	q.Target = "192.0.2"
	q.Process = "xrdp"
	q.Sort = "bytes"
	if r := check(1, 1); r.Key != "s84" {
		t.Fatal(r)
	}
	q.Group = "event"
	q.Session = "s84"
	if r := check(8, 8); r.Bytes != 1024 || r.Files != "a.txt|b.txt" {
		t.Fatal(r)
	}
	minB++
	check(0, 0)
	q.MinBytes = nil
	q.Until = now.Add(-time.Second)
	check(0, 0)
}
