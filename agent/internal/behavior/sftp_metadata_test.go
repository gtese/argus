package behavior

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDecodeOpenatSample(t *testing.T) {
	sample := make([]byte, 288)
	binary.LittleEndian.PutUint32(sample[0:4], ebpfEventOpen)
	binary.LittleEndian.PutUint32(sample[4:8], 301)
	binary.LittleEndian.PutUint32(sample[8:12], 300)
	binary.LittleEndian.PutUint32(sample[12:16], 0x80000)
	copy(sample[16:272], "/home/alice/report.txt")
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	observation, ok := decodeOpenatSample(sample, 2, now)
	if !ok {
		t.Fatal("valid openat sample was rejected")
	}
	if observation.Kind != ebpfEventOpen || observation.PID != 301 || observation.TGID != 300 ||
		observation.OpenFlags != 0x80000 || observation.FilePath != "/home/alice/report.txt" ||
		observation.Lost != 2 || !observation.ObservedAt.Equal(now) {
		t.Fatalf("openat observation = %#v", observation)
	}
}

func TestResolveOpenRegularFileSizeUsesOnlyOpenReadDescriptors(t *testing.T) {
	root := t.TempDir()
	proc := filepath.Join(root, "proc")
	pidDir := filepath.Join(proc, "300")
	fdDir := filepath.Join(pidDir, "fd")
	fdinfoDir := filepath.Join(pidDir, "fdinfo")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fdinfoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "report.txt")
	if err := os.WriteFile(target, make([]byte, 7873), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(fdDir, "3")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fdinfoDir, "3"), []byte("pos:\t0\nflags:\t0100000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	size, ok := resolveOpenRegularFileSize(proc, 300, "report.txt")
	if !ok || size != 7873 {
		t.Fatalf("resolved size = %d, %v, want 7873, true", size, ok)
	}
	if err := os.WriteFile(filepath.Join(fdinfoDir, "3"), []byte("pos:\t0\nflags:\t0100001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := resolveOpenRegularFileSize(proc, 300, "report.txt"); ok {
		t.Fatal("write-only file descriptor was treated as an outbound file read")
	}
}

func TestTransferFileAttributesIncludeNameAndExactSize(t *testing.T) {
	single := transferFileAttributes([]transferFileMetadata{{
		Name: "report.txt", Size: 7873, SizeKnown: true,
	}})
	if single["file_name"] != "report.txt" || single["file_size_bytes"] != "7873" {
		t.Fatalf("single file attributes = %#v", single)
	}
	multiple := transferFileAttributes([]transferFileMetadata{
		{Name: "a.txt", Size: 10, SizeKnown: true},
		{Name: "b.txt", Size: 0, SizeKnown: false},
	})
	if multiple["file_names"] != "a.txt|b.txt" || multiple["file_sizes_bytes"] != "10|" {
		t.Fatalf("multiple file attributes = %#v", multiple)
	}
}

func TestSFTPMetadataRejectsSystemConfigAndDirectoryOpens(t *testing.T) {
	if isTransferCandidatePath("/etc/passwd") {
		t.Fatal("system configuration path was accepted as a transferred file")
	}
	if !isTransferCandidatePath("/home/alice/report.txt") {
		t.Fatal("user file path was rejected")
	}
	if isReadOnlyTransferOpen(openDirectoryFlag) {
		t.Fatal("directory open was accepted as a file transfer")
	}
	if isReadOnlyTransferOpen(openCreateFlag) {
		t.Fatal("create/upload open was accepted as a return transfer")
	}
}
