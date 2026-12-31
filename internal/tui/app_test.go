package tui

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestDumpSnapshot_FailedWritePreservesPreviousSnapshot is the regression test
// for fix-snapshot-atomic-write: a write that fails must leave the previously
// written snapshot byte-identical and parseable, with no temp file left
// behind. Pre-fix DumpSnapshot called os.WriteFile, which opens with O_TRUNC,
// so a failed overwrite destroyed the last valid snapshot.
func TestDumpSnapshot_FailedWritePreservesPreviousSnapshot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permissions; cannot simulate a failed write this way")
	}
	tr := loadTuiSample(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "snap.json")

	previous, err := DumpSnapshot(tr, "0a0b0c0d0e0f0a0b", target)
	if err != nil {
		t.Fatalf("initial DumpSnapshot: %v", err)
	}

	// A read-only destination directory makes the atomic write fail when it
	// tries to create the temp file, while the previous file stays in place.
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	defer func() { _ = os.Chmod(dir, 0o755) }()

	if _, err := DumpSnapshot(tr, "0102030405060708", target); err == nil {
		t.Fatal("DumpSnapshot must return an error when the destination directory is unwritable")
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read previous snapshot: %v", err)
	}
	if !bytes.Equal(got, previous) {
		t.Errorf("previous snapshot was modified by the failed write:\ngot  %q\nwant %q", got, previous)
	}
	var parsed map[string]any
	if err := json.Unmarshal(got, &parsed); err != nil {
		t.Errorf("previous snapshot is no longer valid JSON: %v", err)
	}
	assertOnlyFile(t, dir, "snap.json")
}

// TestDumpSnapshot_OverwriteIsComplete covers the success half: overwriting an
// existing snapshot atomically replaces it with the complete new snapshot,
// byte-identical to a fresh write to another path.
func TestDumpSnapshot_OverwriteIsComplete(t *testing.T) {
	tr := loadTuiSample(t)
	target := filepath.Join(t.TempDir(), "snap.json")
	fresh := filepath.Join(t.TempDir(), "fresh.json")

	if _, err := DumpSnapshot(tr, "0a0b0c0d0e0f0a0b", target); err != nil {
		t.Fatalf("first DumpSnapshot: %v", err)
	}
	if _, err := DumpSnapshot(tr, "0102030405060708", target); err != nil {
		t.Fatalf("overwrite DumpSnapshot: %v", err)
	}
	want, err := DumpSnapshot(tr, "0102030405060708", fresh)
	if err != nil {
		t.Fatalf("fresh DumpSnapshot: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read overwritten snapshot: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("overwritten snapshot = %q, want byte-identical to a fresh write %q", got, want)
	}
	var parsed map[string]any
	if err := json.Unmarshal(got, &parsed); err != nil {
		t.Fatalf("overwritten snapshot is not valid JSON: %v", err)
	}
	if parsed["at_span_id"] != "0102030405060708" {
		t.Errorf("at_span_id = %v, want 0102030405060708", parsed["at_span_id"])
	}
}

// TestWriteFile_AtomicPreservesPreviousOnFailure covers the TUI save path
// (writeFile, called from tree.go's 's' key): it must use the same
// temp-file+rename write, so a failed save keeps the last valid snapshot.
func TestWriteFile_AtomicPreservesPreviousOnFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permissions; cannot simulate a failed write this way")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "forkspan-snapshot.json")
	old := []byte(`{"at_span_id":"old"}`)
	if err := writeFile(target, old); err != nil {
		t.Fatalf("initial writeFile: %v", err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	defer func() { _ = os.Chmod(dir, 0o755) }()

	if err := writeFile(target, []byte(`{"at_span_id":"new"}`)); err == nil {
		t.Fatal("writeFile must fail when the destination directory is unwritable")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read previous snapshot: %v", err)
	}
	if !bytes.Equal(got, old) {
		t.Errorf("previous snapshot was modified by the failed write: got %q, want %q", got, old)
	}
	assertOnlyFile(t, dir, "forkspan-snapshot.json")
}

// TestWriteFile_RemovesTempFileWhenRenameFails exercises the cleanup path
// after the temp file has been written: when the destination cannot be
// replaced (here it is a directory), the temp file must be removed.
func TestWriteFile_RemovesTempFileWhenRenameFails(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "snap.json")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	if err := writeFile(target, []byte(`{"a":1}`)); err == nil {
		t.Fatal("writeFile must fail when the destination is a directory")
	}
	assertOnlyFile(t, dir, "snap.json")
}

// TestDumpSnapshot_StdoutSentinelWritesNoFile pins the unchanged stdout
// sentinel: "-" and "" return the snapshot JSON without creating any file.
func TestDumpSnapshot_StdoutSentinelWritesNoFile(t *testing.T) {
	tr := loadTuiSample(t)
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() { _ = os.Chdir(wd) }()

	for _, path := range []string{"-", ""} {
		b, err := DumpSnapshot(tr, "0a0b0c0d0e0f0a0b", path)
		if err != nil {
			t.Fatalf("DumpSnapshot(%q): %v", path, err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(b, &parsed); err != nil {
			t.Errorf("DumpSnapshot(%q) returned invalid JSON: %v", path, err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read dir: %v", err)
		}
		if len(entries) != 0 {
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Errorf("DumpSnapshot(%q) wrote files %v; the stdout sentinel must write no file", path, names)
		}
	}
}

func assertOnlyFile(t *testing.T, dir, want string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != want {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("directory entries = %v, want only %s (no stray temp file)", names, want)
	}
}
