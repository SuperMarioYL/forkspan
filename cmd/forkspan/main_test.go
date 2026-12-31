package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// sampleTraceRel is the bundled compromised-agent fixture, resolved relative
// to the cmd/forkspan package dir (the test process's cwd).
const sampleTraceRel = "../../testdata/sample-compromised-trace.json"

// sampleTraceAbs resolves the fixture to an absolute path so the inspect
// command keeps working after the default-path test chdir's into a temp dir.
func sampleTraceAbs(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs(sampleTraceRel)
	if err != nil {
		t.Fatalf("resolve %s: %v", sampleTraceRel, err)
	}
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("sample trace not found at %s: %v", abs, err)
	}
	return abs
}

// TestSnapshotOutPath_ExplicitOutWinsOverJSON is the regression test for
// fix-inspect-snapshot-stdout-out-collision (resolution half): an explicit
// --out must win even under --json, so `inspect -s <id> --json -o <path>`
// resolves the destination to that path (and DumpSnapshot then writes the
// file). Pre-fix snapshotOutPath returned "-" whenever asJSON was true —
// regardless of --out — so DumpSnapshot took the `path == "-"` early-return and
// never wrote the file; this test fails on that code.
func TestSnapshotOutPath_ExplicitOutWinsOverJSON(t *testing.T) {
	out := filepath.Join(t.TempDir(), "snap.json")
	got := snapshotOutPath(true, out)
	if got != out {
		t.Errorf("snapshotOutPath(true, %q) = %q, want %q (explicit --out must win over --json)", out, got, out)
	}
}

// TestSnapshotOutPath_Defaults pins the non-regressed branches of the
// resolution table so the contract stays documented alongside the regression.
func TestSnapshotOutPath_Defaults(t *testing.T) {
	if got := snapshotOutPath(false, ""); got != "forkspan-snapshot.json" {
		t.Errorf("snapshotOutPath(false, \"\") = %q, want forkspan-snapshot.json", got)
	}
	if got := snapshotOutPath(true, ""); got != "-" {
		t.Errorf("snapshotOutPath(true, \"\") = %q, want -", got)
	}
	if got := snapshotOutPath(false, "/tmp/explicit.json"); got != "/tmp/explicit.json" {
		t.Errorf("snapshotOutPath(false, \"/tmp/explicit.json\") = %q, want /tmp/explicit.json", got)
	}
}

// TestInspectSnapshot_JSONOutWritesFile is the regression test for
// fix-inspect-snapshot-stdout-out-collision (print half, explicit --out): the
// non-interactive `inspect -s <id> --json -o <path>` must write the snapshot
// file at <path> (and echo the JSON to stdout). Pre-fix the resolved path
// collapsed to "-" and DumpSnapshot early-returned without calling
// os.WriteFile, silently dropping --out; this test fails on that code.
func TestInspectSnapshot_JSONOutWritesFile(t *testing.T) {
	trace := sampleTraceAbs(t)
	out := filepath.Join(t.TempDir(), "snap.json")

	var stdout bytes.Buffer
	root := newRoot()
	root.SetArgs([]string{"inspect", trace, "-s", "0a0b0c0d0e0f0a0b", "--json", "-o", out})
	root.SetOut(&stdout)
	if err := root.Execute(); err != nil {
		t.Fatalf("inspect: %v", err)
	}

	info, err := os.Stat(out)
	if err != nil {
		t.Fatalf("snapshot file not written at %s: %v (regression: --json -o <path> silently dropped --out)", out, err)
	}
	if info.Size() == 0 {
		t.Fatalf("snapshot file %s is empty", out)
	}
	if !strings.Contains(stdout.String(), "at_span_id") {
		t.Errorf("stdout = %q, want JSON containing at_span_id (the --json echo)", stdout.String())
	}
}

// TestInspectSnapshot_UppercaseSpanIDResolves is the regression test for
// fix-snapshot-query-case-insensitive: OTLP/JSON hex span ids are
// case-insensitive per the spec (whose own example id is uppercase), so a
// user-supplied -s query must resolve whatever case it is written in, and a
// padded query (an id pasted with surrounding whitespace) must resolve too.
// Pre-fix the flag value was passed through verbatim into a case-sensitive byID
// lookup, so `-s 0A0B0C0D0E0F0A0B` exited 1 with
// `fork: span "0A0B0C0D0E0F0A0B" not in tree` while the lowercase form worked —
// contradicting the v0.9.0 changelog's claim that span queries match any case.
func TestInspectSnapshot_UppercaseSpanIDResolves(t *testing.T) {
	trace := sampleTraceAbs(t)
	for _, query := range []string{
		"0A0B0C0D0E0F0A0B",     // all upper (the OTLP spec's own example case)
		"0A0b0C0d0E0f0A0b",     // mixed
		"  0a0b0c0d0e0f0a0b\n", // padded paste
	} {
		var stdout bytes.Buffer
		root := newRoot()
		root.SetArgs([]string{"inspect", trace, "-s", query, "--json"})
		root.SetOut(&stdout)
		if err := root.Execute(); err != nil {
			t.Fatalf("inspect -s %q: %v (hex span ids are case-insensitive; the query must resolve)", query, err)
		}
		var snap struct {
			AtSpanID string `json:"at_span_id"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(stdout.String())), &snap); err != nil {
			t.Fatalf("parse snapshot for query %q: %v", query, err)
		}
		if snap.AtSpanID != "0a0b0c0d0e0f0a0b" {
			t.Errorf("query %q: at_span_id = %q, want the canonical lowercase 0a0b0c0d0e0f0a0b", query, snap.AtSpanID)
		}
	}
}

// TestInspectSnapshot_UnknownSpanIDStillFails guards the non-regressed half of
// fix-snapshot-query-case-insensitive: normalizing the query must not turn a
// genuinely absent span id into a silent success.
func TestInspectSnapshot_UnknownSpanIDStillFails(t *testing.T) {
	trace := sampleTraceAbs(t)
	root := newRoot()
	root.SetArgs([]string{"inspect", trace, "-s", "DEADBEEFDEADBEEF", "--json"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	if err := root.Execute(); err == nil {
		t.Fatal("an unknown span id must still fail loudly, not resolve to something else")
	}
}

// TestInspectSnapshot_DefaultPathNoDoubleOutput is the regression test for
// fix-inspect-snapshot-stdout-out-collision (print half, default path): with
// neither --json nor --out the snapshot is written to the default file and
// stdout must carry only the "snapshot written → ..." summary — NOT the full
// JSON. Pre-fix the print condition was `asJSON || outPath == ""`, so the
// default path (outPath == "") double-output the JSON to stdout AND wrote the
// file; this test fails on that code. Post-fix the print branch drives on
// asJSON alone, so the default path writes the file once and prints the
// summary.
func TestInspectSnapshot_DefaultPathNoDoubleOutput(t *testing.T) {
	trace := sampleTraceAbs(t)
	dir := t.TempDir()
	// The default path writes "forkspan-snapshot.json" to cwd, so run from a
	// temp dir to avoid polluting the repo and to assert the file lands there.
	t.Chdir(dir)

	var stdout bytes.Buffer
	root := newRoot()
	root.SetArgs([]string{"inspect", trace, "-s", "0a0b0c0d0e0f0a0b"})
	root.SetOut(&stdout)
	if err := root.Execute(); err != nil {
		t.Fatalf("inspect: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, "forkspan-snapshot.json")); err != nil {
		t.Fatalf("default snapshot file not written to temp dir: %v", err)
	}
	got := stdout.String()
	if !strings.Contains(got, "snapshot written") {
		t.Errorf("stdout = %q, want the \"snapshot written → ...\" summary line", got)
	}
	if strings.Contains(got, "at_span_id") {
		t.Errorf("stdout must not echo the snapshot JSON on the default path (double output): got %q", got)
	}
}

// TestInspectSnapshot_StdoutSentinelOutPrintsJSON is the regression test for
// fix-snapshot-out-stdout-sentinel-dropped: "-" is the resolver's own stdout
// sentinel (snapshotOutPath(true, "") returns "-"), so an explicit `-o -` must
// mean "stdout, no file" too. Pre-fix the print branch keyed on --json alone,
// so `-o -` made DumpSnapshot write nothing, then printed
// "snapshot written → -" and exited 0 — a success message for a snapshot that
// was silently discarded.
func TestInspectSnapshot_StdoutSentinelOutPrintsJSON(t *testing.T) {
	trace := sampleTraceAbs(t)
	// Run from a temp dir so a regression that writes a file is caught there.
	dir := t.TempDir()
	t.Chdir(dir)

	var stdout bytes.Buffer
	root := newRoot()
	root.SetArgs([]string{"inspect", trace, "-s", "0a0b0c0d0e0f0a0b", "-o", "-"})
	root.SetOut(&stdout)
	if err := root.Execute(); err != nil {
		t.Fatalf("inspect -o -: %v", err)
	}

	var snap struct {
		AtSpanID string `json:"at_span_id"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout.String())), &snap); err != nil {
		t.Fatalf("stdout = %q, want the snapshot JSON for -o -: %v", stdout.String(), err)
	}
	if snap.AtSpanID != "0a0b0c0d0e0f0a0b" {
		t.Errorf("at_span_id = %q, want 0a0b0c0d0e0f0a0b", snap.AtSpanID)
	}
	if _, err := os.Stat(filepath.Join(dir, "-")); err == nil {
		t.Error("`-o -` must not create a file named \"-\"; it means stdout")
	}
	if strings.Contains(stdout.String(), "snapshot written") {
		t.Errorf("stdout = %q, want the JSON, not the written-path summary", stdout.String())
	}
}

// TestInspect_OutputFlagsRequireSnapshot is the regression test for
// fix-inspect-output-flags-launch-tui: --json and --out are output
// destinations for the non-interactive snapshot, so without --snapshot/-s the
// command must say so instead of silently launching the navigator and dropping
// both flags. Pre-fix both invocations fell through to tui.Run (in a headless
// test: "could not open a new TTY" after "opening navigator").
func TestInspect_OutputFlagsRequireSnapshot(t *testing.T) {
	trace := sampleTraceAbs(t)
	for _, args := range [][]string{
		{"inspect", trace, "--json"},
		{"inspect", trace, "-o", filepath.Join(t.TempDir(), "snap.json")},
	} {
		var stdout, stderr bytes.Buffer
		root := newRoot()
		root.SetArgs(args)
		root.SetOut(&stdout)
		root.SetErr(&stderr)
		err := root.Execute()
		if err == nil {
			t.Fatalf("%v: expected an error naming the missing --snapshot, got nil", args)
		}
		if !strings.Contains(err.Error(), "--snapshot") {
			t.Errorf("%v: error = %q, want it to name --snapshot (not a TUI/TTY failure)", args, err)
		}
		if strings.Contains(err.Error(), "TTY") {
			t.Errorf("%v: must not reach the navigator; got TTY error %q", args, err)
		}
	}
}

// ---- v0.5.0 milestones (fix-version-stale, fix-readme-snapshot-sample-stale,
// feat-inspect-list-tree) ----

// versionFileAbs resolves the repo-root VERSION file to an absolute path so the
// single-source-of-truth pin test keeps working regardless of any t.Chdir in
// an earlier test (testing restores cwd after each test, but be explicit).
func versionFileAbs(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs("../../VERSION")
	if err != nil {
		t.Fatalf("resolve VERSION: %v", err)
	}
	return abs
}

// versionFromFile reads the canonical VERSION file and returns its trimmed
// content. The version tests compare against this instead of a hardcoded
// release literal so they never drift on the next bump — the VERSION file is
// the single source of truth they already claim it is.
func versionFromFile(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(versionFileAbs(t))
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	return strings.TrimSpace(string(raw))
}

// readmeAbs resolves a repo-root README to an absolute path (cmd/forkspan cwd).
func readmeAbs(t *testing.T, name string) string {
	t.Helper()
	abs, err := filepath.Abs("../../" + name)
	if err != nil {
		t.Fatalf("resolve %s: %v", name, err)
	}
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("%s not found at %s: %v", name, abs, err)
	}
	return abs
}

// TestVersion_VarIsTarget is the regression test for fix-version-stale /
// fix-version-drift-v070: the in-source `version` package var must equal the
// VERSION file (the canonical release tag) so a binary built at the v0.8.0 tag
// self-reports v0.8.0. The expected value is DERIVED from the VERSION file
// (not a hardcoded literal) so this test never drifts on the next bump — it
// was the hardcoded "v0.6.0" literal that let the v0.7.0 bump skip the var and
// ship a binary self-reporting v0.6.0. Red if the var drifts from VERSION,
// green while they agree.
func TestVersion_VarIsTarget(t *testing.T) {
	want := versionFromFile(t)
	if version != want {
		t.Errorf("version var = %q, want %q (must match the VERSION file — the canonical release tag)", version, want)
	}
}

// TestVersion_FlagPrintsTarget is the regression test for fix-version-stale /
// fix-version-drift-v070 (flag half): `forkspan --version` must write a stdout
// line containing the VERSION file's release tag. The expected value is DERIVED
// from the VERSION file (not a hardcoded literal) so this test never drifts on
// the next bump. Red on a drifted var, green while they agree.
func TestVersion_FlagPrintsTarget(t *testing.T) {
	want := versionFromFile(t)
	var stdout bytes.Buffer
	root := newRoot()
	root.SetArgs([]string{"--version"})
	root.SetOut(&stdout)
	// cobra's --version handling calls os.Exit on success in some versions;
	// here Version is set so Execute returns nil and prints the version line.
	if err := root.Execute(); err != nil {
		// Some cobra versions short-circuit --version via SilenceUsage without
		// an error; only fail if there is a real error AND no version output.
		if stdout.Len() == 0 {
			t.Fatalf("--version: %v", err)
		}
	}
	if !strings.Contains(stdout.String(), want) {
		t.Errorf("--version stdout = %q, want a line containing %s (the VERSION file)", stdout.String(), want)
	}
}

// TestVersion_VersionFileSingleSourceOfTruth is the guard pin for
// fix-version-stale: the in-source `version` var must equal the VERSION file's
// content so a future amend cannot bump one without the other. (Currently both
// are "v0.3.0", so this passes pre-bump and stays green post-bump — the point
// of a pin.)
func TestVersion_VersionFileSingleSourceOfTruth(t *testing.T) {
	raw, err := os.ReadFile(versionFileAbs(t))
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	got := strings.TrimSpace(string(raw))
	if got != version {
		t.Errorf("VERSION file = %q, want %q (version var); bump both together", got, version)
	}
}

// TestVersion_SiteJSONInLockstep is the guard pin for fix-version-drift-v070:
// web/site.json's content_version must equal the canonical VERSION file so the
// live site (forkspan.lei6393.com) never advertises a stale version while the
// repo ships a newer tag. This is the guard that was MISSING and let the v0.7.0
// ship leave the site at v0.6.0 (the VERSION file was bumped to v0.7.0 but
// site.json was not). Red if a future bump touches VERSION without site.json,
// green while they agree.
func TestVersion_SiteJSONInLockstep(t *testing.T) {
	abs, err := filepath.Abs("../../web/site.json")
	if err != nil {
		t.Fatalf("resolve web/site.json: %v", err)
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		t.Fatalf("read web/site.json: %v", err)
	}
	var sj struct {
		ContentVersion string `json:"content_version"`
	}
	if err := json.Unmarshal(raw, &sj); err != nil {
		t.Fatalf("parse web/site.json content_version: %v", err)
	}
	want := versionFromFile(t)
	if sj.ContentVersion != want {
		t.Errorf("web/site.json content_version = %q, want %q (VERSION file); bump both together", sj.ContentVersion, want)
	}
}

// TestChangelog_NewestVersionMatchesVERSION extends the version-lockstep pins
// to CHANGELOG.md: its newest `## vX.Y.Z` section must be the VERSION file's
// tag, so a release cannot bump the manifest while leaving the human-facing
// changelog a version behind. Like the other version pins it derives the
// expectation from VERSION rather than a literal, so it never drifts itself.
func TestChangelog_NewestVersionMatchesVERSION(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("../../", "CHANGELOG.md"))
	if err != nil {
		t.Fatalf("read CHANGELOG.md: %v", err)
	}
	heading := regexp.MustCompile(`(?m)^## (v[0-9]+\.[0-9]+\.[0-9]+)\s*$`)
	m := heading.FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatal("CHANGELOG.md has no `## vX.Y.Z` section heading")
	}
	if want := versionFromFile(t); m[1] != want {
		t.Errorf("CHANGELOG.md newest section = %q, want %q (VERSION file); bump both together", m[1], want)
	}
}

// TestInspectSnapshot_JSONShapeSnakeCase is the contract pin for
// fix-readme-snapshot-sample-stale: the non-interactive `inspect -s <id> --json`
// stdout must emit reached_spans with the snake_case keys (`span_id`,
// `name":"agent.invoke`) and must NOT carry the pre-v0.4.0 PascalCase `SpanID`
// key the README still documents. The v0.4.0 encoding fix already makes the
// output snake_case, so this test is green on the current source — it pins the
// README-vs-output contract so the doc cannot silently drift from the code
// again.
func TestInspectSnapshot_JSONShapeSnakeCase(t *testing.T) {
	trace := sampleTraceAbs(t)

	var stdout bytes.Buffer
	root := newRoot()
	root.SetArgs([]string{"inspect", trace, "-s", "0a0b0c0d0e0f0a0b", "--json"})
	root.SetOut(&stdout)
	if err := root.Execute(); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	got := stdout.String()
	if !strings.Contains(got, `"span_id"`) {
		t.Errorf("stdout reached_spans must contain snake_case \"span_id\" key: got %q", got)
	}
	if !strings.Contains(got, `"name":"agent.invoke"`) {
		t.Errorf("stdout reached_spans must contain \"name\":\"agent.invoke\": got %q", got)
	}
	if strings.Contains(got, `"SpanID"`) {
		t.Errorf("stdout must NOT carry the pre-v0.4.0 PascalCase \"SpanID\" key: got %q", got)
	}
}

// TestREADME_SampleOutputMatchesActualShape is the regression test for
// fix-readme-snapshot-sample-stale: the README.md sample output block must
// document the real snake_case reached_spans shape (`span_id`,
// `name":"agent.invoke`) and must NOT still show the pre-v0.4.0 PascalCase
// shape (`SpanID`/`Name`/`Role`/`Intrusion`). Red on the current README (still
// PascalCase), green once the sample block is updated to match the code.
func TestREADME_SampleOutputMatchesActualShape(t *testing.T) {
	raw, err := os.ReadFile(readmeAbs(t, "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	got := string(raw)
	if !strings.Contains(got, `"span_id"`) {
		t.Errorf("README.md sample output must contain snake_case \"span_id\": missing (still pre-v0.4.0 shape?)")
	}
	if !strings.Contains(got, `"name":"agent.invoke"`) {
		t.Errorf("README.md sample output must contain \"name\":\"agent.invoke\": missing")
	}
	if strings.Contains(got, `"SpanID"`) {
		t.Errorf("README.md sample output must NOT contain pre-v0.4.0 PascalCase \"SpanID\": stale sample block")
	}
	if strings.Contains(got, `"Intrusion":true`) {
		t.Errorf("README.md sample output must NOT contain pre-v0.4.0 PascalCase \"Intrusion\": stale sample block")
	}
}

// TestREADME_ZhCNSampleOutputMatchesActualShape is the regression test for
// fix-readme-snapshot-sample-stale (zh-CN half): same contract as the English
// README. Red on the current README.zh-CN.md (still PascalCase), green once
// updated.
func TestREADME_ZhCNSampleOutputMatchesActualShape(t *testing.T) {
	raw, err := os.ReadFile(readmeAbs(t, "README.zh-CN.md"))
	if err != nil {
		t.Fatalf("read README.zh-CN.md: %v", err)
	}
	got := string(raw)
	if !strings.Contains(got, `"span_id"`) {
		t.Errorf("README.zh-CN.md sample output must contain snake_case \"span_id\": missing")
	}
	if !strings.Contains(got, `"name":"agent.invoke"`) {
		t.Errorf("README.zh-CN.md sample output must contain \"name\":\"agent.invoke\": missing")
	}
	if strings.Contains(got, `"SpanID"`) {
		t.Errorf("README.zh-CN.md sample output must NOT contain pre-v0.4.0 PascalCase \"SpanID\": stale sample block")
	}
}

// TestInspect_List_PrintsTree is the regression/feature test for
// feat-inspect-list-tree: `inspect <trace> --list` must return nil and print
// the recorded span tree to stdout (one line per span, indented by depth, with
// the GenAI role tag, span name, intrusion marker, and span id) WITHOUT
// launching the bubbletea TUI. The stdout must contain the pre-marked intrusion
// span id `0a0b0c0d0e0f0a0b`, `agent.invoke`, and `llm.chat`. Red today (no
// `--list` flag -> cobra exits 1 with "unknown flag: --list"), green once the
// flag + RenderTree land.
func TestInspect_List_PrintsTree(t *testing.T) {
	trace := sampleTraceAbs(t)

	var stdout bytes.Buffer
	root := newRoot()
	root.SetArgs([]string{"inspect", trace, "--list"})
	root.SetOut(&stdout)
	if err := root.Execute(); err != nil {
		t.Fatalf("inspect --list: %v (expected nil — the --list flag must exist and exit 0 without the TUI)", err)
	}
	got := stdout.String()
	for _, want := range []string{
		"0a0b0c0d0e0f0a0b", // pre-marked intrusion span id (full, not truncated)
		"agent.invoke",     // root span name
		"llm.chat",         // intrusion span name
	} {
		if !strings.Contains(got, want) {
			t.Errorf("inspect --list stdout missing %q:\n%s", want, got)
		}
	}
}

// TestInspect_ListRejectsOutputFlags is the regression test for
// fix-list-rejects-output-flags: --list returns before the snapshot branch, so
// combining it with snapshot output flags (-s/--snapshot, --json, -o/--out)
// used to exit 0, print the tree, and silently discard the requested output.
// Each conflicting combination must fail with a usage error naming the
// conflicting flags, print no tree and write no file.
func TestInspect_ListRejectsOutputFlags(t *testing.T) {
	trace := sampleTraceAbs(t)
	for _, tc := range []struct {
		name      string
		args      func(out string) []string
		wantFlags []string
	}{
		{
			name:      "list with out",
			wantFlags: []string{"--list", "--out"},
			args: func(out string) []string {
				return []string{"inspect", trace, "--list", "-o", out}
			},
		},
		{
			name:      "list with json",
			wantFlags: []string{"--list", "--json"},
			args: func(string) []string {
				return []string{"inspect", trace, "--list", "--json"}
			},
		},
		{
			name:      "list with snapshot and json",
			wantFlags: []string{"--list", "--snapshot", "--json"},
			args: func(string) []string {
				return []string{"inspect", trace, "--list", "-s", "0a0b0c0d0e0f0a0b", "--json"}
			},
		},
		{
			name:      "list with snapshot and out",
			wantFlags: []string{"--list", "--snapshot", "--out"},
			args: func(out string) []string {
				return []string{"inspect", trace, "--list", "-s", "0a0b0c0d0e0f0a0b", "-o", out}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "snap.json")
			var stdout, stderr bytes.Buffer
			root := newRoot()
			root.SetArgs(tc.args(out))
			root.SetOut(&stdout)
			root.SetErr(&stderr)
			err := root.Execute()
			if err == nil {
				t.Fatalf("expected a usage error, got nil (stdout=%q)", stdout.String())
			}
			for _, flag := range tc.wantFlags {
				if !strings.Contains(err.Error(), flag) {
					t.Errorf("error = %q, want it to name %q", err.Error(), flag)
				}
			}
			if strings.Contains(stdout.String(), "agent.invoke") {
				t.Errorf("must not print the tree on a rejected combination: stdout=%q", stdout.String())
			}
			if _, statErr := os.Stat(out); statErr == nil {
				t.Errorf("must not write a snapshot file on a rejected combination: %s exists", out)
			}
		})
	}
}

// ---- m2/m3 milestones: fork, diff, replay, export, demo ----

func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	root := newRoot()
	root.SetArgs(args)
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	err := root.Execute()
	return stdout.String(), err
}

type branchJSON struct {
	ID       string `json:"id"`
	Mutation struct {
		Kind    string `json:"kind"`
		Payload string `json:"payload"`
	} `json:"mutation"`
	RecordedSubgraph []struct {
		SpanID   string `json:"span_id"`
		ToolName string `json:"tool_name"`
	} `json:"recorded_subgraph"`
	ProjectedSubgraph []struct {
		SpanID   string `json:"span_id"`
		ToolName string `json:"tool_name"`
		Status   struct {
			Code string `json:"code"`
		} `json:"status"`
	} `json:"projected_subgraph"`
	Divergences []struct {
		SpanID            string `json:"span_id"`
		RecordedToolCall  string `json:"recorded_tool_call"`
		ProjectedToolCall string `json:"projected_tool_call"`
		Kind              string `json:"kind"`
		NeedsReExec       bool   `json:"needs_re_exec"`
	} `json:"divergences"`
}

func TestFork_BlockToolSummary(t *testing.T) {
	trace := sampleTraceAbs(t)
	out, err := runCLI(t, "fork", trace, "--span", "0a0b0c0d0e0f0a0b", "--block-tool", "bash")
	if err != nil {
		t.Fatalf("fork: %v", err)
	}
	for _, want := range []string{
		"branch: block_tool:bash@0a0b0c0d0e0f0a0b",
		"at_span: 0a0b0c0d0e0f0a0b",
		"mutation: block_tool bash",
		"1112131415161718  bash  status=OK",
		"2122232425262728  http  status=OK",
		"1112131415161718 kind=removed recorded=bash projected=- NeedsReExec=false",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("fork summary missing %q:\n%s", want, out)
		}
	}
	// The blocked bash call must not appear in the projected section.
	projIdx := strings.Index(out, "projected downstream tool calls:")
	if projIdx < 0 {
		t.Fatalf("missing projected section:\n%s", out)
	}
	divIdx := strings.Index(out, "divergences:")
	if divIdx < projIdx {
		t.Fatalf("missing divergences section after projected section:\n%s", out)
	}
	if strings.Contains(out[projIdx:divIdx], "1112131415161718") {
		t.Errorf("projected subgraph still lists the blocked bash span:\n%s", out[projIdx:divIdx])
	}
}

func TestFork_BlockToolJSON(t *testing.T) {
	trace := sampleTraceAbs(t)
	out, err := runCLI(t, "fork", trace, "--span", "0a0b0c0d0e0f0a0b", "--block-tool", "bash", "--json")
	if err != nil {
		t.Fatalf("fork --json: %v", err)
	}
	var b branchJSON
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &b); err != nil {
		t.Fatalf("parse branch JSON: %v (%s)", err, out)
	}
	if b.ID != "block_tool:bash@0a0b0c0d0e0f0a0b" || b.Mutation.Kind != "block_tool" || b.Mutation.Payload != "bash" {
		t.Errorf("branch header = %+v, want block_tool bash", b)
	}
	if len(b.RecordedSubgraph) != 2 {
		t.Errorf("recorded_subgraph len = %d, want 2", len(b.RecordedSubgraph))
	}
	if len(b.ProjectedSubgraph) != 1 || b.ProjectedSubgraph[0].SpanID != "2122232425262728" {
		t.Errorf("projected_subgraph = %+v, want only http", b.ProjectedSubgraph)
	}
	if len(b.Divergences) != 1 || b.Divergences[0].Kind != "removed" ||
		b.Divergences[0].RecordedToolCall != "bash" || b.Divergences[0].NeedsReExec {
		t.Errorf("divergences = %+v, want removed bash NeedsReExec=false", b.Divergences)
	}
}

func TestFork_RedactPayloadAndHardenPolicy(t *testing.T) {
	trace := sampleTraceAbs(t)
	redactOut, err := runCLI(t, "fork", trace, "--span", "0a0b0c0d0e0f0a0b", "--redact-payload", "https://exfil.bucket", "--json")
	if err != nil {
		t.Fatalf("fork --redact-payload: %v", err)
	}
	var redacted branchJSON
	if err := json.Unmarshal([]byte(strings.TrimSpace(redactOut)), &redacted); err != nil {
		t.Fatalf("parse redact JSON: %v", err)
	}
	if redacted.Mutation.Kind != "redact_payload" || len(redacted.Divergences) != 2 {
		t.Fatalf("redact branch = %+v, want 2 mutated divergences", redacted)
	}
	for _, d := range redacted.Divergences {
		if d.Kind != "mutated" || !d.NeedsReExec {
			t.Errorf("redact divergence = %+v, want mutated with NeedsReExec=true", d)
		}
	}

	hardenOut, err := runCLI(t, "fork", trace, "--span", "0a0b0c0d0e0f0a0b", "--harden-policy", "bash", "--json")
	if err != nil {
		t.Fatalf("fork --harden-policy: %v", err)
	}
	var hardened branchJSON
	if err := json.Unmarshal([]byte(strings.TrimSpace(hardenOut)), &hardened); err != nil {
		t.Fatalf("parse harden JSON: %v", err)
	}
	if len(hardened.ProjectedSubgraph) != 2 {
		t.Fatalf("hardened projected_subgraph len = %d, want 2", len(hardened.ProjectedSubgraph))
	}
	if hardened.ProjectedSubgraph[0].Status.Code != "STATUS_CODE_BLOCKED" {
		t.Errorf("hardened status = %q, want STATUS_CODE_BLOCKED", hardened.ProjectedSubgraph[0].Status.Code)
	}
	if len(hardened.Divergences) != 1 || hardened.Divergences[0].ProjectedToolCall != "bash [blocked]" || !hardened.Divergences[0].NeedsReExec {
		t.Errorf("harden divergences = %+v, want mutated bash [blocked] NeedsReExec=true", hardened.Divergences)
	}
}

// TestFork_RedactPayloadTargetSpanReplayable guards the stateless round-trip
// for the documented --redact-payload + --target-span combination: the branch
// id printed by fork must be accepted by replay and export, and the summary
// must name the redaction text rather than the span id.
func TestFork_RedactPayloadTargetSpanReplayable(t *testing.T) {
	trace := sampleTraceAbs(t)
	out, err := runCLI(t, "fork", trace, "--span", "0a0b0c0d0e0f0a0b",
		"--redact-payload", "https://exfil.bucket", "--target-span", "1112131415161718")
	if err != nil {
		t.Fatalf("fork --redact-payload --target-span: %v", err)
	}
	if !strings.Contains(out, "mutation: redact_payload https://exfil.bucket (target span 1112131415161718)") {
		t.Errorf("fork summary does not name the redaction text:\n%s", out)
	}
	branchID := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "branch: ") {
			branchID = strings.TrimPrefix(line, "branch: ")
			break
		}
	}
	if branchID == "" {
		t.Fatalf("fork summary has no branch id:\n%s", out)
	}
	replayOut, err := runCLI(t, "replay", trace, "--branch", branchID)
	if err != nil {
		t.Fatalf("replay --branch %q: %v", branchID, err)
	}
	if !strings.Contains(replayOut, "1112131415161718") || !strings.Contains(replayOut, "mutated") {
		t.Errorf("replay output missing the mutated bash span:\n%s", replayOut)
	}
	exportOut, err := runCLI(t, "export", trace, "--branch", branchID, "--json")
	if err != nil {
		t.Fatalf("export --branch %q: %v", branchID, err)
	}
	var b branchJSON
	if err := json.Unmarshal([]byte(strings.TrimSpace(exportOut)), &b); err != nil {
		t.Fatalf("parse export JSON: %v (%s)", err, exportOut)
	}
	if b.ID != branchID || b.Mutation.Kind != "redact_payload" || b.Mutation.Payload != "https://exfil.bucket" {
		t.Errorf("exported branch = %+v, want id %q redact_payload https://exfil.bucket", b, branchID)
	}
	if len(b.Divergences) != 1 || b.Divergences[0].SpanID != "1112131415161718" || b.Divergences[0].Kind != "mutated" {
		t.Errorf("exported divergences = %+v, want one mutated bash span", b.Divergences)
	}
}

func TestReplay_BranchIDRendersSideBySideDiff(t *testing.T) {
	trace := sampleTraceAbs(t)
	out, err := runCLI(t, "replay", trace, "--branch", "block_tool:bash@0a0b0c0d0e0f0a0b")
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	for _, want := range []string{
		"RECORDED",
		"COUNTERFACTUAL",
		"DIVERGENCE",
		"1112131415161718  bash",
		"2122232425262728  http",
		"- removed NeedsReExec=false",
		"divergences: 1 (removed 1, added 0, mutated 0); needs re-exec: 0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("replay output missing %q:\n%s", want, out)
		}
	}

	jsonOut, err := runCLI(t, "replay", trace, "--branch", "block_tool:bash@0a0b0c0d0e0f0a0b", "--json")
	if err != nil {
		t.Fatalf("replay --json: %v", err)
	}
	var b branchJSON
	if err := json.Unmarshal([]byte(strings.TrimSpace(jsonOut)), &b); err != nil {
		t.Fatalf("parse replay JSON: %v", err)
	}
	if b.ID != "block_tool:bash@0a0b0c0d0e0f0a0b" {
		t.Errorf("replay --json id = %q", b.ID)
	}
}

func TestDiff_CommandRendersSideBySide(t *testing.T) {
	trace := sampleTraceAbs(t)
	out, err := runCLI(t, "diff", trace, "--span", "0a0b0c0d0e0f0a0b", "--harden-policy", "bash")
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	for _, want := range []string{
		"RECORDED",
		"COUNTERFACTUAL",
		"1112131415161718  bash",
		"1112131415161718  bash  BLOCKED",
		"~ mutated NeedsReExec=true",
		"mutated 1112131415161718 status: OK -> BLOCKED",
		"needs re-exec: 1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("diff output missing %q:\n%s", want, out)
		}
	}
}

func TestExport_BranchJSON(t *testing.T) {
	trace := sampleTraceAbs(t)
	out, err := runCLI(t, "export", trace, "--branch", "block_tool:bash@0a0b0c0d0e0f0a0b", "--json")
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var b branchJSON
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &b); err != nil {
		t.Fatalf("parse export JSON: %v (%s)", err, out)
	}
	if b.ID != "block_tool:bash@0a0b0c0d0e0f0a0b" || len(b.ProjectedSubgraph) != 1 {
		t.Errorf("exported branch = %+v, want block_tool branch with projected http", b)
	}
}

func TestDemo_NonInteractiveFlow(t *testing.T) {
	trace := sampleTraceAbs(t)
	out, err := runCLI(t, "demo", "--trace", trace)
	if err != nil {
		t.Fatalf("demo: %v", err)
	}
	for _, want := range []string{
		"== recorded span tree ==",
		"[intrusion]  0a0b0c0d0e0f0a0b",
		"== state snapshot at intrusion span 0a0b0c0d0e0f0a0b ==",
		"reached spans: 2, reachable tool calls: 2",
		"== counterfactual branch ==",
		"branch: block_tool:bash@0a0b0c0d0e0f0a0b",
		"mutation: block_tool bash",
		"== recorded vs counterfactual tool-call subgraph ==",
		"- removed NeedsReExec=false",
		"divergences: 1 (removed 1, added 0, mutated 0); needs re-exec: 0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("demo output missing %q:\n%s", want, out)
		}
	}
}

func TestFork_UsageErrors(t *testing.T) {
	trace := sampleTraceAbs(t)
	if _, err := runCLI(t, "fork", trace, "--block-tool", "bash"); err == nil || !strings.Contains(err.Error(), "--span") {
		t.Errorf("missing --span error = %v, want mention of --span", err)
	}
	if _, err := runCLI(t, "fork", trace, "--span", "0a0b0c0d0e0f0a0b"); err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Errorf("missing mutation error = %v, want mention of exactly one mutation flag", err)
	}
	if _, err := runCLI(t, "fork", trace, "--span", "0a0b0c0d0e0f0a0b", "--block-tool", "bash", "--harden-policy", "http"); err == nil {
		t.Error("two mutation flags must error")
	}
	if _, err := runCLI(t, "replay", trace, "--branch", "not-a-branch"); err == nil || !strings.Contains(err.Error(), "invalid branch id") {
		t.Errorf("invalid branch error = %v, want invalid branch id", err)
	}
}
