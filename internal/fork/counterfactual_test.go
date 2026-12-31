package fork

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/SuperMarioYL/forkspan/internal/diff"
	"github.com/SuperMarioYL/forkspan/internal/ingest"
)

func TestProject_BlockToolOnSampleTrace(t *testing.T) {
	tr := loadSample(t)
	snap, err := Snapshot(tr, "0a0b0c0d0e0f0a0b")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	branch, err := Project(tr, snap, Mutation{Kind: MutationBlockTool, Payload: []byte("bash")})
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if branch.ID != "block_tool:bash@0a0b0c0d0e0f0a0b" {
		t.Errorf("branch.ID = %q, want block_tool:bash@0a0b0c0d0e0f0a0b", branch.ID)
	}
	// Recorded subgraph has bash + http; blocking bash leaves only http.
	if len(branch.RecordedSubgraph) != 2 {
		t.Fatalf("len(RecordedSubgraph) = %d, want 2", len(branch.RecordedSubgraph))
	}
	if len(branch.ProjectedSubgraph) != 1 || branch.ProjectedSubgraph[0].SpanID != "2122232425262728" {
		t.Fatalf("ProjectedSubgraph = %+v, want only the http call", branch.ProjectedSubgraph)
	}
	if len(branch.Divergences) != 1 {
		t.Fatalf("len(Divergences) = %d, want 1", len(branch.Divergences))
	}
	d := branch.Divergences[0]
	if d.SpanID != "1112131415161718" || d.Kind != diff.DivRemoved ||
		d.RecordedToolCall != "bash" || d.ProjectedToolCall != "" || d.NeedsReExec {
		t.Errorf("divergence = %+v, want removed bash with NeedsReExec=false", d)
	}
	// The parent snapshot is copied verbatim.
	if branch.Parent.AtSpanID != snap.AtSpanID {
		t.Errorf("Parent.AtSpanID = %q, want %q", branch.Parent.AtSpanID, snap.AtSpanID)
	}
}

func TestProject_BlockToolBySpanID(t *testing.T) {
	tr := loadSample(t)
	snap, err := Snapshot(tr, "0a0b0c0d0e0f0a0b")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	branch, err := Project(tr, snap, Mutation{Kind: MutationBlockTool, Payload: []byte("1112131415161718")})
	if err != nil {
		t.Fatalf("Project by span id: %v", err)
	}
	if len(branch.ProjectedSubgraph) != 1 || branch.ProjectedSubgraph[0].SpanID != "2122232425262728" {
		t.Errorf("ProjectedSubgraph = %+v, want only the http call", branch.ProjectedSubgraph)
	}
}

func TestProject_BlockToolCascadeFlagsNeedsReExec(t *testing.T) {
	tr := ingest.NewTree([]ingest.Span{
		{SpanID: "aaaaaaaaaaaaaaaa", Name: "agent.invoke", Role: ingest.RoleAgent},
		{SpanID: "bbbbbbbbbbbbbbbb", ParentID: "aaaaaaaaaaaaaaaa", Name: "llm.chat", Role: ingest.RoleLLM},
		{SpanID: "cccccccccccccccc", ParentID: "bbbbbbbbbbbbbbbb", Name: "execute_tool bash", ToolName: "bash", Role: ingest.RoleTool},
		{SpanID: "dddddddddddddddd", ParentID: "cccccccccccccccc", Name: "execute_tool follow_up", ToolName: "follow_up", Role: ingest.RoleTool},
		{SpanID: "eeeeeeeeeeeeeeee", ParentID: "bbbbbbbbbbbbbbbb", Name: "execute_tool http", ToolName: "http", Role: ingest.RoleTool},
	})
	snap, err := Snapshot(tr, "bbbbbbbbbbbbbbbb")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	branch, err := Project(tr, snap, Mutation{Kind: MutationBlockTool, Payload: []byte("bash")})
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if len(branch.ProjectedSubgraph) != 1 || branch.ProjectedSubgraph[0].SpanID != "eeeeeeeeeeeeeeee" {
		t.Fatalf("ProjectedSubgraph = %+v, want only the independent http call", branch.ProjectedSubgraph)
	}
	byID := map[string]diff.Divergence{}
	for _, d := range branch.Divergences {
		byID[d.SpanID] = d
	}
	if d := byID["cccccccccccccccc"]; d.Kind != diff.DivRemoved || d.NeedsReExec {
		t.Errorf("direct block divergence = %+v, want removed with NeedsReExec=false", d)
	}
	if d := byID["dddddddddddddddd"]; d.Kind != diff.DivRemoved || !d.NeedsReExec {
		t.Errorf("cascade removal divergence = %+v, want removed with NeedsReExec=true", d)
	}
}

func TestProject_RedactPayloadOnSampleTrace(t *testing.T) {
	tr := loadSample(t)
	snap, err := Snapshot(tr, "0a0b0c0d0e0f0a0b")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	const payload = "https://exfil.bucket"
	branch, err := Project(tr, snap, Mutation{Kind: MutationRedactPayload, Payload: []byte(payload)})
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if len(branch.ProjectedSubgraph) != 2 {
		t.Fatalf("len(ProjectedSubgraph) = %d, want 2", len(branch.ProjectedSubgraph))
	}
	for _, s := range branch.ProjectedSubgraph {
		if strings.Contains(s.Input, payload) {
			t.Errorf("projected span %s still contains the payload: %q", s.SpanID, s.Input)
		}
		if !strings.Contains(s.Input, "[REDACTED]") {
			t.Errorf("projected span %s input not redacted: %q", s.SpanID, s.Input)
		}
	}
	// The recorded subgraph must stay untouched.
	for _, s := range branch.RecordedSubgraph {
		if !strings.Contains(s.Input, payload) {
			t.Errorf("recorded span %s input lost the payload: %q", s.SpanID, s.Input)
		}
	}
	if len(branch.Divergences) != 2 {
		t.Fatalf("len(Divergences) = %d, want 2", len(branch.Divergences))
	}
	for _, d := range branch.Divergences {
		if d.Kind != diff.DivMutated || !d.NeedsReExec || !strings.HasSuffix(d.ProjectedToolCall, "[redacted]") {
			t.Errorf("divergence = %+v, want mutated [redacted] with NeedsReExec=true", d)
		}
	}
}

func TestProject_HardenPolicyOnSampleTrace(t *testing.T) {
	tr := loadSample(t)
	snap, err := Snapshot(tr, "0a0b0c0d0e0f0a0b")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	branch, err := Project(tr, snap, Mutation{Kind: MutationHardenPolicy, Payload: []byte("bash")})
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if len(branch.ProjectedSubgraph) != 2 {
		t.Fatalf("len(ProjectedSubgraph) = %d, want 2 (policy block keeps the call visible)", len(branch.ProjectedSubgraph))
	}
	var blocked *ingest.Span
	for i := range branch.ProjectedSubgraph {
		if branch.ProjectedSubgraph[i].SpanID == "1112131415161718" {
			blocked = &branch.ProjectedSubgraph[i]
		}
	}
	if blocked == nil {
		t.Fatal("projected subgraph lost the policy-blocked bash call")
	}
	if blocked.Status.Code != ingest.StatusBlocked || blocked.Status.String() != "BLOCKED" {
		t.Errorf("blocked status = %+v, want BLOCKED", blocked.Status)
	}
	if len(branch.Divergences) != 1 {
		t.Fatalf("len(Divergences) = %d, want 1", len(branch.Divergences))
	}
	d := branch.Divergences[0]
	if d.Kind != diff.DivMutated || d.ProjectedToolCall != "bash [blocked]" || !d.NeedsReExec {
		t.Errorf("divergence = %+v, want mutated bash [blocked] with NeedsReExec=true", d)
	}
}

func TestProject_Errors(t *testing.T) {
	tr := loadSample(t)
	snap, err := Snapshot(tr, "0a0b0c0d0e0f0a0b")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if _, err := Project(nil, snap, Mutation{Kind: MutationBlockTool, Payload: []byte("bash")}); err == nil {
		t.Error("nil tree must error")
	}
	if _, err := Project(tr, StateSnapshot{}, Mutation{Kind: MutationBlockTool, Payload: []byte("bash")}); err == nil {
		t.Error("empty snapshot span must error")
	}
	if _, err := Project(tr, snap, Mutation{Kind: MutationBlockTool, Payload: []byte("nope")}); err == nil {
		t.Error("block_tool with no matching tool call must error")
	}
	if _, err := Project(tr, snap, Mutation{Kind: MutationBlockTool}); err == nil {
		t.Error("block_tool with empty target must error")
	}
	if _, err := Project(tr, snap, Mutation{Kind: MutationRedactPayload, Payload: []byte("not-in-any-payload")}); err == nil {
		t.Error("redact_payload with no matching payload must error")
	}
	if _, err := Project(tr, snap, Mutation{Kind: MutationRedactPayload}); err == nil {
		t.Error("redact_payload with empty payload must error")
	}
	if _, err := Project(tr, snap, Mutation{Kind: MutationHardenPolicy, Payload: []byte("nope")}); err == nil {
		t.Error("harden_policy with no matching tool call must error")
	}
	if _, err := Project(tr, snap, Mutation{Kind: 99}); err == nil {
		t.Error("unknown mutation kind must error")
	}
}

func TestBranches_EnumeratesInOrder(t *testing.T) {
	tr := loadSample(t)
	snap, err := Snapshot(tr, "0a0b0c0d0e0f0a0b")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	branches, err := Branches(tr, snap, []Mutation{
		{Kind: MutationBlockTool, Payload: []byte("bash")},
		{Kind: MutationHardenPolicy, Payload: []byte("http")},
	})
	if err != nil {
		t.Fatalf("Branches: %v", err)
	}
	if len(branches) != 2 {
		t.Fatalf("len(branches) = %d, want 2", len(branches))
	}
	if branches[0].Mutation.Kind != MutationBlockTool || branches[1].Mutation.Kind != MutationHardenPolicy {
		t.Errorf("branch order = [%s, %s], want [block_tool, harden_policy]",
			branches[0].Mutation.Kind, branches[1].Mutation.Kind)
	}
}

func TestBranchID_RoundTrip(t *testing.T) {
	cases := []struct {
		span   string
		mut    Mutation
		wantID string
		// wantParsed is the mutation ParseBranchID must reconstruct. The legacy
		// target-only form (TargetSpanID with no Payload) still decodes the span
		// id into Payload, as before.
		wantParsed Mutation
	}{
		{
			span:       "0a0b0c0d0e0f0a0b",
			mut:        Mutation{Kind: MutationBlockTool, Payload: []byte("bash")},
			wantID:     "block_tool:bash@0a0b0c0d0e0f0a0b",
			wantParsed: Mutation{Kind: MutationBlockTool, Payload: []byte("bash")},
		},
		{
			span:       "0a0b0c0d0e0f0a0b",
			mut:        Mutation{Kind: MutationRedactPayload, Payload: []byte("https://exfil.bucket:443@x y")},
			wantID:     "redact_payload:https%3A%2F%2Fexfil.bucket%3A443%40x+y@0a0b0c0d0e0f0a0b",
			wantParsed: Mutation{Kind: MutationRedactPayload, Payload: []byte("https://exfil.bucket:443@x y")},
		},
		{
			span:       "0a0b0c0d0e0f0a0b",
			mut:        Mutation{Kind: MutationHardenPolicy, Payload: []byte("http")},
			wantID:     "harden_policy:http@0a0b0c0d0e0f0a0b",
			wantParsed: Mutation{Kind: MutationHardenPolicy, Payload: []byte("http")},
		},
		{
			span:       "0a0b0c0d0e0f0a0b",
			mut:        Mutation{Kind: MutationBlockTool, TargetSpanID: "1112131415161718"},
			wantID:     "block_tool:1112131415161718@0a0b0c0d0e0f0a0b",
			wantParsed: Mutation{Kind: MutationBlockTool, Payload: []byte("1112131415161718")},
		},
		{
			span:       "0a0b0c0d0e0f0a0b",
			mut:        Mutation{Kind: MutationRedactPayload, TargetSpanID: "1112131415161718", Payload: []byte("https://exfil.bucket")},
			wantID:     "redact_payload:https%3A%2F%2Fexfil.bucket|1112131415161718@0a0b0c0d0e0f0a0b",
			wantParsed: Mutation{Kind: MutationRedactPayload, TargetSpanID: "1112131415161718", Payload: []byte("https://exfil.bucket")},
		},
		{
			span:       "0a0b0c0d0e0f0a0b",
			mut:        Mutation{Kind: MutationBlockTool, TargetSpanID: "1112131415161718", Payload: []byte("bash")},
			wantID:     "block_tool:bash|1112131415161718@0a0b0c0d0e0f0a0b",
			wantParsed: Mutation{Kind: MutationBlockTool, TargetSpanID: "1112131415161718", Payload: []byte("bash")},
		},
		{
			span:       "0a0b0c0d0e0f0a0b",
			mut:        Mutation{Kind: MutationHardenPolicy, TargetSpanID: "1112131415161718", Payload: []byte("bash")},
			wantID:     "harden_policy:bash|1112131415161718@0a0b0c0d0e0f0a0b",
			wantParsed: Mutation{Kind: MutationHardenPolicy, TargetSpanID: "1112131415161718", Payload: []byte("bash")},
		},
		{
			span:       "0a0b0c0d0e0f0a0b",
			mut:        Mutation{Kind: MutationRedactPayload, TargetSpanID: "1112131415161718", Payload: []byte("a|b")},
			wantID:     "redact_payload:a%7Cb|1112131415161718@0a0b0c0d0e0f0a0b",
			wantParsed: Mutation{Kind: MutationRedactPayload, TargetSpanID: "1112131415161718", Payload: []byte("a|b")},
		},
	}
	for _, tc := range cases {
		got := BranchID(tc.span, tc.mut)
		if got != tc.wantID {
			t.Errorf("BranchID = %q, want %q", got, tc.wantID)
		}
		span, m, err := ParseBranchID(got)
		if err != nil {
			t.Fatalf("ParseBranchID(%q): %v", got, err)
		}
		if span != tc.span || m.Kind != tc.wantParsed.Kind ||
			m.TargetSpanID != tc.wantParsed.TargetSpanID || string(m.Payload) != string(tc.wantParsed.Payload) {
			t.Errorf("ParseBranchID(%q) = span %q mut %+v, want span %q mut %+v",
				got, span, m, tc.span, tc.wantParsed)
		}
	}
}

// TestProject_RedactPayloadWithTargetSpanReplay guards the stateless
// round-trip for redact_payload pinned to a span: the branch id printed by
// `fork --redact-payload <text> --target-span <id>` must reconstruct both the
// redaction text and the span pin, so replay/export work from a trace file.
func TestProject_RedactPayloadWithTargetSpanReplay(t *testing.T) {
	tr := loadSample(t)
	snap, err := Snapshot(tr, "0a0b0c0d0e0f0a0b")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	const payload = "https://exfil.bucket"
	mut := Mutation{Kind: MutationRedactPayload, TargetSpanID: "1112131415161718", Payload: []byte(payload)}
	branch, err := Project(tr, snap, mut)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if len(branch.Divergences) != 1 || branch.Divergences[0].SpanID != "1112131415161718" {
		t.Fatalf("Divergences = %+v, want only the pinned bash span mutated", branch.Divergences)
	}
	span, parsed, err := ParseBranchID(branch.ID)
	if err != nil {
		t.Fatalf("ParseBranchID(%q): %v", branch.ID, err)
	}
	if span != snap.AtSpanID || parsed.Kind != mut.Kind ||
		parsed.TargetSpanID != mut.TargetSpanID || string(parsed.Payload) != payload {
		t.Fatalf("ParseBranchID(%q) = span %q mut %+v, want span %q mut %+v",
			branch.ID, span, parsed, snap.AtSpanID, mut)
	}
	replayed, err := Project(tr, snap, parsed)
	if err != nil {
		t.Fatalf("replay from branch id %q: %v", branch.ID, err)
	}
	if replayed.ID != branch.ID || !reflect.DeepEqual(replayed.ProjectedSubgraph, branch.ProjectedSubgraph) ||
		!reflect.DeepEqual(replayed.Divergences, branch.Divergences) {
		t.Errorf("replayed branch differs from the forked branch:\ngot  %+v\nwant %+v", replayed, branch)
	}
}

func TestParseBranchID_Invalid(t *testing.T) {
	for _, id := range []string{
		"", "demo", "bash@0a0b", "block_tool:@0a0b", "unknown:bash@0a0b", "block_tool:bash@",
		"block_tool:bash|@0a0b", "block_tool:a|b|c@0a0b",
	} {
		if _, _, err := ParseBranchID(id); err == nil {
			t.Errorf("ParseBranchID(%q) should error", id)
		}
	}
}

func TestBranch_MarshalJSONReadable(t *testing.T) {
	tr := loadSample(t)
	snap, err := Snapshot(tr, "0a0b0c0d0e0f0a0b")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	branch, err := Project(tr, snap, Mutation{Kind: MutationBlockTool, Payload: []byte("bash")})
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	b, err := json.Marshal(branch)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var decoded struct {
		ID       string `json:"id"`
		Mutation struct {
			Kind    string `json:"kind"`
			Payload string `json:"payload"`
		} `json:"mutation"`
		Divergences []struct {
			SpanID      string `json:"span_id"`
			Kind        string `json:"kind"`
			NeedsReExec bool   `json:"needs_re_exec"`
		} `json:"divergences"`
	}
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("Unmarshal branch JSON: %v (%s)", err, b)
	}
	if decoded.ID != branch.ID || decoded.Mutation.Kind != "block_tool" || decoded.Mutation.Payload != "bash" {
		t.Errorf("decoded branch = %+v, want id/mutation block_tool bash", decoded)
	}
	if len(decoded.Divergences) != 1 || decoded.Divergences[0].Kind != "removed" || decoded.Divergences[0].NeedsReExec {
		t.Errorf("decoded divergences = %+v, want one removed with needs_re_exec=false", decoded.Divergences)
	}
}
