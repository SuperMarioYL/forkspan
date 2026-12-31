package fork

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/SuperMarioYL/forkspan/internal/diff"
	"github.com/SuperMarioYL/forkspan/internal/ingest"
)

// Branch is a counterfactual branch off a StateSnapshot: the parent
// snapshot, the mutation applied at the fork point, the recorded downstream
// tool-call subgraph, the structurally projected subgraph, and the
// divergences between them.
//
// Projection is structural over the recorded spans — ForkSpan does not re-run
// the LLM. Where structural projection is uncertain the divergence carries
// NeedsReExec=true instead of silently claiming counterfactual execution.
type Branch struct {
	// ID identifies the branch deterministically from the fork span and the
	// mutation (see BranchID), so `replay --branch <id>` and
	// `export --branch <id>` work without stored session state.
	ID                string            `json:"id"`
	Parent            StateSnapshot     `json:"parent"`
	Mutation          Mutation          `json:"mutation"`
	RecordedSubgraph  []ingest.Span     `json:"recorded_subgraph"`
	ProjectedSubgraph []ingest.Span     `json:"projected_subgraph"`
	Divergences       []diff.Divergence `json:"divergences"`
}

// branchIDFieldSep separates the payload and target-span fields of a branch id
// when a mutation carries both. url.QueryEscape escapes '|' as %7C, so the
// separator can never occur inside an escaped field.
const branchIDFieldSep = "|"

// BranchID renders a deterministic, stateless branch id from the fork span and
// mutation: "<kind>:<url-escaped-target>@<span-id>". A mutation that pins a
// TargetSpanID AND carries a Payload (redact_payload always does; block_tool /
// harden_policy do when both flags are given) encodes both as
// "<kind>:<escaped-payload>|<escaped-target-span>@<span-id>" — encoding only
// one of them would drop the redaction text (or the span pin) on replay.
// url.QueryEscape keeps payloads containing ':', '@', '|' or whitespace
// unambiguous.
func BranchID(atSpanID string, m Mutation) string {
	target := url.QueryEscape(mutationTarget(m))
	if m.TargetSpanID != "" && len(m.Payload) > 0 {
		target = url.QueryEscape(string(m.Payload)) + branchIDFieldSep + url.QueryEscape(m.TargetSpanID)
	}
	return fmt.Sprintf("%s:%s@%s", m.Kind, target, atSpanID)
}

// ParseBranchID decodes the id produced by BranchID back into the fork span
// and the mutation, so the stateless replay/export commands can reconstruct
// the branch from a trace file.
func ParseBranchID(id string) (atSpanID string, m Mutation, err error) {
	const want = "want kind:target@spanid or kind:payload|targetspan@spanid"
	at := strings.LastIndex(id, "@")
	if at <= 0 || at == len(id)-1 {
		return "", Mutation{}, fmt.Errorf("fork: invalid branch id %q (%s)", id, want)
	}
	spec, span := id[:at], id[at+1:]
	colon := strings.Index(spec, ":")
	if colon <= 0 {
		return "", Mutation{}, fmt.Errorf("fork: invalid branch id %q (%s)", id, want)
	}
	kindStr, encoded := spec[:colon], spec[colon+1:]
	fields := strings.Split(encoded, branchIDFieldSep)
	if len(fields) > 2 {
		return "", Mutation{}, fmt.Errorf("fork: invalid branch id %q: too many fields", id)
	}
	payload, err := url.QueryUnescape(fields[0])
	if err != nil {
		return "", Mutation{}, fmt.Errorf("fork: invalid branch id %q: %v", id, err)
	}
	if payload == "" {
		return "", Mutation{}, fmt.Errorf("fork: invalid branch id %q: empty mutation target", id)
	}
	targetSpan := ""
	if len(fields) == 2 {
		targetSpan, err = url.QueryUnescape(fields[1])
		if err != nil {
			return "", Mutation{}, fmt.Errorf("fork: invalid branch id %q: %v", id, err)
		}
		if targetSpan == "" {
			return "", Mutation{}, fmt.Errorf("fork: invalid branch id %q: empty target span", id)
		}
	}
	var kind MutationKind
	switch kindStr {
	case MutationBlockTool.String():
		kind = MutationBlockTool
	case MutationRedactPayload.String():
		kind = MutationRedactPayload
	case MutationHardenPolicy.String():
		kind = MutationHardenPolicy
	default:
		return "", Mutation{}, fmt.Errorf("fork: invalid branch id %q: unknown mutation kind %q", id, kindStr)
	}
	return span, Mutation{Kind: kind, TargetSpanID: targetSpan, Payload: []byte(payload)}, nil
}

// Project applies a mutation to a StateSnapshot and projects the downstream
// tool-call subgraph. The recorded subgraph is the reachable Role==Tool slice
// below the snapshot span; the projected subgraph is the same slice with the
// mutation applied:
//
//   - block_tool: the matching tool call is removed (DivRemoved,
//     NeedsReExec=false — a blocked call deterministically did not run).
//     Tool calls nested below the blocked span disappear with it, flagged
//     NeedsReExec=true because whether the agent would have taken another
//     path requires re-execution.
//   - redact_payload: every matching occurrence of the payload text in a
//     tool call's input/output is replaced with "[REDACTED]" (DivMutated,
//     NeedsReExec=true — the redacted payload may change the model's choices).
//   - harden_policy: the matching tool call stays visible but its status is
//     set to the synthetic BLOCKED value (DivMutated, NeedsReExec=true —
//     policy enforcement may change the agent's plan).
//
// A mutation that matches no downstream tool call returns an error naming the
// mutation and target rather than silently projecting an unchanged branch.
func Project(tree *ingest.Tree, snap StateSnapshot, mutation Mutation) (Branch, error) {
	if tree == nil {
		return Branch{}, fmt.Errorf("fork: nil span tree")
	}
	if snap.AtSpanID == "" {
		return Branch{}, fmt.Errorf("fork: empty snapshot span id")
	}
	if tree.Get(snap.AtSpanID) == nil {
		return Branch{}, fmt.Errorf("fork: span %q not in tree", snap.AtSpanID)
	}
	recorded := diff.Subgraph(tree, snap.AtSpanID)
	if recorded == nil {
		recorded = make([]ingest.Span, 0)
	}

	projected, cascaded, err := applyMutation(tree, snap.AtSpanID, recorded, mutation)
	if err != nil {
		return Branch{}, err
	}
	divergences, err := diff.Diff(recorded, projected)
	if err != nil {
		return Branch{}, err
	}
	// A blocked span's descendants are removed with it, but unlike the direct
	// block that cascade is not structurally certain: the agent might have
	// chosen another path. Raise those removals to NeedsReExec=true.
	if len(cascaded) > 0 {
		for i := range divergences {
			if divergences[i].Kind == diff.DivRemoved && cascaded[divergences[i].SpanID] {
				divergences[i].NeedsReExec = true
			}
		}
	}
	return Branch{
		ID:                BranchID(snap.AtSpanID, mutation),
		Parent:            snap,
		Mutation:          mutation,
		RecordedSubgraph:  recorded,
		ProjectedSubgraph: projected,
		Divergences:       divergences,
	}, nil
}

// Branches enumerates the counterfactual branches off a snapshot given a set
// of candidate mutations, in the order given.
func Branches(tree *ingest.Tree, snap StateSnapshot, mutations []Mutation) ([]Branch, error) {
	branches := make([]Branch, 0, len(mutations))
	for _, m := range mutations {
		b, err := Project(tree, snap, m)
		if err != nil {
			return nil, err
		}
		branches = append(branches, b)
	}
	return branches, nil
}

// mutationTarget returns the span id, tool name or redaction text a mutation
// applies to.
func mutationTarget(m Mutation) string {
	if m.TargetSpanID != "" {
		return m.TargetSpanID
	}
	return string(m.Payload)
}

// applyMutation returns the projected subgraph plus the set of span ids that
// disappeared only because an ancestor was blocked (the uncertain cascade).
func applyMutation(tree *ingest.Tree, atSpanID string, recorded []ingest.Span, m Mutation) ([]ingest.Span, map[string]bool, error) {
	switch m.Kind {
	case MutationBlockTool:
		return applyBlockTool(tree, atSpanID, recorded, m)
	case MutationRedactPayload:
		return applyRedactPayload(recorded, m)
	case MutationHardenPolicy:
		return applyHardenPolicy(recorded, m)
	default:
		return nil, nil, fmt.Errorf("fork: unknown mutation kind %d", m.Kind)
	}
}

func applyBlockTool(tree *ingest.Tree, atSpanID string, recorded []ingest.Span, m Mutation) ([]ingest.Span, map[string]bool, error) {
	target := mutationTarget(m)
	if target == "" {
		return nil, nil, fmt.Errorf("fork: block_tool requires a tool name or span id")
	}
	blocked := make(map[string]bool)
	for _, s := range recorded {
		if matchesTarget(s, target) {
			blocked[s.SpanID] = true
		}
	}
	if len(blocked) == 0 {
		return nil, nil, fmt.Errorf("fork: block_tool: no downstream tool call matches %q", target)
	}
	projected := make([]ingest.Span, 0, len(recorded))
	cascaded := make(map[string]bool)
	for _, s := range recorded {
		if blocked[s.SpanID] {
			continue
		}
		if blockedAncestor(tree, atSpanID, s.SpanID, blocked) {
			cascaded[s.SpanID] = true
			continue
		}
		projected = append(projected, s)
	}
	return projected, cascaded, nil
}

func applyRedactPayload(recorded []ingest.Span, m Mutation) ([]ingest.Span, map[string]bool, error) {
	payload := string(m.Payload)
	if payload == "" {
		return nil, nil, fmt.Errorf("fork: redact_payload requires the payload text to redact")
	}
	const marker = "[REDACTED]"
	projected := make([]ingest.Span, 0, len(recorded))
	matched := 0
	for _, s := range recorded {
		if m.TargetSpanID != "" && s.SpanID != m.TargetSpanID {
			projected = append(projected, s)
			continue
		}
		changed := false
		if strings.Contains(s.Input, payload) {
			s.Input = strings.ReplaceAll(s.Input, payload, marker)
			changed = true
		}
		if strings.Contains(s.Output, payload) {
			s.Output = strings.ReplaceAll(s.Output, payload, marker)
			changed = true
		}
		if changed {
			matched++
		}
		projected = append(projected, s)
	}
	if matched == 0 {
		return nil, nil, fmt.Errorf("fork: redact_payload: no downstream tool call payload contains %q", payload)
	}
	return projected, nil, nil
}

func applyHardenPolicy(recorded []ingest.Span, m Mutation) ([]ingest.Span, map[string]bool, error) {
	target := mutationTarget(m)
	if target == "" {
		return nil, nil, fmt.Errorf("fork: harden_policy requires a tool name or span id")
	}
	projected := make([]ingest.Span, 0, len(recorded))
	matched := 0
	for _, s := range recorded {
		if matchesTarget(s, target) {
			s.Status = ingest.Status{
				Code:    ingest.StatusBlocked,
				Message: "blocked by hardened policy",
			}
			matched++
		}
		projected = append(projected, s)
	}
	if matched == 0 {
		return nil, nil, fmt.Errorf("fork: harden_policy: no downstream tool call matches %q", target)
	}
	return projected, nil, nil
}

// matchesTarget reports whether a downstream tool span matches a mutation
// target written as a span id, tool name or span name.
func matchesTarget(s ingest.Span, target string) bool {
	return s.SpanID == target || s.ToolName == target || s.Name == target
}

// blockedAncestor reports whether any ancestor of spanID (up to the snapshot
// span) is in blocked. A seen set bounds the walk against cyclic parent links.
func blockedAncestor(tree *ingest.Tree, atSpanID, spanID string, blocked map[string]bool) bool {
	seen := map[string]bool{spanID: true}
	for cur := tree.Get(spanID); cur != nil; cur = tree.Get(cur.ParentID) {
		if cur.ParentID == "" || cur.ParentID == atSpanID {
			return false
		}
		if blocked[cur.ParentID] {
			return true
		}
		if seen[cur.ParentID] {
			return false
		}
		seen[cur.ParentID] = true
	}
	return false
}
