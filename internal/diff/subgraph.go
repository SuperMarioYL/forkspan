// Package diff renders the tool-call subgraph and the recorded vs.
// counterfactual divergence. Subgraph extracts the downstream tool-call slice
// of a recorded span tree; Diff aligns a recorded subgraph with a projected
// counterfactual subgraph and classifies each divergence; RenderSideBySide
// formats the two columns with divergence highlights and NeedsReExec flags.
package diff

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/SuperMarioYL/forkspan/internal/ingest"
)

// DivKind classifies a divergence between a recorded tool-call and its
// counterfactual projection.
type DivKind int

const (
	DivAdded DivKind = iota + 1
	DivRemoved
	DivMutated
)

// String renders a DivKind for display.
func (k DivKind) String() string {
	switch k {
	case DivAdded:
		return "added"
	case DivRemoved:
		return "removed"
	case DivMutated:
		return "mutated"
	}
	return "unknown"
}

// MarshalJSON renders a DivKind as its string form ("removed", "added",
// "mutated") so exported branches are readable without a lookup table.
func (k DivKind) MarshalJSON() ([]byte, error) {
	return json.Marshal(k.String())
}

// Divergence is a single recorded-vs-projected difference. NeedsReExec is the
// honesty seam: where structural projection is uncertain, ForkSpan flags it
// rather than claiming counterfactual execution it does not perform.
type Divergence struct {
	SpanID            string  `json:"span_id"`
	RecordedToolCall  string  `json:"recorded_tool_call"`
	ProjectedToolCall string  `json:"projected_tool_call"`
	Kind              DivKind `json:"kind"`
	NeedsReExec       bool    `json:"needs_re_exec"`
}

// Subgraph extracts the downstream tool-call subgraph rooted at fromSpanID:
// every Role==Tool span reachable from fromSpanID's descendants, in start
// order. This is the slice the m1 navigator renders and the slice a
// counterfactual (m2) projects + diffs against.
func Subgraph(tree *ingest.Tree, fromSpanID string) []ingest.Span {
	if tree == nil || tree.Get(fromSpanID) == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []ingest.Span
	var walk func(id string)
	walk = func(id string) {
		for _, cid := range tree.Children(id) {
			if seen[cid] {
				continue
			}
			seen[cid] = true
			c := tree.Get(cid)
			if c == nil {
				continue
			}
			if c.IsToolCall() {
				out = append(out, *c)
			}
			walk(cid)
		}
	}
	walk(fromSpanID)
	sort.SliceStable(out, func(i, j int) bool { return ingest.LessSpan(out[i], out[j]) })
	return out
}

// RenderSubgraph formats a tool-call subgraph as one line per span, used by
// the non-interactive `inspect` output and the demo.
func RenderSubgraph(spans []ingest.Span) string {
	if len(spans) == 0 {
		return "(no downstream tool calls)"
	}
	var b []byte
	for _, s := range spans {
		tool := s.ToolName
		if tool == "" {
			tool = s.Name
		}
		line := fmt.Sprintf("  %s  %s  status=%s  dur=%s\n", s.SpanID, tool, s.Status, s.Duration())
		b = append(b, []byte(line)...)
	}
	return string(b)
}

// Diff aligns the recorded tool-call subgraph with the projected
// counterfactual subgraph by span id and classifies every difference:
//
//   - recorded but not projected -> DivRemoved (the tool call did not run)
//   - projected but not recorded -> DivAdded (a new call the projection added)
//   - present in both but with a different tool label, payload or status ->
//     DivMutated
//
// NeedsReExec is the honesty seam: a mutated span's changed payload or status
// may alter the model's downstream choices, so DivMutated/DivAdded default to
// NeedsReExec=true; a plain removal is structurally certain (the call was
// blocked) and defaults to false. fork.Project raises a cascade removal to
// true when a blocked call's descendants disappear with it.
func Diff(recorded, projected []ingest.Span) ([]Divergence, error) {
	out := make([]Divergence, 0)
	projectedByID := make(map[string]ingest.Span, len(projected))
	for _, p := range projected {
		projectedByID[p.SpanID] = p
	}
	seen := make(map[string]bool, len(recorded))
	for _, r := range recorded {
		seen[r.SpanID] = true
		p, ok := projectedByID[r.SpanID]
		if !ok {
			out = append(out, Divergence{
				SpanID:           r.SpanID,
				RecordedToolCall: r.ToolLabel(),
				Kind:             DivRemoved,
			})
			continue
		}
		if d, mutated := mutatedDivergence(r, p); mutated {
			out = append(out, d)
		}
	}
	for _, p := range projected {
		if seen[p.SpanID] {
			continue
		}
		out = append(out, Divergence{
			SpanID:            p.SpanID,
			ProjectedToolCall: p.ToolLabel(),
			Kind:              DivAdded,
			NeedsReExec:       true,
		})
	}
	return out, nil
}

// mutatedDivergence compares one recorded span with its projected counterpart.
// The projected label carries a short suffix describing the mutation so the
// divergence is readable without the full span payloads.
func mutatedDivergence(recorded, projected ingest.Span) (Divergence, bool) {
	labelChanged := recorded.ToolLabel() != projected.ToolLabel()
	inputChanged := recorded.Input != projected.Input
	outputChanged := recorded.Output != projected.Output
	statusChanged := recorded.Status.Code != projected.Status.Code ||
		recorded.Status.Message != projected.Status.Message
	if !labelChanged && !inputChanged && !outputChanged && !statusChanged {
		return Divergence{}, false
	}
	projectedLabel := projected.ToolLabel()
	switch {
	case statusChanged && projected.Status.Code == ingest.StatusBlocked:
		projectedLabel += " [blocked]"
	case inputChanged || outputChanged:
		projectedLabel += " [redacted]"
	case statusChanged:
		projectedLabel += " [" + projected.Status.String() + "]"
	default:
		projectedLabel += " [mutated]"
	}
	return Divergence{
		SpanID:            recorded.SpanID,
		RecordedToolCall:  recorded.ToolLabel(),
		ProjectedToolCall: projectedLabel,
		Kind:              DivMutated,
		NeedsReExec:       true,
	}, true
}

// RenderSideBySide formats the recorded and counterfactual subgraphs in two
// columns aligned by span id, with a divergence column that highlights
// removed (-), added (+) and mutated (~) spans and their NeedsReExec flags.
// Mutated payloads are spelled out below the table so a redaction can be read
// against the recorded trigger text.
func RenderSideBySide(recorded, projected []ingest.Span, divergences []Divergence) string {
	divBySpan := make(map[string]Divergence, len(divergences))
	for _, d := range divergences {
		divBySpan[d.SpanID] = d
	}
	recordedByID := make(map[string]ingest.Span, len(recorded))
	for _, s := range recorded {
		recordedByID[s.SpanID] = s
	}
	projectedByID := make(map[string]ingest.Span, len(projected))
	for _, s := range projected {
		projectedByID[s.SpanID] = s
	}

	type row struct{ left, right, div string }
	rows := make([]row, 0, len(recorded)+len(projected))
	seen := make(map[string]bool, len(recorded))
	addRow := func(id string) {
		seen[id] = true
		r, hasRec := recordedByID[id]
		p, hasProj := projectedByID[id]
		left, right := "(none)", "(none)"
		if hasRec {
			left = spanCell(r)
		}
		if hasProj {
			right = spanCell(p)
		}
		div := ""
		if d, ok := divBySpan[id]; ok {
			div = fmt.Sprintf("%s %s NeedsReExec=%t", divMark(d.Kind), d.Kind, d.NeedsReExec)
		}
		rows = append(rows, row{left: left, right: right, div: div})
	}
	for _, s := range recorded {
		if !seen[s.SpanID] {
			addRow(s.SpanID)
		}
	}
	for _, s := range projected {
		if !seen[s.SpanID] {
			addRow(s.SpanID)
		}
	}

	leftW, rightW := len("RECORDED"), len("COUNTERFACTUAL")
	for _, r := range rows {
		if len(r.left) > leftW {
			leftW = len(r.left)
		}
		if len(r.right) > rightW {
			rightW = len(r.right)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-*s  %-*s  %s\n", leftW, "RECORDED", rightW, "COUNTERFACTUAL", "DIVERGENCE")
	fmt.Fprintf(&b, "%s  %s  %s\n", strings.Repeat("-", leftW), strings.Repeat("-", rightW), strings.Repeat("-", 10))
	if len(rows) == 0 {
		fmt.Fprintf(&b, "%-*s  %-*s  %s\n", leftW, "(no downstream tool calls)", rightW, "(no downstream tool calls)", "")
	}
	for _, r := range rows {
		fmt.Fprintf(&b, "%-*s  %-*s  %s\n", leftW, r.left, rightW, r.right, r.div)
	}

	for _, d := range divergences {
		if d.Kind != DivMutated {
			continue
		}
		r, hasRec := recordedByID[d.SpanID]
		p, hasProj := projectedByID[d.SpanID]
		if !hasRec || !hasProj {
			continue
		}
		if r.Input != p.Input {
			fmt.Fprintf(&b, "mutated %s input: %q -> %q\n", d.SpanID, r.Input, p.Input)
		}
		if r.Output != p.Output {
			fmt.Fprintf(&b, "mutated %s output: %q -> %q\n", d.SpanID, r.Output, p.Output)
		}
		if r.Status.Code != p.Status.Code || r.Status.Message != p.Status.Message {
			fmt.Fprintf(&b, "mutated %s status: %s -> %s\n", d.SpanID, r.Status.String(), p.Status.String())
		}
	}

	counts := map[DivKind]int{}
	needs := 0
	for _, d := range divergences {
		counts[d.Kind]++
		if d.NeedsReExec {
			needs++
		}
	}
	fmt.Fprintf(&b, "divergences: %d (removed %d, added %d, mutated %d); needs re-exec: %d\n",
		len(divergences), counts[DivRemoved], counts[DivAdded], counts[DivMutated], needs)
	return b.String()
}

func spanCell(s ingest.Span) string {
	cell := fmt.Sprintf("%s  %s", s.SpanID, s.ToolLabel())
	if s.Status.Code != ingest.StatusOK {
		cell += "  " + s.Status.String()
	}
	return cell
}

func divMark(k DivKind) string {
	switch k {
	case DivRemoved:
		return "-"
	case DivAdded:
		return "+"
	case DivMutated:
		return "~"
	}
	return "?"
}
