package tui

import (
	"github.com/SuperMarioYL/forkspan/internal/diff"
	"github.com/SuperMarioYL/forkspan/internal/fork"
	"github.com/SuperMarioYL/forkspan/internal/ingest"
)

// DiffView is the side-by-side recorded-vs-counterfactual subgraph view. The
// navigator's 'd' key renders it after 'f' forks a branch at the marked span.
type DiffView struct {
	Recorded       []ingest.Span
	Counterfactual []ingest.Span
	Divergences    []diff.Divergence
}

// NewDiffView builds the diff view for a projected counterfactual branch.
func NewDiffView(branch fork.Branch) DiffView {
	return DiffView{
		Recorded:       branch.RecordedSubgraph,
		Counterfactual: branch.ProjectedSubgraph,
		Divergences:    branch.Divergences,
	}
}

// Render formats the recorded and counterfactual tool-call subgraphs in two
// columns aligned by span id, with divergence highlights and NeedsReExec
// flags.
func (v DiffView) Render() string {
	return diff.RenderSideBySide(v.Recorded, v.Counterfactual, v.Divergences)
}
