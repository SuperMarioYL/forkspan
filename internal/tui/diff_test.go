package tui

import (
	"strings"
	"testing"

	"github.com/SuperMarioYL/forkspan/internal/fork"
	"github.com/SuperMarioYL/forkspan/internal/ingest"
	tea "github.com/charmbracelet/bubbletea"
)

const tuiSamplePath = "../../testdata/sample-compromised-trace.json"

func loadTuiSample(t *testing.T) *ingest.Tree {
	t.Helper()
	tr, err := ingest.LoadFile(tuiSamplePath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	return tr
}

func key(s string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func TestDiffView_RenderFromBranch(t *testing.T) {
	tr := loadTuiSample(t)
	snap, err := fork.Snapshot(tr, "0a0b0c0d0e0f0a0b")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	branch, err := fork.Project(tr, snap, fork.Mutation{Kind: fork.MutationBlockTool, Payload: []byte("bash")})
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	out := NewDiffView(branch).Render()
	for _, want := range []string{
		"RECORDED",
		"COUNTERFACTUAL",
		"1112131415161718  bash  OK",
		"2122232425262728  http  OK",
		"- removed needs_re_exec=false",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("DiffView.Render missing %q:\n%s", want, out)
		}
	}
}

func TestModel_ForkThenDiffKeys(t *testing.T) {
	tr := loadTuiSample(t)
	m := newModel(tr, tr.IntrusionSpan())

	// 'd' before forking explains how to fork instead of rendering an empty view.
	next, _ := m.Update(key("d"))
	if next.(*model).branch != nil {
		t.Fatal("'d' must not create a branch")
	}
	if !strings.Contains(next.(*model).flash, "press f") {
		t.Errorf("flash = %q, want guidance to press f", next.(*model).flash)
	}

	// 'f' forks at the marked intrusion span, blocking the first downstream tool.
	next, _ = m.Update(key("f"))
	m = next.(*model)
	if m.branch == nil {
		t.Fatalf("'f' did not create a branch (flash=%q)", m.flash)
	}
	if m.branch.ID != "block_tool:bash@0a0b0c0d0e0f0a0b" {
		t.Errorf("branch.ID = %q, want block_tool:bash@0a0b0c0d0e0f0a0b", m.branch.ID)
	}

	// 'd' opens the side-by-side diff; 'd' again returns to the tree.
	next, _ = m.Update(key("d"))
	m = next.(*model)
	view := m.View()
	for _, want := range []string{"recorded vs counterfactual", "RECORDED", "COUNTERFACTUAL", "needs_re_exec=false"} {
		if !strings.Contains(view, want) {
			t.Errorf("diff View missing %q:\n%s", want, view)
		}
	}
	next, _ = m.Update(key("d"))
	m = next.(*model)
	if view := m.View(); !strings.Contains(view, "recorded span tree") {
		t.Errorf("after second 'd' View should return to the tree:\n%s", view)
	}
}
