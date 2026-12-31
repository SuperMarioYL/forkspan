// Command forkspan is the entry point for the ForkSpan fork primitive.
//
// `forkspan inspect <trace.json>` loads an OTel-GenAI span export, renders the
// recorded span tree in a bubbletea navigator, lets the operator mark the
// intrusion span, and dumps the StateSnapshot.
//
// `forkspan fork` snapshots the recorded state at a span and projects a
// counterfactual mutation (block_tool / redact_payload / harden_policy) over
// the downstream tool-call subgraph; `forkspan diff` and `forkspan replay`
// render the recorded-vs-counterfactual diff with NeedsReExec flags;
// `forkspan export` emits the branch JSON; `forkspan demo` reproduces the full
// flow on the bundled sample trace.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/SuperMarioYL/forkspan/internal/fork"
	"github.com/SuperMarioYL/forkspan/internal/ingest"
	"github.com/SuperMarioYL/forkspan/internal/tui"
	"github.com/spf13/cobra"
)

var version = "v0.12.0"

// defaultTracePath is the bundled synthetic compromised-agent trace used when
// fork/diff/replay/export/demo are invoked without an explicit trace path.
const defaultTracePath = "assets/sample-compromised-trace.json"

func main() {
	if err := newRoot().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "forkspan:", err)
		os.Exit(1)
	}
}

func newRoot() *cobra.Command {
	root := &cobra.Command{
		Use:   "forkspan",
		Short: "Fork an agent run compromised mid-run — replay counterfactuals over OTel-GenAI spans",
		Long: `ForkSpan is a first-class fork primitive for agent runs compromised mid-run.

It snapshots the recorded state at the intrusion span (over OTel-GenAI spans)
so an operator can inspect + counterfactually replay from a fork point without
killing the run and losing the causal chain.

` + "`forkspan inspect`" + ` loads a recorded OTLP-GenAI JSON export, renders the span
tree, and dumps the StateSnapshot at any span. ` + "`forkspan fork`" + ` applies a
counterfactual mutation to that snapshot and projects the downstream tool-call
subgraph; ` + "`forkspan diff`" + ` / ` + "`forkspan replay`" + ` render the side-by-side recorded
vs counterfactual subgraph with NeedsReExec flags. Projection is structural over
the recorded spans — ForkSpan never re-executes the LLM or a tool; uncertain
divergences are flagged instead of silently claimed.`,
		Version: version,
	}
	root.AddCommand(newInspectCmd(), newForkCmd(), newDiffCmd(), newReplayCmd(), newExportCmd(), newDemoCmd())
	return root
}

// newInspectCmd implements the m1 navigator.
func newInspectCmd() *cobra.Command {
	var (
		snapshotID string
		asJSON     bool
		outPath    string
		listTree   bool
	)
	c := &cobra.Command{
		Use:   "inspect <trace.json>",
		Short: "Load a recorded OTel-GenAI trace, navigate the span tree, dump a StateSnapshot",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			tree, err := ingest.LoadFile(args[0])
			if err != nil {
				return err
			}
			if len(tree.Spans) == 0 {
				return fmt.Errorf("no spans in %s", args[0])
			}

			// Non-interactive tree-list path (--list / --print-tree): print the
			// recorded span tree to stdout and exit 0 WITHOUT launching the
			// bubbletea TUI, so CI/scripts can discover span IDs (incl. the
			// pre-marked intrusion span) to feed `inspect -s <id> --json`.
			if listTree {
				// --list returns before the snapshot branch, so any snapshot
				// output flag would be silently discarded. Reject the
				// combination instead of reporting a success that wrote nothing.
				var conflicts []string
				if snapshotID != "" {
					conflicts = append(conflicts, "--snapshot/-s")
				}
				if asJSON {
					conflicts = append(conflicts, "--json")
				}
				if outPath != "" {
					conflicts = append(conflicts, "--out/-o")
				}
				if len(conflicts) > 0 {
					return fmt.Errorf("--list cannot be combined with %s", strings.Join(conflicts, ", "))
				}
				fmt.Fprint(cmd.OutOrStdout(), tui.RenderTree(tree))
				return nil
			}

			// Non-interactive snapshot dump path (the m1 "dump to stdout").
			if snapshotID != "" {
				// Resolve the destination once and drive the print branch on the
				// RESOLVED destination, not on --json alone: --json means stdout,
				// an explicit --out is honored under --json (file + stdout), and
				// an explicit `-o -` is the same stdout destination the resolver
				// already reserves for --json — without this it resolved to "-",
				// DumpSnapshot wrote nothing, and the summary line claimed a file
				// that does not exist. The default path still writes
				// forkspan-snapshot.json and prints only the summary.
				resolved := snapshotOutPath(asJSON, outPath)
				b, err := tui.DumpSnapshot(tree, canonicalSpanID(snapshotID), resolved)
				if err != nil {
					return err
				}
				if asJSON || resolved == "-" {
					fmt.Fprintln(cmd.OutOrStdout(), string(b))
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "snapshot written → %s\n", resolved)
				}
				return nil
			}

			// --json/--out only make sense with an explicit fork point. Falling
			// through to the navigator would silently drop them (the TUI writes
			// to its own default path), so report the missing flag instead.
			if asJSON || outPath != "" {
				return fmt.Errorf("--json/--out require --snapshot/-s (use --list for the non-interactive tree)")
			}

			// Interactive navigator.
			fmt.Fprintf(cmd.ErrOrStderr(), "loaded %d spans from %s — opening navigator (forkspan.intrusion pre-mark: %s)\n",
				len(tree.Spans), args[0], markLabel(tree.IntrusionSpan()))
			return tui.Run(tree)
		},
	}
	c.Flags().StringVarP(&snapshotID, "snapshot", "s", "", "dump the StateSnapshot at this span id (non-interactive)")
	c.Flags().BoolVar(&asJSON, "json", false, "emit the snapshot as JSON to stdout (requires --snapshot)")
	c.Flags().StringVarP(&outPath, "out", "o", "", "write the snapshot to this path (default: forkspan-snapshot.json; \"-\" = stdout)")
	c.Flags().BoolVarP(&listTree, "list", "l", false, "print the recorded span tree to stdout (non-interactive) and exit without the TUI")
	c.Flags().BoolVar(&listTree, "print-tree", false, "alias for --list")
	return c
}

// snapshotOutPath resolves where DumpSnapshot should write the snapshot JSON.
// An explicit --out always wins (so `--json -o <path>` writes the file AND
// echoes JSON to stdout). Without --out: --json dumps to stdout only ("-",
// no file); the plain default writes forkspan-snapshot.json. An explicit
// `-o -` resolves to that same "-" stdout sentinel.
func snapshotOutPath(asJSON bool, out string) string {
	if out != "" {
		return out
	}
	if asJSON {
		return "-" // stdout, no file
	}
	return "forkspan-snapshot.json"
}

// canonicalSpanID normalizes a user-supplied span id to the canonical lowercase
// form the span tree indexes. OTLP/JSON represents traceId/spanId as
// case-insensitive hex strings (the spec's own example id is uppercase), and
// convertSpanJSON lowercases them at the parse boundary, so a query copied from
// a spec-conforming export — or pasted with surrounding whitespace — must be
// normalized here or the lookup misses. This is the only place a non-canonical
// id can enter: --list output, TUI marks and the snapshot walks all use the
// canonical form.
func canonicalSpanID(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

// mutationFlags collects the counterfactual mutation flags shared by fork and
// diff.
type mutationFlags struct {
	blockTool     string
	redactPayload string
	hardenPolicy  string
	targetSpan    string
}

func (f *mutationFlags) register(c *cobra.Command) {
	c.Flags().StringVar(&f.blockTool, "block-tool", "", "block this downstream tool call in the counterfactual branch")
	c.Flags().StringVar(&f.redactPayload, "redact-payload", "", "redact this text from matching downstream tool-call payloads")
	c.Flags().StringVar(&f.hardenPolicy, "harden-policy", "", "block this downstream tool call via a hardened policy (status BLOCKED)")
	c.Flags().StringVar(&f.targetSpan, "target-span", "", "pin the mutation to this span id")
}

func (f *mutationFlags) mutation() (fork.Mutation, error) {
	set := 0
	if f.blockTool != "" {
		set++
	}
	if f.redactPayload != "" {
		set++
	}
	if f.hardenPolicy != "" {
		set++
	}
	if set != 1 {
		return fork.Mutation{}, fmt.Errorf("exactly one of --block-tool, --redact-payload or --harden-policy is required")
	}
	switch {
	case f.blockTool != "":
		return fork.Mutation{Kind: fork.MutationBlockTool, TargetSpanID: f.targetSpan, Payload: []byte(f.blockTool)}, nil
	case f.redactPayload != "":
		return fork.Mutation{Kind: fork.MutationRedactPayload, TargetSpanID: f.targetSpan, Payload: []byte(f.redactPayload)}, nil
	default:
		return fork.Mutation{Kind: fork.MutationHardenPolicy, TargetSpanID: f.targetSpan, Payload: []byte(f.hardenPolicy)}, nil
	}
}

// resolveTracePath returns the explicit trace path when given, otherwise the
// bundled sample trace (falling back to the testdata copy when the repo layout
// differs). A missing trace fails loudly with the path it tried.
func resolveTracePath(args []string) (string, error) {
	if len(args) > 0 {
		if _, err := os.Stat(args[0]); err != nil {
			return "", fmt.Errorf("trace file %s: %w", args[0], err)
		}
		return args[0], nil
	}
	candidates := []string{defaultTracePath, "testdata/sample-compromised-trace.json"}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("no trace given and bundled sample %s not found; pass a trace path", defaultTracePath)
}

func loadTrace(path string) (*ingest.Tree, error) {
	tree, err := ingest.LoadFile(path)
	if err != nil {
		return nil, err
	}
	if len(tree.Spans) == 0 {
		return nil, fmt.Errorf("no spans in %s", path)
	}
	return tree, nil
}

// projectBranch loads the trace, snapshots at spanID and projects mutation.
func projectBranch(path, spanID string, m fork.Mutation) (fork.Branch, error) {
	tree, err := loadTrace(path)
	if err != nil {
		return fork.Branch{}, err
	}
	snap, err := fork.Snapshot(tree, canonicalSpanID(spanID))
	if err != nil {
		return fork.Branch{}, err
	}
	return fork.Project(tree, snap, m)
}

// replayBranch reconstructs a branch from its stateless id.
func replayBranch(path, branchID string) (fork.Branch, error) {
	atSpanID, m, err := fork.ParseBranchID(branchID)
	if err != nil {
		return fork.Branch{}, err
	}
	return projectBranch(path, atSpanID, m)
}

func printBranchJSON(cmd *cobra.Command, branch fork.Branch) error {
	b, err := json.Marshal(branch)
	if err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), string(b))
	return nil
}

// printBranchSummary renders the fork command's non-interactive summary: the
// branch id, the mutation, the recorded and projected downstream tool-call
// subgraphs, and each divergence with its NeedsReExec flag.
func printBranchSummary(cmd *cobra.Command, branch fork.Branch) {
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "branch: %s\n", branch.ID)
	fmt.Fprintf(out, "at_span: %s\n", branch.Parent.AtSpanID)
	fmt.Fprintf(out, "mutation: %s %s\n", branch.Mutation.Kind, mutationTargetLabel(branch.Mutation))
	fmt.Fprintf(out, "recorded downstream tool calls:\n%s", renderSpans(branch.RecordedSubgraph))
	fmt.Fprintf(out, "projected downstream tool calls:\n%s", renderSpans(branch.ProjectedSubgraph))
	fmt.Fprintln(out, "divergences:")
	if len(branch.Divergences) == 0 {
		fmt.Fprintln(out, "  (none)")
		return
	}
	for _, d := range branch.Divergences {
		fmt.Fprintf(out, "  %s kind=%s recorded=%s projected=%s NeedsReExec=%t\n",
			d.SpanID, d.Kind, dash(d.RecordedToolCall), dash(d.ProjectedToolCall), d.NeedsReExec)
	}
}

func renderSpans(spans []ingest.Span) string {
	if len(spans) == 0 {
		return "  (none)\n"
	}
	var b strings.Builder
	for _, s := range spans {
		fmt.Fprintf(&b, "  %s  %s  status=%s\n", s.SpanID, s.ToolLabel(), s.Status)
	}
	return b.String()
}

// mutationTargetLabel names what a mutation applies to in the fork summary.
// redact_payload is labelled with its redaction text even when --target-span
// pins the span, because the text is what the operator asked to redact (the
// span pin is shown alongside it).
func mutationTargetLabel(m fork.Mutation) string {
	if m.Kind == fork.MutationRedactPayload && len(m.Payload) > 0 {
		if m.TargetSpanID != "" {
			return fmt.Sprintf("%s (target span %s)", m.Payload, m.TargetSpanID)
		}
		return string(m.Payload)
	}
	if m.TargetSpanID != "" {
		return m.TargetSpanID
	}
	return string(m.Payload)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// newForkCmd snapshots the recorded state at --span and projects the
// counterfactual mutation over the downstream tool-call subgraph.
func newForkCmd() *cobra.Command {
	var (
		spanID  string
		asJSON  bool
		mutFlag mutationFlags
	)
	c := &cobra.Command{
		Use:   "fork [trace.json]",
		Short: "Snapshot the recorded state at a span and project a counterfactual branch",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(spanID) == "" {
				return fmt.Errorf("--span <id> is required (discover ids with `forkspan inspect <trace> --list`)")
			}
			m, err := mutFlag.mutation()
			if err != nil {
				return err
			}
			path, err := resolveTracePath(args)
			if err != nil {
				return err
			}
			branch, err := projectBranch(path, spanID, m)
			if err != nil {
				return err
			}
			if asJSON {
				return printBranchJSON(cmd, branch)
			}
			printBranchSummary(cmd, branch)
			return nil
		},
	}
	c.Flags().StringVar(&spanID, "span", "", "snapshot the StateSnapshot at this span id")
	c.Flags().BoolVar(&asJSON, "json", false, "emit the projected branch as JSON")
	mutFlag.register(c)
	return c
}

// newDiffCmd projects a counterfactual branch and renders the side-by-side
// recorded-vs-counterfactual tool-call subgraph with divergence highlights and
// NeedsReExec flags.
func newDiffCmd() *cobra.Command {
	var (
		spanID  string
		asJSON  bool
		mutFlag mutationFlags
	)
	c := &cobra.Command{
		Use:   "diff [trace.json]",
		Short: "Render the recorded-vs-counterfactual tool-call subgraph side by side",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(spanID) == "" {
				return fmt.Errorf("--span <id> is required (discover ids with `forkspan inspect <trace> --list`)")
			}
			m, err := mutFlag.mutation()
			if err != nil {
				return err
			}
			path, err := resolveTracePath(args)
			if err != nil {
				return err
			}
			branch, err := projectBranch(path, spanID, m)
			if err != nil {
				return err
			}
			if asJSON {
				return printBranchJSON(cmd, branch)
			}
			fmt.Fprint(cmd.OutOrStdout(), tui.NewDiffView(branch).Render())
			return nil
		},
	}
	c.Flags().StringVar(&spanID, "span", "", "snapshot the StateSnapshot at this span id")
	c.Flags().BoolVar(&asJSON, "json", false, "emit the projected branch as JSON")
	mutFlag.register(c)
	return c
}

// newReplayCmd reconstructs a counterfactual branch from its id and renders
// the side-by-side recorded-vs-counterfactual diff.
func newReplayCmd() *cobra.Command {
	var (
		branchID string
		asJSON   bool
	)
	c := &cobra.Command{
		Use:   "replay [trace.json]",
		Short: "Replay a counterfactual branch and render the recorded-vs-projected diff",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(branchID) == "" {
				return fmt.Errorf("--branch <id> is required (copy the id printed by `forkspan fork`)")
			}
			path, err := resolveTracePath(args)
			if err != nil {
				return err
			}
			branch, err := replayBranch(path, strings.TrimSpace(branchID))
			if err != nil {
				return err
			}
			if asJSON {
				return printBranchJSON(cmd, branch)
			}
			fmt.Fprint(cmd.OutOrStdout(), tui.NewDiffView(branch).Render())
			return nil
		},
	}
	c.Flags().StringVar(&branchID, "branch", "", "replay the counterfactual branch with this id")
	c.Flags().BoolVar(&asJSON, "json", false, "emit the projected branch as JSON")
	return c
}

// newExportCmd emits a counterfactual branch as JSON for sharing.
func newExportCmd() *cobra.Command {
	var (
		branchID string
		asJSON   bool
	)
	c := &cobra.Command{
		Use:   "export [trace.json]",
		Short: "Emit a counterfactual branch as JSON for sharing",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(branchID) == "" {
				return fmt.Errorf("--branch <id> is required (copy the id printed by `forkspan fork`)")
			}
			path, err := resolveTracePath(args)
			if err != nil {
				return err
			}
			branch, err := replayBranch(path, strings.TrimSpace(branchID))
			if err != nil {
				return err
			}
			b, err := json.MarshalIndent(branch, "", "  ")
			if err != nil {
				return err
			}
			_ = asJSON // export is always JSON; --json is accepted for the documented invocation
			fmt.Fprintln(cmd.OutOrStdout(), string(b))
			return nil
		},
	}
	c.Flags().StringVar(&branchID, "branch", "", "export the counterfactual branch with this id")
	c.Flags().BoolVar(&asJSON, "json", false, "emit JSON (default; accepted for the documented invocation)")
	return c
}

// newDemoCmd reproduces the full inspect -> snapshot -> fork -> diff flow on the
// bundled sample compromised-agent trace in one non-interactive shot. Pass
// --tui to open the interactive navigator instead.
func newDemoCmd() *cobra.Command {
	var (
		tracePath string
		openTUI   bool
	)
	c := &cobra.Command{
		Use:   "demo",
		Short: "Reproduce the full inspect, snapshot, fork and diff flow on the bundled sample trace",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			args := []string{}
			if tracePath != "" {
				args = []string{tracePath}
			}
			path, err := resolveTracePath(args)
			if err != nil {
				return err
			}
			tree, err := loadTrace(path)
			if err != nil {
				return err
			}
			if openTUI {
				return tui.Run(tree)
			}
			return runDemo(cmd, tree)
		},
	}
	c.Flags().StringVar(&tracePath, "trace", "", "path to an OTLP-JSON trace (default: the bundled sample trace)")
	c.Flags().BoolVar(&openTUI, "tui", false, "open the interactive navigator instead of printing the flow")
	return c
}

func runDemo(cmd *cobra.Command, tree *ingest.Tree) error {
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, "== recorded span tree ==")
	fmt.Fprint(out, tui.RenderTree(tree))

	intrusion := tree.IntrusionSpan()
	if intrusion == "" {
		return fmt.Errorf("demo trace has no pre-marked intrusion span (forkspan.intrusion)")
	}
	snap, err := fork.Snapshot(tree, intrusion)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\n== state snapshot at intrusion span %s ==\n", intrusion)
	fmt.Fprintf(out, "reached spans: %d, reachable tool calls: %d\n",
		len(snap.ReachedSpans), len(snap.ReachableToolCalls))
	if len(snap.ReachableToolCalls) == 0 {
		return fmt.Errorf("demo trace has no downstream tool call to block")
	}
	tool := tree.Get(snap.ReachableToolCalls[0])
	if tool == nil {
		return fmt.Errorf("demo: reachable tool call %s missing from tree", snap.ReachableToolCalls[0])
	}
	target := tool.ToolLabel()
	mutation := fork.Mutation{Kind: fork.MutationBlockTool, Payload: []byte(target)}
	branch, err := fork.Project(tree, snap, mutation)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\n== counterfactual branch ==\nbranch: %s\nmutation: block_tool %s\n", branch.ID, target)
	fmt.Fprintln(out, "\n== recorded vs counterfactual tool-call subgraph ==")
	fmt.Fprint(out, tui.NewDiffView(branch).Render())
	return nil
}

func markLabel(id string) string {
	if id == "" {
		return "none"
	}
	return id
}
