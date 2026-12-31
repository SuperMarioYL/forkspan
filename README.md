[简体中文](./README.zh-CN.md) · [Website](https://forkspan.lei6393.com) · [GitHub](https://github.com/SuperMarioYL/forkspan)

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="./assets/presentation/hero-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="./assets/presentation/hero-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="./assets/presentation/hero-dark.svg">
  <img src="./assets/presentation/hero-light.svg" width="960" alt="Hero diagram">
</picture>

# forkspan

**Fork an agent run compromised mid-run.**

ForkSpan loads recorded OTLP GenAI spans into a navigable tree, snapshots the state at an intrusion span, and projects counterfactual branches over the downstream tool-call subgraph to localize the trigger payload.

## Why use it

When an agent is subverted mid-run, killing it severs the causal chain that would explain which payload triggered which tool call. ForkSpan snapshots the recorded state at the intrusion span and projects what the downstream tool-call subgraph looks like under a counterfactual mutation — block a tool call, redact a payload segment, or harden a policy — then diffs the two side by side.

- **Snapshot a selected span** — Export the recorded state at an explicit ID.
- **Project counterfactual branches** — Block a tool call, redact a payload, or harden a policy and diff the projected tool-call subgraph against the recording.
- **Honest by construction** — Projection is structural over recorded spans; every uncertain divergence carries `NeedsReExec` instead of claiming a live LLM re-run.
- **Use a terminal or scripts** — TUI navigation, fork/diff views and JSON output share the same trace model.
- **Keep the trace local** — Inspection and projection need no model call or remote service.

## Architecture

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="./assets/presentation/architecture-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="./assets/presentation/architecture-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="./assets/presentation/architecture-dark.svg">
  <img src="./assets/presentation/architecture-light.svg" width="960" alt="Architecture diagram">
</picture>

ingest parses the OTLP export and builds the span relationships. The fork package snapshots the recorded state at a span and projects a counterfactual mutation over the downstream tool-call subgraph; diff aligns the recorded and projected spans, classifies each divergence and marks where re-execution would be needed. The TUI and CLI share the same model.

| Component | Responsibility |
| --- | --- |
| `OTLP JSON` | internal/ingest/otlp.go |
| `Span tree` | internal/ingest/model.go |
| `Snapshot` | internal/fork/snapshot.go |
| `Counterfactual` | internal/fork/counterfactual.go |
| `Diff` | internal/diff/subgraph.go |
| `TUI / JSON` | internal/tui |

## Install and quickstart

Install the CLI from a prebuilt release archive or build it from source. The quickstart below uses a repository checkout because the bundled sample trace lives in `assets/`.

Each tagged release attaches `forkspan_<version>_<os>_<arch>.tar.gz` (`.zip` for Windows; e.g. `forkspan_0.12.0_linux_amd64.tar.gz`) for Linux, macOS, and Windows on amd64 and arm64, plus `checksums.txt`. Download the archive for your platform from the [Releases page](https://github.com/SuperMarioYL/forkspan/releases/latest), verify its SHA-256 against the matching line in `checksums.txt`, extract it, and put the `forkspan` binary on your `PATH`. With Go 1.24+ you can also install directly:

```bash
go install github.com/SuperMarioYL/forkspan/cmd/forkspan@latest
```

To build from source and run the bundled example:

```bash
git clone https://github.com/SuperMarioYL/forkspan.git
cd forkspan
go build ./cmd/forkspan
```

Run the one-shot demo over the bundled synthetic compromised-agent trace: it lists the recorded tree, snapshots the state at the pre-marked intrusion span, blocks the first downstream tool call, and prints the recorded-vs-counterfactual diff.

```bash
go run ./cmd/forkspan demo
```

## Recorded demo

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="./assets/presentation/process-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="./assets/presentation/process-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="./assets/presentation/process-dark.svg">
  <img src="./assets/presentation/process-light.svg" width="960" alt="Process diagram">
</picture>

The recorded tree exposes the marked intrusion span and its downstream tool-call spans.

```text
[Agent]  agent.invoke  0102030405060708
  [LLM]    llm.chat  [intrusion]  0a0b0c0d0e0f0a0b
    [Tool]   tool.call.bash  1112131415161718
    [Tool]   tool.call.http  2122232425262728
  [LLM]    llm.chat  3132333435363738
    [Tool]   tool.call.search  4142434445464748
```

Forking at the intrusion span and blocking the `bash` tool call removes only that call from the projected subgraph; the diff flags the divergence and its `NeedsReExec` value.

```text
RECORDED                    COUNTERFACTUAL              DIVERGENCE
--------------------------  --------------------------  ----------
1112131415161718  bash  OK  (none)                      - removed needs_re_exec=false
2122232425262728  http  OK  2122232425262728  http  OK
divergences: 1 (removed 1, added 0, mutated 0); needs re-exec: 0
```

The complete commands and outputs are recorded in [docs/demo-results.json](./docs/demo-results.json). Inputs and reproduction code are included in the repository.

![Terminal recording](./assets/demo.gif)

The recording walks through the same inspect, fork and replay flow.

## Usage

The CLI exposes the following operations. Commands after the example use your own paths or identifiers.

```bash
go run ./cmd/forkspan inspect assets/sample-compromised-trace.json --list
go run ./cmd/forkspan inspect assets/sample-compromised-trace.json -s 0a0b0c0d0e0f0a0b --json
go run ./cmd/forkspan fork assets/sample-compromised-trace.json --span 0a0b0c0d0e0f0a0b --block-tool bash
go run ./cmd/forkspan diff assets/sample-compromised-trace.json --span 0a0b0c0d0e0f0a0b --block-tool bash
go run ./cmd/forkspan replay assets/sample-compromised-trace.json --branch block_tool:bash@0a0b0c0d0e0f0a0b
go run ./cmd/forkspan export assets/sample-compromised-trace.json --branch block_tool:bash@0a0b0c0d0e0f0a0b --json
go run ./cmd/forkspan demo
# Interactive navigation requires a terminal:
go run ./cmd/forkspan inspect assets/sample-compromised-trace.json
```

### Inspect the snapshot JSON

The selected span has two reached spans (the root and the selected LLM span) and two downstream tool-call IDs. With Python 3, this command projects the relevant fields from the real JSON output; the full snapshot also contains attributes, timing and agent state.

```bash
go run ./cmd/forkspan inspect assets/sample-compromised-trace.json \
  -s 0a0b0c0d0e0f0a0b --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
print(json.dumps({"at_span_id": s["at_span_id"], "reached_spans": [
    {k: span[k] for k in ("span_id", "name", "role", "intrusion")}
    for span in s["reached_spans"]
], "reachable_tool_calls": s["reachable_tool_calls"]}, separators=(",", ":")))'
```

```json
{"at_span_id":"0a0b0c0d0e0f0a0b","reached_spans":[{"span_id":"0102030405060708","name":"agent.invoke","role":"Agent","intrusion":false},{"span_id":"0a0b0c0d0e0f0a0b","name":"llm.chat","role":"LLM","intrusion":true}],"reachable_tool_calls":["1112131415161718","2122232425262728"]}
```

### Counterfactual branches

`fork` and `diff` accept one mutation at a time: `--block-tool <name>` removes the matching downstream tool call, `--redact-payload <text>` replaces matching occurrences in tool-call inputs/outputs with `[REDACTED]`, and `--harden-policy <name>` keeps the tool call visible with status `BLOCKED`. `--target-span <id>` pins a mutation to one span. A branch id encodes the fork span and mutation, so `replay` and `export` work from a trace file without saved session state.

```text
branch: block_tool:bash@0a0b0c0d0e0f0a0b
at_span: 0a0b0c0d0e0f0a0b
mutation: block_tool bash
recorded downstream tool calls:
  1112131415161718  bash  status=OK
  2122232425262728  http  status=OK
projected downstream tool calls:
  2122232425262728  http  status=OK
divergences:
  1112131415161718 kind=removed recorded=bash projected=- needs_re_exec=false
```

## Configuration

--list prints the recorded tree without opening a TUI. --snapshot/-s selects a span. --json writes the snapshot or branch to stdout; --out/-o also selects a file destination for snapshots. fork/diff/replay/export accept an optional trace path and default to the bundled sample trace when run from the repository root. In the TUI use j/k to navigate, m to mark, s to save the StateSnapshot, f to fork a branch (block the first downstream tool call), d to toggle the side-by-side diff, and q to quit.

## Integrations and responsibilities

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="./assets/presentation/integrations-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="./assets/presentation/integrations-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="./assets/presentation/integrations-dark.svg">
  <img src="./assets/presentation/integrations-light.svg" width="960" alt="Integrations diagram">
</picture>

The following routes are implemented in the source. Choose the input that matches your task and keep the resulting artifact with your project.

| Route | Implemented role |
| --- | --- |
| OTLP JSON | Recorded GenAI spans |
| Terminal TUI | Navigate, mark and fork spans |
| StateSnapshot JSON | Scriptable state export |
| Counterfactual branch JSON | Projected subgraph and divergences |
| Side-by-side diff | Recorded vs counterfactual with NeedsReExec flags |

## Limits and next steps

- Counterfactual replay is structural over recorded spans. ForkSpan does not re-execute the LLM or a tool; divergences where the model's re-planning could differ carry `NeedsReExec=true` and are not a claim that the counterfactual actually ran.
- Recorded reachability is not proof of causal responsibility.
- The bundled compromised trace is synthetic and contains no live incident data.

Live LLM re-execution and online OTLP collection remain future work.

## License and contributions

See [LICENSE](./LICENSE). When reporting an issue, include a minimal input, the command, and the observed output.
