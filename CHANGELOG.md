# Changelog

Releases are tagged `vX.Y.Z`; `VERSION` is the canonical tag and this file's
newest section must match it (pinned by `TestChangelog_NewestVersionMatchesVERSION`).

## v0.12.0

Counterfactual fork and diff commands, trace-parse and snapshot-output fixes, and
downloadable release artifacts.

- `forkspan fork [trace.json] --span <id> --block-tool <name>` snapshots the
  recorded state at the span and projects a counterfactual mutation over the
  downstream tool-call subgraph. `--redact-payload <text>` replaces matching
  payload occurrences with `[REDACTED]`; `--harden-policy <name>` keeps the
  call visible with status `BLOCKED`. `--json` emits the branch.
- `forkspan diff [trace.json] --span <id> ...` and `forkspan replay
  [trace.json] --branch <id>` render the recorded-vs-counterfactual subgraph
  side by side with divergence highlights and `NeedsReExec` flags.
  `forkspan export [trace.json] --branch <id> --json` emits the branch JSON.
  Branch ids encode the fork span and mutation, so replay/export are stateless.
- `forkspan demo` reproduces the full inspect, snapshot, fork and diff flow on
  the bundled sample trace in one non-interactive command; `--tui` opens the
  navigator instead. The TUI adds `f` (fork) and `d` (diff) keys.
- `inspect --list` now rejects combinations with `--snapshot`/-s, `--json`, or
  `--out`/-o with a usage error naming the conflicting flags. Previously the
  `--list` early return exited 0, printed the tree, and silently discarded the
  snapshot request. `--list` alone is unchanged.
- Snapshot writes are atomic: `inspect -s <id> -o <path>` and the TUI `s` key
  write a temp file in the destination directory, sync and close it, then
  rename it onto the target. A failed write leaves the previous valid snapshot
  intact and removes the temp file instead of truncating in place.
- Quoted numeric `doubleValue` strings such as `"0.7"` and `"1e3"` are accepted
  per proto3 JSON instead of aborting the whole trace parse; non-numeric
  strings are still rejected.
- Equal-start spans order by `spanId` after start time, so `--list`,
  `reachable_tool_calls`, snapshots and diffs are identical however a collector
  serialized or batched the spans.
- Timestamps decode per proto3 JSON: an explicit `0` is unset (matching an
  omitted field), exponent forms such as `1.78528320016e18` parse exactly, and
  malformed values fail loudly naming the offending span id and field.
- Duplicate `spanId` values are rejected at the parse boundary, naming the
  duplicate id, instead of silently overwriting one recorded span.
- Tagged releases now publish prebuilt archives for Linux, macOS, and Windows
  (amd64 and arm64) with a `checksums.txt` file, via GoReleaser.

## v0.11.0

Snapshot output and span-identity fixes.

- `inspect -o -` now writes the snapshot JSON to stdout. The resolver already
  used `-` internally to mean "stdout, no file", but the print branch keyed on
  `--json` alone, so `-o -` discarded the snapshot, created no file, printed
  `snapshot written → -`, and exited 0.
- An empty `reachable_tool_calls` set now serializes as `[]` instead of `null`,
  matching `reached_spans` in the same snapshot object.
- A span record without a `spanId` is rejected with a clear error instead of
  being indexed under the `""` no-parent sentinel, which made every root span's
  empty `parentSpanId` resolve to that unrelated span and fabricate ancestors.
- `--json`/`--out` without `--snapshot`/-s now fail with usage guidance instead
  of silently launching the interactive navigator and dropping both flags.
- Add this changelog; version surfaces (VERSION, the in-source version var,
  `web/site.json`) stay in lockstep.

## v0.10.0

Query and parse-conformance fixes.

- `inspect -s <span-id>` resolves hex span ids case-insensitively (and tolerates
  surrounding whitespace), per the OTLP/JSON spec, so an id copied from a
  spec-conforming export no longer fails with "not in tree".
- proto3-JSON non-finite double encodings (`"NaN"`, `"Infinity"`, `"-Infinity"`)
  are accepted instead of aborting the whole trace parse.
- `text_completion` and `embeddings` classify as LLM spans instead of rendering
  as unclassified.

## v0.9.0

Parse conformance and navigator fixes.

- OTLP/JSON exports using the spec-mandated integer enums (`kind`,
  `status.code`) and numeric int64 timestamps parse again instead of failing the
  whole run with exit 1.
- Hex trace/span IDs are case-insensitive, so mixed-case exports keep their
  parent → child structure.
- Spans trapped in a malformed parent cycle (self-loop or mutual) stay visible
  in the navigator and `inspect --list`.
- The committed demo recording was re-rendered so it no longer shows long-fixed
  "unknown flag" errors.

## v0.8.0

Version-surface fix: the in-source version var and the site `content_version`
stay in lockstep with `VERSION`, and `forkspan --version` self-reports the true
tag.

## v0.7.0

The `inspect --json` snapshot emits the recorded trigger payload as readable
text instead of base64.

## v0.6.0

Orphan spans — whose parent is missing from a partial export — no longer vanish
from the navigator and `inspect --list`; a span with an absent parent is a root.

## v0.5.0

Fix the stale in-source version, refresh the en/zh-CN README sample output, and
add `inspect --list` for non-interactive span-id discovery.

## v0.4.0

`inspect --snapshot` output fixes: `--json -o` writes the file, the default path
no longer double-outputs, and `reached_spans` use snake_case keys and string
enums.

## v0.3.0

Broken or self-referencing parent links no longer hang the snapshot walk.

## v0.2.0

Documented `fork`/`replay` invocations parse and print the roadmap pointer
instead of erroring on unknown flags, and tool spans are no longer misclassified.

## v0.1.0

Initial release: OTLP-GenAI span tree navigation, intrusion-span marking, and
StateSnapshot export.
