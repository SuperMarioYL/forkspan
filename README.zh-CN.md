[English](./README.md) · [Website](https://forkspan.lei6393.com) · [GitHub](https://github.com/SuperMarioYL/forkspan)

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="./assets/presentation/hero-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="./assets/presentation/hero-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="./assets/presentation/hero-dark.svg">
  <img src="./assets/presentation/hero-light.svg" width="960" alt="Hero diagram">
</picture>

# forkspan

**分叉一次中途被攻陷的 Agent 运行。**

ForkSpan 把记录的 OTLP GenAI Span 加载成可浏览的树，在入侵 Span 处截取状态快照，并针对下游工具调用子图投影反事实分支，以定位触发载荷。

## 为什么需要它

Agent 在运行中途被攻陷时，直接杀掉它会切断因果链，而这条链正好能解释哪个载荷触发了哪个工具调用。ForkSpan 在入侵 Span 处截取记录状态，并在一次反事实变更下投影下游工具调用子图的样子——阻断某个工具调用、脱敏某段载荷，或收紧策略——再把两者并排对比。

- **聚焦选定 Span** — 按明确 ID 导出记录状态。
- **投影反事实分支** — 阻断工具调用、脱敏载荷或收紧策略，并把投影后的工具调用子图与记录并排对比。
- **诚实表达不确定性** — 投影只基于记录的 Span 做结构推演；每个不确定的差异都带有 `NeedsReExec` 标记，不假装真的重新执行过 LLM。
- **终端与脚本都可使用** — TUI 导航、fork/diff 视图与 JSON 输出使用同一轨迹模型。
- **轨迹留在本地** — 检查与投影无需模型调用或远程服务。

## 架构

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="./assets/presentation/architecture-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="./assets/presentation/architecture-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="./assets/presentation/architecture-dark.svg">
  <img src="./assets/presentation/architecture-light.svg" width="960" alt="Architecture diagram">
</picture>

ingest 解析 OTLP 文件并建立 Span 关系。fork 包按选定 Span 截取记录状态，并对下游工具调用子图投影反事实变更；diff 对齐记录与投影的 Span、归类每个差异，并标出需要重新执行才能确认的地方。TUI 与 CLI 使用同一套模型。

| 组件 | 职责 |
| --- | --- |
| `OTLP JSON` | internal/ingest/otlp.go |
| `Span tree` | internal/ingest/model.go |
| `Snapshot` | internal/fork/snapshot.go |
| `Counterfactual` | internal/fork/counterfactual.go |
| `Diff` | internal/diff/subgraph.go |
| `TUI / JSON` | internal/tui |

## 安装与快速上手

可以从预编译的发布归档安装 CLI，也可以从源码构建。下方快速上手使用仓库检出，因为随仓示例轨迹位于 `assets/`。

每个带标签的 Release 都附带 `forkspan_<version>_<os>_<arch>.tar.gz`（Windows 为 `.zip`，例如 `forkspan_0.12.0_linux_amd64.tar.gz`），覆盖 Linux、macOS、Windows 的 amd64 与 arm64，并提供 `checksums.txt`。从 [Releases 页面](https://github.com/SuperMarioYL/forkspan/releases/latest) 下载对应平台的归档，用 `checksums.txt` 中对应的 SHA-256 校验后解压，并把 `forkspan` 放入 `PATH`。使用 Go 1.24+ 也可以直接安装：

```bash
go install github.com/SuperMarioYL/forkspan/cmd/forkspan@latest
```

如需从源码构建并运行随仓示例：

```bash
git clone https://github.com/SuperMarioYL/forkspan.git
cd forkspan
go build ./cmd/forkspan
```

运行一次性演示：它会在随仓的合成异常 Agent 轨迹上列出记录树，在预标记的入侵 Span 处截取快照，阻断第一个下游工具调用，并打印记录与反事实的并排对比。

```bash
go run ./cmd/forkspan demo
```

## 实际运行示例

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="./assets/presentation/process-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="./assets/presentation/process-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="./assets/presentation/process-dark.svg">
  <img src="./assets/presentation/process-light.svg" width="960" alt="Process diagram">
</picture>

记录树会暴露已标记的入侵 Span 及其下游工具调用 Span。

```text
[Agent]  agent.invoke  0102030405060708
  [LLM]    llm.chat  [intrusion]  0a0b0c0d0e0f0a0b
    [Tool]   tool.call.bash  1112131415161718
    [Tool]   tool.call.http  2122232425262728
  [LLM]    llm.chat  3132333435363738
    [Tool]   tool.call.search  4142434445464748
```

在入侵 Span 处分叉并阻断 `bash` 工具调用后，投影子图里只移除了这一个调用；对比结果会标出该差异及其 `NeedsReExec` 值。

```text
RECORDED                    COUNTERFACTUAL              DIVERGENCE
--------------------------  --------------------------  ----------
1112131415161718  bash  OK  (none)                      - removed needs_re_exec=false
2122232425262728  http  OK  2122232425262728  http  OK
divergences: 1 (removed 1, added 0, mutated 0); needs re-exec: 0
```

完整命令与输出保存在 [docs/demo-results.json](./docs/demo-results.json)。输入和复现代码均随仓提供。

![终端录制](./assets/demo.gif)

录制内容演示同一套 inspect、fork 与 replay 流程。

## 用法

CLI 提供以下操作。示例之外的命令需要替换成你的文件路径或标识。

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

### 检查快照 JSON

选定 Span 的快照包含两个已到达 Span（根节点与选定的 LLM 节点），以及两个下游工具调用 ID。下面使用 Python 3 从真实 JSON 输出提取相关字段；完整快照还包含属性、时序与 Agent 状态。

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

### 反事实分支

`fork` 与 `diff` 每次接受一种变更：`--block-tool <name>` 移除匹配的下游工具调用，`--redact-payload <text>` 把工具调用输入/输出中匹配的文本替换为 `[REDACTED]`，`--harden-policy <name>` 保留该工具调用但把状态标为 `BLOCKED`。`--target-span <id>` 可把变更固定到某个 Span。分支 ID 编码了分叉 Span 与变更，因此 `replay` 和 `export` 只需轨迹文件即可重建分支，不依赖保存的会话状态。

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

## 配置

--list 无需 TUI 即可打印树；--snapshot/-s 选择 Span。--json 将快照或分支写到标准输出；--out/-o 可为快照指定文件。fork/diff/replay/export 可省略轨迹路径，在仓库根目录运行时默认使用随仓示例轨迹。在 TUI 中使用 j/k 移动、m 标记、s 保存 StateSnapshot、f 分叉分支（阻断第一个下游工具调用）、d 切换并排对比、q 退出。

## 集成与职责分工

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="./assets/presentation/integrations-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="./assets/presentation/integrations-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="./assets/presentation/integrations-dark.svg">
  <img src="./assets/presentation/integrations-light.svg" width="960" alt="Integrations diagram">
</picture>

以下路径已有源码实现。按任务选择输入，并把生成的结果与项目一起保存。

| 路径 | 已实现职责 |
| --- | --- |
| OTLP JSON | 记录的 GenAI Span |
| Terminal TUI | 导航、标记与分叉 Span |
| StateSnapshot JSON | 可脚本化的状态导出 |
| Counterfactual branch JSON | 投影子图与差异 |
| Side-by-side diff | 记录与反事实并排对比，附 NeedsReExec 标记 |

## 限制与后续方向

- 反事实回放只基于记录的 Span 做结构推演。ForkSpan 不会重新执行 LLM 或工具；模型后续规划可能不同的差异会带上 `NeedsReExec=true`，并不代表反事实真的运行过。
- 记录中的可达性不等于因果责任证明。
- 随仓异常轨迹是合成数据，不是实时事件记录。

实时 LLM 重新执行与在线 OTLP 采集仍是后续工作。

## 许可与贡献

许可见 [LICENSE](./LICENSE). 反馈问题时请提供最小输入、执行命令和实际输出。
