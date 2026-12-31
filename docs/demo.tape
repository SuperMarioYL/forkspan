# ForkSpan — inspect / fork / replay flow
# Re-render: vhs docs/demo.tape  (writes assets/demo.gif)
Output assets/demo.gif
Set FontSize 14
Set Width 880
Set Height 480
Set Theme "Dracula"

# Build the binary.
Type "go build -o forkspan ./cmd/forkspan"
Enter
Sleep 3s

# List the bundled compromised-agent trace and its pre-marked intrusion span.
Type "./forkspan inspect assets/sample-compromised-trace.json --list"
Enter
Sleep 1s

# Fork at the intrusion span and block the bash tool call.
Type "./forkspan fork --span 0a0b0c0d0e0f0a0b --block-tool bash"
Enter
Sleep 1s

# Replay the branch id and render the side-by-side recorded-vs-counterfactual diff.
Type "./forkspan replay --branch block_tool:bash@0a0b0c0d0e0f0a0b"
Enter
Sleep 2s
