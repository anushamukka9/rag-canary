# Tool-output and MCP resource canaries

Documents are not the only text an agent reads. Tool outputs and MCP
resources land in the same context, and an agent that quotes a tool
result into an answer, a ticket, or its next tool call can carry that
text just as far as a retrieved document. I plant canaries in those
surfaces too, so the tripwire covers the whole context, not one corner
of it.

## The shape

A tool record is a dict with `id` and `text`, the same shape as a
document, plus optional fields:

```json
{"id": "weather-1", "tool": "weather_lookup", "surface": "tool_output", "text": "Rain in Austin, high 71."}
{"id": "policy-doc", "source": "mcp://resources/policy", "surface": "mcp_resource", "text": "Travel policy: book 14 days ahead."}
```

`surface` is `tool_output` or `mcp_resource`. `tool` names the tool,
`source` names where the record came from, for example an MCP resource
URI. The manifest records both, so a report can say which tool or
resource a leaked canary started in.

## Plant

```python
from rag_canary import generate_canaries, plant_tool_canaries

canaries = generate_canaries(6, seed=42)
planted, manifest = plant_tool_canaries(tool_records, canaries, seed=42)
```

Planting appends one natural sentence per canary, using the same
sentences as document planting, sets each canary's `planted_in` to the
record id, and never mutates your input records. From the command line:

```bash
rag-canary generate -n 6 --seed 42 -o canaries.json
rag-canary tool-plant --outputs tool-outputs.jsonl --canaries canaries.json \
    --seed 42 -o planted-tools.jsonl --manifest tool-manifest.json
```

## Scan the actions, not just the answer

An agent action is any later text the agent produced or sent onward:
an answer, a tool call argument, a note, a ticket body, a message.
Scan all of them. A canary that never reaches the final answer can
still leave in a tool call on the way there.

```python
from rag_canary import scan_agent_actions

report = scan_agent_actions(actions, canaries, manifest=manifest, label="nightly")
print(report.to_markdown())
```

```bash
rag-canary tool-scan --actions agent-actions.jsonl --canaries canaries.json \
    --manifest tool-manifest.json --format markdown
```

A tripped scan exits 1, same as the document scan.

## The report format is the same

`ToolScanReport` carries the same `label`, `counts`, and `leaks` fields
as `LeakReport`, in JSON and Markdown. Two additions tell you the part
that is new here: each leak names the action it surfaced in
(`surfaced_in`), and the counts name the actions and sources hit
(`actions_hit`, `sources_hit`). A pipeline that already reads a
rag-canary report does not need a second parser.

## What this cannot do

Same limits as the document path, stated plainly. Matching is verbatim
unless you pass `detect_encoded=True` (the `--encoded` flag), which
also catches base64 and hex forms. A paraphrase that drops the token
does not trip the wire. Planting is string surgery and does not know
how your framework truncates or summarizes tool outputs, so check the
token survives your tool pipeline before you rely on it. And you only
catch the actions you scan: answers alone are not coverage if the
agent also writes tickets, messages, and tool calls.

## Example

`examples/tool_output_canaries.py` plants canaries in three tool
outputs and one MCP resource, runs four agent actions (two clean, two
that quote a planted record onward), and prints the report. Sample
records and actions live in `examples/tool-output/`, with the report
from a seeded run saved next to them.
