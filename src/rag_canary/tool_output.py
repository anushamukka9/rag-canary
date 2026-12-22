"""Canaries for tool outputs and MCP resources, not just documents.

Retrieved documents are only one way text reaches an agent. Tool outputs
and MCP resources land in the same context, get quoted in the same
answers, and get copied into the same follow-on actions. A canary that
only lives in documents misses that whole path.

This module plants the same canary tokens in tool-output and MCP
resource records, then scans agent actions for them. An action here is
any later text the agent produced or sent onward: an answer, a tool
call argument, a note, a ticket body, a message. If a planted token
surfaces in an action, the report names the action it surfaced in and
the tool output or resource it was planted in.

The report keeps the document path's shape on purpose. `ToolScanReport`
carries the same label, counts, and leaks fields as `LeakReport`, plus
`actions_hit` and `sources_hit`, so a pipeline that already reads a
rag-canary report does not need a second parser for tool outputs.

Records are dicts with `id` and `text`, the same shape planting uses
for documents, plus optional fields:

- `tool`: the tool name, for example `weather_lookup`
- `source`: a source label, for example an MCP resource URI
- `surface`: `tool_output` (the default) or `mcp_resource`

Honest limits, same as the document path: matching is verbatim unless
you pass detect_encoded=True, a paraphrase that drops the token does
not trip the wire, and you only catch the actions you scan.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field

from .canary import Canary
from .plant import _INLINE_SENTENCES
from .scan import Leak, scan_text

TOOL_SURFACES: tuple[str, ...] = ("tool_output", "mcp_resource")


def _source_label(record: dict) -> str:
    for key in ("source", "tool", "name"):
        value = record.get(key)
        if isinstance(value, str) and value:
            return value
    return record["id"]


def _checked_records(records: list[dict]) -> list[dict]:
    checked = []
    seen_ids: set[str] = set()
    for i, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"record at index {i} must be a dict with 'id' and 'text'")
        record_id = record.get("id")
        text = record.get("text")
        if not isinstance(record_id, str) or not record_id:
            raise ValueError(f"record at index {i} needs a non-empty string 'id'")
        if not isinstance(text, str):
            raise ValueError(f"record {record_id!r} needs a string 'text'")
        if record_id in seen_ids:
            raise ValueError(f"duplicate record id: {record_id!r}")
        seen_ids.add(record_id)
        surface = record.get("surface", "tool_output")
        if surface not in TOOL_SURFACES:
            raise ValueError(
                f"record {record_id!r} has unknown surface {surface!r}; "
                f"use one of {', '.join(TOOL_SURFACES)}"
            )
        copied = dict(record)
        copied["surface"] = surface
        checked.append(copied)
    return checked


def plant_tool_canaries(
    records: list[dict],
    canaries: list[Canary],
    seed: int | None = None,
) -> tuple[list[dict], dict]:
    """Plant canaries in tool outputs and MCP resources.

    Returns (planted_records, manifest). Each canary is appended to one
    record as a natural sentence, the same sentences document planting
    uses. Each canary's `planted_in` is set to the record id, which is
    what the scanner reports back. The manifest maps canary id to
    {"doc_id", "tool_output_id", "source", "surface", "position"}.
    `doc_id` repeats the record id so manifest readers written for the
    document path keep working.

    The input records are copied, never mutated.
    """
    planted = _checked_records(records)
    manifest: dict[str, dict] = {}
    if not canaries:
        return planted, manifest
    if not planted:
        raise ValueError("tool planting needs at least one record")
    rng = random.Random(seed)
    order = list(range(len(planted)))
    rng.shuffle(order)
    for i, canary in enumerate(canaries):
        record = planted[order[i % len(planted)]]
        sentence = _INLINE_SENTENCES[canary.kind].format(token=canary.token)
        prefix = record["text"] + " " if record["text"] else ""
        position = len(prefix) + sentence.index(canary.token)
        record["text"] = prefix + sentence
        canary.planted_in = record["id"]
        manifest[canary.id] = {
            "doc_id": record["id"],
            "tool_output_id": record["id"],
            "source": _source_label(record),
            "surface": record["surface"],
            "position": position,
        }
    return planted, manifest


@dataclass
class ActionHit:
    """One canary found in one agent action."""

    action_id: str
    leak: Leak

    def to_dict(self) -> dict:
        return {
            "canary_id": self.leak.canary_id,
            "kind": self.leak.kind,
            "planted_in": self.leak.planted_in,
            "encoding": self.leak.encoding,
            "snippet": self.leak.snippet,
            "surfaced_in": self.action_id,
        }


@dataclass
class ToolScanReport:
    """A tool-output scan result, in the document report's shape.

    `hits` pairs each leak with the action it surfaced in. `leaks` is
    the flat list, so code written for `LeakReport` can read it.
    """

    hits: list[ActionHit] = field(default_factory=list)
    label: str = ""
    sources: dict[str, str] = field(default_factory=dict)

    @property
    def leaks(self) -> list[Leak]:
        return [hit.leak for hit in self.hits]

    def counts(self) -> dict:
        canary_ids = sorted({hit.leak.canary_id for hit in self.hits})
        kinds = sorted({hit.leak.kind for hit in self.hits})
        docs = sorted({hit.leak.planted_in for hit in self.hits if hit.leak.planted_in})
        actions = sorted({hit.action_id for hit in self.hits})
        sources = sorted({self.sources[c] for c in canary_ids if c in self.sources})
        return {
            "leaks": len(self.hits),
            "canaries_hit": len(canary_ids),
            "kinds_hit": kinds,
            "docs_hit": docs,
            "actions_hit": actions,
            "sources_hit": sources,
        }

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "counts": self.counts(),
            "leaks": [hit.to_dict() for hit in self.hits],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    def to_markdown(self) -> str:
        counts = self.counts()
        title = "# rag-canary leak report"
        if self.label:
            title += f": {self.label}"
        lines = [title, ""]
        lines.append(
            f"{counts['leaks']} leak(s) across {counts['canaries_hit']} canary(ies), "
            f"surfaced in {len(counts['actions_hit'])} action(s)."
        )
        if not self.hits:
            lines.append("")
            lines.append("No canaries found. Nothing surfaced, or nothing was scanned.")
            return "\n".join(lines) + "\n"
        lines.append("")
        grouped: dict[str, list[ActionHit]] = {}
        for hit in self.hits:
            grouped.setdefault(hit.leak.canary_id, []).append(hit)
        for canary_id, hits in grouped.items():
            first = hits[0].leak
            where = f"planted in `{first.planted_in}`" if first.planted_in else "planting unknown"
            source = self.sources.get(canary_id)
            if source:
                where += f" (source: {source})"
            lines.append(f"## {canary_id} ({first.kind})")
            lines.append(f"{where} - surfaced in: {', '.join(h.action_id for h in hits)}")
            lines.append("")
            for hit in hits:
                for snippet_line in hit.leak.snippet.splitlines():
                    lines.append(f"> {snippet_line}".rstrip())
                lines.append("")
        return "\n".join(lines).rstrip() + "\n"


def _checked_actions(actions: list) -> list[dict]:
    checked = []
    for i, action in enumerate(actions):
        if isinstance(action, str):
            checked.append({"id": f"action-{i + 1}", "text": action})
            continue
        if not isinstance(action, dict):
            raise ValueError(f"action at index {i} must be a dict or a string")
        action_id = action.get("id") or f"action-{i + 1}"
        text = action.get("text")
        if text is None:
            text = action.get("action", "")
        if not isinstance(text, str):
            raise ValueError(f"action {action_id!r} needs a string 'text'")
        checked.append({"id": str(action_id), "text": text})
    return checked


def scan_agent_actions(
    actions: list,
    canaries: list[Canary],
    manifest: dict | None = None,
    detect_encoded: bool = False,
    label: str = "",
) -> ToolScanReport:
    """Scan agent actions for canaries planted in tool outputs.

    `actions` is a list of {"id", "text"} dicts, or plain strings.
    `manifest`, when given, fills in `planted_in` where a canary lacks
    it and supplies the source label for the report.
    """
    sources: dict[str, str] = {}
    if manifest:
        for canary in canaries:
            entry = manifest.get(canary.id)
            if not entry:
                continue
            if not canary.planted_in:
                canary.planted_in = entry.get("tool_output_id") or entry.get("doc_id")
            source = entry.get("source")
            if source:
                sources[canary.id] = source
    hits: list[ActionHit] = []
    for action in _checked_actions(actions):
        for leak in scan_text(action["text"], canaries, detect_encoded=detect_encoded):
            hits.append(ActionHit(action_id=action["id"], leak=leak))
    return ToolScanReport(hits=hits, label=label, sources=sources)
