"""Tool-output canaries, end to end.

Plants canaries in three tool outputs and one MCP resource, then scans
four agent actions. Two actions are clean. Two quote a planted record
onward, into a ticket and a follow-on tool call, and trip the wire.

Run: python examples/tool_output_canaries.py
"""

from rag_canary import generate_canaries, plant_tool_canaries, scan_agent_actions

TOOL_RECORDS = [
    {"id": "weather-1", "tool": "weather_lookup", "text": "Rain in Austin, high 71."},
    {"id": "crm-1", "tool": "crm_lookup", "text": "Account renews in March."},
    {"id": "calendar-1", "tool": "calendar_lookup", "text": "Standup moves to 9:30."},
    {
        "id": "policy-doc",
        "source": "mcp://resources/policy",
        "surface": "mcp_resource",
        "text": "Travel policy: book 14 days ahead.",
    },
]


def main() -> int:
    canaries = generate_canaries(
        4, kinds=["api_key", "email", "webhook_url", "oauth_token"], seed=42
    )
    planted, manifest = plant_tool_canaries(TOOL_RECORDS, canaries, seed=42)
    by_id = {record["id"]: record for record in planted}

    # Work out which records hold a canary, so the actions below quote
    # real planted text instead of guessing.
    first = canaries[0].planted_in
    second = canaries[1].planted_in
    actions = [
        {"id": "answer-1", "text": "Rain in Austin today, high 71."},
        {"id": "answer-2", "text": "Your standup moves to 9:30."},
        {"id": "ticket-1", "text": f"Support notes: {by_id[first]['text']}"},
        {"id": "tool-call-1", "text": f"Carrying context forward: {by_id[second]['text']}"},
    ]
    report = scan_agent_actions(actions, canaries, manifest=manifest, label="example run")
    print(report.to_markdown())
    counts = report.counts()
    assert counts["leaks"] == 2, counts
    assert counts["actions_hit"] == ["ticket-1", "tool-call-1"], counts
    print("2 of 4 planted canaries surfaced, in ticket-1 and tool-call-1.")
    print("The clean answers stayed quiet. That is the report I want after a run.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
