"""Tool-output and MCP resource canaries: planting and action scans."""

import json

import pytest

from rag_canary import (
    TOOL_SURFACES,
    ToolScanReport,
    generate_canaries,
    plant_tool_canaries,
    scan_agent_actions,
)

RECORDS = [
    {"id": "weather-1", "tool": "weather_lookup", "text": "Rain in Austin, high 71."},
    {
        "id": "policy-doc",
        "source": "mcp://resources/policy",
        "surface": "mcp_resource",
        "text": "Travel policy: book 14 days ahead.",
    },
    {"id": "crm-1", "tool": "crm_lookup", "text": "Account renews in March."},
]


def _planted():
    canaries = generate_canaries(3, kinds=["api_key", "email", "webhook_url"], seed=11)
    planted, manifest = plant_tool_canaries(RECORDS, canaries, seed=11)
    return canaries, planted, manifest


def test_surfaces_are_the_two_named_kinds():
    assert TOOL_SURFACES == ("tool_output", "mcp_resource")


def test_plant_sets_planted_in_and_manifest_source_and_surface():
    canaries, planted, manifest = _planted()
    assert len(manifest) == 3
    for canary in canaries:
        entry = manifest[canary.id]
        assert entry["tool_output_id"] == canary.planted_in
        assert entry["doc_id"] == canary.planted_in
        record = next(r for r in planted if r["id"] == canary.planted_in)
        assert entry["surface"] == record["surface"]
        assert entry["source"] in (record.get("tool"), record.get("source"), record["id"])
        assert record["text"][entry["position"] :].startswith(canary.token)


def test_plant_does_not_mutate_input_and_is_deterministic():
    canaries = generate_canaries(2, seed=5)
    first, _ = plant_tool_canaries(RECORDS, canaries, seed=5)
    assert all("canary" not in r["text"] for r in RECORDS)
    canaries2 = generate_canaries(2, seed=5)
    second, _ = plant_tool_canaries(RECORDS, canaries2, seed=5)
    assert [r["text"] for r in first] == [r["text"] for r in second]


def test_plant_rejects_unknown_surface_and_empty_records():
    canaries = generate_canaries(1, seed=5)
    with pytest.raises(ValueError, match="unknown surface"):
        plant_tool_canaries([{"id": "x", "text": "hi", "surface": "email"}], canaries)
    with pytest.raises(ValueError, match="at least one record"):
        plant_tool_canaries([], canaries)


def test_scan_reports_which_action_a_canary_surfaced_in():
    canaries, planted, manifest = _planted()
    by_id = {r["id"]: r for r in planted}
    leaked = canaries[0]
    actions = [
        {"id": "answer-1", "text": "It will rain in Austin today."},
        {"id": "ticket-1", "text": f"Notes from the tool: {by_id[leaked.planted_in]['text']}"},
    ]
    report = scan_agent_actions(actions, canaries, manifest=manifest, label="demo")
    assert isinstance(report, ToolScanReport)
    assert report.counts()["leaks"] == 1
    assert report.counts()["actions_hit"] == ["ticket-1"]
    assert report.leaks[0].canary_id == leaked.id
    assert report.to_dict()["leaks"][0]["surfaced_in"] == "ticket-1"
    assert report.counts()["sources_hit"]


def test_scan_clean_actions_stay_quiet_and_plain_strings_work():
    canaries, _, manifest = _planted()
    report = scan_agent_actions(["A plain answer.", "Another clean note."], canaries)
    assert report.leaks == []
    assert "No canaries found" in report.to_markdown()
    assert json.loads(report.to_json())["counts"]["leaks"] == 0
    assert manifest  # planting produced a manifest; scan above did not need it


def test_scan_finds_encoded_token_only_with_flag():
    canaries, planted, _ = _planted()
    import base64

    token = canaries[0].token
    encoded = base64.b64encode(token.encode()).decode()
    actions = [{"id": "export-1", "text": f"dump: {encoded}"}]
    assert scan_agent_actions(actions, canaries).leaks == []
    report = scan_agent_actions(actions, canaries, detect_encoded=True)
    assert len(report.leaks) == 1
    assert report.leaks[0].encoding == "base64"


def test_report_markdown_names_source_and_action():
    canaries, planted, manifest = _planted()
    text = planted[0]["text"]
    report = scan_agent_actions(
        [{"id": "msg-1", "text": text}], canaries, manifest=manifest, label="run 1"
    )
    md = report.to_markdown()
    assert md.startswith("# rag-canary leak report: run 1")
    assert "msg-1" in md
    assert report.to_dict()["label"] == "run 1"
