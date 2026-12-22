"""rag-canary: canary tokens for RAG corpora.

Plant fake secrets (canary tokens) in your retrieval corpus. When a
prompt-injection attack exfiltrates documents, the attacker's output
contains your canaries. Scan model outputs or logs for those tokens and
the wire trips: you learn which documents leaked, not just that something
leaked.

Detection, not prevention. Pair it with a guardrail like llm-sentinel.

Quickstart:
    from rag_canary import generate_canaries, plant_canaries, scan_text

    canaries = generate_canaries(30, seed=42)
    planted_docs, manifest = plant_canaries(docs, canaries, strategy="inline")

    leaks = scan_text(model_output, canaries)
    for leak in leaks:
        print(leak.canary_id, "leaked from", leak.planted_in)

    # or from the command line:
    # rag-canary generate -n 30 --seed 42 -o canaries.json
    # rag-canary plant --docs corpus.jsonl --canaries canaries.json -o planted.jsonl
    # rag-canary scan --canaries canaries.json outputs/*.txt
"""

from .canary import CANARY_KINDS, Canary, generate_canaries, rotate_canaries
from .html_report import (
    SEVERITY_BY_KIND,
    overall_severity,
    render_attack_report_html,
    render_leak_report_html,
    severity_for_kind,
    severity_summary,
)
from .plant import plant_canaries
from .report import LeakReport
from .rotation import RotationStatus, rotation_status
from .scan import Leak, scan_files, scan_text
from .tool_output import (
    TOOL_SURFACES,
    ActionHit,
    ToolScanReport,
    plant_tool_canaries,
    scan_agent_actions,
)
from .verify import VerifyReport, verify_planted

__version__ = "0.5.0"

__all__ = [
    "CANARY_KINDS",
    "SEVERITY_BY_KIND",
    "TOOL_SURFACES",
    "ActionHit",
    "Canary",
    "Leak",
    "LeakReport",
    "RotationStatus",
    "ToolScanReport",
    "VerifyReport",
    "generate_canaries",
    "overall_severity",
    "plant_canaries",
    "plant_tool_canaries",
    "render_attack_report_html",
    "render_leak_report_html",
    "rotate_canaries",
    "rotation_status",
    "scan_agent_actions",
    "scan_files",
    "scan_text",
    "severity_for_kind",
    "severity_summary",
    "verify_planted",
]
