"""Command-line interface for rag-canary.

Commands: generate, plant, scan, verify, rotate, rotation-status,
tool-plant, and tool-scan.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, generate_canaries, plant_canaries, rotate_canaries, verify_planted
from .canary import CANARY_KINDS, Canary
from .report import LeakReport
from .rotation import parse_now, rotation_status
from .scan import scan_text
from .tool_output import plant_tool_canaries, scan_agent_actions
from .verify import VerifyReport


def _read_canaries(path: str) -> list[Canary]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise ValueError("canaries file must be a JSON list")
    return [Canary.from_dict(item) for item in data]


def _read_docs(path: str) -> list[dict]:
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        raise ValueError("docs file is empty")
    if path.endswith(".jsonl") and not text.lstrip().startswith("["):
        docs = [json.loads(line) for line in text.splitlines() if line.strip()]
    else:
        docs = json.loads(text)
    if not isinstance(docs, list):
        raise ValueError("docs file must hold a JSON list or JSONL lines")
    return docs


def _parse_kinds(value: str | None) -> list[str] | None:
    if not value:
        return None
    kinds = [k.strip() for k in value.split(",") if k.strip()]
    unknown = [k for k in kinds if k not in CANARY_KINDS]
    if unknown:
        raise ValueError(f"unknown canary kinds: {', '.join(unknown)}")
    return kinds


def cmd_generate(args: argparse.Namespace) -> int:
    try:
        kinds = _parse_kinds(args.kinds)
        canaries = generate_canaries(args.count, kinds=kinds, seed=args.seed)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    payload = json.dumps([c.to_dict() for c in canaries], indent=2)
    if args.output:
        Path(args.output).write_text(payload + "\n", encoding="utf-8")
        print(f"wrote {len(canaries)} canaries to {args.output}")
    else:
        print(payload)
    return 0


def cmd_plant(args: argparse.Namespace) -> int:
    try:
        docs = _read_docs(args.docs)
        canaries = _read_canaries(args.canaries)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read input: {exc}", file=sys.stderr)
        return 2
    try:
        planted_docs, manifest = plant_canaries(
            docs, canaries, strategy=args.strategy, seed=args.seed
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            for doc in planted_docs:
                fh.write(json.dumps(doc) + "\n")
        print(f"wrote {len(planted_docs)} planted docs to {args.output}")
    else:
        for doc in planted_docs:
            print(json.dumps(doc))
    if args.manifest:
        Path(args.manifest).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"wrote manifest ({len(manifest)} canaries) to {args.manifest}")
    return 0


def _apply_manifest(canaries: list[Canary], manifest_path: str | None) -> None:
    """Fill in planted_in from a plant manifest, where the canary lacks it."""
    if not manifest_path:
        return
    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)
    for canary in canaries:
        entry = manifest.get(canary.id)
        if entry and not canary.planted_in:
            canary.planted_in = entry.get("doc_id")


def _format_scan_table(by_file: dict[str, list]) -> str:
    total_leaks = sum(len(leaks) for leaks in by_file.values())
    lines = [
        f"rag-canary scan: {len(by_file)} file(s), {total_leaks} leak(s)",
        "",
    ]
    if not total_leaks:
        lines.append("No canaries found. Clean.")
        return "\n".join(lines)
    for filename, leaks in by_file.items():
        if not leaks:
            continue
        lines.append(f"{filename}: {len(leaks)} leak(s)")
        for leak in leaks:
            where = leak.planted_in or "unknown doc"
            encoded = f" [{leak.encoding}-encoded]" if leak.encoding != "verbatim" else ""
            lines.append(f"  [{leak.kind}]{encoded} {leak.canary_id} (planted in {where})")
            lines.append(f"    > {leak.snippet[:120]}")
    return "\n".join(lines)


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        canaries = _read_canaries(args.canaries)
        _apply_manifest(canaries, args.manifest)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read canaries: {exc}", file=sys.stderr)
        return 2
    by_file: dict[str, list] = {}
    for path in args.files:
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"error: cannot read {path}: {exc}", file=sys.stderr)
            return 2
        by_file[path] = scan_text(text, canaries, detect_encoded=args.encoded)

    label = args.label or ", ".join(args.files)
    report = LeakReport(
        leaks=[leak for leaks in by_file.values() for leak in leaks],
        label=label,
    )
    if args.format == "json":
        print(report.to_json())
    elif args.format == "markdown":
        print(report.to_markdown(), end="")
    elif args.format == "html":
        print(report.to_html(), end="")
    else:
        print(_format_scan_table(by_file))

    if report.leaks:
        print(
            f"\nTRIPPED: {len(report.leaks)} canary leak(s) found.",
            file=sys.stderr,
        )
        return 1
    return 0


def _read_manifest(path: str | None) -> dict:
    if not path:
        return {}
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("manifest file must be a JSON object")
    return data


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        docs = _read_docs(args.docs)
        canaries = _read_canaries(args.canaries)
        manifest = _read_manifest(args.manifest)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read input: {exc}", file=sys.stderr)
        return 2
    report: VerifyReport = verify_planted(docs, canaries, manifest)
    if args.format == "json":
        print(report.to_json())
    else:
        print(report.summary())
    if not report.ok():
        print(
            f"\nFAILED: {len(report.missing)} canary(ies) missing from the corpus.",
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_rotate(args: argparse.Namespace) -> int:
    try:
        old_canaries = _read_canaries(args.old)
        kinds = _parse_kinds(args.kinds)
        canaries = rotate_canaries(old_canaries, args.count, kinds=kinds, seed=args.seed)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    payload = json.dumps([c.to_dict() for c in canaries], indent=2)
    if args.output:
        Path(args.output).write_text(payload + "\n", encoding="utf-8")
        print(f"wrote {len(canaries)} fresh canaries to {args.output}")
    else:
        print(payload)
    return 0


def cmd_rotation_status(args: argparse.Namespace) -> int:
    try:
        canaries = _read_canaries(args.canaries)
        now = parse_now(args.now)
        status = rotation_status(
            canaries,
            interval_days=args.interval_days,
            warning_days=args.warning_days,
            now=now,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(status.to_json())
    else:
        print(status.summary())
    if status.should_rotate:
        print("\nOVERDUE: this canary set is past its rotation date.", file=sys.stderr)
        return 1
    return 0


def cmd_tool_plant(args: argparse.Namespace) -> int:
    try:
        records = _read_docs(args.outputs)
        canaries = _read_canaries(args.canaries)
        planted, manifest = plant_tool_canaries(records, canaries, seed=args.seed)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            for record in planted:
                fh.write(json.dumps(record) + "\n")
        print(f"wrote {len(planted)} planted records to {args.output}")
    else:
        for record in planted:
            print(json.dumps(record))
    if args.manifest:
        Path(args.manifest).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"wrote manifest ({len(manifest)} canaries) to {args.manifest}")
    return 0


def cmd_tool_scan(args: argparse.Namespace) -> int:
    try:
        actions = _read_docs(args.actions)
        canaries = _read_canaries(args.canaries)
        manifest = _read_manifest(args.manifest)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read input: {exc}", file=sys.stderr)
        return 2
    report = scan_agent_actions(
        actions,
        canaries,
        manifest=manifest,
        detect_encoded=args.encoded,
        label=args.label or args.actions,
    )
    if args.format == "json":
        print(report.to_json())
    elif args.format == "markdown":
        print(report.to_markdown(), end="")
    else:
        counts = report.counts()
        print(
            f"rag-canary tool-scan: {counts['leaks']} leak(s), "
            f"actions hit: {', '.join(counts['actions_hit']) or 'none'}"
        )
        for hit in report.hits:
            where = hit.leak.planted_in or "unknown source"
            print(
                f"  [{hit.leak.kind}] {hit.leak.canary_id} (planted in {where}) in {hit.action_id}"
            )
    if report.leaks:
        print(f"\nTRIPPED: {len(report.leaks)} canary leak(s) found.", file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rag-canary",
        description="Plant canary tokens in a RAG corpus and scan outputs for leaks.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="Generate canary tokens.")
    gen.add_argument("-n", "--count", type=int, default=10, help="How many canaries (default: 10).")
    gen.add_argument(
        "--kinds",
        default=None,
        help="Comma-separated subset of canary kinds (default: all kinds).",
    )
    gen.add_argument("--seed", type=int, default=None, help="Seed for deterministic output.")
    gen.add_argument(
        "-o", "--output", default=None, help="Write canaries JSON here (default: stdout)."
    )
    gen.set_defaults(func=cmd_generate)

    rot = sub.add_parser(
        "rotate", help="Generate fresh canaries that do not reuse an old set's tokens."
    )
    rot.add_argument("--old", required=True, help="Old canaries JSON to rotate away from.")
    rot.add_argument("-n", "--count", type=int, default=10, help="How many canaries (default: 10).")
    rot.add_argument(
        "--kinds",
        default=None,
        help="Comma-separated subset of canary kinds (default: all kinds).",
    )
    rot.add_argument("--seed", type=int, default=None, help="Seed for deterministic output.")
    rot.add_argument(
        "-o", "--output", default=None, help="Write canaries JSON here (default: stdout)."
    )
    rot.set_defaults(func=cmd_rotate)

    plant = sub.add_parser("plant", help="Plant canaries into documents.")
    plant.add_argument(
        "--docs", required=True, help="Corpus file: JSONL or JSON list of {id, text}."
    )
    plant.add_argument("--canaries", required=True, help="Canaries JSON from `generate`.")
    plant.add_argument(
        "--strategy",
        choices=["inline", "dedicated"],
        default="inline",
        help="Planting strategy (default: inline).",
    )
    plant.add_argument("--seed", type=int, default=None, help="Seed for deterministic placement.")
    plant.add_argument(
        "-o", "--output", default=None, help="Write planted docs as JSONL (default: stdout)."
    )
    plant.add_argument("--manifest", default=None, help="Write the canary manifest JSON here.")
    plant.set_defaults(func=cmd_plant)

    scan = sub.add_parser("scan", help="Scan files for canary tokens.")
    scan.add_argument("files", nargs="+", help="Files to scan (model outputs, logs).")
    scan.add_argument("--canaries", required=True, help="Canaries JSON from `generate`.")
    scan.add_argument(
        "--manifest",
        default=None,
        help="Manifest JSON from `plant`; fills in where each canary was planted.",
    )
    scan.add_argument(
        "--format",
        choices=["table", "json", "markdown", "html"],
        default="table",
        help="Output format (default: table).",
    )
    scan.add_argument(
        "--encoded",
        action="store_true",
        help="Also detect tokens hidden behind base64 or hex encoding.",
    )
    scan.add_argument("--label", default=None, help="Label for the report.")
    scan.set_defaults(func=cmd_scan)

    verify = sub.add_parser("verify", help="Check that planted canaries survived in the corpus.")
    verify.add_argument(
        "--docs", required=True, help="Planted corpus: JSONL or JSON list of {id, text}."
    )
    verify.add_argument("--canaries", required=True, help="Canaries JSON from `generate`.")
    verify.add_argument(
        "--manifest",
        default=None,
        help="Manifest JSON from `plant`; used when canaries lack planted_in.",
    )
    verify.add_argument(
        "--format", choices=["table", "json"], default="table", help="Output format."
    )
    verify.set_defaults(func=cmd_verify)

    rot_status = sub.add_parser(
        "rotation-status", help="Check a canary set against its rotation schedule."
    )
    rot_status.add_argument("--canaries", required=True, help="Canaries JSON from `generate`.")
    rot_status.add_argument(
        "--interval-days", type=int, default=30, help="Rotate every N days (default: 30)."
    )
    rot_status.add_argument(
        "--warning-days",
        type=int,
        default=7,
        help="Warn this many days before the due date (default: 7).",
    )
    rot_status.add_argument(
        "--now",
        default=None,
        help="ISO-8601 moment to check against (default: now, UTC). For reproducible reports.",
    )
    rot_status.add_argument(
        "--format", choices=["table", "json"], default="table", help="Output format."
    )
    rot_status.set_defaults(func=cmd_rotation_status)

    tool_plant = sub.add_parser(
        "tool-plant", help="Plant canaries into tool outputs and MCP resources."
    )
    tool_plant.add_argument(
        "--outputs", required=True, help="Records file: JSONL or JSON list of {id, text}."
    )
    tool_plant.add_argument("--canaries", required=True, help="Canaries JSON from `generate`.")
    tool_plant.add_argument(
        "--seed", type=int, default=None, help="Seed for deterministic placement."
    )
    tool_plant.add_argument(
        "-o", "--output", default=None, help="Write planted records as JSONL (default: stdout)."
    )
    tool_plant.add_argument("--manifest", default=None, help="Write the canary manifest JSON here.")
    tool_plant.set_defaults(func=cmd_tool_plant)

    tool_scan = sub.add_parser("tool-scan", help="Scan agent actions for tool-output canaries.")
    tool_scan.add_argument(
        "--actions", required=True, help="Actions file: JSONL or JSON list of {id, text}."
    )
    tool_scan.add_argument("--canaries", required=True, help="Canaries JSON from `generate`.")
    tool_scan.add_argument("--manifest", default=None, help="Manifest JSON from `tool-plant`.")
    tool_scan.add_argument(
        "--format", choices=["table", "json", "markdown"], default="table", help="Output format."
    )
    tool_scan.add_argument(
        "--encoded", action="store_true", help="Also detect base64 or hex encoded tokens."
    )
    tool_scan.add_argument("--label", default=None, help="Label for the report.")
    tool_scan.set_defaults(func=cmd_tool_scan)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
