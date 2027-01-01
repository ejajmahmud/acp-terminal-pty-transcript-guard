"""CLI entrypoint for acp-terminal-pty-transcript-guard."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import TerminalAuditError, audit_acp_terminals


def _demo_payload() -> Dict[str, Any]:
    return {
        "max_output_bytes": 16384,
        "events": [
            {"op": "create", "terminal_id": "t-build"},
            {"op": "output", "terminal_id": "t-build", "chunk": "\x1b[32mPASS\x1b[0m tests/test_core.py\n"},
            {"op": "release", "terminal_id": "t-build"},
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="acp-terminal-pty-transcript-guard",
        description="Audit ACP terminal/* PTY streams for ANSI spoofing, byte overflow, and leaked handles.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in ACP terminal audit demo")
    parser.add_argument("--input", type=str, help="Path to JSON terminal trace")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        rep = audit_acp_terminals(_demo_payload())
        if args.json:
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            print(f"valid={rep.valid} terminals={rep.terminal_count} unreleased={len(rep.unreleased_terminals)}")
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        rep = audit_acp_terminals(payload)
    except (OSError, json.JSONDecodeError, TerminalAuditError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(rep.to_dict(), indent=2))
    else:
        print(f"valid={rep.valid} terminals={rep.terminal_count} unreleased={len(rep.unreleased_terminals)}")
    return 0 if rep.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
