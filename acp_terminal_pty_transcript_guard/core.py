"""Core ACP terminal PTY stream sanitizer and lifecycle auditor."""
import re
from dataclasses import dataclass
from typing import Any, Dict, List


OSC_PATTERN = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
CSI_PATTERN = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
DANGEROUS_OSC_PATTERN = re.compile(r"\x1b\](?:52|8|0|2);")


class TerminalAuditError(ValueError):
    """Raised when ACP terminal trace payload is invalid."""


@dataclass(frozen=True)
class TerminalFinding:
    """Security or lifecycle finding from an ACP terminal stream."""

    code: str
    severity: str
    terminal_id: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {"code": self.code, "severity": self.severity, "terminal_id": self.terminal_id, "message": self.message}


@dataclass(frozen=True)
class TerminalAuditReport:
    """Audit summary across ACP terminal sessions."""

    valid: bool
    terminal_count: int
    unreleased_terminals: List[str]
    sanitized_outputs: Dict[str, str]
    findings: List[TerminalFinding]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "terminal_count": self.terminal_count,
            "unreleased_terminals": self.unreleased_terminals,
            "sanitized_outputs": self.sanitized_outputs,
            "findings": [f.to_dict() for f in self.findings],
        }


def sanitize_pty_text(raw: str) -> str:
    """Strip ANSI OSC/CSI escape sequences while preserving readable text and newlines."""
    cleaned = OSC_PATTERN.sub("", raw)
    cleaned = CSI_PATTERN.sub("", cleaned)
    return "".join(ch for ch in cleaned if ch in ("\n", "\t") or ord(ch) >= 32)


def audit_acp_terminals(payload: Dict[str, Any]) -> TerminalAuditReport:
    """Audit ACP terminal/* lifecycle, byte limits, and ANSI injection hazards."""
    if not isinstance(payload, dict):
        raise TerminalAuditError("Payload must be a JSON object")
    events = payload.get("events")
    if not isinstance(events, list):
        raise TerminalAuditError("Payload must contain an 'events' list")

    max_bytes = int(payload.get("max_output_bytes", 65536))
    if max_bytes <= 0:
        raise TerminalAuditError("max_output_bytes must be positive")

    sessions: Dict[str, Dict[str, Any]] = {}
    findings: List[TerminalFinding] = []

    for ev in events:
        if not isinstance(ev, dict):
            raise TerminalAuditError("Each event must be an object")
        op = str(ev.get("op", "")).strip().lower()
        tid = str(ev.get("terminal_id") or ev.get("terminalId") or "").strip()
        if not tid:
            raise TerminalAuditError("Event missing terminal_id")

        if op == "create":
            if tid in sessions and not sessions[tid]["released"]:
                findings.append(TerminalFinding("DUPLICATE_TERMINAL_ID", "error", tid, f"Terminal '{tid}' already active"))
                continue
            sessions[tid] = {"raw_chunks": [], "bytes": 0, "released": False}
        elif op == "output":
            if tid not in sessions:
                findings.append(TerminalFinding("UNKNOWN_TERMINAL", "error", tid, f"Output for unknown terminal '{tid}'"))
                continue
            st = sessions[tid]
            if st["released"]:
                findings.append(TerminalFinding("OUTPUT_AFTER_RELEASE", "error", tid, f"Output received after release of '{tid}'"))
                continue
            chunk = str(ev.get("chunk", ""))
            if DANGEROUS_OSC_PATTERN.search(chunk):
                findings.append(TerminalFinding("DANGEROUS_OSC_ESCAPE", "error", tid, "Detected OSC 52/8/title injection escape"))
            elif "\x1b[" in chunk:
                findings.append(TerminalFinding("ANSI_CSI_STRIPPED", "warning", tid, "Stripped ANSI CSI escape sequence"))
            st["bytes"] += len(chunk.encode("utf-8"))
            if st["bytes"] > max_bytes:
                findings.append(
                    TerminalFinding("OUTPUT_BUDGET_EXCEEDED", "error", tid, f"Output {st['bytes']} bytes exceeds limit {max_bytes}")
                )
            st["raw_chunks"].append(sanitize_pty_text(chunk))
        elif op == "release":
            if tid not in sessions:
                findings.append(TerminalFinding("UNKNOWN_TERMINAL", "error", tid, f"Release for unknown terminal '{tid}'"))
                continue
            if sessions[tid]["released"]:
                findings.append(TerminalFinding("DOUBLE_RELEASE", "error", tid, f"Terminal '{tid}' released twice"))
                continue
            sessions[tid]["released"] = True
        else:
            raise TerminalAuditError(f"Unsupported terminal event op '{op}'")

    unreleased = sorted(tid for tid, st in sessions.items() if not st["released"])
    for tid in unreleased:
        findings.append(TerminalFinding("ORPHAN_TERMINAL_HANDLE", "error", tid, f"Terminal '{tid}' was never released"))

    sanitized = {tid: "".join(st["raw_chunks"]) for tid, st in sorted(sessions.items())}
    has_err = any(f.severity == "error" for f in findings)
    return TerminalAuditReport(
        valid=not has_err,
        terminal_count=len(sessions),
        unreleased_terminals=unreleased,
        sanitized_outputs=sanitized,
        findings=findings,
    )
