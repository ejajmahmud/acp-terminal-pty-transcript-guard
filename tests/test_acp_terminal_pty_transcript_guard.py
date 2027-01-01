import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from acp_terminal_pty_transcript_guard import TerminalAuditError, __version__, audit_acp_terminals, sanitize_pty_text
from acp_terminal_pty_transcript_guard.cli import main


class TestAcpTerminalPtyTranscriptGuard(unittest.TestCase):
    def test_sanitize_and_valid_lifecycle(self):
        self.assertEqual(__version__, "0.1.0")
        self.assertEqual(sanitize_pty_text("\x1b[31mERR\x1b[0m\n"), "ERR\n")
        rep = audit_acp_terminals({
            "events": [
                {"op": "create", "terminal_id": "t1"},
                {"op": "output", "terminal_id": "t1", "chunk": "\x1b[32mOK\x1b[0m\n"},
                {"op": "release", "terminal_id": "t1"},
            ]
        })
        self.assertTrue(rep.valid)
        self.assertEqual(rep.sanitized_outputs["t1"], "OK\n")

    def test_osc_injection_overflow_and_orphan(self):
        rep = audit_acp_terminals({
            "max_output_bytes": 10,
            "events": [
                {"op": "create", "terminal_id": "t1"},
                {"op": "output", "terminal_id": "t1", "chunk": "\x1b]52;c;c2VjcmV0\x07"},
            ],
        })
        self.assertFalse(rep.valid)
        codes = {f.code for f in rep.findings}
        self.assertEqual(codes, {"DANGEROUS_OSC_ESCAPE", "OUTPUT_BUDGET_EXCEEDED", "ORPHAN_TERMINAL_HANDLE"})

    def test_invalid_inputs_raise(self):
        with self.assertRaises(TerminalAuditError):
            audit_acp_terminals({"events": [{"op": "bad", "terminal_id": "t1"}]})

    def test_cli_demo_and_input(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["valid"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "term.json"
            p.write_text(json.dumps({"events": [{"op": "create", "terminal_id": "t1"}, {"op": "release", "terminal_id": "t1"}]}), encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
