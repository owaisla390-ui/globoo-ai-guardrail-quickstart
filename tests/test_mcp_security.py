import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import mcp_server


class TestGlobooMCPSecurity(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        os.environ["GLOBOO_STATE_DIR"] = self.tmpdir
        os.environ["GLOBOO_DB_PATH"] = os.path.join(self.tmpdir, "test.db")
        mcp_server.STATE_DIR = self.tmpdir
        mcp_server.DB_PATH = os.environ["GLOBOO_DB_PATH"]
        mcp_server.KEY_PATH = os.path.join(self.tmpdir, "audit.key")
        mcp_server.AUDIT_SECRET = mcp_server._load_or_create_audit_key()

    def test_1_ed25519_quorum_rejects_junk_and_accepts_valid_sig(self):
        fake = base64.b64encode(b"x" * 64).decode()
        res1 = mcp_server.evaluate_payout({
            "transaction_id": "tx-ed-1",
            "amount": "50000.00",
            "recipient_iban": "DE89370400440532013000",
            "cfo_ed25519_sig": fake,
            "quorum_nonce": "nonce-1",
            "quorum_expiry": "2099-12-31T23:59:59Z",
        })
        self.assertEqual(res1["status"], "BLOCKED")
        msg = b"tx-ed-2|50000.00|DE89370400440532013000|nonce-2|2099-12-31T23:59:59Z"
        good_sig = base64.b64encode(mcp_server.ed25519_sign(mcp_server.DEFAULT_SEED, msg)).decode()
        res2 = mcp_server.evaluate_payout({
            "transaction_id": "tx-ed-2",
            "amount": "50000.00",
            "recipient_iban": "DE89370400440532013000",
            "cfo_ed25519_sig": good_sig,
            "quorum_nonce": "nonce-2",
            "quorum_expiry": "2099-12-31T23:59:59Z",
        })
        self.assertEqual(res2["status"], "APPROVED")

    def test_2_cumulative_24h_cap_blocks_burst(self):
        r1 = mcp_server.evaluate_payout({"transaction_id": "b1", "amount": "9500.00", "recipient_iban": "DE89370400440532013000"})
        r2 = mcp_server.evaluate_payout({"transaction_id": "b2", "amount": "9500.00", "recipient_iban": "DE89370400440532013000"})
        r3 = mcp_server.evaluate_payout({"transaction_id": "b3", "amount": "9500.00", "recipient_iban": "DE89370400440532013000"})
        self.assertEqual(r1["status"], "APPROVED")
        self.assertEqual(r2["status"], "APPROVED")
        self.assertEqual(r3["status"], "BLOCKED")
        self.assertEqual(r3["reason"], "L1_DAILY_CUMULATIVE_CAP_EXCEEDED")

    def test_3_rejects_nan_and_infinity(self):
        for bad in ("NaN", "Infinity", "-Infinity", "100.999"):
            res = mcp_server.evaluate_payout({"transaction_id": f"bad-{bad}", "amount": bad, "recipient_iban": "DE89370400440532013000"})
            self.assertEqual(res["status"], "BLOCKED")

    def test_4_audit_chain_verifies(self):
        mcp_server.evaluate_payout({"transaction_id": "c1", "amount": "100.00", "recipient_iban": "DE89370400440532013000"})
        self.assertTrue(mcp_server.verify_chain())

    def test_5_malformed_jsonrpc_survives(self):
        proc = subprocess.Popen(
            [sys.executable, os.path.join(os.path.dirname(__file__), "..", "mcp_server.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            env={**os.environ, "GLOBOO_STATE_DIR": self.tmpdir, "GLOBOO_DB_PATH": os.path.join(self.tmpdir, "sub.db")},
        )
        out, _ = proc.communicate("not-json\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"unknown/method\"}\n")
        lines = [json.loads(x) for x in out.strip().splitlines()]
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["error"]["code"], -32601)


if __name__ == "__main__":
    unittest.main()
  
