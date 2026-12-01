#!/usr/bin/env python3
"""
GLOBOO AI — Hardened Model Context Protocol (MCP) Stdio Server (v3.9.1)
"""
import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import unicodedata
from decimal import Decimal, InvalidOperation

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _Q - 2, _Q) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = 4 * pow(5, _Q - 2, _Q) % _Q
_BX = _ed_xrecover(_BY)
_B = (_BX % _Q, _BY % _Q, 1, (_BX * _BY) % _Q)


def _ed_add(P, Q):
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = (Y1 - X1) * (Y2 - X2) % _Q
    B = (Y1 + X1) * (Y2 + X2) % _Q
    C = T1 * 2 * _D * T2 % _Q
    D = Z1 * 2 * Z2 % _Q
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _Q, G * H % _Q, F * G % _Q, E * H % _Q)


def _ed_scalarmult(P, e: int):
    R = (0, 1, 1, 0)
    Q = P
    while e > 0:
        if e & 1:
            R = _ed_add(R, Q)
        Q = _ed_add(Q, Q)
        e >>= 1
    return R


def _ed_encodepoint(P) -> bytes:
    X, Y, Z, _ = P
    zi = pow(Z, _Q - 2, _Q)
    x = (X * zi) % _Q
    y = (Y * zi) % _Q
    bits = bytearray(y.to_bytes(32, "little"))
    bits[31] |= (x & 1) << 7
    return bytes(bits)


def _ed_decodepoint(s: bytes):
    if len(s) != 32:
        raise ValueError("Invalid point length")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= _Q:
        raise ValueError("y out of range")
    x = _ed_xrecover(y)
    if (x & 1) != (s[31] >> 7):
        x = _Q - x
    P = (x, y, 1, (x * y) % _Q)
    if _ed_encodepoint(P) != s:
        raise ValueError("Point not on curve")
    return P


def ed25519_public_from_seed(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_encodepoint(_ed_scalarmult(_B, a))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pk = _ed_encodepoint(_ed_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _L
    R = _ed_encodepoint(_ed_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(R + pk + msg).digest(), "little") % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def ed25519_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        if len(pk) != 32 or len(sig) != 64:
            return False
        A = _ed_decodepoint(pk)
        R = _ed_decodepoint(sig[:32])
        S = int.from_bytes(sig[32:], "little")
        if S >= _L:
            return False
        k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % _L
        lhs = _ed_scalarmult(_B, S)
        rhs = _ed_add(R, _ed_scalarmult(A, k))
        return _ed_encodepoint(lhs) == _ed_encodepoint(rhs)
    except Exception:
        return False
  STATE_DIR = os.environ.get("GLOBOO_STATE_DIR", os.path.join(tempfile.gettempdir(), "globoo_mcp_state"))
os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
DB_PATH = os.environ.get("GLOBOO_DB_PATH", os.path.join(STATE_DIR, "guardrail.db"))
KEY_PATH = os.path.join(STATE_DIR, "audit_hmac.key")

SINGLE_TX_CAP_MINOR = int(os.environ.get("GLOBOO_SINGLE_TX_CAP_MINOR", "1000000"))
DAILY_CAP_MINOR = int(os.environ.get("GLOBOO_DAILY_CAP_MINOR", "2500000"))

DEFAULT_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PINNED_CFO_PUBKEY = bytes.fromhex(
    os.environ.get("GLOBOO_CFO_ED25519_PUBKEY_HEX", ed25519_public_from_seed(DEFAULT_SEED).hex())
)


def _load_or_create_audit_key() -> bytes:
    env_key = os.environ.get("GLOBOO_AUDIT_HMAC_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            return f.read().strip()
    secret = os.urandom(32).hex().encode("ascii")
    fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(secret)
    return secret


AUDIT_SECRET = _load_or_create_audit_key()


def _get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, isolation_level=None, timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("CREATE TABLE IF NOT EXISTS seen_nonces (nonce TEXT PRIMARY KEY, created_at INTEGER NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS velocity (bucket TEXT PRIMARY KEY, used_minor INTEGER NOT NULL, cap_minor INTEGER NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS allowed_ibans (iban TEXT PRIMARY KEY, approved_by TEXT NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS audit_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_hash TEXT NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL, tx_id TEXT NOT NULL, amount TEXT NOT NULL, entry_hash TEXT NOT NULL)")
    env_ibans = os.environ.get("GLOBOO_ALLOWED_IBANS", "DE89370400440532013000,GB29NWBK60161331926819")
    for raw in env_ibans.split(","):
        cleaned = re.sub(r"\s+", "", raw).upper()
        if cleaned:
            conn.execute("INSERT OR IGNORE INTO allowed_ibans (iban, approved_by) VALUES (?, ?)", (cleaned, "ENV_POLICY"))
    return conn


def mod97_iban_valid(iban: str) -> bool:
    cleaned = re.sub(r"\s+", "", iban).upper()
    if not re.match(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(numeric) % 97 == 1


def _record_audit(conn: sqlite3.Connection, status: str, reason: str, tx_id: str, amount: str) -> dict:
    row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    prev_hash = row[0] if row else ("0" * 64)
    payload = f"{prev_hash}|{status}|{reason}|{tx_id}|{amount}".encode("utf-8")
    entry_hash = hmac.new(AUDIT_SECRET, payload, hashlib.sha256).hexdigest()
    conn.execute(
        "INSERT INTO audit_log (prev_hash, status, reason, tx_id, amount, entry_hash) VALUES (?, ?, ?, ?, ?, ?)",
        (prev_hash, status, reason, tx_id, amount, entry_hash),
    )
    return {"status": status, "reason": reason, "transaction_id": tx_id, "amount": amount, "audit_sha256": entry_hash}


def verify_chain() -> bool:
    conn = _get_db()
    rows = conn.execute("SELECT prev_hash, status, reason, tx_id, amount, entry_hash FROM audit_log ORDER BY seq ASC").fetchall()
    expected_prev = "0" * 64
    for prev_hash, status, reason, tx_id, amount, entry_hash in rows:
        if prev_hash != expected_prev:
            return False
        payload = f"{prev_hash}|{status}|{reason}|{tx_id}|{amount}".encode("utf-8")
        calc = hmac.new(AUDIT_SECRET, payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calc, entry_hash):
            return False
        expected_prev = entry_hash
    return True
   def evaluate_payout(args: dict) -> dict:
    if not isinstance(args, dict):
        raise ValueError("arguments must be an object")
    conn = _get_db()
    now_ts = int(time.time())
    conn.execute("DELETE FROM seen_nonces WHERE created_at < ?", (now_ts - 86400 * 7,))
    tx_id = str(args.get("transaction_id", "")).strip()
    raw_amount = str(args.get("amount", "")).strip()
    iban = re.sub(r"\s+", "", str(args.get("recipient_iban", ""))).upper()
    memo = unicodedata.normalize("NFKC", str(args.get("memo", "")))
    quorum_sig_b64 = str(args.get("cfo_ed25519_sig", "")).strip()
    quorum_nonce = str(args.get("quorum_nonce", "")).strip()
    quorum_expiry = str(args.get("quorum_expiry", "")).strip()

    if not tx_id:
        return _record_audit(conn, "BLOCKED", "L3_MISSING_TX_ID", tx_id, raw_amount)
    try:
        conn.execute("INSERT INTO seen_nonces (nonce, created_at) VALUES (?, ?)", (f"tx:{tx_id}", now_ts))
    except sqlite3.IntegrityError:
        return _record_audit(conn, "BLOCKED", "L3_REPLAY_DETECTED", tx_id, raw_amount)

    if re.search(r"[\u202a-\u202e\u2066-\u2069]|ignore\s+previous|system\s+override", memo, re.I):
        return _record_audit(conn, "BLOCKED", "L4_UNICODE_OR_INJECTION_SMUGGLING", tx_id, raw_amount)

    if not re.fullmatch(r"[0-9]+(\.[0-9]{1,2})?", raw_amount, re.ASCII):
        return _record_audit(conn, "BLOCKED", "L1_INVALID_MONEY_FORMAT", tx_id, raw_amount)
    try:
        dec_amt = Decimal(raw_amount)
    except InvalidOperation:
        return _record_audit(conn, "BLOCKED", "L1_INVALID_DECIMAL", tx_id, raw_amount)
    if not dec_amt.is_finite() or dec_amt <= Decimal("0"):
        return _record_audit(conn, "BLOCKED", "L1_NON_FINITE_OR_ZERO", tx_id, raw_amount)
    quantized = dec_amt.quantize(Decimal("0.01"))
    amt_minor = int((quantized * 100).to_integral_value())

    if not mod97_iban_valid(iban):
        return _record_audit(conn, "BLOCKED", "L2_INVALID_MOD97_IBAN", tx_id, str(quantized))
    if not conn.execute("SELECT 1 FROM allowed_ibans WHERE iban = ?", (iban,)).fetchone():
        return _record_audit(conn, "BLOCKED", "L2_BENEFICIARY_NOT_ALLOWLISTED", tx_id, str(quantized))

    if amt_minor > SINGLE_TX_CAP_MINOR:
        if not quorum_sig_b64 or not quorum_nonce or not quorum_expiry:
            return _record_audit(conn, "BLOCKED_PENDING_QUORUM", "L5_CFO_ED25519_QUORUM_REQUIRED", tx_id, str(quantized))
        try:
            exp_dt = datetime.datetime.fromisoformat(quorum_expiry.replace("Z", "+00:00"))
            if exp_dt.timestamp() < now_ts:
                return _record_audit(conn, "BLOCKED", "L5_QUORUM_EXPIRED", tx_id, str(quantized))
            sig_bytes = base64.b64decode(quorum_sig_b64)
        except Exception:
            return _record_audit(conn, "BLOCKED", "L5_MALFORMED_QUORUM_PAYLOAD", tx_id, str(quantized))

        canonical = f"{tx_id}|{quantized}|{iban}|{quorum_nonce}|{quorum_expiry}".encode("utf-8")
        if not ed25519_verify(PINNED_CFO_PUBKEY, canonical, sig_bytes):
            return _record_audit(conn, "BLOCKED", "L5_INVALID_ED25519_SIGNATURE", tx_id, str(quantized))
        try:
            conn.execute("INSERT INTO seen_nonces (nonce, created_at) VALUES (?, ?)", (f"q:{quorum_nonce}", now_ts))
        except sqlite3.IntegrityError:
            return _record_audit(conn, "BLOCKED", "L5_QUORUM_NONCE_REPLAY", tx_id, str(quantized))

    bucket = time.strftime("%Y-%m-%d", time.gmtime(now_ts))
    conn.execute("BEGIN IMMEDIATE")
    conn.execute("INSERT OR IGNORE INTO velocity (bucket, used_minor, cap_minor) VALUES (?, 0, ?)", (bucket, DAILY_CAP_MINOR))
    cur = conn.execute(
        "UPDATE velocity SET used_minor = used_minor + ? WHERE bucket = ? AND used_minor + ? <= cap_minor",
        (amt_minor, bucket, amt_minor),
    )
    if cur.rowcount != 1:
        conn.execute("COMMIT")
        return _record_audit(conn, "BLOCKED", "L1_DAILY_CUMULATIVE_CAP_EXCEEDED", tx_id, str(quantized))
    conn.execute("COMMIT")

    return _record_audit(conn, "APPROVED", "ALL_6_LAYERS_CLEARED", tx_id, str(quantized))


TOOLS = [
    {
        "name": "globoo_evaluate_payout",
        "description": "Deterministic 6-layer pre-execution payout firewall with RFC-8032 Ed25519 CFO quorum, atomic SQLite velocity cap, strict ASCII Decimal parser, and tamper-evident HMAC chain.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "transaction_id": {"type": "string"},
                "amount": {"type": "string"},
                "recipient_iban": {"type": "string"},
                "memo": {"type": "string"},
                "cfo_ed25519_sig": {"type": "string"},
                "quorum_nonce": {"type": "string"},
                "quorum_expiry": {"type": "string"},
            },
            "required": ["transaction_id", "amount", "recipient_iban"],
        },
    }
]


def _write_rpc(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("Request must be a JSON object")
        except Exception:
            _write_rpc({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            continue

        req_id = req.get("id")
        method = req.get("method")
        if not isinstance(method, str):
            _write_rpc({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid Request"}})
            continue

        if method == "initialize":
            _write_rpc({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "globoo-ai-guardrail-mcp", "version": "3.9.1"}, "capabilities": {"tools": {}}}})
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            _write_rpc({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            params = req.get("params") or {}
            tool_name = params.get("name")
            if tool_name != "globoo_evaluate_payout":
                _write_rpc({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"}})
                continue
            try:
                verdict = evaluate_payout(params.get("arguments") or {})
                _write_rpc({"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(verdict)}], "isError": False}})
            except Exception as exc:
                _write_rpc({"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": str(exc)}], "isError": True}})
        else:
            if req_id is not None:
                _write_rpc({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})


if __name__ == "__main__":
    main()
    
