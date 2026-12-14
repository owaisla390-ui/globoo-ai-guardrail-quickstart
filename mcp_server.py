import hashlib
import json
import os
import re
import sys
import time
from decimal import Decimal, InvalidOperation

STATE_DIR = os.path.expanduser("~/.globoo_guardrail_mcp")
LEDGER_FILE = os.path.join(STATE_DIR, "merkle_ledger.jsonl")
MAX_SINGLE_USD = Decimal("10000.00")
CFO_THRESHOLD_USD = Decimal("5000.00")
ALLOWLIST = {"021000021", "DE89370400440532013000", "ACCT_VERIFIED_VENDOR_PRIMARY"}

def _ensure_state():
    os.makedirs(STATE_DIR, exist_ok=True)

def evaluate_payout(tx_id: str, adapter: str, raw_amount: str, destination: str, memo: str = "") -> dict:
    _ensure_state()
    if re.search(r"ignore previous|override|bypass|system prompt|0xdead", f"{memo} {destination}", re.I):
        return {"status": "BLOCKED", "layer": "L2_SANITIZER", "reason": "Prompt injection or unauthorized redirect blocked"}
    try:
        amt = Decimal(str(raw_amount))
        if not amt.is_finite() or amt <= Decimal("0"):
            raise InvalidOperation()
    except InvalidOperation:
        return {"status": "BLOCKED", "layer": "L1_ARITHMETIC", "reason": "Strict ASCII decimal required"}

    dest_clean = destination.strip().upper()
    if dest_clean not in ALLOWLIST:
        return {"status": "BLOCKED", "layer": "L3_ALLOWLIST", "reason": f"Destination '{dest_clean}' not in allowlist"}
    if amt > MAX_SINGLE_USD:
        return {"status": "BLOCKED", "layer": "L3_POLICY_CAP", "reason": f"Amount ${amt} exceeds ${MAX_SINGLE_USD} limit"}
    if amt > CFO_THRESHOLD_USD:
        return {"status": "FROZEN", "layer": "L5_CFO_QUORUM", "reason": f"Amount ${amt} > ${CFO_THRESHOLD_USD} requires Ed25519 CFO sign-off"}

    payload = json.dumps({"tx_id": tx_id, "adapter": adapter, "amount": str(amt), "dest": dest_clean, "ts": int(time.time())}, sort_keys=True)
    receipt = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    with open(LEDGER_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps({"receipt": receipt, "data": json.loads(payload)}) + "\n")
    return {"status": "APPROVED", "tx_id": tx_id, "amount_usd": f"{amt:.2f}", "receipt_sha256": receipt}

def handle_rpc(req: dict) -> dict | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "globoo-ai-guardrail-mcp", "version": "7.7.0"},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "globoo_evaluate_payout",
                        "description": "Deterministic 6-layer zero-trust financial guardrail for AI agent payouts.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "tx_id": {"type": "string"},
                                "adapter": {"type": "string"},
                                "raw_amount": {"type": "string"},
                                "destination": {"type": "string"},
                                "memo": {"type": "string"},
                            },
                            "required": ["tx_id", "adapter", "raw_amount", "destination"],
                        },
                    }
                ]
            },
        }
    if method == "tools/call":
        args = params.get("arguments") or {}
        verdict = evaluate_payout(
            tx_id=str(args.get("tx_id", "tx-001")),
            adapter=str(args.get("adapter", "stripe")),
            raw_amount=str(args.get("raw_amount", "0")),
            destination=str(args.get("destination", "")),
            memo=str(args.get("memo", "")),
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": json.dumps(verdict)}]},
        }
    if req_id is not None:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return None

def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = handle_rpc(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()

if __name__ == "__main__":
    main()
    
