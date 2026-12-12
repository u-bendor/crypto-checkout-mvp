import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Dict, Set

import httpx
from dotenv import load_dotenv
from eth_account import Account
from eth_account.messages import encode_defunct
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

load_dotenv()

app = FastAPI(title="Crypto Checkout & SIWE Gateway", version="0.1.0")

NONCE_STORE: Dict[str, float] = {}
SESSION_STORE: Dict[str, str] = {}
PROCESSED_TX_HASHES: Set[str] = set()

ERC20_TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


class VerifySiweRequest(BaseModel):
    address: str
    message: str
    signature: str


class VerifyPaymentRequest(BaseModel):
    order_id: str
    tx_hash: str
    expected_amount_usdc: float
    webhook_url: str | None = None


def sign_webhook_payload(payload_bytes: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()


def parse_erc20_transfer_amount(receipt: dict, token_contract: str, merchant_wallet: str) -> int:
    target_token = token_contract.lower()
    target_to = "0x" + merchant_wallet.lower().replace("0x", "").zfill(64)
    total_raw = 0

    for log in receipt.get("logs", []):
        if log.get("address", "").lower() != target_token:
            continue
        topics = [t.lower() for t in log.get("topics", [])]
        if len(topics) >= 3 and topics[0] == ERC20_TRANSFER_TOPIC and topics[2] == target_to:
            total_raw += int(log.get("data", "0x0"), 16)
    return total_raw


@app.get("/api/auth/nonce")
async def issue_nonce():
    nonce = secrets.token_hex(16)
    NONCE_STORE[nonce] = time.time() + 300
    return {"nonce": nonce}


@app.post("/api/auth/verify")
async def verify_siwe(req: VerifySiweRequest):
    nonce = None
    for line in req.message.splitlines():
        if line.startswith("Nonce: "):
            nonce = line.replace("Nonce: ", "").strip()
            break

    if not nonce or nonce not in NONCE_STORE or NONCE_STORE[nonce] < time.time():
        raise HTTPException(status_code=401, detail="Invalid or expired nonce")

    del NONCE_STORE[nonce]

    try:
        signable = encode_defunct(text=req.message)
        recovered = Account.recover_message(signable, signature=req.signature)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Signature recovery failed: {exc}")

    if recovered.lower() != req.address.lower():
        raise HTTPException(status_code=401, detail="Signer address mismatch")

    session_token = secrets.token_urlsafe(32)
    SESSION_STORE[session_token] = recovered.lower()
    return {"authenticated": True, "address": recovered, "token": session_token}


@app.post("/api/payments/verify")
async def verify_usdc_payment(req: VerifyPaymentRequest):
    tx_norm = req.tx_hash.lower().strip()
    if tx_norm in PROCESSED_TX_HASHES:
        raise HTTPException(status_code=409, detail="Idempotency conflict: transaction already settled")

    rpc_url = os.getenv("RPC_URL", "https://base.org")
    merchant = os.getenv("MERCHANT_WALLET", "")
    usdc_addr = os.getenv("USDC_CONTRACT", "")
    min_conf = int(os.getenv("MIN_CONFIRMATIONS", "2"))

    async with httpx.AsyncClient(timeout=8.0) as client:
        r_receipt = await client.post(
            rpc_url,
            json={"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionReceipt", "params": [tx_norm]},
        )
        receipt = r_receipt.json().get("result")
        if not receipt:
            raise HTTPException(status_code=404, detail="Transaction receipt not found or still pending")

        if int(receipt.get("status", "0x0"), 16) != 1:
            raise HTTPException(status_code=400, detail="On-chain transaction reverted")

        r_block = await client.post(
            rpc_url,
            json={"jsonrpc": "2.0", "id": 2, "method": "eth_blockNumber", "params": []},
        )
        latest_block = int(r_block.json()["result"], 16)
        tx_block = int(receipt["blockNumber"], 16)
        confirmations = latest_block - tx_block + 1

        if confirmations < min_conf:
            raise HTTPException(
                status_code=202,
                detail=f"Awaiting confirmations: {confirmations}/{min_conf}",
            )

    raw_amount = parse_erc20_transfer_amount(receipt, usdc_addr, merchant)
    received_usdc = raw_amount / 1_000_000

    if received_usdc < req.expected_amount_usdc:
        raise HTTPException(
            status_code=400,
            detail=f"Insufficient USDC paid: expected {req.expected_amount_usdc}, got {received_usdc}",
        )

    PROCESSED_TX_HASHES.add(tx_norm)

    event_payload = {
        "event": "payment.settled",
        "order_id": req.order_id,
        "tx_hash": tx_norm,
        "amount_usdc": received_usdc,
        "confirmations": confirmations,
        "timestamp": int(time.time()),
    }

    webhook_status = "skipped"
    if req.webhook_url:
        raw_body = json.dumps(event_payload, separators=(",", ":")).encode("utf-8")
        sig = sign_webhook_payload(raw_body, os.getenv("WEBHOOK_SECRET", ""))
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                wh_resp = await client.post(
                    req.webhook_url,
                    content=raw_body,
                    headers={"Content-Type": "application/json", "X-Signature-SHA256": sig},
                )
                webhook_status = f"delivered:{wh_resp.status_code}"
        except Exception as exc:
            webhook_status = f"failed:{exc}"

    return {"settled": True, "webhook": webhook_status, "data": event_payload}


app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/")
async def index():
    return FileResponse("static/index.html")
