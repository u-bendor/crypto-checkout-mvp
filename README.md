# crypto-checkout-mvp

[![CI](https://github.com/u-bendor/crypto-checkout-mvp/actions/workflows/ci.yml/badge.svg)](https://github.com/u-bendor/crypto-checkout-mvp/actions/workflows/ci.yml)

Self-hosted, non-custodial Web3 authentication and ERC-20 (USDC) payment settlement gateway built with FastAPI and modern `uv` packaging.

## Architecture

```text
+------------------+       1. EIP-4361 SIWE Sign-In       +------------------------+

|  Browser Wallet  | -----------------------------------> |  FastAPI Auth & Pay    |
| (MetaMask/Rabby) |       2. Submit ERC-20 Tx Hash       |  Gateway (:8000)       |
+------------------+ -----------------------------------> +-----------+------------+
                                                                      |
                                        +-----------------------------+

                                        |                             |
                                        v                             v
                         +------------------------------+   +-----------------------------+

                         |  EVM JSON-RPC Node           |   |  Merchant Backend Webhook   |
                         | (Receipt + Block Confirms)   |   | (HMAC-SHA256 Signed Event)  |
                         +------------------------------+   +-----------------------------+
```

## Key Engineering Highlights

* **Replay-Resistant SIWE Auth:** Issues single-use cryptographic nonces with strict TTL expiration and recovers signer addresses via `eth-account`.
* **Idempotent On-Chain Settlement:** Parses raw `Transfer(address,address,uint256)` event logs directly from transaction receipts, enforces configurable block-confirmation depth, and prevents double-crediting via transaction hash deduplication.
* **HMAC-SHA256 Webhook Signing:** Signs outbound settlement payloads (`X-Signature-SHA256`) so downstream services can verify authenticity without trusting source IPs.

## Quickstart

```bash
cp .env.example .env
uv sync
uv run python -m unittest discover -s tests
uv run uvicorn app.main:app --reload --port 8000
```
