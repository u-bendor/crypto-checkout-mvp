import unittest
from eth_account import Account
from eth_account.messages import encode_defunct
from fastapi.testclient import TestClient

from app.main import app, parse_erc20_transfer_amount, sign_webhook_payload


class TestCheckoutGateway(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_siwe_end_to_end_flow(self):
        acct = Account.create()
        nonce_resp = self.client.get("/api/auth/nonce")
        self.assertEqual(nonce_resp.status_code, 200)
        nonce = nonce_resp.json()["nonce"]

        msg = f"example.com wants you to sign in:\n{acct.address}\n\nNonce: {nonce}"
        signed = acct.sign_message(encode_defunct(text=msg))

        verify_resp = self.client.post(
            "/api/auth/verify",
            json={"address": acct.address, "message": msg, "signature": signed.signature.hex()},
        )
        self.assertEqual(verify_resp.status_code, 200)
        self.assertTrue(verify_resp.json()["authenticated"])

        replay_resp = self.client.post(
            "/api/auth/verify",
            json={"address": acct.address, "message": msg, "signature": signed.signature.hex()},
        )
        self.assertEqual(replay_resp.status_code, 401)

    def test_erc20_transfer_log_parser(self):
        usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
        merchant = "0x1111111111111111111111111111111111111111"
        mock_receipt = {
            "logs": [
                {
                    "address": usdc,
                    "topics": [
                        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                        "0x0000000000000000000000002222222222222222222222222222222222222222",
                        "0x0000000000000000000000001111111111111111111111111111111111111111",
                    ],
                    "data": hex(25_500_000),
                }
            ]
        }
        raw = parse_erc20_transfer_amount(mock_receipt, usdc, merchant)
        self.assertEqual(raw, 25_500_000)

    def test_hmac_webhook_signature(self):
        sig = sign_webhook_payload(b'{"order_id":"1"}', "secret")
        self.assertEqual(len(sig), 64)


if __name__ == "__main__":
    unittest.main()
