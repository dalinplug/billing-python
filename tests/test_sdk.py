import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from dalinplug_billing import Billing, BillingError, CustomerClient, verify_webhook  # noqa: E402

HERE = os.path.dirname(__file__)
VECTORS = json.load(open(os.path.join(HERE, "..", "..", "conformance", "vectors.json")))


class SdkTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proc = subprocess.Popen(["node", os.path.join(HERE, "..", "..", "conformance", "mock-server.mjs")], stdout=subprocess.PIPE, text=True)
        cls.base = cls.proc.stdout.readline().strip()

    @classmethod
    def tearDownClass(cls):
        cls.proc.kill()

    def server(self):
        return Billing(self.base + "/", "bb_live_secret", "org_1")

    def test_checkout_session(self):
        s = self.server().create_checkout_session("plan_1", customer_ref="u1", email="a@b.co")
        self.assertEqual(s["payUrl"], "https://pay.example/pay/inv_1/sig")
        self.assertEqual(s["echo"]["headers"]["authorization"], "Bearer bb_live_secret")
        self.assertEqual(s["echo"]["headers"]["x-organization-id"], "org_1")
        self.assertEqual(s["echo"]["body"], {"planId": "plan_1", "customerRef": "u1", "email": "a@b.co"})

    def test_routes(self):
        c = self.server().check("u 1", "export.pdf")
        self.assertEqual(c["echo"]["path"], "/v1/entitlements/check")
        self.assertEqual(c["echo"]["query"], {"customerRef": "u 1", "featureKey": "export.pdf"})
        u = self.server().consume("sub_1", "api.calls", 3, "idem-1")
        self.assertEqual(u["echo"]["path"], "/v1/entitlements/consume/sub_1")
        self.assertEqual(u["echo"]["body"], {"featureKey": "api.calls", "quantity": 3, "idempotencyKey": "idem-1"})
        t = self.server().create_customer_token("u1", 600)
        self.assertEqual(t["token"], "cat_test")
        self.assertEqual(t["echo"]["body"], {"customerRef": "u1", "ttlSeconds": 600})
        self.assertEqual(self.server().buy_link("plan_1"), "https://buy.example/buy/org/plan/sig")

    def test_customer_client(self):
        r = CustomerClient(self.base, "cat_ok").check("export.pdf")
        self.assertTrue(r["allowed"])
        self.assertEqual(r["echo"]["headers"]["x-customer-token"], "cat_ok")
        self.assertIsNone(r["echo"]["headers"]["authorization"])
        with self.assertRaises(BillingError) as ctx:
            CustomerClient(self.base, "cat_bad").check("x")
        self.assertEqual(ctx.exception.status, 401)

    def test_webhook(self):
        v = VECTORS
        h = {"X-BillBooks-Signature": v["signatureHeader"], "X-BillBooks-Timestamp": v["timestamp"], "X-BillBooks-Nonce": v["nonce"]}
        verify_webhook(v["payload"], h, v["secret"], now=v["validAt"])
        verify_webhook(v["payload"].encode(), h, v["secret"], now=v["validAt"])
        with self.assertRaisesRegex(BillingError, "does not match"):
            verify_webhook(v["payload"] + " ", h, v["secret"], now=v["validAt"])
        with self.assertRaisesRegex(BillingError, "window"):
            verify_webhook(v["payload"], h, v["secret"], now=v["expiredAt"])
        with self.assertRaisesRegex(BillingError, "Missing"):
            verify_webhook(v["payload"], {}, v["secret"], now=v["validAt"])


if __name__ == "__main__":
    unittest.main()
