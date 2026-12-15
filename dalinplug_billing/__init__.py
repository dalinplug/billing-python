"""Dalinplug Billing SDK for Python 3.8+ (standard library only)."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Mapping, Optional

__all__ = ["Billing", "CustomerClient", "BillingError", "verify_webhook"]
__version__ = "0.1.0"


class BillingError(Exception):
    """Raised for any non-2xx response or a failed webhook check."""

    def __init__(self, message: str, status: int = 0, body: Any = None):
        super().__init__(message)
        self.status = status
        self.body = body


def _send(method: str, url: str, headers: Dict[str, str], body: Optional[dict] = None, timeout: float = 30) -> Any:
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers = {**headers, "Content-Type": "application/json"}
    request = urllib.request.Request(url, data=data, method=method, headers={"Accept": "application/json", "User-Agent": f"dalinplug-billing-python/{__version__}", **headers})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            text = response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        text = error.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(text) if text else None
        except ValueError:
            parsed = text
        detail = (parsed or {}).get("detail") or (parsed or {}).get("title") if isinstance(parsed, dict) else None
        raise BillingError(detail or f"Billing request failed ({error.code})", error.code, parsed) from None
    return json.loads(text) if text else None


class Billing:
    """Server-side client: uses your secret key. Call it from your backend only."""

    def __init__(self, base_url: str, secret_key: str, organization_id: str, timeout: float = 30):
        if not secret_key:
            raise ValueError("secret_key is required")
        if not organization_id:
            raise ValueError("organization_id is required")
        self._base = base_url.rstrip("/")
        self._key = secret_key
        self._org = organization_id
        self._timeout = timeout

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self._key}", "X-Organization-Id": self._org}

    def create_checkout_session(self, plan_id: str, customer_ref: Optional[str] = None, email: Optional[str] = None,
                                name: Optional[str] = None, quantity: Optional[int] = None, trial_days: Optional[int] = None) -> dict:
        """Start a subscription; returns ``payUrl`` to send the buyer to (None for a trial)."""
        body = {"planId": plan_id, "customerRef": customer_ref, "email": email, "name": name, "quantity": quantity, "trialDays": trial_days}
        return _send("POST", f"{self._base}/v1/checkout-sessions", self._headers(), {k: v for k, v in body.items() if v is not None}, self._timeout)

    def check(self, customer_ref: str, feature_key: str) -> dict:
        """Is this customer allowed to use the feature right now? Looked up by your own customer id."""
        query = urllib.parse.urlencode({"customerRef": customer_ref, "featureKey": feature_key})
        return _send("GET", f"{self._base}/v1/entitlements/check?{query}", self._headers(), None, self._timeout)

    def consume(self, subscription_id: str, feature_key: str, quantity: int, idempotency_key: str) -> dict:
        """Record usage atomically. The same idempotency key returns the first answer, so retries never double count."""
        body = {"featureKey": feature_key, "quantity": quantity, "idempotencyKey": idempotency_key}
        return _send("POST", f"{self._base}/v1/entitlements/consume/{urllib.parse.quote(subscription_id, safe='')}", self._headers(), body, self._timeout)

    def create_customer_token(self, customer_ref: str, ttl_seconds: int = 900) -> dict:
        """Mint a short-lived token for a browser or app (see CustomerClient)."""
        return _send("POST", f"{self._base}/v1/entitlements/customer-tokens", self._headers(), {"customerRef": customer_ref, "ttlSeconds": ttl_seconds}, self._timeout)

    def buy_link(self, plan_id: str) -> str:
        return _send("GET", f"{self._base}/v1/plans/{urllib.parse.quote(plan_id, safe='')}/buy-link", self._headers(), None, self._timeout)["url"]


class CustomerClient:
    """Customer-side client (apps, desktop tools): read-only, uses a customer token instead of a secret key."""

    def __init__(self, base_url: str, customer_token: str, timeout: float = 30):
        if not customer_token:
            raise ValueError("customer_token is required")
        self._base = base_url.rstrip("/")
        self._token = customer_token
        self._timeout = timeout

    def check(self, feature_key: str) -> dict:
        query = urllib.parse.urlencode({"featureKey": feature_key})
        return _send("GET", f"{self._base}/v1/public/entitlements/check?{query}", {"X-Customer-Token": self._token}, None, self._timeout)


def verify_webhook(raw_body: "str | bytes", headers: Mapping[str, str], secret: str, tolerance_seconds: int = 300, now: Optional[float] = None) -> None:
    """Verify a Billing webhook. Pass the RAW body. Raises BillingError if it is not authentic or is too old."""
    lowered = {k.lower(): v for k, v in headers.items()}
    signature = lowered.get("x-billbooks-signature", "")
    timestamp = lowered.get("x-billbooks-timestamp", "")
    nonce = lowered.get("x-billbooks-nonce", "")
    if not signature.startswith("v1=") or not timestamp or not nonce:
        raise BillingError("Missing webhook signature headers", 400)
    try:
        age = abs((time.time() if now is None else now) - float(timestamp))
    except ValueError:
        raise BillingError("Webhook timestamp is not a number", 400) from None
    if age > tolerance_seconds:
        raise BillingError("Webhook timestamp is outside the allowed window", 400)
    body = raw_body.decode("utf-8") if isinstance(raw_body, bytes) else raw_body
    expected = hmac.new(secret.encode("utf-8"), f"{timestamp}.{nonce}.{body}".encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature[3:]):
        raise BillingError("Webhook signature does not match", 400)
