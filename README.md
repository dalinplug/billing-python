# dalinplug-billing

Dalinplug Billing SDK: sell plans, check what a customer's plan includes, count usage and verify webhooks.

Keep the secret API key on your server. Apps and browsers use a short-lived customer token instead.

## Install

```
pip install dalinplug-billing
```

## Use

```
import os
from dalinplug_billing import Billing
billing = Billing("https://billing.dalinplug.com", os.environ["DALINPLUG_API_KEY"], "org_...")
allowed = billing.check("customer@example.com", "reports")["allowed"]
```

All languages and the REST contract: https://dalinplug.com (Billing, Developers).
