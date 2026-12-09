# Fixtures

Each file is the example of Stripe's API reference, copied verbatim (the
JSON block at the top of the page):

| File | Page |
| --- | --- |
| `event.json` | <https://docs.stripe.com/api/events/object.md> (a `setup_intent.created` event) |
| `payment_intent.json` | <https://docs.stripe.com/api/payment_intents/object.md> |
| `invoice.json` | <https://docs.stripe.com/api/invoices/object.md> |
| `dispute.json` | <https://docs.stripe.com/api/disputes/object.md> |
| `subscription.json` | <https://docs.stripe.com/api/subscriptions/object.md> |
| `early_fraud_warning.json` | <https://docs.stripe.com/api/radar/early_fraud_warnings/object.md> |

Stripe documents no example delivery for the event types the hook takes, so
the tests put each object into `event.json` as its `data.object` and set its
`type`. Where the example lacks what such an event carries (the
PaymentIntent has no `last_payment_error`, the invoice is an unattempted
draft, the subscription is active), the tests set those documented fields
and say so.
