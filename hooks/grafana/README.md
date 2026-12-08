# grafana

Alerts from a [webhook contact point](https://grafana.com/docs/grafana/latest/alerting/configure-notifications/manage-contact-points/integrations/webhook-notifier/)
of Grafana Alerting, in Grafana Cloud or self-hosted: an event for each alert of a notification
that is firing (`alert.firing`) or resolved (`alert.resolved`).

Grafana signs the webhook's body with a shared secret using HMAC-SHA256 and sends the signature in
hex in a header. With a timestamp header set, it signs `timestamp:body` and sends the Unix time in
that header: the hook then also refuses a request more than 5 minutes from now, so a captured one
cannot be replayed.

## Set up

1. Register the hook with a secret (generate one). If you will set a timestamp header (step 2),
   give its name as `timestampHeader`, say `X-Grafana-Alerting-Timestamp`. Optionally, give
   `labels`, each `name=value` (or just `name`): an alert must have all of them.
2. In Grafana, go to **Alerts & IRM** > **Alerting** > **Notification configuration** >
   **Contact points**, add a contact point (or edit one), and add the **Webhook** integration:
   - **URL**: the hook's URL.
   - **HTTP Method**: `POST`.
   - Under **Optional Webhook settings** > **HMAC Signature**: **Secret** is the hook's secret;
     **Header** stays empty (`X-Grafana-Alerting-Signature`) or is what you gave as
     `signatureHeader`; **Timestamp Header** is what you gave as `timestampHeader`
     (recommended), or empty when you gave none.
   - **Custom Payload**: empty, so Grafana sends its default JSON payload, the one the hook
     reads. **Title** and **Message** may be anything: the hook does not read them.
3. Save the contact point, and route the alerts an agent should get to it with a notification
   policy (or pick it on the alert rules).

## Events

Each alert in the notification's `alerts` writes one event, by its `status`:

| `status` | Event |
| --- | --- |
| `firing` | `alert.firing` |
| `resolved` | `alert.resolved` |

The event says what the alert is (its `alertname` label and `summary` annotation), its other
annotations, labels and values, when it started (and ended), and links to the rule, dashboard,
panel, image and silence that Grafana gives. Its dedup key is the alert's `fingerprint`, `status`
and `startsAt`, so a firing alert that Grafana notifies again each repeat interval fires once, and
fires again only when it starts again. Grafana does not send an id for a notification.
