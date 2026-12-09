# cloudflare

Notifications from a [generic webhook destination](https://developers.cloudflare.com/notifications/get-started/configure-webhooks/#generic-webhooks)
of Cloudflare: a health check status change, an origin error rate alert, a load balancing or tunnel
health change, a Pages project update (a deployment started, failed or succeeded) and a Cloudflare
incident created, updated or resolved.

Cloudflare does not sign its webhooks. It sends the destination's **Secret** as is in the
`cf-webhook-auth` header of every request, and its
[documentation](https://developers.cloudflare.com/notifications/reference/webhook-payload-schema/#validate-webhook-payloads)
says to reject a request where that header is missing or is not the secret: the hook does.

## Set up

1. Register the hook with a secret of your choice (generate one).
2. In the Cloudflare dashboard, go to **Alerts** > **Destinations**, and in the **Webhooks** card
   select **Create**:
   - a name, say `mesher`;
   - **URL**: the hook's URL;
   - **Secret**: the secret.

   Select **Save and Test**: the test message is accepted and writes nothing.
3. Go to **Alerts** > **Platform Notifications**, select **Create a Notification** and pick the
   notification types an agent should get, with the webhook as the delivery destination:

   | Notification type | Event |
   | --- | --- |
   | Health Checks status notification (Health Checks) | `health_check.changed` |
   | Origin Error Rate Alert (Traffic Monitoring) | `origin.error_rate_high` |
   | Load Balancing Health Alert (Load Balancing) | `load_balancer.health_changed` |
   | Tunnel Health Alert (Tunnel) | `tunnel.health_changed` |
   | Project updates (Pages) | `pages.project_updated` |
   | Incident Alerts (Cloudflare Status) | `cloudflare.incident_updated` |

   In **Project updates**, choose only **Deployment failed** to hear only of failed deployments
   (the events are **Deployment started**, **Deployment failed** and **Deployment success**). Any
   other notification type sent to the hook is accepted and writes nothing.

## What it writes

One event per notification: the notification's `text`, its policy name, alert type, whether it
started or ended (`alert_event`), when (`ts`), the account, and every field of its `data` as it
comes (its shape differs by alert type, and Cloudflare documents it for a few types only). The
subject is `Cloudflare <alert type>[ ended]: <text>`. The dedup key is the alert type,
`alert_correlation_id`, `alert_event`, `ts` and a digest of `text`, so a notification sent twice
writes one event and two notifications of one alert in the same second write two; without a
correlation id or `ts` there is no key. The icon is Simple Icons' `cloudflare` (CC0), in `#F38020`.
