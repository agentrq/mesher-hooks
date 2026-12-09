# railway

Events from a [project webhook](https://docs.railway.com/observability/webhooks) of Railway: a
deployment that failed (`deploy.failed`), crashed (`deploy.crashed`) or was killed for running out
of memory (`deploy.oom_killed`), a volume approaching capacity (`volume.alert_triggered`), a
resource usage monitor crossing its threshold (`monitor.triggered`), and an automation run that
failed (`automation.failed`).

## What the hook can check

Railway's webhook payloads are
[not cryptographically signed](https://docs.railway.com/observability/webhooks#verifying-the-sender).
What Railway offers instead is custom headers: up to 20 per webhook, sent with every delivery and
with **Test Webhook**, their values stored encrypted and never shown again. The registration's
token goes in one of them, `Authorization: Bearer <token>`, and the hook takes a request only when
that header holds the token (compared in constant time).

So the hook checks one thing: that the sender knows the token. It cannot tell that the body came
from Railway, nor that it is fresh: there is no signature, no signed timestamp and no delivery id.
Protect the hook that way:

- Generate the token (long and random) and keep it only in the webhook's custom header. Railway
  never shows a saved header value again; the hook's URL alone lets no one in.
- Don't put the token in the URL: Railway's docs offer a secret path or query parameter only for
  receivers that cannot read headers, and URLs end up in access logs.
- If the token leaks, register the hook again with a new token and type the new value into the
  header row (leaving the row's field empty keeps the old value).

## Set up

1. Register the hook with a token (generate one), and optionally `environments` and `services`,
   names or IDs, to watch only some of them (an event that names no service is then left out).
2. In the Railway project, select **Settings** in the top right-hand corner, then the
   **Webhooks** tab, and enter the hook's URL as the webhook URL.
3. Under **Custom headers**, add a row named `Authorization` with the value `Bearer <the token>`.
4. Optionally, under **Event Types**, choose what to receive: **Deployment Crashed**,
   **Deployment Oom Killed**, **VolumeAlert Triggered**, **Monitor Triggered** and **Automation
   Failed**. Railway's docs show no box for a failed deployment: with none chosen, Railway sends
   every deployment status change and alert, failed deployments included; automation events come
   only when chosen. **Include PR environments**
   decides whether PR environments send too.
5. Select **Save Webhook**. **Test Webhook** sends a sample payload with the header and shows the
   status the hook answered with; a request without the token is refused.

Railway delivers each event as a `POST` with a 30-second timeout and retries a failed delivery up
to 3 times. Each event's dedup key is its name, its deployment (else service, environment or
project), its `timestamp` and, for an alert or automation, a digest of its `details`, so a retry
writes nothing new and two alerts of one service at one time are two events.

## Events

The body names its event in `type`. Railway's docs give `Deployment.failed` and
`Automation.failed` as written; the other types only as the form names them. The hook compares
`type` by its letters and digits in lower case, so `Deployment.crashed` is **Deployment Crashed**.
Every other type (the other deployment statuses, `Automation.reported`) writes nothing.

| Railway | Event |
| --- | --- |
| `Deployment.failed` | `deploy.failed` |
| Deployment Crashed | `deploy.crashed` |
| Deployment Oom Killed | `deploy.oom_killed` |
| VolumeAlert Triggered | `volume.alert_triggered` |
| Monitor Triggered | `monitor.triggered` |
| `Automation.failed` | `automation.failed` |

Each says which workspace, project, environment (and whether it is a PR environment), service and
deployment it is about, with the severity and time. A deployment event adds its source, branch and
commit; the others pass on their `details` as Railway sent them, since its docs do not list those
fields.
