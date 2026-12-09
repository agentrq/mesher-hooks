# statuspage

Incidents, scheduled maintenance and component changes from Atlassian Statuspage's
[webhook notifications](https://support.atlassian.com/statuspage/docs/enable-webhook-notifications/):
an open incident updated, an incident resolved, a maintenance started or completed, and a component
degraded or recovered.

Statuspage does not sign its webhooks, and a webhook subscriber has no headers to set: it is only
an endpoint URL (and an email). So the subscriber's URL carries the registration's token as the
query parameter `token`, and the hook takes a request only when that parameter holds it.
The token is only as private as that URL: anyone who has the URL can post notifications that did not
happen, so keep it secret, as a password.

## Set up

1. Register the hook with a token (generate one). It goes in a URL: use letters and digits, or
   URL-encode it.
2. In Statuspage, click **Subscribers** in the left sidebar, then **Options > Settings**, select
   **Webhook** in the list of delivery types and click **Save changes**.
3. Subscribe the hook's URL with `&token=<token>` added at its end as a webhook subscriber: from the
   status page's subscription dropdown, on its webhook tab, or with the
   [API](https://developer.statuspage.io/) (`POST /pages/{page_id}/subscribers` with `endpoint` and
   `email`). It gets every notification of the page, or of the components it is subscribed to
   (component subscriptions are on Business plans and higher).

Which changes send a webhook is in Statuspage's
[notification event triggers](https://support.atlassian.com/statuspage/docs/notification-event-triggers/);
an incident or maintenance update sends one only when it is set to notify subscribers.

## Events

| Body | Event |
| --- | --- |
| `incident.status` `investigating`, `identified` or `monitoring` | `incident.updated` (its creation too: the body does not say which) |
| `incident.status` `resolved` | `incident.resolved` |
| `incident.status` `in_progress` (a scheduled maintenance) | `maintenance.started` |
| `incident.status` `completed` | `maintenance.completed` |
| `component_update.new_status` `degraded_performance`, `partial_outage` or `major_outage` | `component.degraded` |
| `component_update.new_status` `operational`, from one of those | `component.recovered` |

Anything else (a maintenance `scheduled` or `verifying`, a component put under maintenance or back
from it, ...) is accepted and writes nothing. A further update on an incident already resolved, or a maintenance
already started or completed (its newest update and the one before both have that status), writes
nothing either: it does not resolve, start or complete it again. An incident event shows the text of its newest update.
The body names no event and has no delivery id: a component event's dedup key is the component
update's id; an incident event's is the incident's id, its status and its newest update's id.
