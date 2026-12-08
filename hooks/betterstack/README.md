# betterstack

Incidents from Better Stack's [outgoing webhooks](https://betterstack.com/docs/uptime/webhooks/)
(an **Incident webhook**): an incident that started (a monitor or heartbeat went down), was
acknowledged or was resolved.

Better Stack does not sign its webhooks. It offers basic authentication and custom request headers,
sent as written, and a request body template whose `$VARIABLES` it fills in, so the webhook carries
the registration's token in a custom header and the hook reads only what its body template writes.

## Set up

1. Register the hook with a token (generate one), and optionally the `monitors` to watch: their ids,
   as in a monitor's URL or the [Monitors API](https://betterstack.com/docs/uptime/api/list-all-existing-monitors/).
   With monitors set, an incident no monitor raised (a heartbeat's, a manual one) writes nothing.
2. In Better Stack, go to **Incidents** → Integrations →
   [Exporting data](https://incidents.betterstack.com/team/0/integrations/exporting-data), find
   **Outgoing webhooks**, click **Configure**, then **Add** on the **Incident webhook** card.
3. Set it up:
   - **Webhook URL**: the hook's URL.
   - **Events**: started, acknowledged, resolved and reopened (a reopened incident writes the event
     of its status); comments write nothing, so leave them off.
   - **Request template**: method `POST`, and a header with **Name** `X-Hook-Token` and **Value** the
     token (Better Stack sends header values as written). The request body, exactly this:

     ```json
     {
       "incident_id": "$INCIDENT_ID",
       "incident_url": "$INCIDENT_URL",
       "name": "$NAME",
       "status": "$STATUS",
       "cause": "$CAUSE",
       "url": "$URL",
       "monitor_id": "$MONITOR_ID",
       "resource_type": "$RESOURCE_TYPE",
       "resource_id": "$RESOURCE_ID",
       "team_name": "$TEAM_NAME",
       "started_at": "$STARTED_AT_ISO8601",
       "acknowledged_at": "$ACKNOWLEDGED_AT_ISO8601",
       "acknowledged_by": "$ACKNOWLEDGED_BY",
       "resolved_at": "$RESOLVED_AT_ISO8601",
       "resolved_by": "$RESOLVED_BY",
       "comment_id": "$COMMENT_ID"
     }
     ```

   With the [API](https://betterstack.com/docs/uptime/api/create-outgoing-webhook-integration/):
   `trigger_type` `incident_change`, `on_incident_comment: false`, and
   `custom_webhook_template_attributes` with `headers_template`
   `[{"name": "X-Hook-Token", "value": "<token>"}]` and this `body_template`.
4. Click **Send a test webhook** to check that the hook accepts it.

## Events

| `$STATUS` | Event |
| --- | --- |
| `Started` | `incident.started` |
| `Acknowledged` | `incident.acknowledged` |
| `Resolved` | `incident.resolved` |

`$STATUS` takes the values of an incident's `status` in the
[Incidents API](https://betterstack.com/docs/uptime/api/list-all-incidents/); anything else
(`Validating`, `Unconfirmed`) and a comment (`$COMMENT_ID` set) are accepted and write nothing. The
incident's id, its status and the time of that status keep a request sent twice from firing twice;
a reopened incident with the status and time of an event it already wrote does not write it again.

Better Stack does not say whether it escapes the values it fills in: a cause with a `"` that it
does not escape makes a body that is not JSON, which the hook refuses.
