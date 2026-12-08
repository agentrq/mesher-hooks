# datadog

Monitor alerts from Datadog's [Webhooks integration](https://docs.datadoghq.com/integrations/webhooks/):
a monitor that triggered, went to warning, recovered or has no data.

Datadog does not sign its webhooks. It sends the custom headers and the payload you write, with
`$VARIABLES` filled in, so the webhook carries the registration's token in a custom header and the
hook reads only what its payload writes.

## Set up

1. Register the hook with a token (generate one), and optionally the monitor `priorities` (`P1` to
   `P5`) and `tags` (such as `env:prod`) to watch: an event must have one of the tags.
2. In Datadog, open the [Webhooks integration tile](https://app.datadoghq.com/integrations/webhooks).
   To keep the token out of sight, add a custom variable, say `MESHER_HOOK_TOKEN`, with the token
   as its value and **hide from view** checked.
3. Add a webhook:
   - **Name**: any, say `mesher`.
   - **URL**: the hook's URL.
   - **Payload**: exactly this:

     ```json
     {
       "id": "$ID",
       "alert_id": "$ALERT_ID",
       "transition": "$ALERT_TRANSITION",
       "priority": "$ALERT_PRIORITY",
       "title": "$ALERT_TITLE",
       "status": "$ALERT_STATUS",
       "scope": "$ALERT_SCOPE",
       "query": "$ALERT_QUERY",
       "event_type": "$EVENT_TYPE",
       "hostname": "$HOSTNAME",
       "tags": "$TAGS",
       "link": "$LINK"
     }
     ```

   - **Custom Headers**: `{"X-Hook-Token": "$MESHER_HOOK_TOKEN"}` (or the token itself in place
     of the variable).
   - **Encode as form**: unchecked.
4. Add `@webhook-mesher` to the message of each monitor whose alerts an agent should get.

## Events

| `$ALERT_TRANSITION` | Event |
| --- | --- |
| `Triggered`, `Re-Triggered` | `monitor.triggered` |
| `Warn`, `Re-Warn` | `monitor.warning` |
| `Recovered` | `monitor.recovered` |
| `No Data`, `Re-No Data` | `monitor.no_data` |

Anything else (`Renotify`, say) is accepted and writes nothing. `$ID`, the id of Datadog's event, keeps
a delivery sent twice from firing twice.

Datadog does not say it escapes the values it fills in: an alert title with a `"` makes a body that
is not JSON, which the hook refuses.
