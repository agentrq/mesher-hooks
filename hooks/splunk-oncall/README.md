# splunk-oncall

Incidents from Splunk On-Call (formerly VictorOps)
[custom outgoing webhooks](https://help.splunk.com/en/splunk-observability-cloud/splunk-on-call/introduction-to-splunk-on-call/custom-outbound-webhooks-in-splunk-on-call):
an incident that was triggered, acknowledged or resolved. Outgoing webhooks need the Enterprise
edition of Splunk On-Call and admin rights.

Splunk On-Call does not sign its outgoing webhooks. It sends the custom headers and the payload you
write, with `${{VARIABLES}}` filled in. So each webhook carries the registration's token in a custom
header, and the hook reads only what its payload writes. The payload names no event, so each
webhook's URL ends with the event it is for.

## Set up

1. Register the hook with a token (generate one), and optionally the `routingKeys` (teams) to
   watch.
2. In Splunk On-Call, from the timeline go to **Integrations › Outgoing Webhooks** and select
   **Add Webhook**. Add one webhook for each event you want:

   | **Event** | **To** |
   | --- | --- |
   | `Incident-Triggered` | the hook's URL, then `&event=incident.triggered` |
   | `Incident-Acknowledged` | the hook's URL, then `&event=incident.acknowledged` |
   | `Incident-Resolved` | the hook's URL, then `&event=incident.resolved` |

3. In each webhook:
   - **+ Add Custom Header**: `X-Hook-Token`, with the token as its value.
   - **Method**: `POST`.
   - **Content Type**: `application/json`.
   - **Payload**: exactly this:

     ```json
     {
       "entity_id": "${{ALERT.entity_id}}",
       "entity_display_name": "${{ALERT.entity_display_name}}",
       "message_type": "${{ALERT.message_type}}",
       "state_message": "${{ALERT.state_message}}",
       "routing_key": "${{ALERT.routing_key}}",
       "monitoring_tool": "${{ALERT.monitoring_tool}}",
       "host_name": "${{ALERT.host_name}}",
       "ack_author": "${{ALERT.ack_author}}",
       "alert_count": "${{STATE.ALERT_COUNT}}",
       "received": "${{ALERT.VO_ALERT_RCV_TIME}}"
     }
     ```

4. **Save**. Splunk On-Call says a custom header can take up to 10 minutes to apply.

The fields are the ones the
[incident fields glossary](https://help.splunk.com/en/splunk-observability-cloud/splunk-on-call/alerts/incident-fields-glossary)
documents; `${{STATE.ALERT_COUNT}}` is the outgoing webhook docs' own example.

## Events

| Splunk On-Call event | URL ends with | Event |
| --- | --- | --- |
| `Incident-Triggered` | `&event=incident.triggered` | `incident.triggered` |
| `Incident-Acknowledged` | `&event=incident.acknowledged` | `incident.acknowledged` (with who acknowledged it, `ack_author`) |
| `Incident-Resolved` | `&event=incident.resolved` | `incident.resolved` |

A request without one of these `event`s is refused. A variable Splunk On-Call leaves unfilled (a
field the incident does not have) is read as empty. The entity id and the time the alert was
received keep a delivery sent twice from firing twice (without that time, the event has no key).
A body without an `entity_id`, which Splunk On-Call fills in every alert, is not this payload and is
refused. Routing keys match whatever their case, as in Splunk On-Call.

Splunk On-Call does not say it escapes the values it fills in: a state message with a `"` makes a
body that is not JSON, which the hook refuses.

The escalation-policy webhooks of
[Use webhooks in escalation policies](https://help.splunk.com/en/splunk-observability-cloud/splunk-on-call/alerts/using-webhooks-in-escalation-policies)
are another kind: signed (`X-VictorOps-Signature`), form-encoded, and sent only when a policy
reaches that step. This hook does not take them.
