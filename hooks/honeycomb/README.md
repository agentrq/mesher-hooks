# honeycomb

Alerts from a [webhook recipient](https://docs.honeycomb.io/notify/webhooks/) of Honeycomb: a
trigger that fired or resolved, and an SLO burn alert that fired or recovered.

Honeycomb does not sign its webhooks. It sends the integration's **Shared Secret** in
`X-Honeycomb-Webhook-Token`, so the webhook carries the registration's token there. The webhook is
given a custom payload for each alert type, written with Honeycomb's
[variables](https://docs.honeycomb.io/notify/webhooks/variables/), and the hook reads only what
these payloads write.

## Set up

1. Register the hook with a token (generate one), and optionally the trigger or SLO `names` and
   the `datasets` to watch: an alert must have one of the datasets.
2. In Honeycomb, go to **Team Settings** > **Integrations** > **Trigger, SLOs, and Anomaly
   Detection Recipients**, and **Add Integration**:
   - **Provider**: **Webhook**.
   - **Name**: any, say `mesher`.
   - **Webhook URL**: the hook's URL.
   - **Shared Secret**: the token.
3. On the **Payload** tab, enable these alert types and give each its payload, exactly:
   - **Triggers**:

     ```go-template
     {
       "kind": "trigger",
       "id": {{ toJson .ID }},
       "name": {{ toJson .Name }},
       "description": {{ toJson .Description }},
       "url": {{ toJson .URL }},
       "environment": {{ toJson .Environment }},
       "datasets": {{ toJson .Datasets }},
       "status": {{ toJson .Alert.Status }},
       "summary": {{ toJson .Alert.Summary }},
       "details": {{ toJson .Alert.Description }},
       "instance_id": {{ toJson .Alert.InstanceID }},
       "is_test": {{ toJson .Alert.IsTest }},
       "timestamp": {{ toJson .Alert.Timestamp }},
       "result_url": {{ toJson .Result.URL }}
     }
     ```

   - **Budget Rate Burn**:

     ```go-template
     {
       "kind": "slo_budget_rate",
       "id": {{ toJson .ID }},
       "name": {{ toJson .Name }},
       "description": {{ toJson .Description }},
       "url": {{ toJson .URL }},
       "environment": {{ toJson .Environment }},
       "datasets": {{ toJson .Datasets }},
       "status": {{ toJson .Alert.Status }},
       "summary": {{ toJson .Alert.Summary }},
       "details": {{ toJson .Alert.Description }},
       "instance_id": {{ toJson .Alert.InstanceID }},
       "is_test": {{ toJson .Alert.IsTest }},
       "timestamp": {{ toJson .Alert.Timestamp }},
       "slo_url": {{ toJson .SLO.URL }}
     }
     ```

   - **Exhaustion Time Burn Alerts**:

     ```go-template
     {
       "kind": "slo_exhaustion_time",
       "id": {{ toJson .ID }},
       "name": {{ toJson .Name }},
       "description": {{ toJson .Description }},
       "url": {{ toJson .URL }},
       "environment": {{ toJson .Environment }},
       "datasets": {{ toJson .Datasets }},
       "status": {{ toJson .Alert.Status }},
       "summary": {{ toJson .Alert.Summary }},
       "details": {{ toJson .Alert.Description }},
       "instance_id": {{ toJson .Alert.InstanceID }},
       "is_test": {{ toJson .Alert.IsTest }},
       "timestamp": {{ toJson .Alert.Timestamp }},
       "slo_url": {{ toJson .SLO.URL }}
     }
     ```

4. Add the `mesher` webhook as a recipient of the triggers and SLO burn alerts an agent should
   get.

## Events

| `kind` | `status` | Event |
| --- | --- | --- |
| `trigger` | `TRIGGERED` | `trigger.fired` |
| `trigger` | `OK` | `trigger.resolved` |
| `slo_budget_rate`, `slo_exhaustion_time` | `TRIGGERED` | `slo.burning` |
| `slo_budget_rate`, `slo_exhaustion_time` | `OK` | `slo.recovered` |

Anything else is accepted and writes nothing. A test alert, sent from Honeycomb's UI, writes its
event with a subject that starts with `Test:`. The event's dedup key is
`X-Honeycomb-Webhook-Delivery-ID`, which stays the same across Honeycomb's retries of a delivery.
