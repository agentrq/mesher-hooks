# newrelic

Alert issues from a [webhook destination](https://docs.newrelic.com/docs/alerts/get-notified/notification-integrations/#webhook)
of New Relic, notified by a workflow: an issue that was activated, acknowledged or closed.

New Relic does not sign its webhooks. The destination can authorize its requests with a bearer
token, so it carries the registration's token in `Authorization: Bearer <token>`. The workflow's
payload is a Handlebars template of New Relic's variables, and the hook reads only what the
template below writes.

## Set up

1. Register the hook with a token (generate one), and optionally the issue `priorities` to watch
   (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) and alert `policies` (names): an issue must have one of
   them.
2. In New Relic, go to **Alerts** > **Destinations**, and add a **Webhook** destination:
   - **Webhook name**: any, say `mesher`.
   - **Endpoint URL**: the hook's URL.
   - **Use authorization**: **Bearer Token**, with the token.
3. Go to **Alerts** > **Workflows**, add a workflow (or edit one) with the issues to send, and
   notify the `mesher` destination with this **payload**, exactly:

     ```handlebars
     {
       "issue_id": {{json issueId}},
       "current_state": {{#if issueClosedAt}}"closed"{{else if issueAcknowledgedAt}}"acknowledged"{{else}}"open"{{/if}},
       "state": {{json state}},
       "trigger_event": {{#if triggerEvent}}{{json triggerEvent}}{{else}}""{{/if}},
       "title": {{json issueTitle}},
       "priority": {{json priority}},
       "policies": {{#if accumulations.policyName}}{{json accumulations.policyName}}{{else}}[]{{/if}},
       "conditions": {{#if accumulations.conditionName}}{{json accumulations.conditionName}}{{else}}[]{{/if}},
       "entities": {{#if entitiesData}}{{#if entitiesData.names}}{{json entitiesData.names}}{{else}}[]{{/if}}{{else}}[]{{/if}},
       "runbooks": {{#if accumulations.runbookUrl}}{{json accumulations.runbookUrl}}{{else}}[]{{/if}},
       "issue_url": {{json issuePageUrl}},
       "acknowledged_by": {{#if acknowledgedBy}}{{json acknowledgedBy}}{{else}}""{{/if}},
       "acknowledged_at": {{#if issueAcknowledgedAt}}{{json issueAcknowledgedAt}}{{else}}""{{/if}},
       "closed_by": {{#if closedBy}}{{json closedBy}}{{else}}""{{/if}},
       "closed_at": {{#if issueClosedAt}}{{json issueClosedAt}}{{else}}""{{/if}},
       "updated_at": {{json issueUpdatedAt}},
       "workflow": {{#if workflowName}}{{json workflowName}}{{else}}""{{/if}}
     }
     ```

   Keep the **Activated**, **Acknowledged** and **Closed** notification triggers on (the
   defaults for a webhook). Others (priority changed, other updates) are accepted and write
   nothing new.

## Events

The template's `current_state` is worked out as New Relic's own xMatters template does it:

| `current_state` | Event |
| --- | --- |
| `open` (and `state` is not `CREATED`) | `issue.activated` |
| `acknowledged` (the issue has an acknowledge time) | `issue.acknowledged` |
| `closed` (the issue has a close time) | `issue.closed` |

The event's dedup key is the issue id and `current_state`, so an issue fires once when it opens,
once when it is acknowledged and once when it closes, however many updates the workflow sends.
