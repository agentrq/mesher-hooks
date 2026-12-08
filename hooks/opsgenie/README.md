# opsgenie

Alert actions from Opsgenie's outgoing
[Webhook integration](https://support.atlassian.com/opsgenie/docs/integrate-opsgenie-with-webhook/):
an alert created, acknowledged, closed or escalated.

Atlassian ends Opsgenie on December 15, 2027 (end of sale was June 4, 2025; see
[its notice](https://www.atlassian.com/software/opsgenie/migration)); until then the integration
works as documented here.

Opsgenie does not sign its webhooks. The integration lets you add custom headers, so it carries the
registration's token in a custom header and the hook takes a request only when that header holds
it.

## Set up

1. Register the hook with a token (generate one), and optionally the alert `tags` to watch: an
   alert must have one of them. An escalation's body names only the alert's id, so it always
   passes.
2. In Opsgenie, go to **Settings > Integrations**, **Add integration**, search for **Webhook**, name
   it and **Continue**, then **Turn on integration**.
3. In the integration's settings:
   - The URL to post to: the hook's URL.
   - Add a custom header named `X-Hook-Token` with the token as its value.
   - Optionally tick sending the alert description: the hook shows it (Opsgenie cuts it to 1000
     characters).
4. Under **Post to Webhook URL for Opsgenie alerts**, map the actions the hook reads to "post to
   url": alert is created, acknowledged, closed and escalated.

## Events

| `action` | Event |
| --- | --- |
| `Create` | `alert.created` |
| `Acknowledge` | `alert.acknowledged` |
| `Close` | `alert.closed` |
| `Escalate` | `alert.escalated` |

Any other action (`AddNote`, `AddTags`, a custom action, ...) is accepted and writes nothing.
Opsgenie sends no delivery id, so the dedup key is the alert's id, the action and the alert's
`updatedAt` (for an escalation: its id, the notified recipient's id, `repeatCount` and
`escalationTime`): the same action posted twice fires once.
