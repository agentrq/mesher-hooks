# launchdarkly

Feature flag changes from LaunchDarkly's
[webhooks](https://launchdarkly.com/docs/home/infrastructure/webhooks): a flag created, deleted,
turned on or off, its targeting changed, and an approval requested for a change to it.

A webhook's body is a change history (audit log) entry. With **Sign this webhook** checked, the
`X-LD-Signature` header holds the hex HMAC-SHA256 of the body under the webhook's secret, and the
hook takes a request only when it matches.

## Set up

1. Register the hook with the webhook's secret: your own, or the one LaunchDarkly generates in
   step 3.
2. In LaunchDarkly, click the **gear** icon in the left sidebar (Organization settings), click
   **Integrations**, find the **Webhooks** integration and click **Add integration**.
3. Enter the hook's URL as the **URL** and check **Sign this webhook**, with the same secret.
4. Optionally add a policy to choose which changes it sends. Without one, LaunchDarkly sends all
   flag change events in the production environment. For example, every change to flags in
   production:

   ```json
   [
     {
       "effect": "allow",
       "actions": ["*"],
       "resources": ["proj/*:env/production:flag/*"]
     }
   ]
   ```

5. Agree to the Integration Terms and Conditions and click **Save settings**.

## Events

An entry lists its actions in `accesses`, each on a resource. The hook reads the actions on a flag
(`proj/<project>:env/<environment>:flag/<flag>`):

| Action | Event |
| --- | --- |
| `createFlag` | `flag.created` |
| `deleteFlag` | `flag.deleted` |
| `updateOn` | `flag.turned_on` or `flag.turned_off`; `flag.toggled` when the entry does not say which |
| `updateRules`, `updateTargets`, `updateExpiringTargets`, `updateFallthrough`, `updateOffVariation`, `updatePrerequisites` | `flag.targeting_changed` |
| `createApprovalRequest` | `approval.requested` |

Whether `updateOn` turned the flag on or off comes from the entry's `currentVersion` (the flag's
`environments.<environment>.on`) when it has one, else from its `titleVerb` ("turned on the flag").
Any other change is accepted and writes nothing. Each event names the flag, project, environment
and who made the change; creating or deleting a flag affects every environment of its project, so
those name no environment and count once per flag. The flag's name is the entry's `name` when the
entry's `kind` is `flag`, else its key. The dedup key is the entry's `_id`, the event and the
resource (none when that would be over the host's 255 bytes): LaunchDarkly retries a failed delivery
once.
