# supabase

Events from a Supabase [Platform Webhooks](https://supabase.com/docs/guides/platform/webhooks)
endpoint: a project paused, restored, turned unhealthy (or failed to start, pause or restore) and
recovered, a preview branch created or removed, and a secret API key or personal access token
found leaked and revoked, in one project or across an organization.

Supabase signs every delivery as the [Standard Webhooks](https://www.standardwebhooks.com/)
specification says: `webhook-signature` is `v1,` and the base64 HMAC-SHA256 of
`{webhook-id}.{webhook-timestamp}.{raw body}` under the endpoint's signing secret (base64-decoded
when it is `whsec_` and base64, else the plain string). The hook checks it, and that
`webhook-timestamp` is within 5 minutes of now.

Of Supabase's webhooks, these are the ones an agent routes. Database Webhooks send a table's own
rows, unsigned (a header you add is all the check there is): the `generic` hook takes them. Auth
Hooks are calls Supabase waits on for an answer, not events.

## Set up

Platform Webhooks are in early access: your organization must be on Supabase's allowlist, or the
Management API answers `403` with `access_disabled`. Endpoints are created through the Management
API.

1. Register the hook with a signing secret of 8 to 64 characters (a plain string, or `whsec_` and
   base64), and optionally the project refs to watch (`projects`; organization events always
   pass).
2. With a personal access token, create an endpoint for the organization (every project) or one
   project:

   ```sh
   curl -X POST 'https://api.supabase.com/v2/organizations/ORG_SLUG/webhooks/endpoints' \
     -H 'Authorization: Bearer <personal-access-token>' \
     -H 'Content-Type: application/json' \
     -d @body.json
   ```

   (`https://api.supabase.com/v2/projects/PROJECT_REF/webhooks/endpoints` for one project), with
   the hook's URL and the signing secret in `body.json`, keeping the event types an agent should
   get:

   ```json
   {
     "data": {
       "type": "endpoint",
       "attributes": {
         "url": "{{url}}",
         "signing_secret": "YOUR_SIGNING_SECRET",
         "description": "mesher",
         "event_types": [
           { "type": "v1.project.paused" },
           { "type": "v1.project.restored" },
           { "type": "v1.project.status.changed" },
           { "type": "v1.project.branch.created" },
           { "type": "v1.project.branch.removed" },
           { "type": "v1.project.secrets.leaked" },
           { "type": "v1.organization.secrets.leaked" }
         ]
       }
     }
   }
   ```

3. To check it, send a test event (`POST .../webhooks/endpoints/ENDPOINT_ID/test`): it is written
   with a subject starting `Test:`.

| Event type | Event |
| --- | --- |
| `v1.project.paused` | `project.paused` |
| `v1.project.restored` | `project.restored` |
| `v1.project.status.changed` | `project.unhealthy` (now `ACTIVE_UNHEALTHY`, `RESTORE_FAILED`, `PAUSE_FAILED` or `INIT_FAILED`), `project.recovered` (now `ACTIVE_HEALTHY`, straight from one of those); other changes write nothing |
| `v1.project.branch.created` | `branch.created` |
| `v1.project.branch.removed` | `branch.removed` |
| `v1.project.secrets.leaked`, `v1.organization.secrets.leaked` | `secret.leaked` |

A delivery names only the status before the change, so a recovery through another status (a
retried restore goes `RESTORE_FAILED`, `RESTORING`, `ACTIVE_HEALTHY`) writes no
`project.recovered`: it can't be told from a normal restore.

Any other event type, or another version of these, is accepted and writes nothing. The dedup key is
the body's `id`, the same across Supabase's retries.
