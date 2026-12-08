# Netlify hook

Writes an event when a Netlify deploy fails or succeeds, or a site is locked
to a deploy or unlocked, from Netlify's deploy notifications.

## Setting it up

1. Register the hook in mesher with a `secret` (generate one) and copy its URL.
2. In Netlify, open the site's **Project configuration → Notifications →
   Deploy notifications**, and add an **HTTP POST request** notification for
   each event you want:

   | Netlify event      | End the URL with         |
   | ------------------ | ------------------------ |
   | Deploy failed      | `&event=deploy.failed`    |
   | Deploy succeeded   | `&event=deploy.succeeded` |
   | Deploy locked      | `&event=deploy.locked`    |
   | Deploy unlocked    | `&event=deploy.unlocked`  |

   Put the hook's URL with that ending in **URL to notify**, and the same
   secret in **JWS secret token**.

Netlify's body is the deploy alone, with no event name, so the URL tells the
hook which event a notification is. A request without a known `event` is
refused with a reason saying so.

The hook checks `X-Webhook-Signature` as Netlify's
[Payload signature](https://docs.netlify.com/deploy/deploy-notifications/#payload-signature)
section says: an HS256 JSON Web Signature under the secret, issued by
`netlify`, whose `sha256` claim is the hex SHA-256 of the body.
