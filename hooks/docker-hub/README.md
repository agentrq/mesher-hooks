# docker-hub

Image pushes from a Docker Hub repository's
[webhooks](https://docs.docker.com/docker-hub/repos/manage/webhooks/): Docker Hub posts JSON to the
webhook's URL each time an image is pushed to the repository.

## What the hook can check

Docker Hub documents no signature, secret or header for its webhooks: a webhook is only a name
and a URL. So the only thing the hook can check is the URL: it ends with `&token=<token>`, and the
hook takes a request only when that token matches the registration's (compared in constant time).
Anyone who has the whole URL can post pushes that did not happen, so:

- treat the webhook URL as a secret: share it only in the repository's **Webhooks** tab;
- use a long random token (letters and digits: it goes in a URL);
- if the URL leaks, register the hook again with a new token, and replace the webhook's URL.

The token is not a signature: it proves the sender knows the URL, not that the body came from
Docker Hub.

## Set up

1. Register the hook with a token (generate one), and optionally the `tags` to watch, as globs
   (`latest`, `v*`).
2. In Docker Hub, in your repository, select the **Webhooks** tab and provide a name for the
   webhook.
3. Provide the hook's URL with `&token=<token>` added at its end as the destination webhook URL. It
   must be 255 characters or fewer.
4. Select **Create**.

Only the repository's owner (personal repository), or an organization owner or editor, or a team
member with admin permissions on the repository can create webhooks.

## Event

| Body | Event |
| --- | --- |
| any push (`push_data`) | `image.pushed`: the repository (`repository.repo_name`), the tag, the pusher and the push time |

A body without `push_data` writes nothing. Docker Hub sends no delivery id, so the dedup key is
the repository, the tag and `push_data.pushed_at` (none without a push time, or when it would be
over the host's 255 bytes). The `callback_url` field is legacy (Docker: "no
longer supported") and the hook does not read it.
