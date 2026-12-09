# BugSnag hook

Writes an event when a BugSnag error is new, reopened, marked fixed, snoozed
or ignored, occurs frequently or reaches a milestone, or is commented on, and
when a project spikes or gets a new release, from a project's
[Webhook data forwarding](https://docs.bugsnag.com/product/integrations/data-forwarding/webhook/).

## Setting it up

1. Register the hook in mesher with a `token` (generate one) and copy its URL.
2. In BugSnag, open the project's **Project Settings → Data forwarding** and
   choose **Webhook**.
3. Enter the hook's URL ending with `&token=<token>` as the webhook's URL.
4. Choose the triggers to send:

   | BugSnag trigger                              | Writes                                                  |
   | -------------------------------------------- | ------------------------------------------------------- |
   | A new error occurs                           | `issue.created`                                         |
   | An error is automatically reopened           | `issue.unresolved` and `issue.regressed`                |
   | A collaborator changes the state of an error | `issue.resolved` (fixed), `issue.unresolved` (reopened), `issue.archived` (snoozed, ignored) |
   | An error occurs frequently                   | `issue.spiking`                                         |
   | An error milestone is reached                | `issue.milestone`                                       |
   | A collaborator comments on an error          | `comment.created`                                       |
   | This project has a spike in errors           | `project.spiking`                                       |
   | This project has a new release               | `release.created`                                       |

   **Every time an error occurs** and the two rate-limit triggers write
   nothing, nor does a collaborator cancelling a snooze or unignoring an error.

BugSnag's webhook documentation describes no signature, header or
credentials, only the addresses it sends from, so the hook checks a token of
its own in the URL: a request whose `token` is not the hook's is refused.
