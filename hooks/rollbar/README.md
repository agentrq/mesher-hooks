# Rollbar hook

Writes an event when a Rollbar item (an error or message) is new, reopened,
reactivated, resolved, at a high occurrence rate or at its 10th, 100th,
1,000th, … occurrence, or when a deploy is reported, from a project's
[webhook notifications](https://docs.rollbar.com/docs/webhooks).

## Setting it up

1. Register the hook in mesher with a `token` of letters and digits (generate one: the URL
   carries it as is, so `+`, `%`, `&` or `#` would not match) and copy its URL.
2. In Rollbar, open the project's **Settings → Notifications → Webhook**.
3. Enter the hook's URL ending with `&auth=<token>` as the URL, and enable
   the integration.
4. Add a rule for each trigger you want, keeping its format JSON (the
   default):

   | Rollbar trigger      | Writes                                  |
   | -------------------- | --------------------------------------- |
   | New item             | `issue.created`                         |
   | Item reopened        | `issue.unresolved`                      |
   | Item reactivated     | `issue.unresolved` and `issue.regressed` |
   | Item resolved        | `issue.resolved`                        |
   | High occurrence rate | `issue.spiking`                         |
   | 10^nth occurrence    | `issue.milestone`                       |
   | Deploy               | `deploy.reported`                       |

   An **Every occurrence** rule writes nothing.

Rollbar does not sign its webhooks. Its
[Security](https://docs.rollbar.com/docs/webhooks#security) section
recommends a token of your own in the webhook URL (`?auth=…`) that the
receiver checks each time: the hook refuses a request whose `auth` is not
its token. A rule set to XML is refused too, with a reason saying so.

Rollbar's docs name no delivery id, so each event's dedup key is made of the
item's or deploy's fields that change when the same thing happens again.
A high occurrence rate's key also holds its rule (`trigger.threshold` and
`trigger.window_size`), so two rules passed by one occurrence are two events.
A long exception or message is cut to 4 KiB in the event.
