# alertmanager

Alerts from a [`webhook_config`](https://prometheus.io/docs/alerting/latest/configuration/#webhook_config)
receiver of Prometheus Alertmanager: an event for each alert of a notification that is firing
(`alert.firing`) or resolved (`alert.resolved`).

Alertmanager does not sign its webhooks. Its [`http_config`](https://prometheus.io/docs/alerting/latest/configuration/#http_config)
sends `Authorization: Bearer <credentials>`, so the receiver carries the registration's token there
and the hook takes a request only when the header holds it.

## Set up

1. Register the hook with a token (generate one), and optionally `labels`, each `name=value` (or
   just `name`), such as `severity=critical`: an alert must have all of them.
2. Add a receiver to Alertmanager's configuration, and route the alerts an agent should get to it:

   ```yaml
   receivers:
     - name: mesher
       webhook_configs:
         - url: <the hook's URL>
           send_resolved: true
           http_config:
             authorization:
               credentials: <the token>
   ```

   Leave `authorization.type` unset (it is `Bearer`) and `payload` unset, so Alertmanager sends
   its own JSON (version 4), the one the hook reads. `credentials_file` in place of `credentials`
   works the same. `send_resolved: false` keeps resolved alerts from being sent at all.
3. Reload Alertmanager.

## Events

Each alert in the notification's `alerts` writes one event, by its `status`:

| `status` | Event |
| --- | --- |
| `firing` | `alert.firing` |
| `resolved` | `alert.resolved` |

The event says what the alert is (its `alertname` label and `summary` annotation), its other
annotations and labels, when it started (and ended), what caused it (`generatorURL`) and the
Alertmanager it came from. Alertmanager sends a group again when it changes and each repeat
interval; the event's dedup key, the alert's `fingerprint`, `status` and `startsAt`, makes an alert
fire once per start and once when it resolves.
