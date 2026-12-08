# checkly

Alerts from a Checkly [Webhook alert channel](https://www.checklyhq.com/docs/integrations/alerts/webhooks/):
a check (API check, Browser check, URL, TCP, DNS or heartbeat monitor…) that failed, degraded or
recovered, and an SSL certificate about to expire.

A Webhook alert channel posts a body you write, a Handlebars template whose variables Checkly fills
in for each alert, so the hook reads only what its body template writes. With a webhook secret,
Checkly signs each request: `x-checkly-signature` holds the hex HMAC-SHA256 of the raw body, keyed
with the secret, which the hook checks.

## Set up

1. Register the hook with a secret (generate one), and optionally the `checks`, `groups` or `tags`
   to watch, and whether to write `reminders` too.
2. In Checkly, under **Alert channels**, create a **Webhook** [alert channel](https://www.checklyhq.com/docs/communicate/alerts/channels/):
   - **Method** `POST`, **URL** the hook's URL.
   - **Webhook secret**: the hook's secret.
   - **Body**, exactly this:

     ```handlebars
     {
       "alertType": "{{{ALERT_TYPE}}}",
       "title": "{{{ALERT_TITLE}}}",
       "check": "{{{CHECK_NAME}}}",
       "checkId": "{{{CHECK_ID}}}",
       "type": "{{{CHECK_TYPE}}}",
       "group": "{{{GROUP_NAME}}}",
       "tags": [{{#each TAGS}}"{{{this}}}"{{#unless @last}},{{/unless}}{{/each}}],
       "resultId": "{{{CHECK_RESULT_ID}}}",
       "resultLink": "{{{RESULT_LINK}}}",
       "isReminder": "{{{IS_REMINDER}}}",
       "reminderSequence": "{{{REMINDER_SEQUENCE}}}",
       "startedAt": "{{{STARTED_AT}}}",
       "state": "{{{STATE}}}",
       "location": "{{{RUN_LOCATION}}}",
       "region": "{{{REGION}}}",
       "responseTime": "{{{RESPONSE_TIME}}}",
       "error": "{{CHECK_ERROR_MESSAGE}}",
       "requestMethod": "{{{API_CHECK_REQUEST_METHOD}}}",
       "requestUrl": "{{{API_CHECK_REQUEST_URL}}}",
       "statusCode": "{{{API_CHECK_RESPONSE_STATUS_CODE}}}",
       "statusText": "{{{API_CHECK_RESPONSE_STATUS_TEXT}}}",
       "sslDomain": "{{{SSL_CHECK_DOMAIN}}}",
       "sslDaysRemaining": "{{{SSL_DAYS_REMAINING}}}",
       "rootCause": "{{{AI_ANALYSIS_ROOT_CAUSE}}}",
       "analysisLink": "{{{AI_ANALYSIS_LINK}}}"
     }
     ```

     Triple brackets keep `&`, `=` and quotes as they are (Checkly still escapes values so the body
     stays JSON); `CHECK_ERROR_MESSAGE` is HTML-escaped whatever the brackets, and the hook
     unescapes it.
   - The alert types to send: failures, recoveries, degradations, SSL certificate expiry (a
     recovery from degraded is sent only when degradations are on too).
   - **Subscriptions**: the checks and groups that alert through the channel.

   As code, a [`WebhookAlertChannel`](https://www.checklyhq.com/docs/constructs/webhook-alert-channel/)
   with `method: 'POST'`, `url` the hook's URL, `webhookSecret` the secret, `template` this body,
   and `sendFailure`, `sendRecovery`, `sendDegraded`, `sslExpiry` as you need.
3. Send a test message from the webhook editor to check that the hook accepts it.

## Events

| `ALERT_TYPE` | Event |
| --- | --- |
| `ALERT_FAILURE` | `check.failed` |
| `ALERT_DEGRADED` | `check.degraded` |
| `ALERT_RECOVERY`, `ALERT_DEGRADED_RECOVERY` | `check.recovered` (says whether it recovered from failing or degraded) |
| `ALERT_SSL` | `certificate.expiring` |

Any other alert type is accepted and writes nothing. A reminder (`IS_REMINDER` `true`) repeats the
alert type of its alert; it writes nothing unless `reminders` is on. `CHECK_RESULT_ID`, `ALERT_TYPE`
and `REMINDER_SEQUENCE` together identify one notification, and Checkly's retries resend them, so a
retried request does not fire twice.

`x-checkly-timestamp` is not read: it is not signed, and the docs do not give its format.
