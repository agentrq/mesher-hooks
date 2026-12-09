# mesher hooks

Webhook hooks for [mesher.sh](https://mesher.sh) and [AgentRQ](https://agentrq.com): each turns a
request from an outside service into events an agent can act on. A hook is a WASI preview1 command
(`wasm32-wasip1`) the host runs in a sandbox: no files, no network, no environment, 32 MiB of memory
and 250 ms per request. The same `.wasm` runs on both hosts.

| Hook | Checks | Writes |
| --- | --- | --- |
| [`alertmanager`](hooks/alertmanager) | `Authorization: Bearer <token>`, from `webhook_configs: [{url: <hook URL>, http_config: {authorization: {credentials: <token>}}}]` (Alertmanager does not sign webhooks) | `alert.firing`, `alert.resolved`, one per alert of a notification; narrowed by alert labels |
| [`azure-devops`](hooks/azure-devops) | `Authorization: Basic`, the Web Hooks subscription's basic authentication username and password (Azure DevOps does not sign service hooks) | `build.failed`, `build.partially_succeeded`, `build.succeeded`, `stage.failed` (a pipeline run stage), `pr.created`, `pr.commented`, `workitem.created`; narrowed by project and repository globs |
| [`betterstack`](hooks/betterstack) | `X-Hook-Token` custom header (Better Stack does not sign webhooks) | `incident.started`, `incident.acknowledged`, `incident.resolved`, from the body template in its README; optionally only for some monitors |
| [`bitbucket`](hooks/bitbucket) | `X-Hub-Signature` (`sha256=`, the webhook's secret) | `ci.failed`, `ci.succeeded` (a build status on a commit), `pr.opened`, `pr.changes_requested`, `pr.commented`, `pr.approved`, `pr.merged`, `pr.closed` (declined), `issue.opened`, `issue.closed`, `issue.reopened`, `comment.created`, `push`, `tag.created`; narrowed by repository, branch and author globs |
| [`bugsnag`](hooks/bugsnag) | `token` query parameter of the hook URL (BugSnag's webhook docs describe no signature or credentials) | `issue.created` (a new error), `issue.unresolved` (reopened by a collaborator; automatically, and with it `issue.regressed`), `issue.resolved` (marked fixed), `issue.archived` (snoozed or ignored), `issue.spiking` (occurs frequently), `issue.milestone`, `comment.created`, `project.spiking`, `release.created`; narrowed by project and release stage |
| [`buildkite`](hooks/buildkite) | `X-Buildkite-Signature` (HMAC-SHA256 of its timestamp and the body, within 5 minutes) or `X-Buildkite-Token`, as the webhook's **Token** setting chooses | `build.failed`, `build.passed`, `build.canceled`, `job.failed`; narrowed by pipeline and branch globs |
| [`checkly`](hooks/checkly) | `x-checkly-signature` (HMAC-SHA256 of the body, the alert channel's webhook secret) | `check.failed`, `check.degraded`, `check.recovered`, `certificate.expiring`, from the body template in its README; narrowed by check names, groups and tags; reminders optional |
| [`circleci`](hooks/circleci) | `circleci-signature` (its `v1`: HMAC-SHA256 of the body under the webhook's Secret token) | `workflow.failed`, `workflow.succeeded`, `workflow.errored`, `workflow.canceled`, `job.failed`; narrowed by project and branch globs |
| [`cloudflare`](hooks/cloudflare) | `cf-webhook-auth`, the webhook destination's Secret as is (Cloudflare does not sign webhooks) | `health_check.changed`, `origin.error_rate_high`, `load_balancer.health_changed`, `tunnel.health_changed`, `pages.project_updated` (a deployment started, failed or succeeded), `cloudflare.incident_updated`, one per notification |
| [`datadog`](hooks/datadog) | `X-Hook-Token` custom header (Datadog does not sign webhooks) | `monitor.triggered`, `monitor.warning`, `monitor.recovered`, `monitor.no_data`; narrowed by monitor priorities and tags |
| [`docker-hub`](hooks/docker-hub) | `token` query parameter of the webhook URL (Docker Hub does not sign webhooks or send headers: keep the URL secret) | `image.pushed`; optionally only some tags |
| [`firehydrant`](hooks/firehydrant) | `fh-signature` (HMAC-SHA256 of the body) | `incident.opened`, `incident.milestone_changed`, `incident.resolved` (once per incident and milestone), `alert.opened`, `alert.resolved` (Signals); optionally only for some incident severities |
| [`generic`](hooks/generic) | The registration's shared token, in `Authorization: Bearer <token>` or in a header it names: for any sender that can add a header but not sign. Built into mesher.sh, so not in the hooks catalog | `received`, the request's body (JSON, else text), once per `Idempotency-Key` / `X-Request-Id` |
| [`github`](hooks/github) | `X-Hub-Signature-256` | `ci.failed`, `ci.succeeded`, `pr.opened`, `pr.review_requested`, `pr.labeled`, `pr.approved`, `pr.changes_requested`, `pr.commented`, `pr.merged`, `pr.closed`, `issue.opened`, `issue.closed`, `issue.reopened`, `comment.created`, `deploy.succeeded`, `deploy.failed`, `release.published`, `tag.created`, `push`, `dependabot.alert`, `security.alert` (code and secret scanning); narrowed by repository, branch, label and author globs |
| [`gitlab`](hooks/gitlab) | `webhook-signature` (signing token, `whsec_…`) or `X-Gitlab-Token` (secret token) | `pipeline.failed`, `pipeline.succeeded`, `job.failed`, `mr.opened`, `mr.review_requested`, `mr.labeled`, `pr.approved`, `pr.changes_requested`, `pr.commented`, `pr.merged`, `pr.closed` (merge requests), `issue.opened`, `issue.closed`, `issue.reopened`, `comment.created`, `deploy.succeeded`, `deploy.failed`, `release.created`, `tag.created`, `push`, `security.alert` (vulnerabilities); narrowed by project, branch, label and user |
| [`honeycomb`](hooks/honeycomb) | `X-Honeycomb-Webhook-Token` (the webhook's Shared Secret; Honeycomb does not sign webhooks) | `trigger.fired`, `trigger.resolved`, `slo.burning`, `slo.recovered`, from the payload templates in its README; narrowed by trigger or SLO names and datasets |
| [`incident-io`](hooks/incident-io) | `webhook-signature` (Svix: `webhook-id`, `webhook-timestamp` within 5 minutes) | `incident.created`, `incident.status_changed`, `incident.resolved`, `follow_up.created`; optionally only for some severities and incident types |
| [`grafana`](hooks/grafana) | HMAC-SHA256 signature header (`X-Grafana-Alerting-Signature` by default), with a signed timestamp header when set | `alert.firing`, `alert.resolved`, one per alert of a notification; narrowed by alert labels |
| [`hcp-terraform`](hooks/hcp-terraform) | `X-TFE-Notification-Signature` (HMAC-SHA512 of the body under the notification configuration's token) | `run.errored`, `run.canceled`, `run.needs_attention`, `run.completed`, `assessment.drifted`, `assessment.check_failed`, `assessment.failed`; the verification request writes nothing; narrowed by organization and workspace |
| [`heroku`](hooks/heroku) | `Heroku-Webhook-Hmac-SHA256` (base64 HMAC-SHA256 of the body) | `build.failed`, `build.succeeded`, `release.failed`, `release.succeeded`, `dyno.crashed`; optionally only for some apps |
| [`jira`](hooks/jira) | `X-Hub-Signature` (admin webhook) or `Authorization: Bearer` (Automation rule) | `jira.issue.sent`, `jira.issue.created`, `jira.issue.updated` (and with it `jira.issue.assigned`, `jira.issue.status_changed`, `jira.issue.priority_changed`), `jira.issue.deleted`, `jira.comment.created`, `jira.comment.updated`; narrowed by assignees, actors, projects, labels, changed fields and comment keywords |
| [`launchdarkly`](hooks/launchdarkly) | `X-LD-Signature` (HMAC-SHA256 of the body, the webhook's secret) | `flag.created`, `flag.deleted`, `flag.turned_on`, `flag.turned_off`, `flag.toggled`, `flag.targeting_changed`, `approval.requested` |
| [`linear`](hooks/linear) | `Linear-Signature` (HMAC-SHA256 of the body), `webhookTimestamp` within a minute | `issue.created`, `issue.assigned`, `issue.status_changed`, `issue.priority_changed`, `issue.cycle_changed`, `issue.labeled`, `issue.deleted`, `issue.sla_high_risk`, `issue.sla_breached`, `comment.created`, `comment.updated` (an issue's), `project_update.created`; narrowed by team keys, assignees, labels and comment keywords, ignoring some users' changes |
| [`netlify`](hooks/netlify) | `X-Webhook-Signature` (JWS, HS256, body SHA-256) | `deploy.failed`, `deploy.succeeded`, `deploy.locked`, `deploy.unlocked`; narrowed by site and branch |
| [`newrelic`](hooks/newrelic) | `Authorization: Bearer <token>` (the webhook destination's Bearer Token; New Relic does not sign webhooks) | `issue.activated`, `issue.acknowledged`, `issue.closed`, from the workflow payload template in its README; narrowed by priorities and policies |
| [`opsgenie`](hooks/opsgenie) | `X-Hook-Token` custom header (Opsgenie does not sign webhooks); Opsgenie shuts down on 2027-12-15 | `alert.created`, `alert.acknowledged`, `alert.closed`, `alert.escalated`; optionally only alerts with some tags |
| [`pagerduty`](hooks/pagerduty) | `X-PagerDuty-Signature` (V3 webhook subscription; any of its `v1` signatures) | `incident.triggered`, `incident.acknowledged`, `incident.escalated`, `incident.reassigned`, `incident.reopened`, `incident.resolved`, `incident.annotated` (a note); optionally only for some services |
| [`railway`](hooks/railway) | `Authorization: Bearer <token>`, a custom header of the project webhook (Railway does not sign webhooks: the token is the only check) | `deploy.failed`, `deploy.crashed`, `deploy.oom_killed`, `volume.alert_triggered`, `monitor.triggered`, `automation.failed`; narrowed by environment and service |
| [`render`](hooks/render) | `webhook-signature` (Standard Webhooks: `webhook-id`, `webhook-timestamp` within 5 minutes) | `deploy.failed`, `deploy.succeeded`, `build.failed`, `server.failed`, `server.hardware_failed`, `service.suspended`, `cron_job.failed`; optionally only for some services |
| [`rollbar`](hooks/rollbar) | `auth` query parameter of the hook URL (the token Rollbar's docs say to put in the webhook URL) | `issue.created` (a new item), `issue.unresolved` (reopened; reactivated, and with it `issue.regressed`), `issue.resolved`, `issue.spiking` (high occurrence rate), `issue.milestone` (10^nth occurrence), `deploy.reported`; optionally only some environments |
| [`rootly`](hooks/rootly) | `X-Rootly-Signature` (HMAC-SHA256 of its timestamp and the body, within 5 minutes) | `incident.created`, `incident.updated`, `incident.mitigated`, `incident.resolved`, `incident.cancelled`, `alert.created`; alerts optionally only of some urgencies |
| [`sentry`](hooks/sentry) | `Sentry-Hook-Signature` | `issue.created`, `issue.unresolved` (and with it `issue.regressed` or `issue.escalating`), `issue.assigned`, `issue.resolved`, `issue.archived`, `error.created`, `alert.triggered`, `metric_alert.critical`, `metric_alert.warning`, `metric_alert.resolved`, `activity_alert.triggered`, `comment.created`, `comment.updated`, `seer.root_cause_completed`, `seer.solution_completed`, `seer.pr_created`, `seer.stopped`, `seer.errored`; optionally only for some projects (Seer runs name none: only without that filter) |
| [`snyk`](hooks/snyk) | `X-Hub-Signature` (`sha256=`, the webhook's secret) | `issues.found`, `issues.removed`: the new and no longer found issues of a project's test (`project_snapshot`), at or above a severity; narrowed by organization and project globs |
| [`supabase`](hooks/supabase) | `webhook-signature` (Standard Webhooks: `webhook-id`, `webhook-timestamp` within 5 minutes; the Platform Webhooks endpoint's signing secret, plain or `whsec_`) | `project.paused`, `project.restored`, `project.unhealthy`, `project.recovered`, `branch.created`, `branch.removed` (preview branches), `secret.leaked` (project or organization); optionally only for some projects |
| [`stripe`](hooks/stripe) | `Stripe-Signature` (`t` and any `v1`: HMAC-SHA256 of `<t>.<body>` under the endpoint's signing secret, within 5 minutes; `v0` and debug entries ignored) | `payment.failed`, `invoice.payment_failed`, `invoice.payment_action_required`, `dispute.created`, `dispute.closed`, `fraud_warning.created`, `subscription.created`, `subscription.updated`, `subscription.canceled`, `subscription.trial_ending` (snapshot events only); optionally live mode only |
| [`sonarqube-cloud`](hooks/sonarqube-cloud) | `X-Sonar-Webhook-HMAC-SHA256` (HMAC-SHA256 of the body under the webhook's Secret) | `quality_gate.failed` (with the failed conditions), `quality_gate.passed`, `analysis.failed`; optionally only for some projects |
| [`splunk-oncall`](hooks/splunk-oncall) | `X-Hook-Token` custom header (Splunk On-Call does not sign outgoing webhooks) | `incident.triggered`, `incident.acknowledged`, `incident.resolved`, from the payload template in its README, one outgoing webhook per event (`&event=` in its URL); optionally only for some routing keys |
| [`statuspage`](hooks/statuspage) | `token` query parameter of the webhook subscriber's URL (Statuspage does not sign webhooks, nor send custom headers: the token is only as private as that URL) | `incident.updated`, `incident.resolved`, `maintenance.started`, `maintenance.completed`, `component.degraded`, `component.recovered` |
| [`vercel`](hooks/vercel) | `x-vercel-signature` (HMAC-SHA1) | `deployment.failed`, `deployment.succeeded`, `deployment.ready`, `deployment.canceled`, `deployment.promoted`; narrowed by project and target |

`github`, `jira` and `sentry` are Rust ports of AgentRQ's built-in Go hooks, event for event, and
all three have since grown events of their own (for `jira` and `sentry` the ones in parentheses, and Sentry's
activity alerts, edited comments and Seer runs); the others are new. `github`, `gitlab` and
`bitbucket` name the same happening the same way (`pr.merged`, `pr.approved`, `issue.closed`,
`tag.created`, ...; a GitLab merge request is a pull request there), so a route written for one
works on the others. Across the other hooks, `comment.created` is a comment on an issue (Linear,
Sentry, and these three; `jira.comment.created` in `jira`) and `deploy.succeeded` /
`deploy.failed` a deployment (Netlify, Render). Names that differ, kept because renaming one would
break the routes already on it: an issue opened is `issue.opened` in the git hooks and
`issue.created` in Linear and Sentry; `issue.closed` in `newrelic` is an alert issue closed, and
Sentry's error issues are `issue.resolved`; `azure-devops` has `pr.created` and `vercel`
`deployment.*`.
`generic` is the hook mesher.sh builds in: mesher mounts this repository as its `hooks` submodule and
embeds `hooks/generic`. All are built on
[`mesher-hook-sdk`](https://crates.io/crates/mesher-hook-sdk) from
[agentrq/mesher-sdks](https://github.com/agentrq/mesher-sdks).

## Use

Each hook is [released](https://github.com/agentrq/mesher-hooks/releases) on its own, as the tag
`<name>-v<version>` with `<name>.wasm` and `<name>.wasm.sha256`. Upload one as a hook in mesher.sh or
AgentRQ, then register it with its inputs (its secret first). [`mesher-hooks.json`](mesher-hooks.json)
lists every hook's `hook.json` for the hooks catalog, but `generic`'s: every mesher.sh already has
it built in, so a catalog row would offer a name a mesher always holds (`NOT_LISTED` in
[`crates/hook-file`](crates/hook-file)). It is still released, for AgentRQ and uploads.

For `gitlab`, give the GitLab webhook (project or group **Settings > Webhooks**) the hook's URL,
select **Generate signing token** and paste that `whsec_…` token as the hook's `token` (or, on a
GitLab before 19.0, paste the webhook's **Secret token**), and tick the triggers it reads: push,
tag, comment, work item, merge request, job, pipeline, deployment, release and vulnerability
events. Leave **Custom webhook template** empty: the hook reads GitLab's own payloads.

For `bitbucket`, add a webhook to the repository (**Settings**, **Webhooks** under Workflow, **Add
webhook**) with the hook's URL, enter a **Secret** (or **Generate secret**) and paste it as the hook's `secret`,
and choose the triggers it reads from the full list: repository push, build status created and
updated; issue created, updated and comment created; pull request created, changes request
created, approved, merged, declined and comment created.

For `github`, add a webhook to the repository or organization (**Settings > Webhooks > Add
webhook**) with the hook's URL as **Payload URL**, **Content type** `application/json` and a
**Secret** you paste as the hook's `webhookSecret`, and select the individual events it reads:
`workflow_run`, `pull_request`, `pull_request_review`, `pull_request_review_comment`, `issues`,
`issue_comment`, `release`, `push`, `dependabot_alert`, `deployment_status`, `create`,
`code_scanning_alert` and `secret_scanning_alert`.

For `azure-devops`, in the project's **Project settings > Service hooks**, create a **Web Hooks**
subscription per event it reads (Build completed, Run stage state changed, Pull request created,
Pull request commented on, Work item created) with the hook's URL, and give it **Basic
authentication** with a username and password of your choice, the same as the hook's `username` and
`password`.

For `buildkite`, add a **Webhook** under **Settings > Notification Services** with the hook's URL,
paste its **Token** as the hook's `token` and choose to send it as `X-Buildkite-Signature` (the more
secure; checked within 5 minutes) or `X-Buildkite-Token`, and select the `build.finished` and
`job.finished` events.

For `circleci`, add a webhook in the project's **Project Settings > Webhooks** (**Add Webhook**) with the
hook's URL, keep **Certificate Validation** on, enter a **Secret token** and paste it as the hook's
`secret`, and select the **workflow-completed** and **job-completed** events.

For `statuspage`, turn on webhook notifications (**Subscribers > Options > Settings**, select
**Webhook**, **Save changes**), then subscribe the hook's URL with `&token=<token>` added at its end
as a webhook subscriber: from the status page's **Subscribe to updates** webhook tab, or with the
API (`POST /pages/<page_id>/subscribers` with `endpoint` and `email`).

For `snyk`, set the hook's `secret` first: Snyk signs its first request, a `ping`, with it as soon as
the webhook exists. Then create the webhook with Snyk's API (the Webhooks API is in beta, v1 only;
Snyk has no screen for it): `POST https://api.snyk.io/v1/org/<orgId>/webhooks` (or your region's API
URL) with `{"url": "<hook URL>", "secret": "<secret>"}` and `Authorization: token <API token>`, for a
token allowed to create outbound webhooks. Snyk then sends the `ping`, which the hook takes.

For `sonarqube-cloud` (Team or Enterprise plan), create a webhook in the project's **Administration >
Webhooks** (or the organization's **Webhooks**) with the hook's URL, and set its **Secret** to the
hook's `secret`.

## Build and check

```sh
scripts/ci.sh            # licence notice, fmt, clippy (host + wasm32-wasip1), tests, 100% line coverage, cargo deny
scripts/ci.sh build      # dist/<name>.wasm
```

`cargo llvm-cov` and `cargo deny` are needed for the `coverage` and `deny` jobs. A push to `main`
releases every hook whose `<name>-v<version>` tag does not exist yet, after the checks pass
(`.github/workflows/release.yml`, `scripts/release-plan.sh` prints which): bump a hook's version
(its `Cargo.toml` and `hook.json`) to release it.

## Writing one

A hook is a crate under `hooks/<name>` with a library (`manifest()` and `handle()`, tested on the
host) and a binary `<name>` that runs them:

```rust
fn main() {
    std::process::exit(mesher_hook_sdk::run(&my_hook::manifest(), my_hook::handle));
}
```

See the [SDK's documentation](https://docs.rs/mesher-hook-sdk)
for the contract. Every line of a hook is covered by its tests.

Next to its `Cargo.toml`, a hook keeps its icon (`icon.svg`, or `icon.png`, at most 64 KiB) and a
`hook.json`, the file the hooks catalog lists it from without running it: what
`<name> manifest` prints, with `"icon": "icon.svg"` (the file the hook embeds with
`svg_icon(include_str!("../icon.svg"))`) instead of the `data:` URI, plus `group` and `category`,
one slug each from [mesher's table](https://github.com/agentrq/mesher/blob/main/docs/manifest.md#groups-and-categories)
(such as `software` / `developer-tools`). Its tests check that the file still describes it:

```rust
#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}
```

with `hook-file.workspace = true` under `[dev-dependencies]`. To write the file, print the manifest
(`cargo run -q -p mesher-hook-<name> --bin <name> -- manifest`), swap its `icon` for the file name
and add `group` and `category`; on a mismatch the test prints what the file should hold.
[`crates/hook-file`](crates/hook-file) also fails when a hook under `hooks/` has no `hook.json` or
no such test, and when [`mesher-hooks.json`](mesher-hooks.json) does not list, in path order, the
`hook.json` of every hook except those built into mesher.sh (add one line,
`{ "manifest": "hooks/<name>/hook.json" }`; the test prints the whole file it expects).

A `hook.json` may also say how to set the vendor up, for a host to show next to the hook's URL:
`setup`, with the vendor's name, the `https` link to its webhook documentation and 1 to 12 steps.
A step's `text` is markdown (bold and code only: no `<` or `[`); it may add a value to copy (`copy`,
where a host replaces exactly `{{url}}`, the hook's URL, and `{{input.<name>}}`, an input that is not
secret, and leaves any other `{{` as it is), the vendor's event names to tick (`events`), the input
the step yields (`input`), or a body to paste (`template` with its `language`, filled in like `copy`;
a hook with a `TEMPLATE` tests that it is exactly that with `hook_file::setup_templates`). Write only what the
vendor's documentation says, and leave `setup` out rather than guess
([`crates/hook-file/src/setup.rs`](crates/hook-file/src/setup.rs) has the rules and an example).

Each box to tick in `events` may also say which of the hook's events it makes the vendor send, so a
host can tell the person which boxes the events they route need, and which they ticked for nothing:
`{ "name": "Issues", "sends": ["issue.created", "issue.deleted"] }` instead of `"Issues"`. A plain
name stays valid, and is what a box keeps when the vendor's documentation does not say what it
sends. `setup.sendsUnticked` names the hook's events that no box of these steps sends: the vendor
sends them from another of its settings (a Sentry alert rule, a Jira Automation rule, the box of a
Vercel integration's own webhook), which a step's text says. A host says so, never that they come
with nothing set up. Once any box says what it sends, every event of the hook is sent by a box or
named in `sendsUnticked`, never both, and no step names a box twice. A host older than this field
shows no `setup` for a hook that uses it (it still lists and installs the hook).

A port of a Go hook reads its body with [`crates/gojson`](crates/gojson), which decodes JSON into a
struct exactly as Go's `encoding/json` does: keys in any case, a later duplicate key merged over an
earlier one, bytes that are not UTF-8 as U+FFFD, 10000 levels deep. Check a port by running it and
the Go hook (built natively) on thousands of generated requests: their answers must not differ.

## Licence

[Apache-2.0](LICENSE).
