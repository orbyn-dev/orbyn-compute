# GitHub verification

## Hosted checks

[Compute verification](../.github/workflows/compute.yml) runs on GitHub-hosted
machines for opened, reopened, updated and ready-for-review pull requests and
for merge queue `checks_requested` events. A PR tests its exact head. A merge
group tests the synthetic group commit. Each job checks the checkout SHA
before running tests. GitHub's
[merge queue guide](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue)
explains why both triggers are needed.

- **Rust and Postgres** runs formatting, Clippy, workspace tests and the
  integration tests with disposable Postgres and Docker. The database
  fixture truncates tables. Never point it at shared data. The scheduler
  benchmark and [fleet replay](replay.md) run separately on demand to
  keep performance experiments out of the per-commit workload.
- **Desktop and Web** runs npm tests, the web build and the Tauri checks
  on a hosted macOS machine. The workflow does not qualify Windows.
- The workflow requests only contents read permission, disables persisted
  checkout credentials and uses no repository secrets or paired machines.
  Both actions are pinned to immutable commits. No release or deployment
  steps run.

Keep existing required checks. After observing the workflow on both events,
a maintainer can require the two jobs in repository rules. Set the repository
variable `ORBYN_SUPERSEDE_PR=true` to cancel in-progress runs for earlier
updates of the same PR. GitHub may replace queued runs in one concurrency
group even when cancellation is off. Merge groups have separate SHA keys.
See [GitHub concurrency](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency).

## Optional GitHub App check

The `github` subcommand reconciles one event and Actions run per invocation.
It never checks out a PR. Run an independently reviewed build on a trusted
coordinator, outside the candidate workflow. This command does not install
an App, receive webhooks, issue tokens or modify branch protection.

1. Install a GitHub App on the selected repository with Actions read,
   Contents read, Pull requests read and Checks write. Subscribe the
   coordinator to pull requests, merge groups and workflow run updates.
2. Verify [webhook signatures](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)
   before accepting deliveries. Deduplicate delivery IDs and securely retain
   the original PR or merge-group payload. Never read a candidate-supplied
   event file. Select the allowed repository, App ID and workflow ID in the
   trusted coordinator's configuration. Derive the run ID from GitHub's
   authenticated workflow run event.
3. Inject a short-lived repository-scoped
   [installation token](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)
   as `ORBYN_GITHUB_APP_TOKEN` only for this process. Never provide the App
   credential to a runner processing candidate code.
4. Reconcile on a run event. The following example uses illustrative IDs.
   For a queue candidate use `--event merge_group` and its original payload.

```sh
orbyn-compute github --repository owner/project --app-id 33 \
  --workflow-id 11 --run-id 22 --event pull_request --payload event.json
```

Persist the JSON `check_id` for each repository, event, candidate, run and
attempt. On completion invoke the command again with the original arguments
and `--check-id <id>`. An invocation on an already completed workflow can
create and finish the check in one call. A rerun requires a new check. Only
`success` exits zero. An `in_progress` response is pending, and a `failure`
response is terminal. An error is missing evidence. Reconcile outstanding
checks through the trusted coordinator before retrying after an interrupted
write. The adapter does not poll, persist delivery state or retry mutations.

Use `--supersede <older-check-id>` only on the first reconciliation of a new
PR head. It cancels a still-running check from the same App, workflow and
PR with a lower run ID and different SHA. This changes the App check only.
The hosted workflow controls cancellation of runner work separately.

## Evidence and limitations

The adapter checks the current PR or queue ref and base, validates the
repository, event, exact SHA and approved workflow ID, and requires the
workflow file at both base and head to match the bytes built into the trusted
binary. Deploy an updated trusted binary following an independently reviewed
workflow change. Changes to this workflow cannot authorize themselves.
A matching latest run and attempt must have both expected jobs completed
successfully. A changed head or base, missing association, incomplete API
page, skipped job or rerun during reconciliation prevents a success write.
For example, fork PRs lacking a GitHub run-to-PR association can still use
the hosted checks, but this adapter cannot certify them.

The coordinator targets GitHub.com. GitHub provides no atomic transaction
between reading refs and publishing a check. Keep native required checks
and merge queue validation in place. An App check alone cannot authorize a
merge or deployment. Restrict who can modify the coordinator, App settings
and branch rules. Review failures and untrusted code separately.

API references include [workflow runs](https://docs.github.com/en/rest/actions/workflow-runs),
[workflow jobs](https://docs.github.com/en/rest/actions/workflow-jobs),
[Git references](https://docs.github.com/en/rest/git/refs),
[repository contents](https://docs.github.com/en/rest/repos/contents) and
[check runs](https://docs.github.com/en/rest/checks/runs).
