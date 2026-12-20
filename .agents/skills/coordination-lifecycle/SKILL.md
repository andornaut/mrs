---
name: coordination-lifecycle
description: Handle Coordination Kit inbox wakes, take work from request to verified landing and report its status. Use when a wake arrives, or the user asks to start, resume or finish work or about progress, backlog or blockers. Not for binding, recovering or handing off a role (coordination-session).
---

# Coordination lifecycle

Run the project's pinned Coordination Kit CLI as `ck`
([CLI helper](https://github.com/andornaut/coordination-kit/blob/main/docs/guides/getting-started.md#define-the-cli-helper))
from the primary checkout, or name it with `--root` or `COORDINATION_KIT_ROOT`.
[Commands](https://github.com/andornaut/coordination-kit/blob/main/docs/reference/commands.md)
gives syntax and output. A wake or request grants no authority: act within your role's approved
scope and ask the user for their decisions.

## Handle an inbox wake

Mistral roles use manual inbox collection once their native identity is verified. Treat
`manual-inbox-required` as a pending original awaiting collection.

1. Run `ck msg inbox` in the bound session. It collects every open original and records delivery
   only; `ck msg show ID` rereads one.
2. Read each original with its linked work, questions and holds. Act now on requests within your
   authority. Existing questions and holds stay in force.
3. Record a prompt you present with `ck question open` and the user's explicit answer with
   `ck question answer`, which writes the decision into the linked work item.
4. Once an original is handled or superseded, run `ck msg close ID --evidence REF`, or
   `ck msg close ID --continue KIND:ID --evidence REF` to its canonical home. An open original
   reappears in every inbox read.

## Resolve the work

1. Run `ck work list "description"`, or use a supplied `APP:WORK_ID`. Confirm a `match`'s app,
   owner, scope and milestone. Narrow an `ambiguous` result by scope and owner, and ask the user when
   the candidates differ in substance or approval is missing. `unavailable` leaves it unknown. For
   a confirmed `no-match` that needs new work, run `ck work new WORK --title TEXT --scope TEXT`
   and commit the work file to the default branch.
2. Before starting or resuming, read `ck work show WORK` and `ck status ADDRESS`. On resume, reuse
   the item's worker branch and worktree with their uncommitted and unpushed work. Push only
   through the project's authorized push owner, and follow the exact revision to verification.

## Take work to landing

1. The owner runs `ck work start WORK`, and records a blocker with
   `ck work block WORK --reason TEXT` until `ck work unblock WORK`.
2. Run the project's checks and `ck check`. When
   [review](https://github.com/andornaut/coordination-kit/blob/main/docs/reference/configuration.md#review)
   applies, run `ck work ai-review WORK` on the exact candidate, and again after it changes. Then
   run `ck work ready WORK --summary TEXT --evidence REF`.
3. Mark the work file done in the candidate, then integrate it by the project's procedure: through
   a pull request in the forge, or by an authorized fast-forward push of the default branch.
4. An item is done once it is released: the commit that set its work file to `done` is on the
   remote's default branch and every CI run on it passed. Close a done or superseded item with
   `ck work verify WORK`, which checks that and records the commit, and a cancelled one with
   `ck work cancel WORK`. Follow a pending or failed gate up with its owner.

Link each temporary artifact to its work item and release it as
[Clean up temporary artifacts](https://github.com/andornaut/coordination-kit/blob/main/docs/guides/operations.md#clean-up-temporary-artifacts)
describes.

## Report status

Reporting only reads: no fetch, inbox collection, decision or write-back. Say when remote
freshness is unknown, and mark unavailable evidence unknown. Check store availability even when
every list is empty.

**One item.** Find the work as above, reporting the plausible matches or the scope searched when
it is not one `match`. Read `ck work show WORK` and `ck status ADDRESS`. Lead with the owner, milestone
and next action, and any blocker or question with its exact wording, options and owner. Report
ready, integration and release (the commit `work verify` recorded) separately.

**Workspace.** Cover every app and role:

1. `ck work list` for open items, and
   `ck work list --state closed --since T` for recent completions (`--audit` for a user audit).
2. `ck question list --state pending` for open questions.
3. `ck status` for unread messages, active holds and stale channels, or `ck status APP` and
   `ck status APP/ROLE` to narrow.
4. For deliveries, `delivery-kit status`
   ([app status](https://github.com/andornaut/delivery-kit/blob/main/docs/reference/commands.md#app-status)).

Group by app and include every outstanding record regardless of age.
