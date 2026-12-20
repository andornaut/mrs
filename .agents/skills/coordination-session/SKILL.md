---
name: coordination-session
description: Bind, recover (repair) or replace a Coordination Kit role's session, or hand roles between supported harnesses (prepare, send, complete, cancel). Use when a role's session starts, resumes, has ended, or must move harness. Not for inbox wakes or work (coordination-lifecycle).
---

# Coordination session

Run the project's pinned Coordination Kit CLI as `ck`
([CLI helper](https://github.com/andornaut/coordination-kit/blob/main/docs/guides/getting-started.md#define-the-cli-helper))
from the primary checkout, or name it with `--root` or `COORDINATION_KIT_ROOT`.
[Commands](https://github.com/andornaut/coordination-kit/blob/main/docs/reference/commands.md)
gives syntax and output. Recovery reuses the current binding only. A replacement conversation
needs approval. A user-requested handoff authorizes all its phases for the selected roles and
destination harness.

This skill covers a role's identity only. Start, resume and verify native sessions with the
workspace's session launcher. Resolve roles, harnesses, bound conversations, working directories
and phases with `ck role list` and `ck role check`. Preserve WIP, pending questions and independent
holds throughout.

**Rebuild a role's state** from `git worktree list` (worker worktrees and uncommitted work),
`ck work list`, `ck status ADDRESS` and the inbox. The kit keeps no checkpoint.

## Bind a new session

In the role's `cwd`, its app's primary checkout, run `ck role join ADDRESS` once
([role join](https://github.com/andornaut/coordination-kit/blob/main/docs/reference/commands.md#role-join)).
A role bound to another conversation is refused: recover, replace or hand it off. Claude subagents
and Codex child threads act as their parent's role and never join. Mistral Vibe uses the Workspace Kit main-session hook to join with verified native identity.
The presence marker alone grants no authority.

## Recover (repair)

Rebind a role's own conversation on the same harness. Stop if the binding conflicts with the live
session or cannot be verified.

1. Reuse the bound conversation if live, else resume that exact conversation with the session
   launcher.
2. Run `ck role join` there and check the role, harness, conversation and phase it prints against
   the binding. A held role or a refusal goes to its authorized owner.
3. Rebuild the role's state, reconcile inbox originals (`ck msg inbox --peek`) and pending
   questions, and continue approved work only when its gates allow. A recorded question is
   presented again with its exact wording and options.

Report each role as live, recovered or blocked, citing the `role join` output.

## Replace an ended session

With approval, verify that the bound conversation has ended and cannot be resumed, start a new
session on the same harness in the role's `cwd`, run `ck role join ADDRESS --replace`, then rebuild
and reconcile as in recovery step 3.

## Hand off across harnesses

Follow [move roles between harnesses](https://github.com/andornaut/coordination-kit/blob/main/docs/guides/operations.md#move-roles-between-harnesses).
Recheck `ck handoff show ID` before each step. Report readiness, acceptance and completion
separately.

A handoff can start from either harness. The target drives it through completion without further
phase approvals.

1. **Open.** A bound source runs `ck handoff open --harness HARNESS ADDRESS...` directly. A new
   unbound target uses Workspace Kit's authorized operator-context opener outside agent ancestry.
   Omit the addresses only when every role not on the target is authorized.
2. **Join.** Launch only the selected targets with Workspace Kit. Each runs `ck role join ADDRESS`
   (Vibe joins through its native startup hook). Verify the recorded target conversation and
   frontend. Another target is `handoff-target-bound`; take over only a verified ended target
   within the authorized scope, with `--replace`.
3. **Park.** Inspect durable work, questions, holds, originals and worktrees. Request a source note
   only for ephemeral information needed to recover state. If available, the source records that
   information before parking, using `ck msg send --to ADDRESS --key handoff-note-ID --body-file FILE` and leaving
   it open. The source stops starting work, parks its workers and runs `ck handoff ready` at a
   safe boundary. An unavailable source needs no response or credits. Workspace Kit verifies
   that the exact source has ended or is safely parked before the target runs
   `ck handoff ready ADDRESS` for its own role. Use an authorized operator context for other
   roles. A timeout, exhausted quota or missing visibility alone does not establish safe parking.
4. **Send and complete.** Wait for each role's readiness and verified target. Recheck scope and
   bindings, then run `ck handoff send ID` and `ck handoff complete ID`. The target collects its
   inbox, rebuilds its state and resumes approved work within existing holds and question gates.
5. **Cancel.** If an authorized cancellation is needed, quiesce and reconcile target work first.
   `ck handoff cancel ID` from a bound session or the operator keeps each role on its source.
