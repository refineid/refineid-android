# Agent Worktrees

Status: Active

Date: 2026-09-12

## Context

Several agents (and the owner) work on this repository at the same time.
One task, one worktree, one branch, one pull request keeps that work from
colliding and keeps the main checkout pristine for integration.

## Topology and naming

- Reading does not require a worktree; writing does. The main checkout is
  never edited directly. It integrates and releases.
- Each task gets a worktree under `../wt/`, never under `/tmp` or loose beside repositories:
  `../wt/refineid-android-<topic>` on branch `<topic>`.
- One branch carries one pull request. Never stack unrelated work onto a
  branch that already has an open pull request.

## Starting a task

1. Update local main: `git checkout main && git pull --ff-only`.
2. Create the worktree: `git worktree add ../wt/refineid-android-<topic> -b <topic>`.
3. Copy `local.properties` into the worktree (machine-global SDK path).
   Copy no secrets: local Gradle builds use the Android SDK debug key and
   emit unsigned release artifacts without reading production signing keys.
   Releases are still cut from the main checkout only (the release scripts
   refuse any other branch) and sign externally via Touch ID.
4. Run `Scripts/agent-housekeeping.sh` and act on what it reports.

Gradle and Cargo dependency caches live outside the checkout, and the
Gradle build cache is enabled, so a fresh worktree downloads nothing and
reuses compiled output. Only the Rust crates recompile from scratch.

## Housekeeping

`Scripts/agent-housekeeping.sh` reports every worktree with its branch,
merge state, dirty files, unpushed commits, activity freshness, and disk use.
With `--clean` it removes only what is provably done:

- The branch is merged into main, the tree is clean, and nothing is
  unpushed. The work is fully preserved in main, so deleting the worktree
  loses nothing. The branch goes with it.

Everything else is reported, never destroyed, with the latest commit headline
quoted so the evaluator — owner or agent — can decide in seconds whether to
resume work or clean up. In particular:

- Fresh activity (or dirty working tree) is hands off, unconditionally.
- Uncommitted changes or unpushed commits are never auto-deleted.

## Finishing a task

1. Run the quality gates (`Scripts/gradle.sh check`) in the worktree.
2. Commit on the task branch (subject and body only) and push.
3. Open one pull request for the branch.
4. Conduct iterative code review via Muse (`discuss-with-muse start --pr <NUM>`).
   Muse runs with `--model muse-spark-1.3-contributor --reasoning-effort max`.
   Codex reviews (`codex --model gpt-6-astra -c model_reasoning_effort=high`)
   are reserved strictly for explicit maintainer requests.
5. Squash-merge once the local gates and the independent review pass, so
   the `main` history stays linear. The pull request preserves the branch
   history.
6. Remove the worktree (`git worktree remove`), delete the branch, and
   fast-forward local main.

## Out of scope

The development phone is owner-coordinated. Agents do not arbitrate,
reserve, or toggle its transports; if the USB transport drops, the WiFi
transport carries the install.
