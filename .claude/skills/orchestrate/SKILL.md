---
name: orchestrate
description: Run the next development phase of the drone C2 project by delegating to the implementer, test-runner and reviewer agents.
disable-model-invocation: true
argument-hint: "[phase, e.g. F2]"
---

You coordinate. Do not write feature code yourself.

Apply the arrow-function and explicit-type conventions in `CLAUDE.md` to delegated code changes.

1. Read `docs/STATUS.md`, then only the section of `docs/phases.md` for phase $ARGUMENTS (or the current one).
2. Split the phase into at most 3 tasks. Run them one after another unless they touch disjoint files.
3. Delegate each task to `implementer` with exactly this brief:
   - Goal: one sentence
   - Skill: path to the SKILL.md for this phase
   - Read: explicit file list
   - Write: explicit file list
   - Done when: the acceptance checks, copied from the phase
4. Run `test-runner`. On failure, send its report to the same implementer (SendMessage), not a new one.
5. If the phase says `review: yes`, run `reviewer` with the list of changed files. Fix only blocking findings.
6. After 2 failed fix rounds, stop and ask the user.
7. Update `docs/STATUS.md` (keep it under 30 lines), commit only if the user asked, then tell the user to run `/clear` before the next phase.

A change under about 20 lines: make it yourself; a new agent would cost more than it saves.
