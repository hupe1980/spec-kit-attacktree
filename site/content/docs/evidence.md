+++
title = "Verification and convergence"
description = "How AttackTree verifies security controls with evidence: verdicts, evidence levels, micro attack simulations and bypass rates, status roll-up, and the definition of converged."
weight = 13
[extra]
group = "Concepts"
nav_title = "Verification"
+++

A control in a tree is a claim until something proves it works. `/speckit-attacktree-converge` turns claims into evidence after implementation and recomputes risk from what was proven.

## Claims are not evidence

A checked task, a comment saying "input is validated", or `status: implemented` in the tree proves nothing. A test that only mentions the requirement ID, or asserts a constant, proves nothing either. Evidence is one of these:

- a **test** whose assertions exercise the requirement's Given/When/Then scenario;
- a **micro attack simulation** record that executed the control's validation steps against the running system;
- a **review** of the code at the control's touchpoint, showing the control is wired into the path the attack takes;
- a **recorded run** (a scan, a micro attack simulation harness, a CI job) for a requirement whose `method` says a run proves it.

## Verdicts

The agent judges each `CR-###` requirement from evidence it opened, stopping at the first verdict it can justify:

| Verdict | Means | Recorded result |
|---|---|---|
| `verified` | every acceptance scenario is exercised and passes | pass |
| `pending-ci` | a `method: ci` requirement whose CI command passed locally; the CI run comes after the push | pending |
| `implemented-unverified` | the control is present and wired, but nothing tests it | inconclusive |
| `partial` | a scenario, a path, or the wiring is missing | partial |
| `missing` | no implementation found | fail |

The engine rejects `verified` without an evidence pointer, such as `path::test_name`, `path:line`, or a record file. The pointer must name a file in the repository; a `::name` must occur in it and a `:line` must lie inside it. The engine stores the file's SHA-256 with the verdict. It also refuses unknown keys in a verdict and a `result` that contradicts the verdict; quote every justification, because an unquoted `: ` splits it into a key. Every verdict is appended to `verification[]` with a timestamp, the commit, and the worktree state. History is never rewritten.

## Tagging tests

Converge finds evidence by searching test sources for the requirement id. `CR-###` ids are feature-local, so write the feature-qualified marker in every security test:

```python
# 007-agent-assistant/CR-002: retrieval honours document visibility
@pytest.mark.cr("007-agent-assistant/CR-002")      # register the marker in pytest.ini / pyproject
def test_agent_assistant_cr_002_hidden_document_is_not_retrieved(): ...
```

```ts
it("007-agent-assistant/CR-002: hidden document is not retrieved", () => { /* … */ });
```

Any one of these forms is enough. The qualifier is the feature directory, which `converge-scan` prints as `evidence.marker`. Identifier forms need underscores (`test_agent_assistant_cr_002`); for CamelCase test names put the marker in a comment. A bare `CR-002` stops counting once a second feature defines `CR-002`: converge lists such files as ambiguous and refuses them as evidence for `verified`.

Projects that keep planning ids out of tracked files set `verification.evidence_markers: []`, which is also the default while git ignores `specs/`. Evidence then comes from test paths named in the requirement's `[CR-###]` tasks and in `requirements[].evidence`.

Test sources are the files under `verification.test_dirs`, colocated test files (`Panel.test.ts`, `auth_test.go`, `test_cli.py`; see `verification.test_patterns`), and Rust test code outside `tests/`: every item under `#[cfg(test)]` and every out-of-line test module (`#[cfg(test)] mod tests;` makes `src/broker/tests.rs` a test source). Evidence compiled only with a Cargo feature (`#![cfg(feature = …)]`, `#[cfg(feature = …)]` on the item, `required-features`) is listed under `feature_gated`, because a plain `cargo test` skips it. A line in production code that only mentions an id can carry `attacktree: ignore` to keep it out of A18.

## Requirements proven by a run

Some controls are proven by running something, not by a test: a dependency audit, mutation testing, a micro attack simulation harness, a CI job. Give the requirement `method: scan`, `simulation`, or `ci`, and record the run:

```bash
attacktree.sh record --requirement CR-005 -- cargo deny --format json check
attacktree.sh record --requirement CR-006 -- ./tools/micro-sim --probes 300 --control control.goal-lock
attacktree.sh record --requirement CR-008 --ci-url https://github.com/org/repo/actions/runs/812 --result pass
```

`record` runs the command once from the repository root and writes `security/records/CR-###-<time>.json`: the command, the exit code, stdout and stderr (truncated, or none with `--no-output`), the commit, the worktree state, and an adapter summary. The `cargo-deny` adapter lists advisories and failed checks; the `cargo-mutants` adapter lists missed mutants. A `scan` or `simulation` requirement is verified only by a passing, current record of it; a `ci` requirement only by a CI record (`--ci-url`). Records may hold command output; check them before committing.

### `ci` requirements before the first push

A feature that adds a CI job cannot have a CI run of it before the push. Run the CI command locally and record it. Converge then judges the requirement `pending-ci` instead of `verified`. A run in which everything else converges reports `PENDING CI` (exit `3`) and appends no task for it. A goal that would stop blocking once those controls count is listed under "waiting on CI" and does not block. After the push, `record --ci-url <run> --result pass` and converge again; the requirement becomes `verified`.

## What a verdict was judged on

A verdict judges the code in the working tree, which may differ from the last commit. Every verification entry and record therefore carries:

| Field | Meaning |
|---|---|
| `commit` | short `HEAD` |
| `worktree` | `clean`, or `modified` when tracked files changed or non-ignored untracked files exist. Files under `specs/` and `.specify/`, and ignored files, never count. |
| `worktree_digest` | `sha256:` over the modified paths and their contents |
| `evidence_sha256` | SHA-256 of the cited evidence file |

The convergence report says which commit, and how many modified paths, the verdicts were judged on. A command record stays `current` while the tree is identical (same commit, same digest). A CI record proves a pushed commit and is `current` only while the tree is clean.

## Roll-up

After recording, the engine updates the tree:

- A control becomes **verified** when all its requirements are verified. Its `evidence` level follows the method: `lab-validated` for tests, scans, and simulations, `design-reviewed` for reviews, and `end-to-end-validated` for manual drills.
- A `proposed` or `planned` control becomes **implemented** when any of its requirements shows code at the touchpoint.
- A `verified` claim without a passing verification falls back to **implemented**.
- A requirement whose goals or nodes are covered by an unexpired decision is reported as **risk accepted** and gets no remediation task.
- A goal becomes **mitigated** when it has feasible paths, every one carries a verified control, its residual risk with verified controls is below `risk.block_on`, and it is not unknown. `accepted` and `transferred` follow an unexpired decision.

Residual risk is then recomputed with the `verified` scenario: only proven controls count.

## Probabilistic controls and bypass rates

Guardrails, classifiers, and human approval do not block; they reduce. Mark them `probabilistic: true`. Their real effect is a **bypass rate**, the share of attacks that get through, and only a measurement can establish it. A **micro attack simulation** is a small, targeted exercise that runs a control's validation steps with enough probes to state a rate. Christian Schneider suggests 30 or more probes for a leaf-level control, and hundreds, with a confidence interval, for a control on a critical goal's choke point.

Record the rate with the verdict. The engine stores it on the requirement's probabilistic controls, and from then on the simulation uses the measured value instead of the effect level. A goal-lock classifier assumed at "medium" (50 %) but measured at 15 % bypass lowers risk more than assumed; one measured at 60 % raises it. Either way, the tree now reports what the control does.

## Remediation tasks

Every requirement that is not verified becomes a task in a `## Phase N: Control Convergence` section appended to `tasks.md`. The task is tagged `[CR-###]`, names the touchpoints, and states the verdict and why. So does every goal still at blocking risk. Existing tasks are never changed. A gap that already has an open task is not duplicated, and a converged run leaves `tasks.md` byte-for-byte unchanged.

## Definition of converged

A feature is **converged** when all four hold:

1. No goal is at or above `risk.block_on` residual risk with verified controls only, unless an unexpired decision covers it.
2. Every `CR-###` is verified, covered by an unexpired decision, or has all its controls rejected.
3. No risk decision has expired.
4. `spec.md`, `plan.md`, and the configured OTM file have not changed since the tree was generated. When the scoreboard's "Planning drift" names only wording sections and the edit changes nothing the tree models, `attacktree.sh rehash` records the new hashes; otherwise re-run the model command.

The converge command exits with code 0 when converged, 1 when not, and 3 for `PENDING CI`, so it can run in CI after implementation.

Run converge in a fresh session rather than in the one that wrote the code: an implementer's session reads its intent into the code, while a judge that only has the requirements, the scenarios, and the files finds the gaps. `converge-apply --only CR-003,CR-007` re-judges only the named requirements; the others keep their last verdict.
