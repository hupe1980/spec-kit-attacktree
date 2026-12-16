+++
title = "Engine CLI"
description = "Reference for attacktree.sh, the deterministic AttackTree engine: global options, feature resolution, every subcommand with its flags, and exit codes."
weight = 31
[extra]
group = "Reference"
+++

The engine is `scripts/python/attacktree.py`. Call it through the wrappers `scripts/bash/attacktree.sh` or `scripts/powershell/attacktree.ps1`. They look for a Python 3.9+ with PyYAML 6 and fall back to `uv run --with 'pyyaml>=6,<7'`. In an installed project the path is `.specify/extensions/attacktree/scripts/bash/attacktree.sh`. Schema validation is built in; the engine needs nothing besides PyYAML.

```text
attacktree.sh [--repo PATH] [--feature-dir PATH] <subcommand> [options]
attacktree.sh doctor          # which runtime the wrapper would use, and whether it works
attacktree.sh --version
```

## Global options

| Option | Default |
|---|---|
| `--repo PATH` | The nearest parent directory containing `.specify/` or `.git`. An explicit value is used as given. |
| `--feature-dir PATH` | See [feature resolution](#feature-resolution). |

Both options work before or after the subcommand.

## Feature resolution

The engine picks the feature the way Spec Kit does, and prints the source on stderr (`feature: specs/007-agent-assistant (from .specify/feature.json)`):

1. `--feature-dir`
2. `SPECIFY_FEATURE_DIRECTORY`
3. `.specify/feature.json` (`feature_directory`)
4. `SPECIFY_FEATURE` (a directory name under `specs/`)
5. the directory under `specs/` named like the current git branch
6. the newest `specs/*/spec.md`

A directory named by the first three must exist; the engine stops instead of falling back. Archived features (`specs/archive/`, `specs/archived/`) are only used when named.

## Subcommands

### `paths`

Prints the resolved repository, feature, and artifact paths, whether each artifact exists, how the feature was found (`FEATURE_SOURCE`), and `CONFIG_WARNINGS`. It never stops on an unparsable tree or configuration, so the command that repairs it can still start. `--json` for machine-readable output. Exit code 1 if no feature is found.

### `init`

Creates an empty `attack-tree.yaml` with source hashes and the configured baseline. `--project-id`, `--name`, and `--force` to overwrite an existing tree. Warns when no baseline is configured.

### `seed`

Derives assets and candidate goals from an Open Threat Model file. `--otm FILE` (default: `model.otm` from the configuration) and `--output FILE`.

### `validate [FILE]`

Validates a tree (default: the feature's `attack-tree.yaml`) against the schema, the reference rules, and the tree structure. Unknown keys are rejected, with a hint when a flow mapping was split by a comma. `--json` for machine-readable output. Exit code 1 on errors.

### `merge`

Merges an agent-written tree into `attack-tree.yaml`. It keeps ids and human-owned fields, records source hashes (with section hashes for Markdown), sorts deterministically, and validates. It prints a `note:` for every entry it kept although the incoming tree left it out, and a JSON stats line with per-section counts.

| Option | Effect |
|---|---|
| `--incoming FILE` | Default `security/incoming-attack-tree.yaml`; with `--patch`, `security/incoming-attack-tree.patch.yaml`. |
| `--patch` | The incoming file is partial: entries are merged by id as a JSON Merge Patch (RFC 7396), unknown ids are added, and nothing left out is retired. `append: {<list>: {<id>: {<field>: [items]}}}` adds list items; `remove: [ids]` retires goals and nodes (with their subtree), deletes actors, assets, controls, and requirements, and drops `exclusion:<entity>`. `verification` and `decisions` are append-only. |
| `--record-sources` | With `--patch`: re-record the source hashes, because the patch accounts for the edit that changed them. Without it a patch keeps the hashes, and A11 keeps reporting drift. |
| `--dry-run` | Print the result without writing. |
| `--allow-invalid` | Write despite validation errors; avoid it. |

An incoming `extends: null` never unlinks a baseline.

### `fmt [FILE]`

Rewrites a YAML file (default: the feature's tree) in block style with the engine's key order. Use it on incoming, patch, and verdict files before merging. `--check` exits 1 if the file would change.

### `rehash`

Re-records the `spec.md`, `plan.md`, and OTM hashes (and section hashes) after an edit that left the tree valid, such as a wording change. `--dry-run` shows what would change. A11 and the convergence report say when `rehash` is enough.

### `record --requirement CR-### -- <command>`

Runs a command and stores the outcome under `security/records/`: exit code, a summary, stdout and stderr (unless `--no-output`), the commit, and the worktree state. A requirement with `method: scan`, `simulation`, or `ci` is decided by such a record.

| Option | Effect |
|---|---|
| `--adapter` | `cargo-mutants`, `cargo-deny`, `none`, or `auto` (picked from the command). Adapters read the tool's own result instead of only the exit code. |
| `--ci-url URL --result pass\|fail` | Records a CI run instead of running a command. Only a CI record verifies a `method: ci` requirement. |
| `--timeout SECONDS` | Stop the command after this long. |

### `baseline init`

Creates the project baseline at `model.baseline` (default `.specify/memory/attack-tree.yaml`). `--force` overwrites it; `--link` sets `extends` in every feature tree that has none.

### `config check | show | restore`

`check` lists configuration problems (the same as A17) and exits 1 when one is MEDIUM or above. `show` prints the effective configuration with defaults filled in. `restore` brings back the configuration Spec Kit backed up on reinstall; `--dry-run` shows the difference first.

### `render`

Writes `attack-tree.md` and the `CR-###` block in `spec.md`. `--no-markdown` and `--no-spec` skip either for one run.

### `check`

Runs checks A1 to A18. `--format md|json|sarif`, `--output FILE`, `--persist` (writes `security/attacktree-check-report.md`), `--strict`, `--enforcement warn|strict`. SARIF results carry line regions. Exit code 0 when nothing is above MEDIUM, 1 for HIGH (or MEDIUM in strict mode), 2 for CRITICAL.

### `simulate`

Evaluates the tree. `--format md|json`, `--output FILE`, `--persist` (writes `security/attacktree-simulation.{md,json}`), `--scenario none|current|verified|planned|all`, `--apply IDS` and `--remove IDS` (comma-separated control ids, what-if only), `--iterations N`, `--seed N`, `--no-monte-carlo`. Refuses to run on an invalid tree. Exit code 1 while a goal is at `risk.block_on` residual risk without a decision.

### `converge-scan`

Collects evidence facts per requirement as JSON: method, tasks, records, test files (qualified, named, ambiguous, other-feature, inferred, and Cargo-feature-gated), touchpoints, validation steps, residual risk with verified controls, check findings, the commit, and the worktree state. `--output FILE`.

### `converge-apply --verdicts FILE`

Records verdicts, rolls statuses up, writes the convergence report, and appends remediation tasks. It refuses unknown verdict keys, a `result` that contradicts the verdict, an evidence pointer to nothing, and a record that does not qualify, and names the cause. `--only CR-001,CR-002` judges only those requirements; the others keep their last verdict. `--commit SHA` overrides the detected commit. `--no-render` skips re-rendering `attack-tree.md`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success: nothing above MEDIUM, no blocking goal, or converged. |
| 1 | `check`: HIGH (or MEDIUM with `--strict`). `simulate`: a goal at blocking risk. `converge-apply`: not converged. `validate`, `config check`, `fmt --check`: problems found. |
| 2 | `check`: CRITICAL. |
| 3 | `converge-apply`: `PENDING CI`, everything converged except `ci` requirements waiting for their CI run. |
| 69 | Wrappers only: no Python with PyYAML, and `uv` could not provide one (for example offline). Never a check result. |

## Environment

| Variable | Effect |
|---|---|
| `SPECIFY_FEATURE_DIRECTORY` | Feature directory (path), checked before `.specify/feature.json`. |
| `SPECIFY_FEATURE` | Feature directory name under `specs/`. |
| `SPECKIT_ATTACKTREE_ENFORCEMENT` | Overrides `enforcement`. |
| `SPECKIT_ATTACKTREE_PROFILES` | Overrides `profiles` (comma-separated). |
| `SPECKIT_ATTACKTREE_SCENARIO` | Overrides `risk.scenario`. |
