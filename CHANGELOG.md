# Changelog

All notable changes to the AttackTree extension are documented here. The format follows Keep a Changelog; versions follow SemVer.

## [Unreleased]

## [0.2.0] - 2026-12-16

This release applies field lessons from running attack trees in real feature work. It breaks compatibility; see "Breaking" before upgrading.

### Breaking

- `jsonschema` is no longer a dependency. Schema validation is built in, covers every keyword the shipped schema uses, and a test checks it against `jsonschema` on mutated trees. The catalog pins `pyyaml>=6,<7`.
- The schema is closed: every entity (and `attack`, `sources`, `links`, `capabilities`, `exclusions`) rejects unknown keys. A flow mapping split by a comma (`{name: Read, write}`) now fails validation with a hint instead of adding a silent key. Tree format version is `0.2`.
- `verification.scanners` is removed. Record a scanner, fuzzing, or micro attack simulation run with `record --requirement CR-### -- <command>`. A17 reports the key if it is still configured.
- `verification.evidence_markers` has no fixed default. Unset, it is `["CR-"]`, unless git ignores `specs/`; then it is `[]`, and evidence comes from test paths named in `[CR-###]` tasks and `requirements[].evidence`.
- A `verified` verdict needs an evidence pointer to a file that exists in the repository; a `::name` must occur in it and a `:line` must be within it. converge-apply stores the file's SHA-256 with the verdict, refuses unknown verdict keys, and refuses a `result` that contradicts the `verdict`.
- converge-apply exits `3` with status `PENDING CI` when the only open items are `ci` requirements judged `pending-ci`. Both wrappers exit `69` (EX_UNAVAILABLE) when no Python with PyYAML is found and `uv` cannot provide one.
- Feature resolution follows Spec Kit: `--feature-dir`, `SPECIFY_FEATURE_DIRECTORY`, `.specify/feature.json`, `SPECIFY_FEATURE`, branch name, newest spec. A directory named by the first three must exist; the engine stops rather than fall back. Archived features (`specs/archive/`) are only used when named.

### Added

- Requirements carry `method` (`test`, `review`, `scan`, `simulation`, `ci`, `manual`) and `evidence` (proving paths without a marker). A `scan`, `simulation`, or `ci` requirement is decided by a recorded run.
- `record --requirement CR-### -- <command>` stores a run (exit code, summary, commit, worktree) under `security/records/`; adapters for `cargo-mutants` and `cargo-deny`; `--ci-url --result` records a CI run.
- Verdict `pending-ci` (result `pending`) for a `ci` requirement whose local run passed before the CI run exists. A goal that would stop blocking once those controls count is listed under `goals.pending_ci` and does not block.
- Worktree provenance: converge-scan, converge-apply, and records store the commit, whether the tree was modified, the changed paths (planning files excluded), and a digest over them. The convergence report says what each verdict was judged on.
- Evidence discovery: test sources include `verification.test_dirs`, colocated tests (`verification.test_patterns`), and Rust test code (`#[cfg(test)]` items and out-of-line test modules); Cargo feature gating is reported under `feature_gated`. Feature-qualified markers `<feature-dir>/CR-###`; bare ids another feature defines are listed as ambiguous and cannot back a `verified` verdict.
- Requirements covered by an unexpired decision on their goals or nodes are reported as `risk_accepted` and get no convergence task.
- `merge --patch` (JSON Merge Patch per id, `append:`, `remove:`, `--record-sources`, `--dry-run`); merge notes for kept entries and per-section stats.
- `fmt` (block-style YAML for incoming, patch, and verdict files), `rehash` (re-record source hashes after a wording-only edit), `baseline init [--force] [--link]`.
- `config check | show | restore [--dry-run]`; `paths` prints `CONFIG_WARNINGS` and never stops on an unparsable tree or configuration.
- A17: configuration problems (unknown, removed, or mistyped keys, an invalid scenario, an absolute `model.otm`, a missing baseline, markers while `specs/` is ignored, a reinstall that reset the configuration).
- A18: a bare `CR-###` in non-test source while several features define it; `attacktree: ignore` silences a line.
- Section hashes for `spec.md` and `plan.md`: A11 and the convergence report name the changed sections and say whether `rehash` is enough.
- SARIF results carry line regions and the engine version. Wrapper `doctor` subcommand and `--version` everywhere.
- The release workflow submits each release to Spec Kit's community catalog as an Extension Submission issue (`SPEC_KIT_CATALOG_TOKEN`); `.github/scripts/community_catalog.py` prints the issue body.

### Changed

- A8 is MEDIUM with the line when a requirement appears untagged in `tasks.md`, and LOW when its tasks include no test task. Task ids accept bold ids, `[~]`, and suffixes such as `T006a`.
- A9 reaches HIGH only after converge has run once.
- A10 names the latest allowed expiry date.
- An incoming `extends: null` never unlinks a baseline.
- `--repo` and `--feature-dir` are accepted before or after the subcommand; an explicit `--repo` is used as given.
- The preset's commands restate the core command descriptions, and its tasks override asks for the qualified marker or a named test path.
- CI tests Python 3.9, 3.11, and 3.13 and runs the wrappers offline.

### Fixed

- The engine writes UTF-8 to stdout and stderr, so Windows pipes no longer raise `UnicodeEncodeError` on `→` or `—`.
- The reinstall check compares the configuration with the template regardless of line endings.
- converge-apply writes the tree after the tasks append, so a failed append leaves no half-applied state.
- `.extensionignore` keeps `.git`, virtual environments, editor folders, caches, and local configuration out of installs.

### Documentation

- README, site, and command files cover exit codes 0/1/2/3/69, `ci` requirements before the first push, what a verdict was judged on, planning drift and `rehash`, patch merges, test sources and qualified markers, the configuration check, and troubleshooting.

## [0.1.0] - 2026-10-06

### Added

**Commands**

- `speckit.attacktree.model`: create or incrementally update `attack-tree.yaml` from `spec.md`, `plan.md`, and an optional Open Threat Model file (seeded assets and candidate goals with `links.threats`); publish `CR-###` control requirements into `spec.md` between managed markers. Existing ids, statuses, evidence levels, bypass rates, decisions, and verification history survive; goals and nodes that disappear are retired, not deleted.
- `speckit.attacktree.check`: deterministic checks A1–A16 (schema, references and tree structure, empty goals, unrated leaves, degenerate gates, uncontrolled paths, controls without requirements, requirements without tasks or verification, decisions, drift, unverified status claims, OTM links, clarification nodes, unrated actors, truncated enumeration) with `md`, `json`, and `sarif` output, plus ten semantic passes.
- `speckit.attacktree.simulate`: attack paths per actor with Schneier's propagation rules and attacker-profile feasibility; residual risk per goal; choke points, Achilles heels, single points of failure; what-if per inactive control with quick-win / strategic classification; greedy roadmap; seeded Monte Carlo over leaf likelihoods and probabilistic controls; `--scenario`, `--apply`, `--remove` for what-if questions; exit code reflects goals at `risk.block_on`.
- `speckit.attacktree.converge`: evidence-based verification of every `CR-###` (tests, micro attack simulations with measured bypass rates, reviews, scans), append-only verification history, control status and evidence-level roll-up, goal status roll-up, residual risk with verified controls only, convergence report, and appended `Control Convergence` tasks. `verified` requires an inspectable evidence pointer; re-running does not duplicate tasks.

**Engine**

- `scripts/python/attacktree.py` with bash and PowerShell wrappers; subcommands `paths`, `init`, `seed`, `validate`, `merge`, `render`, `check`, `simulate`, `converge-scan`, `converge-apply`. PyYAML is the only requirement; `jsonschema` enables full schema validation.
- JSON Schema `schemas/attack-tree.schema.json`: actors with capabilities, assets, goals with per-class impact, flat AND/OR node list with rated attack vectors at the leaves, controls with effect, bypass rate, probabilistic flag, cost, status, evidence level, touchpoints, validation steps, `CR-###` requirements, verification, decisions.
- Rendered `attack-tree.md` with an outline and a Mermaid flowchart per goal, paths, residual risk in the configured scenario, the what-if roadmap, and the requirement sections.
- Runs without an agent: exit codes reflect severity and blocking goals, output is CI-ready, hashes and reported paths are stable across Linux, macOS, and Windows, and Monte Carlo runs are reproducible for a seed.

**Model semantics**

- Attacker profiles: a leaf is feasible for an actor whose skill covers its complexity, whose resources cover its cost tier, and who satisfies its `requires` tags; an AND path needs one actor able to perform every step.
- Controls scale the likelihood of the subtree they are attached to by `1 − effect`, or by a measured `bypass_rate` once converge records one; scenarios (`current`, `verified`, `planned`, `all`) choose which statuses count.
- `needs-clarification` nodes are left out of the evaluation and listed as assumptions; a goal reachable only through open questions reports risk `unknown` and is never marked mitigated (check A14). `attacktree.exclusions` records deliberate omissions. Decisions (`accepted`, `transferred`) require owner, rationale, and expiry; while unexpired they stop a goal, or every path through a node, from blocking.
- Actor `occurrence` (1–100) weights every path an actor can run; per-node control `effects` override a control's effect at one node; a goal with likelihood 0 is low risk whatever its impact.
- Scenarios `none`, `current`, `planned`, `verified`, and `all` choose which control statuses count; the what-if table reports depth reduction and classes controls that only cut alternative paths as defence in depth.
- Human-owned fields (statuses, evidence levels, bypass rates, occurrence, notes, decisions, verification) survive every regeneration; retiring a goal or inner node retires its subtree.
- Drift detection hashes `spec.md`, `plan.md`, and the configured OTM file with every extension-managed block removed, so no extension's render is mistaken for a change.
- Tasks link to requirements through `[CR-###]` bracket tags only, so prose ranges cannot inflate coverage.

**Profiles**

- `default`: capability, complexity, control effect and cost, impact scales, the risk matrix, Schneider's actor archetypes, 20 CAPEC-mapped attack vector proposals, 16 ASVS 4.0.3-mapped control proposals.
- `agentic`: five attack-surface zones, agentic archetypes, 15 vectors mapped to OWASP Top 10 for Agentic Applications 2026, OWASP Top 10 for LLM Applications 2026, MITRE ATLAS and MAESTRO, 16 controls split into deterministic and probabilistic.

**Integration**

- Seven optional lifecycle hooks (`after_specify` through `before_converge`) and own hook points (`before/after_attacktree_*`) for other extensions to chain on.
- Companion preset `attacktree-sdd` (append overrides for `tasks`, `analyze`, `converge`, `checklist`) and workflow `attacktree-sdd` with a roadmap review gate.
- Composite GitHub Action (`action.yml`) that runs the check and the simulation and uploads SARIF to code scanning.
- `catalog.json` at the repository root: an installable self-hosted catalog with a tag-pinned download URL.

**Documentation and tests**

- Documentation site in `site/`, built with Zola and deployed to GitHub Pages: landing page, quickstart, concepts, guides, full reference, design, security, and releasing, with search, light and dark themes, structured data, and a sitemap. CI builds it and checks every link.
- `examples/agent-assistant`: a complete first pass for an internal RAG assistant built from its spec alone, with rendered view, check report, and simulation, kept valid by tests.
- Test suite covering the manifest, schema, profiles, checks, simulation (propagation rules, feasibility, scenarios, what-if, single points of failure, Monte Carlo reproducibility, truncation), merge, render, seed, convergence, and the shipped example; CI on Linux and Windows across Python 3.11 and 3.13.
