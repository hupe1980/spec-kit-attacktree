+++
title = "Troubleshooting"
description = "Fixes for common AttackTree problems: missing Python runtime, feature detection, YAML parse errors, rejected merges, infeasible or unknown goals, truncation, and drift."
weight = 24
[extra]
group = "Guides"
+++

| Symptom | Cause and fix |
|---|---|
| `attacktree: no Python runtime with PyYAML found` | Install PyYAML (`pip install pyyaml`) or [uv](https://docs.astral.sh/uv/). The wrappers try `python3`, then `python`, then `uv run --with 'pyyaml>=6,<7'`. `attacktree.sh doctor` shows which one they would use. Exit code `69` always means this, never a check result. |
| `attacktree: no feature directory found` | Pass `--feature-dir specs/<feature>`, or set `SPECIFY_FEATURE_DIRECTORY`. The engine tries `--feature-dir`, `SPECIFY_FEATURE_DIRECTORY`, `.specify/feature.json`, `SPECIFY_FEATURE`, the git branch name, and finally the newest `specs/*/spec.md`. Archived features under `specs/archive/` are skipped unless named. |
| `YAML parse error … quote any scalar` | A value containing `: `, `#`, or starting with `[` is unquoted, typically a `[NEEDS CLARIFICATION: …]` name. Quote it and re-run `merge`. |
| `merge rejected, N validation error(s)` | The incoming tree references an id that does not exist, has a parent cycle, or puts an `attack` block on a node with children. The errors name the entity; fix the file rather than bypassing validation. |
| `cannot simulate, N validation error(s)` | Same cause; the simulation refuses to run on a broken tree. Run `attacktree.sh validate attack-tree.yaml`. |
| A goal has no feasible path although it has leaves | No modelled actor can perform the steps: skill, resources, and `requires` tags rule them out, or an AND needs steps that no single actor can do. The rendered outline shows each leaf's actors and requirements. |
| A goal's risk is `unknown` | Every path to it runs through a `needs-clarification` node. Answer the question with `/speckit-clarify` and re-run the model command. |
| `truncated` in the simulation, or check A16 | A subtree has more paths than `risk.max_paths`. Raise the limit, or split the goal into smaller goals. The best paths per actor are always kept. |
| Commands do not appear in the agent | Run `specify extension list`. If the extension is listed, restart the agent so it reloads its commands or skills. |
| A11 drift right after editing `spec.md` | Expected. A11 names the changed sections. If the edit only reworded them and changes nothing the tree models, run `attacktree.sh rehash`; otherwise re-run the model command (a patch merge needs `--record-sources` to clear drift). Rendering the `CR-###` block, or another extension's managed block, never counts as drift. |
| Converge reports `never hashed` | The tree predates source hashing. Run the model command once, or `attacktree.sh rehash` if the tree is current. |
| `unknown key(s)` from `merge` or `validate` | The schema is closed. Usually an unquoted comma in a flow mapping (`{name: Read, write}` adds a key `write`). Write block style, quote free text, or run `attacktree.sh fmt <file>`. |
| `converge-apply` refuses the verdicts | The message names the cause: an unknown key (quote the justification), a `result` that contradicts the verdict, an evidence pointer to a missing file, name, or line, or a record that does not qualify (wrong requirement, failed run, a command record for a `ci` requirement). |
| Converge exits `3` (`PENDING CI`) | Only `ci` requirements wait for their CI run. Push, then `attacktree.sh record --requirement CR-### --ci-url <run> --result pass` and converge again. |
| A test is not found as evidence | Converge searches `verification.test_dirs`, `verification.test_patterns`, and Rust `#[cfg(test)]` code, using files git tracks or would track. Use the qualified marker `<feature-dir>/CR-###`: a bare id another feature also defines is ambiguous. With `evidence_markers: []` (the default while git ignores `specs/`), name the test path in the `[CR-###]` task or in `requirements[].evidence`. |
| A17 says the configuration was replaced | A reinstall wrote the template over your configuration. `attacktree.sh config restore --dry-run` shows the backup; `config restore` brings it back. |
| A control keeps falling back from `verified` to `implemented` | Check A12: a control counts as verified only while all its requirements have a passing verification. Run converge with evidence for the missing requirement. |
