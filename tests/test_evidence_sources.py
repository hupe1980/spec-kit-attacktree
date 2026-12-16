"""Where evidence lives: colocated test files, Rust #[cfg(test)] modules, feature-gated tests, and the marker
default when specs/ is git-ignored. Plus the checks that read the same facts (A8 test task, A18, A10)."""
import datetime as dt
import shutil
import subprocess

import pytest
import yaml


def _cfg(engine, repo):
    return engine.load_config(repo)


def _sibling(repo, rid, name="008-billing"):
    d = repo / "specs" / name
    d.mkdir(parents=True)
    (d / "attack-tree.yaml").write_text(yaml.safe_dump({"requirements": [{"id": rid, "statement": "x"}]}),
                                        encoding="utf-8")
    return d


def test_rust_unit_tests_in_src_are_evidence_but_production_code_is_not(engine, agent_repo):
    src = agent_repo / "src" / "verify.rs"
    src.write_text("// CR-002 is implemented here\npub fn verify() {}\n\n#[cfg(test)]\nmod tests {\n"
                   "    // CR-001: injected instructions are data\n    #[test]\n    fn rejects_injection() {}\n}\n",
                   encoding="utf-8")
    cfg = _cfg(engine, agent_repo)
    assert "src/verify.rs" in engine.find_evidence(agent_repo, "CR-001", cfg, [])["test_files"]
    # the id above #[cfg(test)] is production code: never evidence
    assert "src/verify.rs" not in engine.find_evidence(agent_repo, "CR-002", cfg, [])["test_files"]
    (text,) = [t for p, t in engine.test_sources(agent_repo, cfg) if p == "src/verify.rs"]
    assert text.count("\n") == src.read_text(encoding="utf-8").count("\n")  # line numbers stay true


@pytest.mark.parametrize("name", ["src/components/ExtensionViews.test.ts", "pkg/auth/auth_test.go",
                                  "lib/limits.spec.js", "app/test_limits.py"])
def test_colocated_test_files_are_evidence(engine, agent_repo, name):
    f = agent_repo / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("// CR-005 per-user limit\n", encoding="utf-8")
    assert name in engine.find_evidence(agent_repo, "CR-005", _cfg(engine, agent_repo), [])["test_files"]


def test_production_code_outside_test_dirs_is_not_evidence(engine, agent_repo):
    (agent_repo / "src" / "agent" / "limits.py").write_text("# CR-005 per-user limit\n", encoding="utf-8")
    assert engine.find_evidence(agent_repo, "CR-005", _cfg(engine, agent_repo), [])["test_files"] == []


def test_test_patterns_can_be_overridden(engine, agent_repo):
    f = agent_repo / "src" / "limits.check.ts"
    f.write_text("// CR-005\n", encoding="utf-8")
    cfg = _cfg(engine, agent_repo)
    assert "src/limits.check.ts" not in engine.find_evidence(agent_repo, "CR-005", cfg, [])["test_files"]
    cfg["verification"]["test_patterns"] = ["*.check.*"]
    assert "src/limits.check.ts" in engine.find_evidence(agent_repo, "CR-005", cfg, [])["test_files"]


def test_feature_gated_evidence_is_flagged(engine, agent_repo, agent_feature):
    (agent_repo / "tests" / "limits.rs").write_text('#![cfg(feature = "rate-limit")]\n// CR-005\n#[test]\nfn t() {}\n',
                                                    encoding="utf-8")
    (agent_repo / "tests" / "quota.rs").write_text("// CR-005\n#[test]\nfn q() {}\n", encoding="utf-8")
    (agent_repo / "Cargo.toml").write_text('[package]\nname = "x"\n\n[[test]]\nname = "quota"\n'
                                           'required-features = ["quota", "std"]\n', encoding="utf-8")
    ev = engine.find_evidence(agent_repo, "CR-005", _cfg(engine, agent_repo), [])
    assert {"path": "tests/limits.rs", "features": ["rate-limit"]} in ev["feature_gated"]
    assert {"path": "tests/quota.rs", "features": ["quota", "std"]} in ev["feature_gated"]
    scan = engine.converge_scan(engine.Paths(agent_repo, agent_feature), _cfg(engine, agent_repo))
    assert any("--all-features" in n and "rate-limit" in n for n in scan["notes"])
    cfg = _cfg(engine, agent_repo)
    cfg["verification"]["test_command"] = "cargo test --locked --all-features"
    assert engine.converge_scan(engine.Paths(agent_repo, agent_feature), cfg)["notes"] == []


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_markers_default_to_none_when_specs_is_ignored(engine, agent_repo, agent_feature):
    cfg = _cfg(engine, agent_repo)
    assert engine.evidence_markers(cfg, agent_repo) == ["CR-"]
    subprocess.run(["git", "init", "-q", str(agent_repo)], check=True)
    (agent_repo / ".gitignore").write_text("specs/\n", encoding="utf-8")
    assert engine.evidence_markers(cfg, agent_repo) == []
    scan = engine.converge_scan(engine.Paths(agent_repo, agent_feature), cfg)
    assert scan["evidence_markers"] == []
    by_id = {r["id"]: r for r in scan["requirements"]}
    assert by_id["CR-001"]["evidence"]["marker"] is None
    # the task that names the test file still makes it evidence
    assert by_id["CR-001"]["evidence"]["test_files"] == ["tests/agent/test_prompt_injection.py"]
    # an explicit list still wins, and A17 says it contradicts the ignored specs/
    cfg["verification"]["evidence_markers"] = ["CR-"]
    assert engine.evidence_markers(cfg, agent_repo) == ["CR-"]
    assert any("evidence_markers" in summary for _, _, summary, _ in engine.config_problems(agent_repo, cfg))
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), cfg)
    assert any(f.check == "A17" and "evidence_markers" in f.summary for f in findings)


def test_a18_skips_colocated_tests_rust_test_modules_and_ignored_lines(engine, agent_repo, agent_feature):
    _sibling(agent_repo, "CR-001")
    comp = agent_repo / "src" / "components"
    comp.mkdir(parents=True)
    (comp / "ExtensionViews.test.ts").write_text("const fixture = 'CR-001';\n", encoding="utf-8")
    (agent_repo / "src" / "lib.rs").write_text("pub fn f() {}\n#[cfg(test)]\nmod tests { // CR-001\n}\n",
                                               encoding="utf-8")
    (agent_repo / "scripts").mkdir()
    (agent_repo / "scripts" / "lint.sh").write_text("# Nor a planning id (CR-001, FR-015) attacktree: ignore\n",
                                                    encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), _cfg(engine, agent_repo))
    assert not [f for f in findings if f.check == "A18"]
    # production logic still reports
    (agent_repo / "src" / "gate.py").write_text("REQUIRED = 'CR-001'\n", encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), _cfg(engine, agent_repo))
    (a18,) = [f for f in findings if f.check == "A18"]
    assert a18.location == "src/gate.py#L1" and "attacktree: ignore" in a18.recommendation


def test_another_extensions_ignore_pragma_does_not_exempt_a_line(engine, agent_repo, agent_feature):
    _sibling(agent_repo, "CR-001")
    (agent_repo / "src" / "gate.py").write_text("REQUIRED = 'CR-001'  # otherext: ignore\n", encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), _cfg(engine, agent_repo))
    assert [f.location for f in findings if f.check == "A18"] == ["src/gate.py#L1"]


def test_a8_hint_when_no_tagged_task_writes_the_test(engine, agent_repo, agent_feature):
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), _cfg(engine, agent_repo))
    hints = {f.location.split("#")[1]: f for f in findings if f.check == "A8"}
    assert set(hints) == {"CR-002", "CR-003", "CR-004", "CR-005"} and all(f.severity == "low" for f in hints.values())
    assert "T013" in hints["CR-002"].summary and "T014" in hints["CR-005"].summary
    # CR-001's T012 writes tests/agent/test_prompt_injection.py; a record-method requirement needs no test task
    model_path = agent_feature / "attack-tree.yaml"
    model = yaml.safe_load(model_path.read_text(encoding="utf-8"))
    for r in model["requirements"]:
        if r["id"] in ("CR-002", "CR-004"):
            r["method"] = "scan" if r["id"] == "CR-002" else "ci"
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), _cfg(engine, agent_repo))
    assert {f.location.split("#")[1] for f in findings if f.check == "A8"} == {"CR-003", "CR-005"}


def test_is_test_task(engine):
    cfg = {"verification": {}}
    assert engine.is_test_task("Add prompt-injection regression test", cfg)
    assert engine.is_test_task("Cover the limit in src/components/Limit.test.ts", cfg)
    assert engine.is_test_task("Property-based check of the parser", cfg)
    assert not engine.is_test_task("Add per-user rate limiting on POST /ask in src/api/routes.py", cfg)
    assert not engine.is_test_task("Implement the latest contest results view", cfg)


def test_a10_names_the_limit_and_the_latest_date(engine, agent_repo, agent_feature):
    model_path = agent_feature / "attack-tree.yaml"
    model = yaml.safe_load(model_path.read_text(encoding="utf-8"))
    far = (engine.today() + dt.timedelta(days=400)).isoformat()
    model["decisions"] = [{"id": "decision.long", "target": "goal.disrupt-service", "status": "accepted",
                           "owner": "sec", "rationale": "x", "expires": far}]
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), _cfg(engine, agent_repo))
    (a10,) = [f for f in findings if f.check == "A10"]
    latest = (engine.today() + dt.timedelta(days=180)).isoformat()
    assert a10.severity == "medium"
    assert "180 days" in a10.summary and latest in a10.summary and latest in a10.recommendation


def test_a10_expired_missing_and_invalid_decisions(engine, agent_repo, agent_feature):
    model_path = agent_feature / "attack-tree.yaml"
    model = yaml.safe_load(model_path.read_text(encoding="utf-8"))
    model["decisions"] = [
        {"id": "decision.old", "target": "goal.disrupt-service", "status": "accepted", "owner": "sec",
         "rationale": "x", "expires": "2000-01-01"},
        {"id": "decision.bad-date", "target": "goal.forge-ticket", "status": "accepted", "owner": "sec",
         "rationale": "x", "expires": "next spring"},
        {"id": "decision.no-owner", "target": "node.replay-token", "status": "accepted", "owner": "",
         "rationale": "x", "expires": "2027-01-01"},
    ]
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), _cfg(engine, agent_repo))
    a10 = {f.location.split("#")[1]: f.summary for f in findings if f.check == "A10"}
    assert "expired on 2000-01-01" in a10["decision.old"]
    assert "invalid expiry" in a10["decision.bad-date"]
    assert "missing owner" in a10["decision.no-owner"]
    cfg = _cfg(engine, agent_repo)
    cfg["risk_acceptance"]["require_owner"] = False
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), cfg)
    assert "decision.no-owner" not in {f.location.split("#")[1] for f in findings if f.check == "A10"}


def test_merge_notes_a_kept_decision_that_differs(engine, agent_repo, agent_feature):
    existing = yaml.safe_load((agent_feature / "attack-tree.yaml").read_text(encoding="utf-8"))
    incoming = yaml.safe_load(yaml.safe_dump(existing))
    incoming["decisions"][0]["expires"] = "2027-02-01"
    notes = []
    merged, _ = engine.merge_models(existing, incoming, engine.Paths(agent_repo, agent_feature), notes=notes)
    assert merged["decisions"][0]["expires"] == "2027-03-01"
    assert any("decision.disrupt-service differs" in n and "expires" in n for n in notes)
