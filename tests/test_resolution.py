"""Feature resolution, global options, baselines, and the converge/verification regressions ported with 0.2.0."""
import json
import re

import pytest
import yaml

from conftest import materialize_evidence

FEATURE = "specs/007-agent-assistant"


def _model(feature):
    return yaml.safe_load((feature / "attack-tree.yaml").read_text(encoding="utf-8"))


def _save(feature, model):
    (feature / "attack-tree.yaml").write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")


def _verdicts(feature, verdicts):
    materialize_evidence(feature.parent.parent, verdicts)
    vf = feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(exist_ok=True)
    vf.write_text(yaml.safe_dump({"verdicts": verdicts}, sort_keys=False), encoding="utf-8")
    return vf


# --------------------------------------------------------------------------- converge keeps blocking goals

def test_second_converge_still_reports_the_blocking_goal(engine, agent_repo, agent_feature):
    paths, cfg = engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo)
    vf = _verdicts(agent_feature, [{"requirement": r, "verdict": "missing", "evidence": "none"}
                                   for r in ("CR-001", "CR-002", "CR-003")])
    first = engine.converge_apply(paths, cfg, vf, commit="c1")
    second = engine.converge_apply(paths, cfg, vf, commit="c2")
    for run in (first, second):
        assert run["goals"]["open_blocking"] == ["goal.exfiltrate-documents"]
        assert run["status"] == "NOT CONVERGED"
    assert first["appended_tasks"] and second["appended_tasks"] == []
    assert "goal.exfiltrate-documents" in second["already_open_tasks_for"]
    assert re.search(r"at blocking residual risk\s+1\s+goal\.exfiltrate-documents", engine.scoreboard(second))


# --------------------------------------------------------------------------- latest verdict wins

def test_later_partial_verdict_overrides_earlier_verified(engine, agent_repo, agent_feature):
    model = _model(agent_feature)
    model["verification"] = [
        {"id": "verification.cr-001.a", "requirement": "CR-001", "method": "test", "evidence": "tests/a.py",
         "result": "pass", "verdict": "verified", "verified_at": "2026-11-01T00:00:00Z"},
        {"id": "verification.cr-001.b", "requirement": "CR-001", "method": "review", "evidence": "src/a.py",
         "result": "partial", "verdict": "partial", "verified_at": "2026-11-02T00:00:00Z"},
        # an older entry with only a result still counts by it
        {"id": "verification.cr-003.a", "requirement": "CR-003", "method": "test", "evidence": "tests/b.py",
         "result": "pass", "verified_at": "2026-11-01T00:00:00Z"},
    ]
    _save(agent_feature, model)
    paths, cfg = engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo)
    findings, metrics = engine.run_checks(paths, cfg)
    assert not [f for f in findings if f.check in ("A1", "A2")]
    assert metrics["requirements_verified"] == 1
    latest = engine.latest_verification(model)
    assert not engine.is_verified(latest["CR-001"]) and engine.is_verified(latest["CR-003"])
    md = engine.render_markdown(model, engine.merged_view(model, None), paths, cfg)
    assert "### CR-001 (P1) — partial" in md
    assert "### CR-003 (P1) — verified" in md


def test_verdict_with_contradicting_result_is_refused(engine, agent_repo, agent_feature):
    paths, cfg = engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo)
    vf = _verdicts(agent_feature, [{"requirement": "CR-001", "verdict": "partial", "result": "pass", "evidence": "x"}])
    with pytest.raises(SystemExit, match="contradicts"):
        engine.converge_apply(paths, cfg, vf, commit="c1")
    vf = _verdicts(agent_feature, [{"requirement": "CR-001", "verdict": "verified", "result": "fail",
                                    "evidence": "tests/agent/test_prompt_injection.py"}])
    with pytest.raises(SystemExit, match="contradicts verdict 'verified'"):
        engine.converge_apply(paths, cfg, vf, commit="c1")


# --------------------------------------------------------------------------- --feature-dir anywhere, feature.json

@pytest.mark.parametrize("argv", [
    ["paths"], ["validate"], ["check", "--format", "json"], ["render", "--no-spec"], ["converge-scan"],
    ["rehash", "--dry-run"], ["simulate", "--no-monte-carlo"],
])
@pytest.mark.parametrize("position", ["before", "after"])
def test_feature_dir_is_honoured_before_and_after_the_subcommand(engine, agent_repo, capsys, argv, position):
    other = agent_repo / "specs" / "001-decoy"
    other.mkdir()
    (other / "spec.md").write_text("# decoy\n", encoding="utf-8")  # newest spec: picked if the option were lost
    opts = ["--repo", str(agent_repo), "--feature-dir", FEATURE]
    code = engine.main(opts + argv if position == "before" else argv[:1] + opts + argv[1:])
    err = capsys.readouterr().err
    assert code in (0, 1, 2)
    assert f"feature: {FEATURE} (from --feature-dir)" in err


def test_feature_json_may_point_into_the_archive(engine, agent_repo, monkeypatch):
    archived = agent_repo / "specs" / "archive" / "003-old"
    archived.mkdir(parents=True)
    (archived / "spec.md").write_text("# old\n", encoding="utf-8")
    (agent_repo / ".specify" / "feature.json").write_text(json.dumps({"feature_directory": "specs/archive/003-old"}))
    monkeypatch.delenv("SPECIFY_FEATURE_DIRECTORY", raising=False)
    assert engine.resolve_feature_dir(agent_repo, None) == archived
    assert engine.FEATURE_SOURCE["how"] == "feature.json"
    assert engine.feature_paths(agent_repo)["003-old"] == archived


def test_feature_json_naming_a_missing_directory_fails_loudly(engine, agent_repo, monkeypatch):
    (agent_repo / ".specify" / "feature.json").write_text(json.dumps({"feature_directory": "specs/archive/gone"}))
    monkeypatch.delenv("SPECIFY_FEATURE_DIRECTORY", raising=False)
    with pytest.raises(SystemExit, match="feature.json names specs/archive/gone"):
        engine.resolve_feature_dir(agent_repo, None)


def test_invalid_feature_json_fails_loudly(engine, agent_repo, monkeypatch):
    (agent_repo / ".specify" / "feature.json").write_text("{not json", encoding="utf-8")
    monkeypatch.delenv("SPECIFY_FEATURE_DIRECTORY", raising=False)
    with pytest.raises(SystemExit, match="is not valid JSON"):
        engine.resolve_feature_dir(agent_repo, None)


def test_specify_feature_directory_env_wins_over_feature_json(engine, agent_repo, monkeypatch):
    (agent_repo / ".specify" / "feature.json").write_text(json.dumps({"feature_directory": "specs/nope"}))
    monkeypatch.setenv("SPECIFY_FEATURE_DIRECTORY", FEATURE)
    assert engine.resolve_feature_dir(agent_repo, None) == agent_repo / FEATURE
    assert engine.FEATURE_SOURCE["how"] == "SPECIFY_FEATURE_DIRECTORY"


def test_missing_feature_dir_option_fails_loudly(engine, agent_repo):
    with pytest.raises(SystemExit, match="--feature-dir names specs/nope"):
        engine.main(["--repo", str(agent_repo), "check", "--feature-dir", "specs/nope"])


# --------------------------------------------------------------------------- malformed sources never crash

def test_malformed_sources_do_not_crash_merge_converge_or_rehash(engine, agent_repo, agent_feature, capsys):
    model = _model(agent_feature)
    model["attacktree"]["sources"] = ["spec.md", {"path": "plan.md", "sha256": "0" * 64}]
    _save(agent_feature, model)
    assert engine.dump_yaml(model)
    patch = agent_feature / "security" / "incoming-attack-tree.patch.yaml"
    patch.parent.mkdir(exist_ok=True)
    patch.write_text(yaml.safe_dump({"controls": [{"id": "control.rate-limit", "name": "Rate limit"}]}))
    opts = ["--repo", str(agent_repo), "--feature-dir", FEATURE]
    assert engine.main(opts + ["merge", "--patch", "--incoming", str(patch)]) == 0
    assert all(isinstance(s, dict) for s in _model(agent_feature)["attacktree"]["sources"])
    vf = _verdicts(agent_feature, [{"requirement": "CR-001", "verdict": "missing", "evidence": "none"}])
    assert engine.main(opts + ["converge-apply", "--verdicts", str(vf), "--commit", "c1"]) == 1
    model = _model(agent_feature)
    model["attacktree"]["sources"] = ["spec.md"]
    _save(agent_feature, model)
    assert engine.main(opts + ["rehash"]) == 0
    assert all(isinstance(s, dict) for s in _model(agent_feature)["attacktree"]["sources"])


# --------------------------------------------------------------------------- baseline

def test_baseline_init_link_and_inherit_entities(engine, agent_repo, agent_feature, capsys):
    opts = ["--repo", str(agent_repo)]
    assert engine.main(opts + ["baseline", "init"]) == 0
    base = agent_repo / ".specify" / "memory" / "attack-tree.yaml"
    assert base.exists() and engine.main(["validate", str(base)]) == 0
    assert _model(agent_feature)["attacktree"]["extends"] is None, "init alone links nothing"
    assert engine.main(opts + ["baseline", "init"]) == 0
    assert "exists: .specify/memory/attack-tree.yaml" in capsys.readouterr().out
    assert engine.main(opts + ["baseline", "init", "--link"]) == 0
    assert "linked: 007-agent-assistant" in capsys.readouterr().out
    assert _model(agent_feature)["attacktree"]["extends"] == "../../.specify/memory/attack-tree.yaml"
    # a baseline actor is resolvable from the feature tree
    b = yaml.safe_load(base.read_text(encoding="utf-8"))
    b["actors"] = [{"id": "actor.insider", "name": "Insider",
                    "capabilities": {"access": "internal", "resources": "minimal", "risk_appetite": "low",
                                     "skill": "intermediate"}}]
    base.write_text(yaml.safe_dump(b), encoding="utf-8")
    model = _model(agent_feature)
    next(n for n in model["nodes"] if n["id"] == "node.answer-leak")["attack"]["actors"].append("actor.insider")
    _save(agent_feature, model)
    paths, cfg = engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo)
    findings, _ = engine.run_checks(paths, cfg)
    assert not [f for f in findings if f.check in ("A1", "A2")], [f.summary for f in findings if f.check in ("A1", "A2")]
    # the configured baseline now exists: no A17 about it
    assert not [f for f in findings if f.check == "A17" and "baseline" in f.summary]


def test_missing_baseline_is_a_finding_and_repo_relative_extends_resolves(engine, agent_repo, agent_feature):
    model = _model(agent_feature)
    model["attacktree"]["extends"] = ".specify/memory/attack-tree.yaml"
    _save(agent_feature, model)
    paths, cfg = engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo)
    findings, _ = engine.run_checks(paths, cfg)
    assert any(f.check == "A2" and "does not exist" in f.summary for f in findings)
    engine.main(["--repo", str(agent_repo), "baseline", "init"])
    findings, _ = engine.run_checks(paths, cfg)
    assert not any(f.check == "A2" for f in findings)


def test_extends_outside_the_repository_is_refused(engine, agent_repo, agent_feature, tmp_path):
    outside = tmp_path / "elsewhere.yaml"
    outside.write_text(yaml.safe_dump({"attacktree": {"version": "0.2"}, "project": {"id": "x", "name": "x"},
                                       "assets": [{"id": "asset.secret", "name": "s"}]}))
    model = _model(agent_feature)
    model["attacktree"]["extends"] = str(outside)
    _save(agent_feature, model)
    paths, cfg = engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo)
    assert engine.load_baseline(model, paths.model) is None
    findings, _ = engine.run_checks(paths, cfg)
    assert any(f.check == "A2" and "outside the repository" in f.summary for f in findings)


# --------------------------------------------------------------------------- unknown keys, patches

def test_flow_style_comma_in_a_name_is_refused_naming_the_key(engine, agent_repo, agent_feature, capsys):
    patch = agent_feature / "security" / "incoming-attack-tree.patch.yaml"
    patch.parent.mkdir(exist_ok=True)
    patch.write_text("goals:\n  - {id: goal.forge-ticket, name: Forged ticket, read and write}\n")
    before = (agent_feature / "attack-tree.yaml").read_text(encoding="utf-8")
    code = engine.main(["--repo", str(agent_repo), "--feature-dir", FEATURE, "merge", "--patch", "--incoming", str(patch)])
    assert code == 1
    err = capsys.readouterr().err
    assert "additional property 'read and write' is not allowed" in err and "flow style" in err
    assert (agent_feature / "attack-tree.yaml").read_text(encoding="utf-8") == before


def test_verdict_with_split_free_text_is_refused(engine, agent_repo, agent_feature):
    vf = agent_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(exist_ok=True)
    vf.write_text("verdicts:\n  - {requirement: CR-001, verdict: missing, evidence: none, justification: no test, no gate}\n")
    with pytest.raises(SystemExit, match="unknown key"):
        engine.converge_apply(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo), vf, commit="c1")


def test_patch_may_null_out_an_existing_field(engine, agent_repo, agent_feature):
    patch = agent_feature / "security" / "incoming-attack-tree.patch.yaml"
    patch.parent.mkdir(exist_ok=True)
    patch.write_text(yaml.safe_dump({"nodes": [{"id": "node.answer-leak", "source": None}]}))
    assert engine.main(["--repo", str(agent_repo), "--feature-dir", FEATURE, "merge", "--patch", "--incoming", str(patch)]) == 0
    node = {n["id"]: n for n in _model(agent_feature)["nodes"]}["node.answer-leak"]
    assert "source" not in node and node["name"].startswith("Have the assistant quote")
