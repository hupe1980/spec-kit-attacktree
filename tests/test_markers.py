"""Evidence markers in tests: qualified markers (`<feature-dir>/CR-###`), ambiguous, other-feature and inferred
evidence, the evidence_markers setting, and the converge-apply refusals and task numbering that depend on them."""
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from conftest import materialize_evidence

FEATURE_NAME = "007-agent-assistant"


def _sibling_feature_with(repo, rid, name="008-billing"):
    """A second feature that reuses `rid`: CR ids are feature-local, so this is legitimate. The fixture's task
    T012 names the shared test file, which would make it this feature's evidence; drop that, so the marker decides."""
    tasks = repo / "specs" / FEATURE_NAME / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8").replace(" in tests/agent/test_prompt_injection.py", ""),
                     encoding="utf-8")
    d = repo / "specs" / name
    d.mkdir(parents=True)
    (d / "attack-tree.yaml").write_text(yaml.safe_dump({"requirements": [{"id": rid, "statement": "x"}]}),
                                        encoding="utf-8")
    return d


def _verdicts(feature, verdicts, materialize=False):
    if materialize:
        materialize_evidence(feature.parent.parent, verdicts)
    vf = feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True, exist_ok=True)
    vf.write_text(yaml.safe_dump({"verdicts": verdicts}), encoding="utf-8")
    return vf


def _no_markers(engine, repo):
    cfg_dir = repo / ".specify" / "extensions" / "attacktree"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "attacktree-config.yml").write_text("verification:\n  evidence_markers: []\n", encoding="utf-8")
    return engine.load_config(repo)


# --------------------------------------------------------------------------- scanning

def test_evidence_scan_skips_caches_binaries_and_hidden_dirs(engine, agent_repo):
    cache = agent_repo / "tests" / "agent" / "__pycache__"
    cache.mkdir(exist_ok=True)
    (cache / "test_prompt_injection.cpython-313.pyc").write_text("CR-001 CR-", encoding="utf-8")
    (agent_repo / "tests" / "agent" / "notes.pdf").write_text("CR-001 CR-", encoding="utf-8")
    (agent_repo / "tests" / ".hidden").mkdir()
    (agent_repo / "tests" / ".hidden" / "x.py").write_text("CR-001 CR-", encoding="utf-8")
    ev = engine.find_evidence(agent_repo, "CR-001", engine.load_config(agent_repo), [])
    assert ev["test_files"] == ["tests/agent/test_prompt_injection.py"]


def test_evidence_scan_accepts_compact_spelling(engine, agent_repo):
    (agent_repo / "tests" / "agent" / "test_compact.py").write_text("# covers CR001\n", encoding="utf-8")
    (agent_repo / "tests" / "agent" / "test_lower.py").write_text("# covers cr-001\n", encoding="utf-8")
    ev = engine.find_evidence(agent_repo, "CR-001", engine.load_config(agent_repo), [])
    assert {"tests/agent/test_compact.py", "tests/agent/test_lower.py"} <= set(ev["test_files"])


def test_evidence_scan_prunes_skipped_dirs_without_entering_them(engine, agent_repo, monkeypatch):
    nm = agent_repo / "tests" / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    (nm / "x.test.js").write_text("CR-001", encoding="utf-8")
    seen = []
    real_walk = engine.os.walk

    def walk(top, *a, **k):
        for root, dirs, files in real_walk(top, *a, **k):
            seen.append(Path(root).name)
            yield root, dirs, files
    monkeypatch.setattr(engine.os, "walk", walk)
    ev = engine.find_evidence(agent_repo, "CR-001", engine.load_config(agent_repo), [])
    assert ev["test_files"] == ["tests/agent/test_prompt_injection.py"]
    assert "node_modules" not in seen and "pkg" not in seen


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_evidence_scan_honours_gitignore(engine, agent_repo):
    subprocess.run(["git", "init", "-q", str(agent_repo)], check=True)
    (agent_repo / ".gitignore").write_text("tests/generated/\n", encoding="utf-8")
    gen = agent_repo / "tests" / "generated"
    gen.mkdir()
    (gen / "snapshot.py").write_text("CR-001", encoding="utf-8")
    (agent_repo / "tests" / "agent" / "test_untracked.py").write_text("# CR-001\n", encoding="utf-8")
    ev = engine.find_evidence(agent_repo, "CR-001", engine.load_config(agent_repo), [])
    assert ev["test_files"] == ["tests/agent/test_prompt_injection.py", "tests/agent/test_untracked.py"]


# --------------------------------------------------------------------------- qualified markers

def test_bare_marker_is_ambiguous_when_another_feature_defines_the_id(engine, agent_repo, agent_feature):
    _sibling_feature_with(agent_repo, "CR-001")
    data = engine.converge_scan(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo))
    ev = {r["id"]: r for r in data["requirements"]}["CR-001"]["evidence"]
    assert ev["test_files"] == []
    assert ev["ambiguous_test_files"] == [{"path": "tests/agent/test_prompt_injection.py",
                                           "also_defined_in": ["008-billing"]}]


def test_qualified_marker_counts_only_for_the_named_feature(engine, agent_repo, agent_feature):
    billing = _sibling_feature_with(agent_repo, "CR-001")
    t = agent_repo / "tests" / "agent"
    (t / "test_ours_slug.py").write_text("# agent-assistant/CR-001\n", encoding="utf-8")
    (t / "test_ours_dir.py").write_text("# 007-Agent-assistant/cr_001\n", encoding="utf-8")
    (t / "test_theirs.py").write_text("# billing/CR-001\n", encoding="utf-8")
    cfg = engine.load_config(agent_repo)
    ours = engine.converge_scan(engine.Paths(agent_repo, agent_feature), cfg)
    ev = {r["id"]: r for r in ours["requirements"]}["CR-001"]["evidence"]
    assert ev["test_files"] == ["tests/agent/test_ours_dir.py", "tests/agent/test_ours_slug.py"]
    assert [a["path"] for a in ev["ambiguous_test_files"]] == ["tests/agent/test_prompt_injection.py"]
    assert ev["other_feature_test_files"] == [{"path": "tests/agent/test_theirs.py", "features": ["008-billing"]}]
    theirs = engine.find_evidence(agent_repo, "CR-001", cfg, [], feature=billing.name,
                                  other_features=engine.features_defining(agent_repo, "CR-001", exclude=billing))
    assert theirs["test_files"] == ["tests/agent/test_theirs.py"]


def test_path_before_marker_is_not_a_feature_qualifier(engine, agent_repo, agent_feature):
    (agent_repo / "tests" / "agent" / "test_path.py").write_text("# see docs/CR-001\n", encoding="utf-8")
    ev = engine.find_evidence(agent_repo, "CR-001", engine.load_config(agent_repo), [], feature=agent_feature.name)
    assert "tests/agent/test_path.py" in ev["test_files"]


def test_unrelated_sibling_ids_do_not_affect_evidence(engine, agent_repo, agent_feature):
    _sibling_feature_with(agent_repo, "CR-042")
    data = engine.converge_scan(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo))
    ev = {r["id"]: r for r in data["requirements"]}["CR-001"]["evidence"]
    assert ev["test_files"] == ["tests/agent/test_prompt_injection.py"] and ev["ambiguous_test_files"] == []


def test_identifier_form_qualifier_and_longest_alias(engine, agent_repo, agent_feature):
    _sibling_feature_with(agent_repo, "CR-001")
    _sibling_feature_with(agent_repo, "CR-001", name="009-assistant")
    t = agent_repo / "tests" / "agent"
    (t / "test_ident.py").write_text("def test_agent_assistant_cr_001(): pass\n", encoding="utf-8")
    (t / "test_short.py").write_text("def test_assistant_cr_001(): pass\n", encoding="utf-8")
    ev = engine.find_evidence(agent_repo, "CR-001", engine.load_config(agent_repo), [], feature=agent_feature.name,
                              other_features=["008-billing", "009-assistant"])
    assert ev["test_files"] == ["tests/agent/test_ident.py"]
    assert ev["marker"] == "007-agent-assistant/CR-001"


def test_shared_slug_needs_the_full_directory_name(engine, agent_repo, agent_feature):
    other = _sibling_feature_with(agent_repo, "CR-001", name="012-agent-assistant")
    t = agent_repo / "tests" / "agent"
    (t / "test_slug.py").write_text("# agent-assistant/CR-001\n", encoding="utf-8")
    (t / "test_full.py").write_text("# 007-agent-assistant/CR-001\n", encoding="utf-8")
    ev = engine.find_evidence(agent_repo, "CR-001", engine.load_config(agent_repo), [], feature=agent_feature.name,
                              other_features=[other.name])
    assert ev["test_files"] == ["tests/agent/test_full.py"]
    assert {a["path"] for a in ev["ambiguous_test_files"]} == {"tests/agent/test_prompt_injection.py",
                                                               "tests/agent/test_slug.py"}
    assert ev["marker"] == "007-agent-assistant/CR-001"


def test_timestamp_prefixed_feature_slug(engine):
    assert engine.feature_slug("20261118-153000-agent-assistant") == "agent-assistant"
    assert engine.feature_slug("007-agent-assistant") == "agent-assistant"
    assert engine.feature_slug("007") == "007"


@pytest.mark.parametrize("line", [
    "# 007-agent-assistant/CR-001 and CR-002",
    "# 007-agent-assistant/CR-001, CR-002",
    "def test_agent_assistant_cr_001_and_cr_002(): pass",
])
def test_a_qualifier_covers_every_id_joined_to_it(engine, agent_repo, agent_feature, line):
    _sibling_feature_with(agent_repo, "CR-002")
    (agent_repo / "tests" / "agent" / "test_joined.py").write_text(line + "\n", encoding="utf-8")
    ev = engine.find_evidence(agent_repo, "CR-002", engine.load_config(agent_repo), [], feature=agent_feature.name,
                              other_features=["008-billing"])
    assert "tests/agent/test_joined.py" in ev["test_files"]
    assert ev["ambiguous_test_files"] == []


def test_bare_id_in_a_file_qualified_for_one_feature_is_inferred_not_ambiguous(engine, agent_repo, agent_feature):
    _sibling_feature_with(agent_repo, "CR-002")
    (agent_repo / "tests" / "agent" / "test_ctx.py").write_text(
        "# 007-agent-assistant/CR-001\n\ndef test_visibility():\n    # CR-002: visibility filter\n    pass\n",
        encoding="utf-8")
    ev = engine.find_evidence(agent_repo, "CR-002", engine.load_config(agent_repo), [], feature=agent_feature.name,
                              other_features=["008-billing"])
    # a hint for the judge, never evidence by itself, and no ambiguity noise
    assert "tests/agent/test_ctx.py" not in ev["test_files"]
    assert ev["inferred_test_files"] == [{"path": "tests/agent/test_ctx.py", "inferred_from": "file context"}]
    assert ev["ambiguous_test_files"] == []
    billing = engine.find_evidence(agent_repo, "CR-002", engine.load_config(agent_repo), [], feature="008-billing",
                                   other_features=[agent_feature.name])
    assert billing["other_feature_test_files"] == [{"path": "tests/agent/test_ctx.py", "features": [agent_feature.name]}]


@pytest.mark.parametrize("text", ["# CR-001/CR-002\n", "x = 'CR-001_and_CR-002'\n", "@pytest.mark.cr_001_cr_002\n"])
def test_an_id_is_never_swallowed_into_the_qualifier_of_the_next(engine, agent_repo, text):
    (agent_repo / "tests" / "agent" / "test_pair.py").write_text(text, encoding="utf-8")
    for rid in ("CR-001", "CR-002"):
        ev = engine.find_evidence(agent_repo, rid, engine.load_config(agent_repo), [])
        assert "tests/agent/test_pair.py" in ev["test_files"], rid


def test_a_distant_bare_id_is_not_joined_and_ids_never_match_mid_word(engine, agent_repo, agent_feature):
    _sibling_feature_with(agent_repo, "CR-002")
    _sibling_feature_with(agent_repo, "CR-005", name="009-other")
    (agent_repo / "tests" / "agent" / "test_far.py").write_text(
        "# 007-agent-assistant/CR-001 and 009-other/CR-005\n# unrelated: CR-002\n# SCR-002 is a screen id\n",
        encoding="utf-8")
    ev = engine.find_evidence(agent_repo, "CR-002", engine.load_config(agent_repo), [], feature=agent_feature.name,
                              other_features=["008-billing"])
    assert [a["path"] for a in ev["ambiguous_test_files"]] == ["tests/agent/test_far.py"]
    (agent_repo / "tests" / "agent" / "test_far.py").write_text("# SCR-002 is a screen id\n", encoding="utf-8")
    ev = engine.find_evidence(agent_repo, "CR-002", engine.load_config(agent_repo), [], feature=agent_feature.name)
    assert "tests/agent/test_far.py" not in ev["test_files"]


def test_printed_marker_is_the_full_directory_and_the_slug_form_still_reads(engine, agent_repo, agent_feature):
    (agent_repo / "tests" / "agent" / "test_slug.py").write_text("# agent-assistant/CR-002\n", encoding="utf-8")
    ev = engine.find_evidence(agent_repo, "CR-002", engine.load_config(agent_repo), [], feature=agent_feature.name,
                              other_features=["008-billing"])
    assert ev["marker"] == "007-agent-assistant/CR-002"
    assert "tests/agent/test_slug.py" in ev["test_files"]


def test_named_path_counts_unless_its_markers_name_only_another_feature(engine, agent_repo, agent_feature):
    _sibling_feature_with(agent_repo, "CR-002")
    t = agent_repo / "tests" / "agent"
    (t / "test_named.py").write_text("# CR-002 bare, but the task names this file\n", encoding="utf-8")
    (t / "test_theirs.py").write_text("# billing/CR-002\n", encoding="utf-8")
    named = {"tests/agent/test_named.py": ["task T013"], "tests/agent/test_theirs.py": ["task T013"]}
    ev = engine.find_evidence(agent_repo, "CR-002", engine.load_config(agent_repo), [], feature=agent_feature.name,
                              other_features=["008-billing"], named_paths=named)
    assert ev["test_files"] == ["tests/agent/test_named.py"]
    assert ev["ambiguous_test_files"] == []
    assert [a["path"] for a in ev["other_feature_test_files"]] == ["tests/agent/test_theirs.py"]


# --------------------------------------------------------------------------- evidence_markers setting

def test_empty_evidence_markers_turn_marker_evidence_off(engine, agent_repo, agent_feature):
    cfg = _no_markers(engine, agent_repo)
    assert cfg["verification"]["evidence_markers"] == []
    ev = engine.find_evidence(agent_repo, "CR-001", cfg, [], feature=agent_feature.name)
    assert ev["test_files"] == [] and ev["marker"] is None
    assert engine.evidence_markers({}) == ["CR-"], "an absent key keeps the default"


def test_custom_marker_prefix(engine, agent_repo):
    (agent_repo / "tests" / "agent" / "test_ctl.py").write_text("# CTRL-001\n", encoding="utf-8")
    cfg = engine.load_config(agent_repo)
    cfg["verification"]["evidence_markers"] = ["CTRL-"]
    ev = engine.find_evidence(agent_repo, "CR-001", cfg, [])
    assert ev["test_files"] == ["tests/agent/test_ctl.py"]


def test_remediation_tasks_omit_the_marker_clause_without_markers(engine, agent_repo, agent_feature):
    paths = engine.Paths(agent_repo, agent_feature)
    cfg = _no_markers(engine, agent_repo)
    vf = _verdicts(agent_feature, [{"requirement": "CR-002", "verdict": "missing", "method": "review",
                                    "evidence": "none", "result": "fail"}])
    engine.converge_apply(paths, cfg, vf, commit="c1", only=["CR-002"])
    appended = [l for l in paths.tasks.read_text(encoding="utf-8").splitlines() if "[CR-002] Implement" in l]
    assert appended and "mark its test" not in appended[0]
    assert "name the test path in this task and cover it in src/retrieval/retriever.py" in appended[0]


def test_remediation_task_names_the_qualified_marker(engine, agent_repo, agent_feature):
    paths, cfg = engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo)
    vf = _verdicts(agent_feature, [{"requirement": "CR-002", "verdict": "implemented-unverified",
                                    "method": "review", "evidence": "src/x.py:1"}])
    engine.converge_apply(paths, cfg, vf, commit="c1", only=["CR-002"])
    text = (agent_feature / "tasks.md").read_text(encoding="utf-8")
    assert "mark its test `007-agent-assistant/CR-002`" in text
    assert "Add a test for CR-002" in text and "touchpoints: src/retrieval/retriever.py" in text


# --------------------------------------------------------------------------- converge-apply refusals

def test_converge_apply_rejects_ambiguous_evidence(engine, agent_repo, agent_feature):
    _sibling_feature_with(agent_repo, "CR-001")
    paths, cfg = engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo)
    vf = _verdicts(agent_feature, [{"requirement": "CR-001", "verdict": "verified", "method": "test",
                                    "evidence": "tests/agent/test_prompt_injection.py::test_corpus_injection_blocked"}])
    with pytest.raises(SystemExit, match="qualify it as 007-agent-assistant/CR-001"):
        engine.converge_apply(paths, cfg, vf, commit="c1", only=["CR-001"])


def test_evidence_path_normalises_pointer_forms(engine):
    for ptr in ("tests/a.py::test_x", "tests/a.py:12", "./tests/a.py#L12", "tests\\a.py", " tests/a.py "):
        assert engine.evidence_path(ptr) == "tests/a.py"
    assert engine.evidence_path(None) == ""


def test_converge_apply_rejects_other_features_test_and_line_pointers(engine, agent_repo, agent_feature):
    _sibling_feature_with(agent_repo, "CR-001")
    (agent_repo / "tests" / "agent" / "test_billing.py").write_text("# billing/CR-001\n\n\n", encoding="utf-8")
    paths, cfg = engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo)
    for ptr, msg in (("./tests/agent/test_billing.py:3", "marked for 008-billing"),
                     ("tests/agent/test_prompt_injection.py:5", "qualify it as 007-agent-assistant/CR-001")):
        vf = _verdicts(agent_feature, [{"requirement": "CR-001", "verdict": "verified", "method": "test",
                                        "evidence": ptr}])
        with pytest.raises(SystemExit, match=msg):
            engine.converge_apply(paths, cfg, vf, commit="c1", only=["CR-001"])


def test_qualified_marker_lets_converge_verify_a_shared_id(engine, agent_repo, agent_feature):
    _sibling_feature_with(agent_repo, "CR-001")
    (agent_repo / "tests" / "agent" / "test_ours.py").write_text(
        "def test_delimited():\n    # 007-agent-assistant/CR-001\n    pass\n", encoding="utf-8")
    vf = _verdicts(agent_feature, [{"requirement": "CR-001", "verdict": "verified", "method": "test",
                                    "evidence": "tests/agent/test_ours.py::test_delimited"}])
    summary = engine.converge_apply(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo), vf,
                                    commit="c1", only=["CR-001"])
    assert summary["requirements"]["verified"] == ["CR-001"]


# --------------------------------------------------------------------------- task numbering, atomicity

def test_converge_apply_handles_suffixed_task_ids(engine, agent_repo, agent_feature):
    paths = engine.Paths(agent_repo, agent_feature)
    paths.tasks.write_text(paths.tasks.read_text(encoding="utf-8").replace(
        "- [ ] T022", "- [ ] **T022a** [CR-002] Inserted task\n- [ ] T022"), encoding="utf-8")
    vf = _verdicts(agent_feature, [])
    summary = engine.converge_apply(paths, engine.load_config(agent_repo), vf, commit="abc1234")
    assert summary["appended_tasks"][0] == "T023"  # T022a counts as 22


def test_next_task_id_counts_ids_outside_task_lines(engine, agent_repo, agent_feature):
    paths = engine.Paths(agent_repo, agent_feature)
    text = paths.tasks.read_text(encoding="utf-8") + "\nNote: T040 was split into T041 and T042.\n"
    assert engine.next_task_id(engine.parse_tasks(paths.tasks), text) == 43
    assert engine.next_task_id([], "") == 1
    assert engine.next_phase_number(text) == 4 and engine.next_phase_number("") == 1


def test_converge_apply_leaves_the_tree_untouched_when_task_append_fails(engine, agent_repo, agent_feature,
                                                                         monkeypatch):
    paths = engine.Paths(agent_repo, agent_feature)
    before = paths.model.read_text(encoding="utf-8")
    vf = _verdicts(agent_feature, [])

    def boom(*_a, **_k):
        raise RuntimeError("boom")
    monkeypatch.setattr(engine, "next_task_id", boom)
    with pytest.raises(RuntimeError):
        engine.converge_apply(paths, engine.load_config(agent_repo), vf, commit="abc1234")
    assert paths.model.read_text(encoding="utf-8") == before


# --------------------------------------------------------------------------- decisions cover requirements

def _converge_with_decision(engine, repo, feature, target, expires, verified):
    paths = engine.Paths(repo, feature)
    cfg = engine.load_config(repo)
    model = engine.load_model(paths.model)
    model["decisions"].append({"id": "decision.extra", "target": target, "status": "accepted", "owner": "@sec",
                               "rationale": "accepted for this release", "expires": expires})
    paths.model.write_text(engine.dump_yaml(model), encoding="utf-8")
    vf = _verdicts(feature, [{"requirement": rid, "verdict": "verified", "method": "test",
                              "evidence": "tests/x.py::t", "result": "pass"} for rid in verified], materialize=True)
    tasks_before = paths.tasks.read_text(encoding="utf-8")
    return engine.converge_apply(paths, cfg, vf, commit="x"), paths, tasks_before


def test_unverified_requirement_covered_by_decision_does_not_block(engine, agent_repo, agent_feature):
    # CR-004 only guards node.session-theft; accepting the risk of its goal covers CR-004.
    summary, paths, tasks_before = _converge_with_decision(
        engine, agent_repo, agent_feature, "goal.forge-ticket", "2099-01-01", ("CR-001", "CR-002", "CR-003"))
    assert summary["status"] == "CONVERGED"
    assert summary["requirements"]["risk_accepted"] == ["CR-004", "CR-005"]
    assert summary["requirements"]["missing"] == ["CR-004", "CR-005"]  # the verdict itself is still reported honestly
    assert summary["appended_tasks"] == []
    assert paths.tasks.read_text(encoding="utf-8") == tasks_before


def test_partial_decision_coverage_still_blocks(engine, agent_repo, agent_feature):
    # CR-003's control guards node.ticket-tool-exfil AND node.unconfirmed-ticket; accepting one is not enough.
    summary, _, _ = _converge_with_decision(
        engine, agent_repo, agent_feature, "node.unconfirmed-ticket", "2099-01-01", ("CR-001", "CR-002", "CR-004"))
    assert summary["status"] == "NOT CONVERGED"
    assert summary["requirements"]["risk_accepted"] == ["CR-005"]
    assert summary["appended_tasks"]


def test_expired_decision_does_not_cover_requirement(engine, agent_repo, agent_feature):
    summary, _, _ = _converge_with_decision(
        engine, agent_repo, agent_feature, "goal.forge-ticket", "2000-01-01", ("CR-001", "CR-002", "CR-003"))
    assert summary["status"] == "NOT CONVERGED"
    assert summary["requirements"]["risk_accepted"] == ["CR-005"]
    assert "decision.extra" in summary["expired_decisions"]
