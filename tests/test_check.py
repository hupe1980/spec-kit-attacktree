"""`check` details: task-line parsing, baseline CR-id clashes, malformed sources, untagged CR mentions (A8), bare
shared ids in source (A18), SARIF regions, POSIX paths, and UTF-8 output."""
import io
import json
import sys
from pathlib import Path

import yaml

FEATURE = "specs/007-agent-assistant"


def run_check(engine, repo: Path, feature: Path):
    paths = engine.Paths(repo, feature)
    findings, metrics = engine.run_checks(paths, engine.load_config(repo))
    return findings, metrics, paths


def checks(findings):
    return {f.check for f in findings}


def linked(findings):
    """Checks other than the LOW A8 hint that a test requirement's tasks contain no test task."""
    return {f.check for f in findings if not (f.check == "A8" and f.severity == "low")}


def _feature_defining(repo, rid, name="008-billing"):
    d = repo / "specs" / name
    d.mkdir(parents=True)
    (d / "attack-tree.yaml").write_text(yaml.safe_dump({"requirements": [{"id": rid, "statement": "x"}]}),
                                        encoding="utf-8")


def test_reported_paths_use_forward_slashes(engine, agent_repo, agent_feature):
    ev = engine.find_evidence(agent_repo, "CR-001", engine.load_config(agent_repo), [])
    assert ev["test_files"] and all("\\" not in p for p in ev["test_files"])
    findings, _, paths = run_check(engine, agent_repo, agent_feature)
    sarif = json.loads(engine.report_sarif(findings, paths))
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]]
    assert uris and all("\\" not in u for u in uris)
    # tree findings point at the feature's tree, relative to the repository
    assert f"{FEATURE}/attack-tree.yaml" in uris


def test_task_lines_accept_bold_waiting_and_suffixed_ids(engine, tmp_path):
    tasks = tmp_path / "tasks.md"
    tasks.write_text("\n".join([
        "- [ ] T001 [CR-001] plain",
        "- [x] **T002** [CR-002] bold, done",
        "- [~] T003 [CR-003] in progress",
        "- [ ] **T006a** [CR-004] inserted, bold",
        "- [X] T007 [CR-001, CR-002] upper-case done, two tags",
        "- [ ] T008ab not a task id",
        "- [ ] T0 too short",
    ]) + "\n", encoding="utf-8")
    parsed = {t["id"]: t for t in engine.parse_tasks(tasks)}
    assert list(parsed) == ["T001", "T002", "T003", "T006a", "T007"]
    assert parsed["T002"]["done"] is True and parsed["T002"]["crs"] == ["CR-002"]
    assert parsed["T002"]["text"] == "[CR-002] bold, done"  # closing ** is not part of the text
    assert parsed["T003"]["done"] is False                  # [~] is still open
    assert parsed["T006a"]["crs"] == ["CR-004"]
    assert parsed["T007"]["done"] is True and parsed["T007"]["crs"] == ["CR-001", "CR-002"]
    assert engine.parse_tasks(tmp_path / "missing.md") == [] and engine.parse_tasks(None) == []


def test_task_linking_requires_bracket_tags(engine, agent_repo, agent_feature):
    tasks = agent_feature / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8") + "\n- [ ] T030 One module for each of CR-001 through CR-003\n"
                     "- [ ] T031 [US1] [CR-001, CR-003] Shared helper for both\n", encoding="utf-8")
    parsed = {t["id"]: t for t in engine.parse_tasks(tasks)}
    assert parsed["T030"]["crs"] == [] and parsed["T030"]["mentions"] == ["CR-001", "CR-003"]
    assert parsed["T031"]["crs"] == ["CR-001", "CR-003"]
    model = engine.load_model(agent_feature / "attack-tree.yaml")
    req = {r["id"]: r for r in model["requirements"]}["CR-001"]
    ids = [t["id"] for t in engine.tasks_for_requirement(engine.parse_tasks(tasks), req)]
    assert "T030" not in ids and "T031" in ids


def test_requirement_task_list_links_without_a_tag(engine, agent_repo, agent_feature):
    tasks = agent_feature / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8").replace("[CR-002] ", ""), encoding="utf-8")
    model_path = agent_feature / "attack-tree.yaml"
    model = yaml.safe_load(model_path.read_text(encoding="utf-8"))
    {r["id"]: r for r in model["requirements"]}["CR-002"]["tasks"] = ["T013"]
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    findings, metrics, _ = run_check(engine, agent_repo, agent_feature)
    assert not [f for f in findings if f.check == "A8" and "CR-002" in f.location and f.severity != "low"]
    assert metrics["requirements_with_tasks"] == 5


def test_bold_task_ids_link_requirements(engine, agent_repo, agent_feature):
    tasks = agent_feature / "tasks.md"
    text = tasks.read_text(encoding="utf-8")
    for n in ("T011", "T012", "T013", "T014", "T021", "T022"):
        text = text.replace(f"] {n} ", f"] **{n}** ")
    tasks.write_text(text, encoding="utf-8")
    findings, metrics, _ = run_check(engine, agent_repo, agent_feature)
    assert "A8" not in linked(findings)
    assert metrics["requirements_with_tasks"] == 5


def _with_baseline(repo, feature, baseline_reqs):
    baseline = repo / ".specify" / "memory" / "attack-tree.yaml"
    baseline.parent.mkdir(parents=True, exist_ok=True)
    baseline.write_text(yaml.safe_dump({"attacktree": {"version": "0.2"}, "project": {"id": "base", "name": "Base"},
                                        "requirements": baseline_reqs}), encoding="utf-8")
    model = feature / "attack-tree.yaml"
    model.write_text(model.read_text(encoding="utf-8").replace(
        "extends: null", "extends: ../../.specify/memory/attack-tree.yaml"), encoding="utf-8")
    return model


def test_feature_cr_reusing_baseline_id_is_a2(engine, agent_repo, agent_feature, capsys):
    model = _with_baseline(agent_repo, agent_feature, [
        {"id": "CR-001", "statement": "Baseline obligation", "controls": []},
        {"id": "CR-009", "statement": "Another baseline obligation", "controls": []},
    ])
    findings, _, _ = run_check(engine, agent_repo, agent_feature)
    a2 = [f for f in findings if f.check == "A2"]
    assert len(a2) == 1 and a2[0].severity == "critical"
    assert "CR-001" in a2[0].summary and "CR-009" in a2[0].summary  # names the clash and the highest baseline id
    assert "Renumber" in a2[0].recommendation
    assert engine.main(["validate", str(model)]) == 1
    assert "redefines baseline requirement CR-001" in capsys.readouterr().out


def test_feature_cr_after_baseline_numbering_is_clean(engine, agent_repo, agent_feature):
    model = _with_baseline(agent_repo, agent_feature, [{"id": "CR-900", "statement": "Baseline", "controls": []}])
    findings, _, _ = run_check(engine, agent_repo, agent_feature)
    assert "A2" not in checks(findings)
    assert engine.main(["validate", str(model)]) == 0


def test_malformed_sources_are_an_a1_finding_not_a_crash(engine, agent_repo, agent_feature):
    # `sources` holds `{path, sha256}` records; a tree that lists plain document names there (an easy mistake when
    # writing a project baseline by hand) must not crash `check` at the drift step after A1 was recorded.
    model_path = agent_feature / "attack-tree.yaml"
    model = yaml.safe_load(model_path.read_text(encoding="utf-8"))
    model["attacktree"]["sources"] = ["spec.md", "concepts/OVERVIEW.md"]
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    findings, _, _ = run_check(engine, agent_repo, agent_feature)
    assert "A1" in checks(findings)
    assert any(f.check == "A11" and "was not hashed" in f.summary for f in findings)


def test_unknown_key_is_an_a1_finding(engine, agent_repo, agent_feature):
    model_path = agent_feature / "attack-tree.yaml"
    model = yaml.safe_load(model_path.read_text(encoding="utf-8"))
    model["controls"][0]["touchpoint"] = ["src/api/routes.py"]  # misspelt
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    findings, _, _ = run_check(engine, agent_repo, agent_feature)
    (a1,) = [f for f in findings if f.check == "A1"]
    assert "additional property 'touchpoint' is not allowed" in a1.summary and a1.severity == "critical"


def test_untagged_mention_is_a_medium_a8_with_the_line(engine, agent_repo, agent_feature):
    tasks = agent_feature / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8").replace("[CR-002]", "(CR-002)"), encoding="utf-8")
    findings, _, _ = run_check(engine, agent_repo, agent_feature)
    a8 = [f for f in findings if f.check == "A8" and f.severity != "low"]
    assert len(a8) == 1 and a8[0].severity == "medium"
    assert "tasks.md:13 (T013)" in a8[0].summary and "[CR-002]" in a8[0].recommendation


def test_a18_bare_shared_id_in_source(engine, agent_repo, agent_feature):
    src = agent_repo / "src" / "agent" / "limits.py"
    src.write_text("# enforces CR-002 per user\nLIMIT = 5\n", encoding="utf-8")
    (agent_repo / "docs").mkdir()
    (agent_repo / "docs" / "notes.md").write_text("CR-002 is documented here\n", encoding="utf-8")
    findings, _, _ = run_check(engine, agent_repo, agent_feature)
    assert "A18" not in checks(findings)  # no other feature defines CR-002 yet
    _feature_defining(agent_repo, "CR-002")
    findings, _, paths = run_check(engine, agent_repo, agent_feature)
    a18 = [f for f in findings if f.check == "A18"]
    assert [f.location for f in a18] == ["src/agent/limits.py#L1"]  # docs and tests are not source
    assert a18[0].severity == "low" and "008-billing" in a18[0].summary
    assert "`007-agent-assistant/CR-002`" in a18[0].recommendation
    sarif = json.loads(engine.report_sarif(findings, paths))
    (a18_result,) = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "A18"]
    assert a18_result["locations"][0]["physicalLocation"] == {"artifactLocation": {"uri": "src/agent/limits.py"},
                                                              "region": {"startLine": 1}}
    assert a18_result["level"] == "note" and a18_result["properties"]["fragment"] == "L1"
    rule = next(r for r in sarif["runs"][0]["tool"]["driver"]["rules"] if r["id"] == "A18")
    assert rule["shortDescription"]["text"] == engine.CHECK_NAMES["A18"]
    src.write_text("# enforces 007-agent-assistant/CR-002 per user\n", encoding="utf-8")
    findings, _, _ = run_check(engine, agent_repo, agent_feature)
    assert "A18" not in checks(findings)


def test_sarif_without_a_line_has_no_region(engine, agent_repo, agent_feature):
    findings, _, paths = run_check(engine, agent_repo, agent_feature)
    sarif = json.loads(engine.report_sarif(findings, paths))
    a14 = next(r for r in sarif["runs"][0]["results"] if r["ruleId"] == "A14")
    assert "region" not in a14["locations"][0]["physicalLocation"]
    assert a14["properties"]["fragment"] == "node.admin-export"
    assert sarif["runs"][0]["tool"]["driver"]["version"] == engine.VERSION


def test_a18_skips_tests_in_a_nested_test_dir(engine, agent_repo, agent_feature):
    cfg_dir = agent_repo / ".specify" / "extensions" / "attacktree"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "attacktree-config.yml").write_text("verification:\n  test_dirs: [backend/tests]\n", encoding="utf-8")
    test = agent_repo / "backend" / "tests" / "test_limits.py"
    test.parent.mkdir(parents=True)
    test.write_text("# CR-002\n", encoding="utf-8")
    src = agent_repo / "backend" / "src" / "limits.py"
    src.parent.mkdir(parents=True)
    src.write_text("# CR-002\n", encoding="utf-8")
    _feature_defining(agent_repo, "CR-002")
    findings, _, _ = run_check(engine, agent_repo, agent_feature)
    assert [f.location for f in findings if f.check == "A18"] == ["backend/src/limits.py#L1"]


def test_a18_line_for_identifier_spelling_and_a8_cross_reference(engine, agent_repo, agent_feature):
    _feature_defining(agent_repo, "CR-002")
    (agent_repo / "src" / "agent" / "ids.py").write_text("x = 1\n\ndef check_cr_002():\n    pass\n", encoding="utf-8")
    findings, _, _ = run_check(engine, agent_repo, agent_feature)
    assert [f.location for f in findings if f.check == "A18"] == ["src/agent/ids.py#L3"]
    tasks = agent_feature / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8").replace("[CR-002] ", "").replace(
        "[CR-003] Require", "[CR-003] Require (reuses the CR-002 filter)"), encoding="utf-8")
    findings, _, _ = run_check(engine, agent_repo, agent_feature)
    # a mention inside a task tagged for another CR is a cross-reference, not a missing tag
    (a8,) = [f for f in findings if f.check == "A8" and f.severity != "low"]
    assert a8.severity == "high" and "has no task" in a8.summary


def test_check_cli_persists_the_report_and_writes_sarif(engine, agent_repo, agent_feature, tmp_path, capsys):
    out = tmp_path / "check.sarif"
    code = engine.main(["--repo", str(agent_repo), "--feature-dir", FEATURE, "check", "--format", "sarif",
                        "--output", str(out), "--persist"])
    assert code == 0  # worst finding is medium under warn enforcement
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"
    report = (agent_feature / "security" / "attacktree-check-report.md").read_text(encoding="utf-8")
    assert report.startswith("## AttackTree Check Report") and "(from --feature-dir)" in report
    assert engine.main(["--repo", str(agent_repo), "--feature-dir", FEATURE, "check", "--strict"]) == 1


def test_utf8_streams_survive_a_legacy_code_page(engine, monkeypatch):
    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    err = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    engine.utf8_streams()
    print("goal → control — 3 × ≥ 40")
    out.flush()
    assert out.encoding.lower().replace("-", "") == "utf8"
    assert out.buffer.getvalue().decode("utf-8").strip() == "goal → control — 3 × ≥ 40"
    assert err.encoding.lower().replace("-", "") == "utf8"


def test_utf8_streams_leave_a_stream_without_reconfigure_alone(engine, monkeypatch):
    buf = io.StringIO()
    monkeypatch.setattr(sys, "stdout", buf)
    engine.utf8_streams()  # StringIO has no reconfigure: nothing to do, nothing raised
    assert sys.stdout is buf
