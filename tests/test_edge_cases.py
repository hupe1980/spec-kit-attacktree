"""Edge cases: a project inside a larger git repository, a pending-ci requirement behind a blocking goal, Rust test
and feature detection, and configuration or tree files the engine cannot parse."""
import shutil
import subprocess
import sys

import pytest
import yaml

from conftest import materialize_evidence

FEATURE = "specs/007-agent-assistant"
needs_git = pytest.mark.skipif(not shutil.which("git"), reason="git not installed")


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                           "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout


def _set_method(feature, rid, method):
    path = feature / "attack-tree.yaml"
    model = yaml.safe_load(path.read_text(encoding="utf-8"))
    for r in model["requirements"]:
        if r["id"] == rid:
            r["method"] = method
    path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")


# --------------------------------------------------------------------------- monorepo

@needs_git
def test_worktree_state_in_a_project_below_the_git_top_level(engine, agent_repo, tmp_path):
    top = tmp_path / "mono"
    shutil.copytree(agent_repo, top / "app")
    (top / "README.md").write_text("mono\n", encoding="utf-8")
    _git(top, "init", "-q")
    _git(top, "add", "-A")
    _git(top, "commit", "-q", "-m", "init")
    app = top / "app"
    # converge's own writes under the project's specs/ never make the tree modified
    (app / FEATURE / "security").mkdir(parents=True, exist_ok=True)
    (app / FEATURE / "security" / "x.json").write_text("{}", encoding="utf-8")
    (top / "README.md").write_text("changed outside the project\n", encoding="utf-8")
    assert engine.worktree_state(app)["dirty"] is False
    # a change in the project is listed relative to the project and hashed by content
    (app / "tests" / "x.py").write_text("def t(): assert 1\n", encoding="utf-8")
    first = engine.worktree_state(app)
    assert first["changed"] == ["tests/x.py"]
    (app / "tests" / "x.py").write_text("def t(): assert 2\n", encoding="utf-8")
    assert engine.worktree_state(app)["digest"] != first["digest"]


def test_worktree_state_without_git_is_clean_and_commitless(engine, tmp_path):
    state = engine.worktree_state(tmp_path)
    assert state["commit"] is None and state["dirty"] is False and state["git"] is False
    assert engine.describe_worktree(state) == "`no commit`"


# --------------------------------------------------------------------------- pending-ci behind a blocking goal

@needs_git
def test_pending_ci_on_a_critical_goal_does_not_block(engine, agent_repo):
    """Every control on goal.exfiltrate-documents' paths waits on CI: the goal is critical without them, so it
    waits on CI too; it neither blocks nor gets a task."""
    feature = agent_repo / FEATURE
    ci = ("CR-001", "CR-002", "CR-003")
    for rid in ci:
        _set_method(feature, rid, "ci")
    verdicts = [{"requirement": r, "verdict": "verified", "method": "test", "evidence": "tests/x.py::t"}
                for r in ("CR-004", "CR-005")]
    materialize_evidence(agent_repo, verdicts)
    _git(agent_repo, "init", "-q")
    _git(agent_repo, "add", "-A")
    _git(agent_repo, "commit", "-q", "-m", "init")
    argv = ["--repo", str(agent_repo), "--feature-dir", FEATURE]
    records = feature / "security" / "records"
    for rid in ci:
        assert engine.main([*argv, "record", "--requirement", rid, "--", sys.executable, "-c", "pass"]) == 0
        rec = next(records.glob(f"{rid}-*.json")).relative_to(agent_repo).as_posix()
        verdicts.append({"requirement": rid, "verdict": "pending-ci", "method": "ci", "evidence": rec})
    vf = feature / "security" / "verdicts.yaml"
    vf.write_text(yaml.safe_dump({"verdicts": verdicts}), encoding="utf-8")
    tasks_before = (feature / "tasks.md").read_text(encoding="utf-8")
    summary = engine.converge_apply(engine.Paths(agent_repo, feature), engine.load_config(agent_repo), vf, None)
    assert summary["status"] == "PENDING CI", summary["goals"]
    assert summary["goals"]["open_blocking"] == [] and summary["goals"]["pending_ci"] == ["goal.exfiltrate-documents"]
    assert summary["requirements"]["pending_ci"] == list(ci)
    assert (feature / "tasks.md").read_text(encoding="utf-8") == tasks_before
    assert "waiting on CI" in engine.scoreboard(summary)
    goal = {g["id"]: g for g in engine.load_model(feature / "attack-tree.yaml")["goals"]}["goal.exfiltrate-documents"]
    assert goal["status"] == "open", "a goal waiting on CI is not mitigated yet"


def test_pending_ci_rejects_a_contradicting_result(engine, agent_repo, agent_feature):
    _set_method(agent_feature, "CR-001", "ci")
    vf = agent_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True, exist_ok=True)
    for result, msg in (("fail", "contradicts verdict 'pending-ci'"), ("pass", "contradicts verdict 'pending-ci'")):
        vf.write_text(yaml.safe_dump({"verdicts": [{"requirement": "CR-001", "verdict": "pending-ci", "result": result,
                                                    "evidence": "tests/x.py::t"}]}), encoding="utf-8")
        with pytest.raises(SystemExit, match=msg):
            engine.converge_apply(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo), vf, "c1")
    # `pending` belongs to pending-ci only
    vf.write_text(yaml.safe_dump({"verdicts": [{"requirement": "CR-002", "verdict": "partial", "result": "pending",
                                                "evidence": "none"}]}), encoding="utf-8")
    with pytest.raises(SystemExit, match="result 'pending' belongs to verdict 'pending-ci'"):
        engine.converge_apply(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo), vf, "c1")


# --------------------------------------------------------------------------- Rust

@pytest.mark.parametrize("attr, test", [
    ("#[cfg(test)]", True), ("#[cfg(all(test, feature = \"x\"))]", True), ("#[cfg(any(test, doc))]", False),
    ("#[cfg(any(test, all(test, unix)))]", True), ("#[cfg(not(test))]", False),
    ("#[cfg(all(not(test), feature = \"x\"))]", False), ("#[cfg(all(feature = \"a\", not(test)))]", False),
    ("#[cfg_attr(test, derive(Debug))]", False),
])
def test_cfg_predicates_are_parsed_not_pattern_matched(engine, attr, test):
    (item,) = engine.rust_cfg_items(f"{attr}\nmod m {{}}\n") or [{"test": False}]
    assert item["test"] is test


def test_a_cfg_test_import_does_not_make_the_file_test_code(engine, agent_repo):
    (agent_repo / "src" / "lib.rs").write_text(
        "#[cfg(test)]\nuse mockall::automock;\n// enforces CR-001\npub fn guard() { let s = \"}\"; let c = '{'; }\n"
        "/* } */\n#[cfg(test)]\nmod tests {\n    // CR-002\n    #[test]\n    fn t() { if true { } }\n}\n"
        "// CR-003 after the test module is production code again\npub fn after() {}\n", encoding="utf-8")
    cfg = engine.load_config(agent_repo)
    tasks = agent_repo / FEATURE / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8").replace(" in tests/agent/test_prompt_injection.py", ""),
                     encoding="utf-8")
    assert "src/lib.rs" not in engine.find_evidence(agent_repo, "CR-001", cfg, [])["test_files"]
    assert "src/lib.rs" in engine.find_evidence(agent_repo, "CR-002", cfg, [])["test_files"]
    assert "src/lib.rs" not in engine.find_evidence(agent_repo, "CR-003", cfg, [])["test_files"]


def test_out_of_line_test_module_is_a_test_source(engine, agent_repo):
    src = agent_repo / "src"
    (src / "lib.rs").write_text("pub mod store;\n", encoding="utf-8")
    (src / "store.rs").write_text("pub fn put() {}\n#[cfg(test)]\nmod tests;\n", encoding="utf-8")
    (src / "store").mkdir()
    (src / "store" / "tests.rs").write_text("// CR-002\n#[test]\nfn t() {}\n", encoding="utf-8")
    (src / "store" / "helpers.rs").write_text("// CR-003 is production code\n", encoding="utf-8")
    cfg = engine.load_config(agent_repo)
    assert "src/store/tests.rs" in engine.find_evidence(agent_repo, "CR-002", cfg, [])["test_files"]
    assert "src/store/helpers.rs" not in engine.find_evidence(agent_repo, "CR-003", cfg, [])["test_files"]


def test_feature_gating_ignores_cfg_attr_and_not_and_is_located(engine, agent_repo):
    (agent_repo / "tests" / "a.rs").write_text(
        '#[cfg_attr(feature = "serde", derive(Debug))]\nstruct S;\n#[cfg(not(feature = "slow"))]\n#[test]\n'
        'fn quick() {} // CR-002\n\n/// CR-003: the slow path\n#[cfg(feature = "slow")]\n#[test]\nfn slow() {}\n'
        '#[cfg(feature = "fast")]\nfn fast() {} // CR-004\n', encoding="utf-8")
    cfg = engine.load_config(agent_repo)
    assert engine.find_evidence(agent_repo, "CR-002", cfg, [])["feature_gated"] == []
    assert engine.find_evidence(agent_repo, "CR-003", cfg, [])["feature_gated"] == [{"path": "tests/a.rs",
                                                                                      "features": ["slow"]}]
    assert engine.find_evidence(agent_repo, "CR-004", cfg, [])["feature_gated"] == [{"path": "tests/a.rs",
                                                                                      "features": ["fast"]}]


def test_cargo_test_target_outside_the_repository_is_skipped(engine, agent_repo):
    (agent_repo / "Cargo.toml").write_text('[[test]]\nname = "x"\npath = "/elsewhere/x.rs"\nrequired-features = ["a"]\n'
                                           '[[test]]\nname = "y"\nrequired-features = ["b"]\n', encoding="utf-8")
    assert engine.cargo_required_features(agent_repo) == {"tests/y.rs": ["b"]}


# --------------------------------------------------------------------------- unparsable files

def test_paths_survives_a_broken_tree(engine, agent_repo, capsys):
    (agent_repo / FEATURE / "attack-tree.yaml").write_text("goals: [unclosed\n", encoding="utf-8")
    assert engine.main(["--repo", str(agent_repo), "--feature-dir", FEATURE, "paths", "--json"]) == 0
    assert '"MODEL"' in capsys.readouterr().out


def _config_dir(repo):
    d = repo / ".specify" / "extensions" / "attacktree"
    d.mkdir(parents=True, exist_ok=True)
    return d


def test_config_check_reports_an_unparsable_configuration(engine, agent_repo, capsys):
    (_config_dir(agent_repo) / "attacktree-config.yml").write_text("profiles: [default\n", encoding="utf-8")
    assert engine.main(["--repo", str(agent_repo), "config", "check"]) == 1
    assert "HIGH" in capsys.readouterr().out
    assert engine.main(["--repo", str(agent_repo), "--feature-dir", FEATURE, "paths", "--json"]) == 0


def test_mistyped_baseline_and_broken_backup_are_findings_not_crashes(engine, agent_repo, agent_feature):
    template = engine.EXT_ROOT / "config-template.yml"
    (_config_dir(agent_repo) / "attacktree-config.yml").write_bytes(template.read_bytes())
    backup = agent_repo / engine.CONFIG_BACKUP
    backup.parent.mkdir(parents=True)
    backup.write_text("profiles: [default\n", encoding="utf-8")
    cfg = engine.load_config(agent_repo)
    cfg["model"]["baseline"] = 5
    problems = engine.config_problems(agent_repo, cfg)
    assert any("backup is not valid YAML" in summary for _, _, summary, _ in problems)
    (_config_dir(agent_repo) / "attacktree-config.yml").write_text("model:\n  baseline: 5\n", encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo))
    assert any(f.check == "A17" and "model.baseline" in f.summary for f in findings)


@needs_git
@pytest.mark.parametrize("pattern, ignored", [("specs/", True), ("specs/*", True), ("specs/**", True),
                                              ("/specs", True), ("other/", False)])
def test_specs_ignored_recognises_every_common_pattern(engine, agent_repo, pattern, ignored):
    _git(agent_repo, "init", "-q")
    (agent_repo / ".gitignore").write_text(pattern + "\n", encoding="utf-8")
    assert engine.specs_ignored(agent_repo) is ignored


@needs_git
def test_tracked_specs_are_not_ignored(engine, agent_repo):
    _git(agent_repo, "init", "-q")
    _git(agent_repo, "add", "-A")
    (agent_repo / ".gitignore").write_text("specs/*\n", encoding="utf-8")
    assert engine.specs_ignored(agent_repo) is False
