"""Configuration that is silently ignored or contradicts the repository (A17, `config`), archived features, and the
empty patch forms."""
import json
import os
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
FEATURE = "specs/007-agent-assistant"


def _write_config(repo, doc, name="attacktree-config.yml"):
    d = repo / ".specify" / "extensions" / "attacktree"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(doc if isinstance(doc, str) else yaml.safe_dump(doc), encoding="utf-8")
    return d / name


def _a17(engine, repo, feature):
    findings, _ = engine.run_checks(engine.Paths(repo, feature), engine.load_config(repo))
    return [f for f in findings if f.check == "A17"]


def test_removed_unknown_and_mistyped_keys_are_reported(engine, agent_repo, agent_feature):
    _write_config(agent_repo, {"enforcment": "strict", "risk": {"scenario": "everything", "max_paths": "200"},
                               "verification": {"scanners": [], "test_dirs": "tests"}, "model": {"diagram": "plantuml"},
                               "simulation": {"likelihood_spread": True}})
    found = _a17(engine, agent_repo, agent_feature)
    summaries = " | ".join(f.summary for f in found)
    assert "`verification.scanners`" in summaries and "removed in 0.2.0" in summaries
    assert "Unknown key `enforcment`" in summaries
    assert "`verification.test_dirs`" in summaries and "must be list" in summaries
    assert "`risk.max_paths`" in summaries and "must be int" in summaries
    assert "`simulation.likelihood_spread`" in summaries and "must be int or float" in summaries
    assert "`model.diagram: plantuml`" in summaries
    assert "risk.scenario `everything` is not a scenario" in summaries
    removed = next(f for f in found if "scanners" in f.summary)
    assert "record --requirement CR-###" in removed.summary


def test_unknown_profile_is_medium(engine, agent_repo, agent_feature):
    _write_config(agent_repo, {"profiles": ["default", "agentik"]})
    (f,) = [f for f in _a17(engine, agent_repo, agent_feature) if "agentik" in f.summary]
    assert f.severity == "medium" and "agentic" in f.recommendation


def test_configured_baseline_that_does_not_exist(engine, agent_repo, agent_feature, capsys):
    assert any("baseline init --link" in f.recommendation for f in _a17(engine, agent_repo, agent_feature))
    (agent_feature / "attack-tree.yaml").unlink()
    assert engine.main(["--repo", str(agent_repo), "--feature-dir", FEATURE, "init"]) == 0
    assert "model.baseline is configured" in capsys.readouterr().err
    assert yaml.safe_load((agent_feature / "attack-tree.yaml").read_text())["attacktree"]["extends"] is None
    _write_config(agent_repo, {"model": {"baseline": None}})
    assert not [f for f in _a17(engine, agent_repo, agent_feature) if "baseline" in f.summary]


def test_init_links_an_existing_baseline(engine, agent_repo, agent_feature):
    assert engine.main(["--repo", str(agent_repo), "baseline", "init"]) == 0
    (agent_feature / "attack-tree.yaml").unlink()
    assert engine.main(["--repo", str(agent_repo), "--feature-dir", FEATURE, "init"]) == 0
    model = yaml.safe_load((agent_feature / "attack-tree.yaml").read_text())
    assert model["attacktree"]["extends"] == "../../.specify/memory/attack-tree.yaml"


def test_absolute_otm_path_is_reported(engine, agent_repo, agent_feature, tmp_path):
    _write_config(agent_repo, {"model": {"otm": str(tmp_path / "model.otm.yaml")}})
    assert any("model.otm is an absolute path" in f.summary for f in _a17(engine, agent_repo, agent_feature))


def test_reinstall_backup_is_detected_and_restored(engine, agent_repo, agent_feature, capsys):
    template = (ROOT / "config-template.yml").read_text(encoding="utf-8")
    live = _write_config(agent_repo, template)
    backup = agent_repo / ".specify" / "extensions" / ".backup" / "attacktree" / "attacktree-config.yml"
    backup.parent.mkdir(parents=True)
    backup.write_text("profiles: [default, agentic]\nverification:\n  test_dirs: [tests, src]\n", encoding="utf-8")
    (f,) = [f for f in _a17(engine, agent_repo, agent_feature) if "reinstall" in f.summary]
    assert f.severity == "medium" and "`profiles`" in f.summary and "config restore" in f.recommendation
    assert engine.main(["--repo", str(agent_repo), "config", "restore", "--dry-run"]) in (0, 1)
    assert "profiles: ['default'] → ['default', 'agentic']" in capsys.readouterr().out
    assert live.read_text(encoding="utf-8") == template
    engine.main(["--repo", str(agent_repo), "config", "restore"])
    assert yaml.safe_load(live.read_text(encoding="utf-8"))["profiles"] == ["default", "agentic"]
    assert not [f for f in _a17(engine, agent_repo, agent_feature) if "reinstall" in f.summary]


def test_restore_without_a_backup_is_refused(engine, agent_repo):
    with pytest.raises(SystemExit, match="no backup"):
        engine.main(["--repo", str(agent_repo), "config", "restore"])


def test_config_check_and_show(engine, agent_repo, capsys):
    _write_config(agent_repo, {"profiles": ["default"], "model": {"baseline": None}})
    assert engine.main(["--repo", str(agent_repo), "config", "check"]) == 0
    assert "no problems" in capsys.readouterr().out
    assert engine.main(["--repo", str(agent_repo), "config", "show"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["validator"].startswith("built-in") and out["evidence_markers"] == ["CR-"]
    assert out["files"] == [".specify/extensions/attacktree/attacktree-config.yml"]
    assert out["engine"] == engine.VERSION


def test_config_check_exit_code_follows_severity(engine, agent_repo, capsys):
    _write_config(agent_repo, {"enforcment": "strict", "model": {"baseline": None}})  # low: unknown key
    assert engine.main(["--repo", str(agent_repo), "config", "check"]) == 0
    assert "LOW: Unknown key `enforcment`" in capsys.readouterr().out
    _write_config(agent_repo, {"profiles": ["nope"], "model": {"baseline": None}})  # medium: unknown profile
    assert engine.main(["--repo", str(agent_repo), "config", "check"]) == 1


def test_local_overrides_and_environment(engine, agent_repo, monkeypatch):
    _write_config(agent_repo, {"enforcement": "warn", "risk": {"scenario": "current"}})
    _write_config(agent_repo, {"enforcement": "strict"}, name="attacktree-config.local.yml")
    cfg = engine.load_config(agent_repo)
    assert cfg["enforcement"] == "strict" and cfg["risk"]["scenario"] == "current"
    assert cfg["risk"]["block_on"] == ["critical"], "defaults survive a partial file"
    monkeypatch.setenv("SPECKIT_ATTACKTREE_SCENARIO", "planned")
    monkeypatch.setenv("SPECKIT_ATTACKTREE_PROFILES", "default, agentic")
    cfg = engine.load_config(agent_repo)
    assert cfg["risk"]["scenario"] == "planned" and cfg["profiles"] == ["default", "agentic"]


def test_paths_json_carries_config_warnings(engine, agent_repo, capsys):
    _write_config(agent_repo, {"verification": {"scanners": []}})
    engine.main(["--repo", str(agent_repo), "--feature-dir", FEATURE, "paths", "--json"])
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert any("verification.scanners" in w for w in data["CONFIG_WARNINGS"])
    assert "warning: " in captured.err
    assert data["FEATURE_SOURCE"] == "--feature-dir" and data["MODEL"].endswith("attack-tree.yaml")


def test_template_and_defaults_carry_no_unknown_keys(engine):
    template = yaml.safe_load((ROOT / "config-template.yml").read_text(encoding="utf-8"))
    assert engine.config_key_problems(template, "config-template.yml") == []
    defaults = yaml.safe_load((ROOT / "extension.yml").read_text(encoding="utf-8"))["config"]["defaults"]
    assert engine.config_key_problems(defaults, "extension.yml") == []


def test_auto_detection_never_picks_an_archived_feature(engine, agent_repo, monkeypatch):
    archived = agent_repo / "specs" / "archive" / "003-old"
    archived.mkdir(parents=True)
    (archived / "spec.md").write_text("# old\n", encoding="utf-8")
    future = time.time() + 1000
    os.utime(archived / "spec.md", (future, future))  # the newest spec, as after an upgrade touched it
    for var in ("SPECIFY_FEATURE_DIRECTORY", "SPECIFY_FEATURE"):
        monkeypatch.delenv(var, raising=False)
    assert engine.resolve_feature_dir(agent_repo, None).name == "007-agent-assistant"
    assert engine.is_archived(agent_repo, archived) and not engine.is_archived(agent_repo, agent_repo / FEATURE)
    # naming it explicitly still works, and SPECIFY_FEATURE never selects it
    assert engine.resolve_feature_dir(agent_repo, "specs/archive/003-old") == archived
    monkeypatch.setenv("SPECIFY_FEATURE", "003-old")
    assert engine.resolve_feature_dir(agent_repo, None).name == "007-agent-assistant"


@pytest.mark.parametrize("empty", ["goals: {}", "goals: []", "goals:"])
def test_empty_patch_forms_are_accepted(engine, agent_repo, agent_feature, empty):
    patch = agent_feature / "security" / "incoming-attack-tree.patch.yaml"
    patch.parent.mkdir(parents=True)
    patch.write_text(empty + "\n", encoding="utf-8")
    assert engine.main(["--repo", str(agent_repo), "--feature-dir", FEATURE, "merge", "--patch", "--dry-run"]) == 0


def test_a_non_list_patch_section_names_the_accepted_forms(engine, agent_repo, agent_feature, capsys):
    patch = agent_feature / "security" / "incoming-attack-tree.patch.yaml"
    patch.parent.mkdir(parents=True)
    patch.write_text("goals: goal.x\n", encoding="utf-8")
    assert engine.main(["--repo", str(agent_repo), "--feature-dir", FEATURE, "merge", "--patch", "--dry-run"]) == 1
    assert "`goals: []` for none" in capsys.readouterr().err
