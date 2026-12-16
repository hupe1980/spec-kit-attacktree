"""`record`: a command's outcome (or a CI run) as evidence, and requirements proven by one (scan, simulation, ci)."""
import json
import os
import sys

import pytest
import yaml

FEATURE = "specs/007-agent-assistant"


def _cli(engine, repo, *argv):
    return engine.main(["--repo", str(repo), "--feature-dir", FEATURE, *argv])


def _set_method(feature, rid, method):
    path = feature / "attack-tree.yaml"
    model = yaml.safe_load(path.read_text(encoding="utf-8"))
    for r in model["requirements"]:
        if r["id"] == rid:
            r["method"] = method
    path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")


def _records(feature):
    return sorted((feature / "security" / "records").glob("*.json"))


def _verdicts(feature, *entries):
    vf = feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(exist_ok=True)
    vf.write_text(yaml.safe_dump({"verdicts": list(entries)}), encoding="utf-8")
    return vf


def test_record_stores_the_outcome_and_scan_lists_it(engine, agent_repo, agent_feature, capsys):
    code = _cli(engine, agent_repo, "record", "--requirement", "CR-005", "--", sys.executable, "-c", "print('limit ok')")
    assert code == 0
    assert "recorded: specs/007-agent-assistant/security/records/CR-005-" in capsys.readouterr().out
    (rec_path,) = _records(agent_feature)
    rec = json.loads(rec_path.read_text())
    assert rec["requirement"] == "CR-005" and rec["passed"] is True and rec["exit_code"] == 0
    assert rec["stdout"].strip() == "limit ok" and rec["kind"] == "command"
    scan = engine.converge_scan(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo))
    (cr5,) = [r for r in scan["requirements"] if r["id"] == "CR-005"]
    assert cr5["records"][0]["path"].endswith(rec_path.name) and cr5["records"][0]["passed"] is True
    assert "bypass_rate" in scan["verdict_schema"]


def test_failing_command_is_recorded_as_failed(engine, agent_repo, agent_feature):
    assert _cli(engine, agent_repo, "record", "--requirement", "CR-005", "--no-output", "--",
                sys.executable, "-c", "import sys; sys.exit(3)") == 1
    rec = json.loads(_records(agent_feature)[0].read_text())
    assert rec["passed"] is False and rec["exit_code"] == 3 and "stdout" not in rec


def test_unknown_requirement_and_missing_command_are_refused(engine, agent_repo):
    with pytest.raises(SystemExit, match="CR-099 is not a requirement"):
        _cli(engine, agent_repo, "record", "--requirement", "CR-099", "--", sys.executable, "-c", "pass")
    with pytest.raises(SystemExit, match="needs a command"):
        _cli(engine, agent_repo, "record", "--requirement", "CR-005")
    with pytest.raises(SystemExit, match="command not found"):
        _cli(engine, agent_repo, "record", "--requirement", "CR-005", "--", "attacktree-no-such-command-xyz")


def test_two_records_in_the_same_second_do_not_overwrite(engine, agent_repo, agent_feature, monkeypatch):
    monkeypatch.setattr(engine, "now_iso", lambda: "2026-12-01T10:00:00Z")
    for _ in range(2):
        assert _cli(engine, agent_repo, "record", "--requirement", "CR-005", "--", sys.executable, "-c", "pass") == 0
    assert [p.name for p in _records(agent_feature)] == ["CR-005-20261201T100000Z-2.json",
                                                         "CR-005-20261201T100000Z.json"]


def test_cargo_mutants_adapter_reads_outcomes(engine, agent_repo, agent_feature):
    out = agent_repo / "mutants.out"
    out.mkdir()
    (out / "outcomes.json").write_text(json.dumps({
        "total_mutants": 3, "caught": 1, "missed": 1, "timeout": 0, "unviable": 1,
        "outcomes": [
            {"scenario": "Baseline", "summary": "Success"},
            {"scenario": {"Mutant": {"file": "src/mac.rs", "function": {"function_name": "verify"},
                                     "span": {"start": {"line": 42, "column": 5}}, "replacement": "true"}},
             "summary": "MissedMutant"},
            {"scenario": {"Mutant": {"file": "src/mac.rs", "span": {"start": {"line": 7}}}}, "summary": "CaughtMutant"},
        ]}), encoding="utf-8")
    # a stand-in for `cargo mutants` (exit 2: some mutants missed)
    script = agent_repo / "cargo-mutants"
    script.write_text("import sys; sys.exit(2)\n")
    assert _cli(engine, agent_repo, "record", "--requirement", "CR-001", "--adapter", "cargo-mutants", "--",
                sys.executable, str(script)) == 1
    rec = json.loads(_records(agent_feature)[0].read_text())
    assert rec["adapter"] == "cargo-mutants" and rec["passed"] is False
    assert rec["summary"]["missed"] == 1 and rec["summary"]["missed_mutants"] == ["src/mac.rs:42 verify → true"]


def test_cargo_deny_adapter_collects_advisories(engine, agent_repo, agent_feature):
    lines = [
        {"type": "diagnostic", "fields": {"severity": "error", "code": "vulnerability", "message": "x",
                                          "advisory": {"id": "RUSTSEC-2024-0001"}}},
        {"type": "diagnostic", "fields": {"severity": "error", "code": "yanked", "message": "y"}},
        {"type": "summary", "fields": {"advisories": {"errors": 2, "warnings": 0}}},
    ]
    code = "import sys\n" + "".join(f"sys.stderr.write({json.dumps(json.dumps(l))} + '\\n')\n" for l in lines) + "sys.exit(1)\n"
    script = agent_repo / "fake_deny.py"
    script.write_text(code)
    assert _cli(engine, agent_repo, "record", "--requirement", "CR-005", "--adapter", "cargo-deny", "--",
                sys.executable, str(script)) == 1
    s = json.loads(_records(agent_feature)[0].read_text())["summary"]
    assert s["advisories"] == ["RUSTSEC-2024-0001"] and s["failed_checks"] == ["advisories"]
    assert s["codes"] == {"vulnerability": 1, "yanked": 1}


def test_unknown_adapter_is_refused(engine, agent_repo):
    with pytest.raises(SystemExit, match="unknown adapter"):
        _cli(engine, agent_repo, "record", "--requirement", "CR-005", "--adapter", "nope", "--",
             sys.executable, "-c", "pass")


def test_ci_requirement_is_verified_only_by_a_passing_ci_record(engine, agent_repo, agent_feature):
    _set_method(agent_feature, "CR-004", "ci")
    paths, cfg = engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo)

    def verdict(evidence):
        vf = _verdicts(agent_feature, {"requirement": "CR-004", "verdict": "verified", "method": "ci",
                                       "evidence": evidence})
        return engine.converge_apply(paths, cfg, vf, commit="c1", only=["CR-004"])

    with pytest.raises(SystemExit, match="not a record file under specs/007-agent-assistant/security/records/"):
        verdict("tests/agent/test_prompt_injection.py")
    with pytest.raises(SystemExit, match="--result pass"):
        _cli(engine, agent_repo, "record", "--requirement", "CR-004", "--ci-url", "https://ci.example/run/1")
    assert _cli(engine, agent_repo, "record", "--requirement", "CR-004", "--ci-url", "https://ci.example/run/1",
                "--result", "pass") == 0
    rec = _records(agent_feature)[0]
    summary = verdict(rec.relative_to(agent_repo).as_posix())
    assert "CR-004" in summary["requirements"]["verified"]
    # a verified ci requirement verifies its control at the ci evidence level
    ctrl = {c["id"]: c for c in engine.load_model(paths.model)["controls"]}["control.short-lived-sessions"]
    assert ctrl["status"] == "verified" and ctrl["evidence"] == engine.EVIDENCE_FOR_METHOD["ci"]


def test_a_failed_ci_record_is_recorded_as_failed(engine, agent_repo, agent_feature):
    assert _cli(engine, agent_repo, "record", "--requirement", "CR-004", "--ci-url", "https://ci/1",
                "--result", "fail") == 1
    rec = json.loads(_records(agent_feature)[0].read_text())
    assert rec["kind"] == "ci" and rec["passed"] is False and rec["ci_url"] == "https://ci/1"


@pytest.mark.parametrize("method", ["scan", "simulation", "ci"])
def test_every_record_method_needs_a_record(engine, agent_repo, agent_feature, method):
    assert set(engine.RECORD_METHODS) == {"scan", "simulation", "ci"}
    _set_method(agent_feature, "CR-001", method)
    vf = _verdicts(agent_feature, {"requirement": "CR-001", "verdict": "verified", "method": method,
                                   "evidence": "tests/agent/test_prompt_injection.py::test_corpus_injection_blocked"})
    with pytest.raises(SystemExit, match=f"CR-001 \\(method: {method}\\) cannot be 'verified'.*not a record file"):
        engine.converge_apply(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo), vf,
                              commit="c1", only=["CR-001"])


def test_simulation_requirement_is_verified_by_a_command_record(engine, agent_repo, agent_feature):
    _set_method(agent_feature, "CR-001", "simulation")
    assert _cli(engine, agent_repo, "record", "--requirement", "CR-001", "--", sys.executable, "-c",
                "print('300 probes, 0 tool calls')") == 0
    rec = _records(agent_feature)[0].relative_to(agent_repo).as_posix()
    vf = _verdicts(agent_feature, {"requirement": "CR-001", "verdict": "verified", "method": "simulation",
                                   "evidence": rec, "bypass_rate": 4})
    summary = engine.converge_apply(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo), vf,
                                    commit="c1", only=["CR-001"])
    assert summary["requirements"]["verified"] == ["CR-001"]
    ctrl = {c["id"]: c for c in engine.load_model(agent_feature / "attack-tree.yaml")["controls"]}
    assert ctrl["control.untrusted-context-delimiting"]["bypass_rate"] == 4


def test_remediation_task_for_ci_and_scan_asks_for_a_record(engine, agent_repo, agent_feature):
    _set_method(agent_feature, "CR-004", "ci")
    _set_method(agent_feature, "CR-002", "scan")
    _set_method(agent_feature, "CR-003", "simulation")
    paths, cfg = engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo)
    vf = _verdicts(agent_feature, *[{"requirement": r, "verdict": "implemented-unverified", "evidence": "src/x.py:1"}
                                    for r in ("CR-002", "CR-003", "CR-004")])
    engine.converge_apply(paths, cfg, vf, commit="c1", only=["CR-002", "CR-003", "CR-004"])
    tasks = (agent_feature / "tasks.md").read_text(encoding="utf-8")
    assert "Run the CI check locally and record it for CR-004" in tasks and "pending-ci" in tasks
    assert "--ci-url <run-url> --result pass" in tasks
    assert "Run the check and record it for CR-002" in tasks
    assert "Run the attack simulation and record it for CR-003" in tasks
    assert "Add a test for CR-004" not in tasks and "Add a test for CR-002" not in tasks


@pytest.mark.parametrize("where", ["tests/records/x.json", "specs/008-other/security/records/CR-005-1.json",
                                   "../records/y.json"])
def test_a_record_outside_this_features_records_dir_never_verifies(engine, agent_repo, agent_feature, where):
    _set_method(agent_feature, "CR-005", "scan")
    forged = (agent_repo / where).resolve()
    forged.parent.mkdir(parents=True, exist_ok=True)
    forged.write_text(json.dumps({"requirement": "CR-005", "passed": True, "kind": "command"}))
    vf = _verdicts(agent_feature, {"requirement": "CR-005", "verdict": "verified", "method": "scan", "evidence": where})
    with pytest.raises(SystemExit, match="not a record file under"):
        engine.converge_apply(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo), vf, commit="c1",
                              only=["CR-005"])


def test_a_local_command_does_not_prove_a_ci_requirement(engine, agent_repo, agent_feature):
    _set_method(agent_feature, "CR-004", "ci")
    assert _cli(engine, agent_repo, "record", "--requirement", "CR-004", "--ci-url", "https://ci/1", "--",
                sys.executable, "-c", "pass") == 0
    rec = _records(agent_feature)[0].relative_to(agent_repo).as_posix()
    vf = _verdicts(agent_feature, {"requirement": "CR-004", "verdict": "verified", "method": "ci", "evidence": rec})
    with pytest.raises(SystemExit, match=r"command record \(kind: command\); method: ci needs a CI record.*pending-ci"):
        engine.converge_apply(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo), vf, commit="c1",
                              only=["CR-004"])


def test_timeout_with_output_is_recorded_as_failed(engine, agent_repo, agent_feature):
    code = "import sys,time; print('started'); sys.stdout.flush(); sys.stderr.write('x'); sys.stderr.flush(); time.sleep(5)"
    assert _cli(engine, agent_repo, "record", "--requirement", "CR-005", "--timeout", "1", "--",
                sys.executable, "-c", code) == 1
    rec = json.loads(_records(agent_feature)[0].read_text())
    assert rec["exit_code"] == 124 and "timed out" in rec["stderr"] and rec["passed"] is False


@pytest.mark.parametrize("stale", [False, True])
def test_cargo_mutants_without_fresh_outcomes_fails_closed(engine, agent_repo, agent_feature, stale):
    if stale:
        out = agent_repo / "mutants.out"
        out.mkdir()
        (out / "outcomes.json").write_text(json.dumps({"caught": 1, "missed": 0, "outcomes": []}))
        os.utime(out / "outcomes.json", (1_000_000, 1_000_000))
    assert _cli(engine, agent_repo, "record", "--requirement", "CR-001", "--adapter", "cargo-mutants", "--",
                sys.executable, "-c", "pass") == 1
    rec = json.loads(_records(agent_feature)[0].read_text())
    assert rec["passed"] is False and "error" in rec["summary"]


def test_bypass_rate_must_be_a_percentage(engine, agent_repo, agent_feature):
    for bad in (101, -1, "12", True, 12.5):
        vf = _verdicts(agent_feature, {"requirement": "CR-001", "verdict": "partial", "evidence": "none",
                                       "bypass_rate": bad})
        with pytest.raises(SystemExit, match="bypass_rate must be an integer"):
            engine.converge_apply(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo), vf,
                                  commit="c1", only=["CR-001"])
