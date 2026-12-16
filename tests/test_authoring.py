"""Writing and maintaining a tree: merge inputs and summaries, `append:`, `remove:`, acceptance sentences, `fmt`,
section-level drift, and task-named evidence."""
import json

import pytest
import yaml

FEATURE = "specs/007-agent-assistant"


def _cli(engine, repo, *argv):
    return engine.main(["--repo", str(repo), "--feature-dir", FEATURE, *argv])


def _model(feature):
    return yaml.safe_load((feature / "attack-tree.yaml").read_text(encoding="utf-8"))


def _security(feature):
    d = feature / "security"
    d.mkdir(exist_ok=True)
    return d


def _by_id(items):
    return {i["id"]: i for i in items}


def _stats(capsys):
    return json.loads(capsys.readouterr().out.strip().splitlines()[-1])


def test_patch_reads_its_own_file_and_append_adds_acceptance(engine, agent_repo, agent_feature, capsys):
    sec = _security(agent_feature)
    (sec / "incoming-attack-tree.yaml").write_text("not: a patch\n")  # the full-tree input stays untouched
    (sec / "incoming-attack-tree.patch.yaml").write_text(yaml.safe_dump({"append": {"requirements": {"CR-005": {
        "acceptance": ["Given an employee at the limit, when they send one more question, then it is refused with 429"]}}}}))
    before = len(_by_id(_model(agent_feature)["requirements"])["CR-005"].get("acceptance") or [])
    assert _cli(engine, agent_repo, "merge", "--patch") == 0
    acceptance = _by_id(_model(agent_feature)["requirements"])["CR-005"]["acceptance"]
    assert len(acceptance) == before + 1
    assert acceptance[-1] == {"given": "an employee at the limit", "when": "they send one more question",
                              "then": "it is refused with 429"}
    stats = _stats(capsys)
    assert stats["sections"]["requirements"] == {"updated": 1, "kept": 4}
    assert (sec / "incoming-attack-tree.yaml").read_text() == "not: a patch\n"


def test_patch_touches_nothing_it_does_not_name(engine, agent_repo, agent_feature, capsys):
    (_security(agent_feature) / "incoming-attack-tree.patch.yaml").write_text(
        yaml.safe_dump({"controls": [{"id": "control.rate-limit", "touchpoints": ["src/api/limits.py"]}]}))
    assert _cli(engine, agent_repo, "merge", "--patch") == 0
    stats = _stats(capsys)
    assert stats["sections"]["controls"] == {"updated": 1, "kept": 4}
    for key in ("goals", "requirements", "actors", "assets", "decisions", "attacktree.exclusions"):
        assert key not in stats["sections"], key


def test_patch_stats_name_only_the_patched_section(engine, agent_repo, agent_feature, capsys):
    (_security(agent_feature) / "incoming-attack-tree.patch.yaml").write_text(
        yaml.safe_dump({"controls": [{"id": "control.rate-limit", "touchpoints": ["src/api/limits.py"]}]}))
    assert _cli(engine, agent_repo, "merge", "--patch") == 0
    assert list(_stats(capsys)["sections"]) == ["controls"]


def test_append_to_an_unknown_id_is_refused(engine, agent_repo, agent_feature, capsys):
    (_security(agent_feature) / "incoming-attack-tree.patch.yaml").write_text(
        yaml.safe_dump({"append": {"requirements": {"CR-099": {"acceptance": []}}}}))
    before = (agent_feature / "attack-tree.yaml").read_text(encoding="utf-8")
    assert _cli(engine, agent_repo, "merge", "--patch") == 1
    assert "append.requirements.CR-099 matches nothing" in capsys.readouterr().err
    assert (agent_feature / "attack-tree.yaml").read_text(encoding="utf-8") == before


def test_merge_summary_counts_a_removed_exclusion(engine, agent_repo, agent_feature, capsys):
    (_security(agent_feature) / "incoming-attack-tree.patch.yaml").write_text(
        yaml.safe_dump({"remove": ["exclusion:Conversation"]}))
    assert _cli(engine, agent_repo, "merge", "--patch") == 0
    stats = _stats(capsys)
    assert stats["sections"]["attacktree.exclusions"]["removed"] == 1 and stats["removed"] == 1
    assert _model(agent_feature)["attacktree"]["exclusions"] == []


def test_exclusions_are_upserted_by_entity(engine, agent_repo, agent_feature):
    model = _model(agent_feature)
    out, _, errors = engine.apply_patch(model, {"attacktree": {"exclusions": [
        {"entity": "Conversation", "reason": "Reworded"}, {"entity": "Audit log", "reason": "Out of scope"}]}})
    assert not errors
    assert {e["entity"]: e["reason"] for e in out["attacktree"]["exclusions"]} == {"Conversation": "Reworded",
                                                                                   "Audit log": "Out of scope"}
    _, _, errors = engine.apply_patch(model, {"remove": ["exclusion:Nothing"]})
    assert errors == ["patch: remove 'exclusion:Nothing' matches no exclusion"]


def test_remove_retires_goals_with_their_subtree_and_deletes_the_rest(engine, agent_repo, agent_feature, capsys):
    patch = {"remove": ["goal.forge-ticket", "control.short-lived-sessions", "CR-004"]}
    (_security(agent_feature) / "incoming-attack-tree.patch.yaml").write_text(yaml.safe_dump(patch))
    assert _cli(engine, agent_repo, "merge", "--patch") == 0
    stats = _stats(capsys)
    after = _model(agent_feature)
    goal = _by_id(after["goals"])["goal.forge-ticket"]
    assert goal["status"] == "retired" and goal["retired_reason"] == "Retired by patch"
    nodes = _by_id(after["nodes"])
    for nid in ("node.session-theft", "node.phish-employee", "node.replay-token", "node.unconfirmed-ticket"):
        assert nodes[nid]["status"] == "retired", nid
    assert nodes["node.phish-employee"]["retired_reason"] == "Parent node.session-theft was retired"
    assert "control.short-lived-sessions" not in _by_id(after["controls"])
    assert "CR-004" not in _by_id(after["requirements"])
    assert stats["sections"]["goals"]["retired"] == 1 and stats["sections"]["nodes"]["retired"] == 4
    assert stats["sections"]["controls"]["removed"] == 1 and stats["sections"]["requirements"]["removed"] == 1


def test_full_merge_never_deletes_a_forgotten_control(engine, agent_repo, agent_feature):
    paths = engine.Paths(agent_repo, agent_feature)
    model = engine.load_model(paths.model)
    incoming = json.loads(json.dumps(model))
    incoming["controls"] = [c for c in incoming["controls"] if c["id"] != "control.rate-limit"]
    notes = []
    merged, _ = engine.merge_models(model, incoming, paths, notes=notes)
    assert "control.rate-limit" in _by_id(merged["controls"])
    assert any("control.rate-limit" in n and "remove:" in n for n in notes)


@pytest.mark.parametrize("patch, needle", [
    ({"remove": ["decision.disrupt-service"]}, "never deleted"),
    ({"decisions": [{"id": "decision.disrupt-service", "rationale": "rewritten"}]}, "append-only"),
    ({"remove": ["node.does-not-exist"]}, "matches nothing"),
    ({"remove": ["control.rate-limit"]}, "unknown control"),
    ({"goalz": []}, "unknown top-level key"),
    ({"attacktree": {"surfaces": []}}, "unknown attacktree key 'surfaces'"),
    ({"append": {"verification": {"x": {}}}}, "not an entity list that can be appended to"),
    ({"remove": "goal.forge-ticket"}, "remove must be a list"),
])
def test_merge_patch_rejects_history_edits_dangling_removals_and_unknown_keys(engine, agent_repo, agent_feature,
                                                                              capsys, patch, needle):
    before = (agent_feature / "attack-tree.yaml").read_text(encoding="utf-8")
    (_security(agent_feature) / "incoming-attack-tree.patch.yaml").write_text(yaml.safe_dump(patch))
    assert _cli(engine, agent_repo, "merge", "--patch") == 1
    assert needle in capsys.readouterr().err
    assert (agent_feature / "attack-tree.yaml").read_text(encoding="utf-8") == before, "a rejected patch writes nothing"


def test_remove_and_append_are_refused_outside_patch_mode(engine, agent_repo, agent_feature):
    doc = _model(agent_feature)
    doc["remove"] = ["goal.forge-ticket"]
    (_security(agent_feature) / "incoming-attack-tree.yaml").write_text(yaml.safe_dump(doc))
    with pytest.raises(SystemExit, match="only valid in a patch"):
        _cli(engine, agent_repo, "merge")


def test_fmt_splits_sentences_and_rewrites_block_style(engine, agent_repo, agent_feature):
    path = _security(agent_feature) / "incoming-attack-tree.patch.yaml"
    path.write_text('requirements: [{id: CR-002, statement: "MUST filter: by visibility", '
                    'acceptance: ["Given a, when b, then c"]}]\n')
    assert _cli(engine, agent_repo, "fmt", "--check") == 1
    assert _cli(engine, agent_repo, "fmt") == 0
    doc = yaml.safe_load(path.read_text())
    assert doc["requirements"][0]["acceptance"] == [{"given": "a", "when": "b", "then": "c"}]
    assert doc["requirements"][0]["statement"] == "MUST filter: by visibility"
    assert "{" not in path.read_text() and _cli(engine, agent_repo, "fmt", "--check") == 0


def test_fmt_reports_unknown_verdict_keys(engine, agent_repo, agent_feature, capsys):
    path = _security(agent_feature) / "verdicts.yaml"
    path.write_text("verdicts:\n  - {requirement: CR-001, verdict: missing, evidence: none, justification: no test, no gate}\n")
    assert engine.main(["fmt", str(path)]) == 1
    assert "verdict CR-001: unknown key(s) no gate" in capsys.readouterr().err
    path.write_text(yaml.safe_dump({"verdicts": [{"requirement": "CR-001", "verdict": "partial", "bypass_rate": 30,
                                                  "evidence": "none"}]}))
    assert engine.main(["fmt", str(path)]) == 0, "bypass_rate is a verdict key"


def test_a11_names_changed_sections_and_recommends_rehash_for_wording(engine, agent_repo, agent_feature):
    assert _cli(engine, agent_repo, "rehash") == 0  # records section hashes
    spec = agent_feature / "spec.md"
    head, sep, tail = spec.read_text(encoding="utf-8").partition("### Functional Requirements")
    assert sep
    spec.write_text(head + sep + "\n\n- **FR-099**: Reworded.\n" + tail, encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo))
    (a11,) = [f for f in findings if f.check == "A11"]
    assert "Functional Requirements" in a11.summary
    assert f"attacktree.sh rehash --feature-dir {FEATURE}" in a11.recommendation
    assert "Only wording" in a11.recommendation


def test_a11_for_key_entities_asks_for_the_model_command(engine, agent_repo, agent_feature):
    assert _cli(engine, agent_repo, "rehash") == 0
    spec = agent_feature / "spec.md"
    spec.write_text(spec.read_text(encoding="utf-8").replace(
        "### Key Entities *(include if feature involves data)*",
        "### Key Entities *(include if feature involves data)*\n\n- **Invoice**: new"), encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo))
    (a11,) = [f for f in findings if f.check == "A11"]
    assert "Key Entities" in a11.summary and a11.recommendation.startswith("Re-run the model command")


def test_a11_for_plan_asks_for_the_plan_pass(engine, agent_repo, agent_feature):
    assert _cli(engine, agent_repo, "rehash") == 0
    plan = agent_feature / "plan.md"
    plan.write_text(plan.read_text(encoding="utf-8") + "\n- A new queue between retriever and model.\n",
                    encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(agent_repo, agent_feature), engine.load_config(agent_repo))
    (a11,) = [f for f in findings if f.check == "A11"]
    assert a11.location == "plan.md" and "with --from-plan" in a11.recommendation


def test_rehash_clears_drift_without_touching_the_tree(engine, agent_repo, agent_feature, capsys):
    paths = engine.Paths(agent_repo, agent_feature)
    assert _cli(engine, agent_repo, "rehash") == 0
    paths.spec.write_text(paths.spec.read_text(encoding="utf-8") + "\nA typo fix.\n", encoding="utf-8")
    cfg = engine.load_config(agent_repo)
    assert any(f.check == "A11" for f in engine.run_checks(paths, cfg)[0])
    before = engine.load_model(paths.model)
    assert _cli(engine, agent_repo, "rehash", "--dry-run") == 0
    assert engine.load_model(paths.model) == before
    capsys.readouterr()
    assert _cli(engine, agent_repo, "rehash") == 0
    assert "spec.md: changed" in capsys.readouterr().out
    after = engine.load_model(paths.model)
    assert not any(f.check == "A11" for f in engine.run_checks(paths, cfg)[0])
    before["attacktree"].pop("sources"); after["attacktree"].pop("sources")
    assert engine.dump_yaml(after) == engine.dump_yaml(before), "rehash changes the recorded hashes and nothing else"
    assert _cli(engine, agent_repo, "rehash") == 0
    assert "hashes already current" in capsys.readouterr().out


def _spec_hash(model):
    return {s["path"]: s["sha256"] for s in model["attacktree"]["sources"]}


def test_merge_patch_keeps_source_hashes_unless_asked(engine, agent_repo, agent_feature, capsys):
    paths = engine.Paths(agent_repo, agent_feature)
    assert _cli(engine, agent_repo, "rehash") == 0
    recorded = _spec_hash(engine.load_model(paths.model))
    paths.spec.write_text(paths.spec.read_text(encoding="utf-8") + "\nA new flow.\n", encoding="utf-8")
    cfg = engine.load_config(agent_repo)
    patch = {"controls": [{"id": "control.rate-limit", "touchpoints": ["src/elsewhere.py"]}]}
    (_security(agent_feature) / "incoming-attack-tree.patch.yaml").write_text(yaml.safe_dump(patch))
    capsys.readouterr()
    assert _cli(engine, agent_repo, "merge", "--patch") == 0
    assert "source hashes kept; spec.md changed" in capsys.readouterr().err
    assert _spec_hash(engine.load_model(paths.model)) == recorded, "a patch is not an implicit rehash"
    assert any(f.check == "A11" for f in engine.run_checks(paths, cfg)[0])
    assert _cli(engine, agent_repo, "merge", "--patch", "--record-sources") == 0
    assert _spec_hash(engine.load_model(paths.model)) != recorded
    assert not any(f.check == "A11" for f in engine.run_checks(paths, cfg)[0])


def test_full_merge_still_records_source_hashes(engine, agent_repo, agent_feature):
    paths = engine.Paths(agent_repo, agent_feature)
    paths.spec.write_text(paths.spec.read_text(encoding="utf-8") + "\nEdited.\n", encoding="utf-8")
    model = engine.load_model(paths.model)
    merged, _ = engine.merge_models(model, model, paths)
    assert _spec_hash(merged)["spec.md"] == engine.source_hash(paths.spec)


def test_task_named_test_path_and_requirement_evidence_count(engine, agent_repo, agent_feature):
    cfg = engine.load_config(agent_repo)
    cfg["verification"] = {**(cfg.get("verification") or {}), "evidence_markers": []}  # no ids in code
    (agent_repo / "tests" / "api").mkdir()
    (agent_repo / "tests" / "api" / "test_limits.py").write_text("def test_limit(): pass\n")
    tasks = agent_feature / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8").replace(
        "on POST /ask in src/api/routes.py",
        "on POST /ask in src/api/routes.py, covered by `tests/api/test_limits.py::test_limit`"), encoding="utf-8")
    model = _model(agent_feature)
    _by_id(model["requirements"])["CR-003"]["evidence"] = ["tests/agent/test_prompt_injection.py"]
    (agent_feature / "attack-tree.yaml").write_text(yaml.safe_dump(model, sort_keys=False))
    scan = engine.converge_scan(engine.Paths(agent_repo, agent_feature), cfg)
    ev = {r["id"]: r["evidence"] for r in scan["requirements"]}
    assert ev["CR-005"]["test_files"] == ["tests/api/test_limits.py"]
    assert ev["CR-005"]["named"] == [{"path": "tests/api/test_limits.py", "by": ["task T014"], "exists": True}]
    assert ev["CR-003"]["test_files"] == ["tests/agent/test_prompt_injection.py"]
    assert ev["CR-003"]["named"][0]["by"] == ["requirement evidence"]
    assert ev["CR-001"]["test_files"] == ["tests/agent/test_prompt_injection.py"]  # T012 names it
    assert ev["CR-002"]["test_files"] == []


def test_named_evidence_ignores_fixtures_docs_and_paths_outside(engine, agent_repo):
    req = {"id": "CR-002", "controls": [], "tasks": ["T013"]}
    tasks = [{"id": "T013", "done": False, "crs": ["CR-002"], "mentions": [],
              "text": "see tests/fixtures/payload.json, docs/tests/x.md, ../outside/tests/a.py and tests\\unit\\test_a.py"}]
    named = engine.named_evidence(agent_repo, req, tasks, engine.load_config(agent_repo))
    assert list(named) == ["tests/unit/test_a.py"]


def test_named_evidence_in_a_nested_test_dir(engine, agent_repo):
    """A `test_dirs` entry is a path from the repository root, so monorepo layouts (`backend/tests`) work."""
    req = {"id": "CR-002", "controls": [], "tasks": ["T013"]}
    tasks = [{"id": "T013", "done": False, "crs": ["CR-002"], "mentions": [],
              "text": "Test in backend/tests/auth_cases.py, not backend/src/auth.py or other/backend/tests/cases.py"}]
    cfg = {"verification": {"test_dirs": ["backend/tests", "./web/e2e/"]}}
    assert list(engine.named_evidence(agent_repo, req, tasks, cfg)) == ["backend/tests/auth_cases.py"]
    tasks[0]["text"] = "Test in web/e2e/login.ts and tests/cases.py"
    assert list(engine.named_evidence(agent_repo, req, tasks, cfg)) == ["web/e2e/login.ts"]
    # a colocated test file counts wherever it lives
    tasks[0]["text"] = "Test in src/components/Panel.test.ts and pkg/auth_test.go, not src/components/Panel.ts"
    assert sorted(engine.named_evidence(agent_repo, req, tasks, cfg)) == ["pkg/auth_test.go",
                                                                          "src/components/Panel.test.ts"]


def test_sentence_with_then_inside_a_clause_splits_on_the_commas(engine):
    doc = {"requirements": [{"id": "CR-001", "acceptance": [
        "Given a session, when the user logs in and then logs out, then the token is revoked"]}]}
    (ac,) = engine.normalize_acceptance(doc)["requirements"][0]["acceptance"]
    assert ac == {"given": "a session", "when": "the user logs in and then logs out", "then": "the token is revoked"}


def test_a_sentence_that_is_not_given_when_then_is_left_for_the_schema(engine):
    doc = {"requirements": [{"id": "CR-001", "acceptance": ["The token is revoked"]}]}
    assert engine.normalize_acceptance(doc)["requirements"][0]["acceptance"] == ["The token is revoked"]


def test_append_routes_fields_by_schema(engine, agent_feature):
    model = _model(agent_feature)
    out, _, errors = engine.apply_patch(model, {"append": {
        "nodes": {"node.replay-token": {"actors": ["actor.employee"], "requires": ["authenticated"]},
                  "node.egress": {"actors": ["actor.outsider"]}},
        "controls": {"control.rate-limit": {"touchpoints": ["src/api/limits.py", "src/api/routes.py"]}},
        "goals": {"goal.forge-ticket": {"assets": ["asset.document"]}}}})
    assert not errors
    nodes = _by_id(out["nodes"])
    assert nodes["node.replay-token"]["attack"]["actors"] == ["actor.outsider", "actor.employee"]
    assert nodes["node.replay-token"]["attack"]["requires"] == ["authenticated"]
    assert "actors" not in nodes["node.replay-token"]
    assert _by_id(out["controls"])["control.rate-limit"]["touchpoints"] == ["src/api/routes.py", "src/api/limits.py"]
    assert _by_id(out["goals"])["goal.forge-ticket"]["assets"] == ["asset.ticket", "asset.document"]
    # an interior node gains an attack block, which the reference check then refuses
    assert "attack" in nodes["node.egress"]
    assert any("has children and an attack block" in e for e in engine.reference_errors(out))
    _, _, errors = engine.apply_patch(model, {"append": {"nodes": {"node.replay-token": {"bogus": [1]}}}})
    assert errors and "not a field of nodes" in errors[0]
    _, _, errors = engine.apply_patch(model, {"append": {"controls": {"control.rate-limit": {"touchpoints": "x"}}}})
    assert errors and "both sides must be lists" in errors[0]
