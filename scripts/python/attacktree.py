#!/usr/bin/env python3
"""AttackTree engine — deterministic core for the Spec Kit AttackTree extension.

Subcommands
  paths           Resolve repo root, feature directory and artifact paths
  init            Create an empty attack-tree.yaml for a feature
  seed            Derive assets and candidate goals from an Open Threat Model (OTM) file
  validate        Validate a tree against the schema, reference rules and tree structure
  merge           Merge an LLM-produced tree into the existing one (stable ids, human fields kept);
                  --patch applies a partial document keyed by id instead of a complete one
  fmt             Normalise an agent-written incoming, patch, or verdicts file before merge or converge-apply
  rehash          Re-record the spec.md/plan.md/OTM hashes after an edit that left the tree valid
  record          Run a command once (or record a CI run) as evidence: security/records/CR-###-<time>.json
  baseline        init: write the project baseline at model.baseline (--link sets extends in feature trees)
  config          check | show | restore: configuration problems, the effective configuration, the reinstall backup
  render          Render attack-tree.md and the CR block inside spec.md
  check           Run gap checks A1–A18 (md | json | sarif), exit code reflects severity
  simulate        Attack paths per actor, residual risk, choke points, what-if roadmap, Monte Carlo
  converge-scan   Collect per-requirement evidence facts for the converge command
  converge-apply  Record verdicts, roll up control status, write the convergence report, append tasks

Semantics follow Schneier's attack trees: OR nodes take the best (most likely, cheapest) child,
AND nodes need every child (likelihoods multiply, costs add). Leaves are attack vectors rated with
complexity, cost and likelihood and feasible only for actors whose capabilities suffice. Controls
attached to a node scale the likelihood of everything below it. Only the standard library plus
PyYAML are required; schema validation is built in, so a tree validates the same on every machine.
"""
from __future__ import annotations

import argparse
import copy
import datetime as _dt
import fnmatch
import hashlib
import json
import math
import os
import random
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

try:
    import yaml
except ImportError:  # pragma: no cover
    # 69 (EX_UNAVAILABLE), as the wrappers use it: distinct from check's 1/2, simulate's 1 and converge's 1/3.
    sys.stderr.write("attacktree: missing dependencies: PyYAML is not installed for this Python "
                     "(python3 -m pip install 'pyyaml>=6,<7', or run through attacktree.sh, which can use uv)\n")
    sys.exit(69)

VERSION = "0.2.0"  # extension.version in extension.yml
EXT_ROOT = Path(__file__).resolve().parent.parent.parent
SCHEMA_PATH = EXT_ROOT / "schemas" / "attack-tree.schema.json"
PROFILES_DIR = EXT_ROOT / "profiles"

MODEL_FILE = "attack-tree.yaml"
RENDER_FILE = "attack-tree.md"
SECURITY_DIR = "security"
INCOMING_FILE = "incoming-attack-tree.yaml"
PATCH_FILE = "incoming-attack-tree.patch.yaml"
BEGIN_MARK = "<!-- attacktree:begin -->"
END_MARK = "<!-- attacktree:end -->"
MANAGED_BLOCK_RE = re.compile(r"<!-- [a-z0-9-]+:begin -->.*?<!-- [a-z0-9-]+:end -->\n*", re.S)

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
STATUS_SETS = {
    "none": set(),
    "current": {"implemented", "verified"},
    "verified": {"verified"},
    "planned": {"planned", "implemented", "verified"},
    "all": {"proposed", "planned", "implemented", "verified"},
}
EVIDENCE_FOR_METHOD = {"test": "lab-validated", "scan": "lab-validated", "simulation": "lab-validated",
                       "ci": "regression-tested", "review": "design-reviewed", "manual": "end-to-end-validated",
                       "evidence": "lab-validated"}
EVIDENCE_LEVELS = ["assumed", "design-reviewed", "lab-validated", "end-to-end-validated", "regression-tested"]
# Requirement methods whose proof is a recorded run under security/records/, not a test file.
RECORD_METHODS = ("scan", "simulation", "ci")

# A tasks.md checkbox line: `- [ ] T001 …`, also `- [x]`, `- [~]` (in progress, counts as open),
# bold ids (`**T001**`), and inserted ids with a letter suffix (`T006a`).
TASK_RE = re.compile(r"^\s*-\s*\[( |x|X|~)\]\s*\*{0,2}(T\d{3,}[a-z]?)\*{0,2}(?![\w*])(.*)$")
TASK_NUM_RE = re.compile(r"\bT(\d{3,})[a-z]?\b")
CR_RE = re.compile(r"\bCR-\d{3,}\b")
CR_TAG_RE = re.compile(r"\[((?:CR-\d{3,})(?:\s*,\s*CR-\d{3,})*)\]")  # [CR-001] or [CR-001, CR-002]; prose mentions do not count

KEY_ORDER = {
    "root": ["attacktree", "project", "actors", "assets", "goals", "nodes", "controls", "requirements",
             "verification", "decisions"],
    "generic": ["id", "name", "type", "description", "statement", "priority", "parent", "gate", "impact", "zone",
                "archetype", "capabilities", "motivation", "classification", "attack", "actors", "complexity", "cost",
                "likelihood", "likelihood_range", "requires", "detectability", "references", "kind", "nodes", "effect",
                "bypass_rate", "probabilistic", "assets", "controls", "acceptance", "tasks", "links", "touchpoints",
                "validation", "requirement", "method", "evidence", "result", "verdict", "justification", "verified_at",
                "verified_by", "commit", "worktree", "worktree_digest", "evidence_sha256", "target", "status", "owner",
                "rationale", "expires", "decided_at", "retired_reason", "source", "notes"],
}


# --------------------------------------------------------------------------- utilities

def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def today() -> _dt.date:
    return _dt.datetime.now(_dt.timezone.utc).date()


def normalize_dates(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: normalize_dates(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [normalize_dates(i) for i in obj]
    if isinstance(obj, _dt.datetime):
        return obj.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    if isinstance(obj, _dt.date):
        return obj.isoformat()
    return obj


def load_yaml(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as fh:
            return normalize_dates(yaml.safe_load(fh) or {})
    except yaml.YAMLError as exc:
        raise SystemExit(
            f"attacktree: YAML parse error in {path}: {exc}\n"
            "Hint: quote any scalar that contains ': ', '#', or starts with '[' — e.g. "
            "name: \"[NEEDS CLARIFICATION: is the admin API reachable from the internet?]\"") from None


def order_keys(obj: Any, order: List[str]) -> Any:
    if isinstance(obj, dict):
        known = [k for k in order if k in obj]
        rest = sorted(k for k in obj if k not in order)
        return {k: order_keys(obj[k], KEY_ORDER["generic"]) for k in known + rest}
    if isinstance(obj, list):
        return [order_keys(i, KEY_ORDER["generic"]) for i in obj]
    return obj


def sort_entities(model: Dict[str, Any]) -> Dict[str, Any]:
    for key in ("actors", "assets", "goals", "nodes", "controls", "requirements", "verification", "decisions"):
        items = model.get(key)
        if isinstance(items, list):
            model[key] = sorted(items, key=lambda i: str(i.get("id", "")))
    ts = model.get("attacktree") or {}
    if isinstance(ts.get("sources"), list):
        ts["sources"] = sorted(ts["sources"], key=lambda i: str(i.get("path", "") if isinstance(i, dict) else i))
    return model


def dump_yaml(model: Dict[str, Any]) -> str:
    ordered = order_keys(sort_entities(copy.deepcopy(model)), KEY_ORDER["root"])
    return yaml.safe_dump(ordered, sort_keys=False, allow_unicode=True, width=110, default_flow_style=False)


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def git(args: List[str], cwd: Path) -> Optional[str]:
    try:
        out = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=False)
        return out.stdout.strip() if out.returncode == 0 else None
    except OSError:
        return None


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_yaml(path: Path) -> Tuple[Any, Optional[str]]:
    """(document, None), or (None, first line of the parse error): for callers that report a bad file instead of
    stopping on it."""
    try:
        return load_yaml(path), None
    except SystemExit as exc:
        return None, str(exc).splitlines()[0]


# Planning files: their drift is A11's business, and converge writes into them, so they never make a tree "modified".
PLANNING_PREFIXES = ("specs/", ".specify/")
MAX_LISTED_CHANGES = 50


def worktree_state(repo: Path) -> Dict[str, Any]:
    """HEAD and how the working tree differs from it. Tracked changes and non-ignored untracked files count;
    ignored files and planning files under specs/ and .specify/ do not. `digest` identifies the exact modified tree
    (paths and contents), so a later run can tell whether it judges the same code."""
    head = git(["rev-parse", "--short", "HEAD"], repo)
    # Porcelain paths are relative to the git top level; the project may be a subdirectory of it (a monorepo).
    prefix = git(["rev-parse", "--show-prefix"], repo) or ""
    try:
        out = subprocess.run(["git", "-C", str(repo), "status", "--porcelain=v1", "-z", "--untracked-files=all",
                              "--no-renames", "--", "."], capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        out = None
    if head is None or out is None or out.returncode != 0:
        return {"commit": head, "dirty": False, "changed": [], "digest": None, "git": head is not None}
    paths = (entry[3:] for entry in out.stdout.decode("utf-8", "surrogateescape").split("\0") if len(entry) > 3)
    paths = (p[len(prefix):] if prefix and p.startswith(prefix) else p for p in paths)
    changed = sorted({p for p in paths if not p.startswith(PLANNING_PREFIXES)})
    if not changed:
        return {"commit": head, "dirty": False, "changed": [], "digest": None, "git": True}
    h = hashlib.sha256()
    for rel in changed:
        f = repo / rel
        h.update(rel.encode("utf-8", "surrogateescape") + b"\0")
        h.update((sha256_file(f) if f.is_file() else "deleted").encode() + b"\n")
    return {"commit": head, "dirty": True, "changed": changed, "digest": "sha256:" + h.hexdigest(), "git": True}


def describe_worktree(state: Dict[str, Any]) -> str:
    """`54c4118` (clean) or base `54c4118`, working tree modified (3 paths, sha256:abcd1234…)."""
    base = f"`{state.get('commit') or 'no commit'}`"
    if not state.get("dirty"):
        return base + (" (clean)" if state.get("commit") else "")
    n = state.get("count", len(state.get("changed") or []))
    return f"base {base}, working tree modified ({n} path{'s' if n != 1 else ''}, {str(state.get('digest'))[:19]}…)"


def md_escape(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")
    return s or "item"


# --------------------------------------------------------------------------- paths & config

def find_repo_root(start: Path) -> Path:
    cur = start.resolve()
    for candidate in [cur, *cur.parents]:
        if (candidate / ".specify").is_dir() or (candidate / ".git").exists():
            return candidate
    return cur


FEATURE_SOURCE = {"how": "none"}


def feature_paths(repo: Path) -> Dict[str, Path]:
    """Feature directory name → path. A directory under `specs/` with a spec.md or attack-tree.yaml is a feature;
    one without (`specs/archive/`) is a group whose children are features. A top-level feature wins a name clash."""
    specs = repo / "specs"
    out: Dict[str, Path] = {}
    if not specs.is_dir():
        return out
    groups = []
    for d in sorted(specs.iterdir()):
        if not d.is_dir() or d.name.startswith("."):
            continue
        if (d / "spec.md").exists() or (d / MODEL_FILE).exists():
            out[d.name] = d
        else:
            groups.append(d)
    for g in groups:
        for d in sorted(g.iterdir()):
            if d.is_dir() and ((d / "spec.md").exists() or (d / MODEL_FILE).exists()):
                out.setdefault(d.name, d)
    return out


ARCHIVE_GROUPS = {"archive", "archived"}


def is_archived(repo: Path, feature: Path) -> bool:
    """A feature under specs/archive/ (or specs/archived/)."""
    try:
        parts = feature.resolve().relative_to((repo / "specs").resolve()).parts
    except ValueError:
        return False
    return len(parts) > 1 and parts[0].lower() in ARCHIVE_GROUPS


def _feature_at(repo: Path, value: str, origin: str) -> Path:
    p = Path(value)
    p = p if p.is_absolute() else repo / p
    if not p.is_dir():
        raise SystemExit(f"attacktree: {origin} names {value}, which does not exist; fix it or pass --feature-dir")
    return p


def resolve_feature_dir(repo: Path, explicit: Optional[str]) -> Optional[Path]:
    """Resolution order: --feature-dir, $SPECIFY_FEATURE_DIRECTORY, .specify/feature.json (Spec Kit's own order),
    then $SPECIFY_FEATURE, the git branch name, and the newest spec. A directory named by the first three must
    exist; the engine never falls back past it. Archived features are only selected by name."""
    if explicit:
        FEATURE_SOURCE["how"] = "--feature-dir"
        return _feature_at(repo, explicit, "--feature-dir")
    env_dir = os.environ.get("SPECIFY_FEATURE_DIRECTORY")
    if env_dir:
        FEATURE_SOURCE["how"] = "SPECIFY_FEATURE_DIRECTORY"
        return _feature_at(repo, env_dir, "SPECIFY_FEATURE_DIRECTORY")
    fj = repo / ".specify" / "feature.json"
    if fj.exists():
        try:
            value = (json.loads(fj.read_text(encoding="utf-8")) or {}).get("feature_directory")
        except (ValueError, AttributeError) as exc:
            raise SystemExit(f"attacktree: {fj} is not valid JSON ({exc})") from None
        if value:
            FEATURE_SOURCE["how"] = "feature.json"
            return _feature_at(repo, str(value), ".specify/feature.json")
    known = {n: d for n, d in feature_paths(repo).items() if not is_archived(repo, d)}
    env = os.environ.get("SPECIFY_FEATURE")
    if env and env in known:
        FEATURE_SOURCE["how"] = "SPECIFY_FEATURE"
        return known[env]
    branch = git(["rev-parse", "--abbrev-ref", "HEAD"], repo)
    if branch and branch in known:
        FEATURE_SOURCE["how"] = "git-branch"
        return known[branch]
    candidates = sorted((d for d in known.values() if (d / "spec.md").exists()),
                        key=lambda d: d.stat().st_mtime, reverse=True)
    if candidates:
        FEATURE_SOURCE["how"] = "newest-spec"
        return candidates[0]
    return None


def deep_update(base: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    for k, v in incoming.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            deep_update(base[k], v)
        else:
            base[k] = v
    return base


CONFIG_DIR = Path(".specify") / "extensions" / "attacktree"
CONFIG_FILES = ("attacktree-config.yml", "attacktree-config.local.yml")
# Spec Kit's `extension remove` keeps the configuration here; `add` then writes a fresh template.
CONFIG_BACKUP = Path(".specify") / "extensions" / ".backup" / "attacktree" / "attacktree-config.yml"
SCENARIOS = ("none", "current", "verified", "planned", "all")
# Every configuration key: a tuple of allowed values, a type, or a nested mapping.
CONFIG_SCHEMA: Dict[str, Any] = {
    "profiles": list, "enforcement": ("warn", "strict"),
    "risk": {"block_on": list, "scenario": SCENARIOS, "max_paths": int},
    "simulation": {"iterations": int, "seed": int, "likelihood_spread": (int, float)},
    "risk_acceptance": {"require_owner": bool, "max_duration_days": int},
    "model": {"baseline": (str, type(None)), "otm": (str, type(None)), "write_requirements_to_spec": bool,
              "render_markdown": bool, "diagram": ("mermaid", "none")},
    "verification": {"test_command": str, "evidence_markers": list, "test_dirs": list, "test_patterns": list},
}
REMOVED_CONFIG = {
    "verification.scanners": "0.2.0: record a scanner or micro-simulation run with "
                             "`attacktree.sh record --requirement CR-### -- <command>`",
}


def load_config(repo: Path, strict: bool = True) -> Dict[str, Any]:
    """Manifest defaults, then the configuration files, then SPECKIT_ATTACKTREE_* variables. With strict=False an
    unparsable configuration file is skipped (paths and `config check` report it) instead of stopping the engine."""
    cfg: Dict[str, Any] = {}
    ext_manifest = EXT_ROOT / "extension.yml"
    if ext_manifest.exists():
        cfg = copy.deepcopy((load_yaml(ext_manifest).get("config") or {}).get("defaults") or {})
    for name in CONFIG_FILES:
        p = repo / CONFIG_DIR / name
        if p.exists():
            doc = load_yaml(p) if strict else read_yaml(p)[0]
            if isinstance(doc, dict):
                deep_update(cfg, doc)
    prefix = "SPECKIT_ATTACKTREE_"
    for key, value in os.environ.items():
        if key.startswith(prefix):
            name = key[len(prefix):].lower()
            if name == "enforcement":
                cfg["enforcement"] = value
            elif name == "profiles":
                cfg["profiles"] = [v.strip() for v in value.split(",") if v.strip()]
            elif name == "scenario":
                cfg.setdefault("risk", {})["scenario"] = value
    return cfg


def config_key_problems(doc: Any, where: str) -> List[Tuple[str, str, str]]:
    """(dotted key, summary, recommendation) for unknown, removed, and mistyped keys of one configuration file."""
    out: List[Tuple[str, str, str]] = []
    if doc is None:
        return out
    if not isinstance(doc, dict):
        return [("<root>", f"{where} is not a mapping", "Rewrite it from config-template.yml")]

    def walk(node: Dict[str, Any], schema: Dict[str, Any], prefix: str) -> None:
        for key, value in node.items():
            dotted = f"{prefix}{key}"
            if dotted in REMOVED_CONFIG:
                out.append((dotted, f"`{dotted}` in {where} was removed in {REMOVED_CONFIG[dotted]}; it has no effect",
                            f"Delete `{dotted}`"))
                continue
            if key not in schema:
                known = ", ".join(sorted(schema))
                out.append((dotted, f"Unknown key `{dotted}` in {where}; it has no effect",
                            f"Delete it or fix the spelling (known keys here: {known})"))
                continue
            rule = schema[key]
            if isinstance(rule, dict):
                if isinstance(value, dict):
                    walk(value, rule, dotted + ".")
                elif value is not None:
                    out.append((dotted, f"`{dotted}` in {where} must be a mapping", f"Write `{dotted}:` with sub-keys"))
            elif isinstance(rule, tuple) and all(isinstance(x, str) for x in rule):
                if value not in rule:
                    out.append((dotted, f"`{dotted}: {value}` in {where} is not one of {', '.join(rule)}",
                                f"Use one of {', '.join(rule)}"))
            else:
                types = rule if isinstance(rule, tuple) else (rule,)
                ok = isinstance(value, types) and not (bool not in types and isinstance(value, bool))
                if not ok:
                    names = " or ".join("null" if t is type(None) else t.__name__ for t in types)
                    out.append((dotted, f"`{dotted}` in {where} must be {names}, not {type(value).__name__}",
                                f"Fix the value of `{dotted}`"))
    walk(doc, CONFIG_SCHEMA, "")
    return out


def config_problems(repo: Path, cfg: Dict[str, Any], model: Optional[Dict[str, Any]] = None) -> List[Tuple[str, str, str, str]]:
    """(severity, location, summary, recommendation): configuration that is silently ignored or that contradicts the
    repository. Read by `check` (A17), `paths`, and `config check`."""
    out: List[Tuple[str, str, str, str]] = []
    for name in CONFIG_FILES:
        f = repo / CONFIG_DIR / name
        if not f.exists():
            continue
        rel = (CONFIG_DIR / name).as_posix()
        doc, err = read_yaml(f)
        if err:
            out.append(("high", rel, f"{rel} is not valid YAML; the engine stops on it ({err})", "Fix the YAML syntax"))
            continue
        out += [("low", rel, summary, rec) for _, summary, rec in config_key_problems(doc, rel)]
    cfg_rel = (CONFIG_DIR / CONFIG_FILES[0]).as_posix()
    known = {f.stem for f in PROFILES_DIR.glob("*.yaml")}
    profiles = cfg.get("profiles")
    for prof in profiles if isinstance(profiles, list) else []:
        if prof not in known:
            out.append(("medium", cfg_rel, f"Profile `{prof}` does not exist; its scales and proposals are not applied",
                        f"Use one of {', '.join(sorted(known))}"))
    scenario = (cfg.get("risk") or {}).get("scenario")
    if scenario is not None and scenario not in SCENARIOS:
        out.append(("medium", cfg_rel, f"risk.scenario `{scenario}` is not a scenario; the simulation uses `current`",
                    f"Use one of {', '.join(SCENARIOS)} (SPECKIT_ATTACKTREE_SCENARIO overrides it too)"))
    base = (cfg.get("model") or {}).get("baseline")
    if isinstance(base, str) and base and not (repo / base).exists() and not ((model or {}).get("attacktree") or {}).get("extends"):
        out.append(("low", cfg_rel, f"model.baseline names {base}, which does not exist; feature trees get "
                                    "`extends: null` and inherit nothing",
                    "Run `attacktree.sh baseline init --link` to create it, or set `model.baseline: null`"))
    otm = (cfg.get("model") or {}).get("otm")
    if isinstance(otm, str) and otm and Path(otm).is_absolute():
        out.append(("low", cfg_rel, f"model.otm is an absolute path ({otm}); it only resolves on this machine",
                    "Give it relative to the feature directory or the repository"))
    markers = (cfg.get("verification") or {}).get("evidence_markers")
    if isinstance(markers, list) and markers and specs_ignored(repo):
        out.append(("low", cfg_rel, "verification.evidence_markers asks tests to carry planning ids, but git ignores "
                                    "specs/, so the ids would point at files nobody else has",
                    "Remove evidence_markers (unset means none while specs/ is ignored) or set it to []"))
    backup, live = repo / CONFIG_BACKUP, repo / CONFIG_DIR / CONFIG_FILES[0]
    template = EXT_ROOT / "config-template.yml"
    if backup.exists() and live.exists() and template.exists() and same_text(live, template):
        (old_doc, err), (new_doc, _) = read_yaml(backup), read_yaml(live)
        if err:
            out.append(("low", CONFIG_BACKUP.as_posix(), f"The configuration backup is not valid YAML ({err})",
                        "Fix or delete it; `config restore` cannot use it"))
        old, new = flatten_config(old_doc or {}), flatten_config(new_doc or {})
        differ = sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k)) if not err else []
        if differ:
            out.append(("medium", cfg_rel, "attacktree-config.yml is the fresh template a reinstall wrote; your previous "
                                           f"configuration in {CONFIG_BACKUP.as_posix()} differs in "
                                           + ", ".join(f"`{k}`" for k in differ),
                        "Run `attacktree.sh config restore` to bring it back (removed keys are reported afterwards)"))
    return out


def same_text(a: Path, b: Path) -> bool:
    """Equal content regardless of line endings (a Windows checkout or copy may turn LF into CRLF)."""
    try:
        return a.read_bytes().replace(b"\r\n", b"\n") == b.read_bytes().replace(b"\r\n", b"\n")
    except OSError:
        return False


def flatten_config(doc: Any, prefix: str = "") -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if isinstance(doc, dict):
        for k, v in doc.items():
            if isinstance(v, dict):
                out.update(flatten_config(v, f"{prefix}{k}."))
            else:
                out[f"{prefix}{k}"] = v
    return out


def load_profiles(names: Iterable[str]) -> List[Dict[str, Any]]:
    out = []
    for n in names:
        p = PROFILES_DIR / f"{n}.yaml"
        if p.exists():
            out.append(load_yaml(p))
    return out


DEFAULT_SCALES: Dict[str, Any] = {
    "skill": ["novice", "intermediate", "advanced", "expert"],
    "resources": ["minimal", "moderate", "substantial", "extensive"],
    "access": ["external", "user", "insider", "privileged"],
    "risk_appetite": ["low", "medium", "high"],
    "complexity": {"trivial": {"skill": "novice", "likelihood": 90}, "low": {"skill": "novice", "likelihood": 75},
                   "medium": {"skill": "intermediate", "likelihood": 50}, "high": {"skill": "advanced", "likelihood": 30},
                   "extreme": {"skill": "expert", "likelihood": 10}},
    "cost_tiers": {"minimal": 1000, "moderate": 25000, "substantial": 250000, "extensive": None},
    "requires": {},
    "control_effect": {"low": 0.25, "medium": 0.5, "high": 0.8, "eliminates": 1.0},
    "control_cost": {"low": 1, "medium": 3, "high": 9},
    "impact_classes": ["business", "customer", "data", "compliance", "safety"],
    "impact_levels": ["low", "medium", "high", "critical"],
    "impact_weight": {"low": 1, "medium": 2, "high": 4, "critical": 8},
    "likelihood_levels": {"low": 0, "medium": 15, "high": 40, "very-high": 70},
    "risk_matrix": {
        "very-high": {"low": "medium", "medium": "high", "high": "critical", "critical": "critical"},
        "high": {"low": "low", "medium": "medium", "high": "high", "critical": "critical"},
        "medium": {"low": "low", "medium": "medium", "high": "medium", "critical": "high"},
        "low": {"low": "low", "medium": "low", "high": "medium", "critical": "high"},
    },
}


def scales_of(profiles: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The default profile's scales are always the base; the first active profile declaring `scales` overlays them."""
    out = copy.deepcopy(DEFAULT_SCALES)
    base = PROFILES_DIR / "default.yaml"
    if base.exists():
        deep_update(out, copy.deepcopy(load_yaml(base).get("scales") or {}))
    for prof in profiles:
        if prof.get("scales"):
            deep_update(out, copy.deepcopy(prof["scales"]))
            break
    return out


def rank(scale: List[str], value: Optional[str]) -> int:
    return scale.index(value) if value in scale else -1


def likelihood_level(value: float, scales: Dict[str, Any]) -> str:
    levels = scales["likelihood_levels"]
    lvl = "low"
    for name in ("low", "medium", "high", "very-high"):
        if value >= levels.get(name, DEFAULT_SCALES["likelihood_levels"][name]):
            lvl = name
    return lvl


def impact_level(goal: Dict[str, Any], scales: Dict[str, Any]) -> str:
    imp = goal.get("impact")
    order = scales["impact_levels"]
    if isinstance(imp, str):
        return imp if imp in order else "medium"
    if isinstance(imp, dict) and imp:
        return max((v for v in imp.values() if v in order), key=lambda v: order.index(v), default="medium")
    return "medium"


def risk_level(likelihood: float, impact: str, scales: Dict[str, Any]) -> str:
    if likelihood <= 0:
        return "low"  # no path gets through: the goal is impossible, whatever it would cost
    return scales["risk_matrix"].get(likelihood_level(likelihood, scales), {}).get(impact, "low")


class Paths:
    def __init__(self, repo: Path, feature: Optional[Path], otm: Optional[str] = None):
        self.repo = repo
        self.feature = feature
        self.spec = feature / "spec.md" if feature else None
        self.plan = feature / "plan.md" if feature else None
        self.tasks = feature / "tasks.md" if feature else None
        self.model = feature / MODEL_FILE if feature else None
        self.render = feature / RENDER_FILE if feature else None
        self.security = feature / SECURITY_DIR if feature else None
        # Optional Open Threat Model file (config model.otm), relative to the feature directory or the repository
        self.otm: Optional[Path] = None
        if otm:
            cand = Path(otm)
            if cand.is_absolute():
                self.otm = cand
            elif feature and (feature / cand).exists():
                self.otm = feature / cand
            else:
                self.otm = repo / cand
        self.constitution = repo / ".specify" / "memory" / "constitution.md"

    def as_dict(self) -> Dict[str, Any]:
        def s(p: Optional[Path]) -> Optional[str]:
            return str(p) if p else None
        return {
            "REPO_ROOT": str(self.repo),
            "FEATURE_DIR": s(self.feature),
            "SPEC": s(self.spec), "PLAN": s(self.plan), "TASKS": s(self.tasks),
            "MODEL": s(self.model), "RENDER": s(self.render), "SECURITY_DIR": s(self.security),
            "OTM": s(self.otm), "CONSTITUTION": s(self.constitution),
            "EXISTS": {k: bool(p and p.exists()) for k, p in
                       (("spec", self.spec), ("plan", self.plan), ("tasks", self.tasks), ("model", self.model),
                        ("otm", self.otm), ("constitution", self.constitution))},
            "FEATURE_SOURCE": FEATURE_SOURCE["how"],
            "EXTENSION_ROOT": str(EXT_ROOT),
        }


def repo_of(args: argparse.Namespace) -> Path:
    """An explicit --repo is used as given; otherwise the nearest directory with .specify/ or .git above cwd."""
    explicit = getattr(args, "repo", None)
    return Path(explicit).resolve() if explicit else find_repo_root(Path.cwd())


def get_paths(args: argparse.Namespace, cfg: Optional[Dict[str, Any]] = None) -> Paths:
    repo = repo_of(args)
    cfg = cfg if cfg is not None else load_config(repo, strict=False)
    feature = resolve_feature_dir(repo, getattr(args, "feature_dir", None))
    if feature is not None:
        print(f"feature: {feature_label(repo, feature)} (from {FEATURE_SOURCE['how']})", file=sys.stderr)
    return Paths(repo, feature, (cfg.get("model") or {}).get("otm") or None)


def feature_label(repo: Path, feature: Path) -> str:
    try:
        return feature.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return str(feature)


# --------------------------------------------------------------------------- model helpers

def empty_model(project_id: str, name: str, profiles: List[str], baseline: Optional[str]) -> Dict[str, Any]:
    return {
        "attacktree": {"version": "0.2", "generated": now_iso(), "profiles": list(profiles), "extends": baseline,
                       "sources": [], "exclusions": []},
        "project": {"id": project_id, "name": name},
        "actors": [], "assets": [], "goals": [], "nodes": [], "controls": [], "requirements": [],
        "verification": [], "decisions": [],
    }


def load_model(path: Path) -> Dict[str, Any]:
    model = load_yaml(path)
    if not isinstance(model, dict):
        raise SystemExit(f"attacktree: {path} is not a mapping")
    return model


def baseline_path(model: Dict[str, Any], model_path: Path) -> Optional[Path]:
    """Where `attacktree.extends` points: relative to the tree (what init writes), else to the repository root."""
    ext = (model.get("attacktree") or {}).get("extends")
    if not ext:
        return None
    p = Path(str(ext))
    if p.is_absolute():
        return p
    near = (model_path.parent / p).resolve()
    if near.exists():
        return near
    return (find_repo_root(model_path.parent) / p).resolve()


def _inside_repo(p: Path, model_path: Path) -> bool:
    return p.resolve().is_relative_to(find_repo_root(model_path.parent).resolve())


def load_baseline(model: Dict[str, Any], model_path: Path) -> Optional[Dict[str, Any]]:
    p = baseline_path(model, model_path)
    if not p or not p.exists() or not _inside_repo(p, model_path):
        return None
    data = load_yaml(p)
    return data if isinstance(data, dict) else None


def baseline_missing(model: Dict[str, Any], model_path: Path) -> List[str]:
    p = baseline_path(model, model_path)
    if p and not _inside_repo(p, model_path):
        return [f"attacktree.extends names {model['attacktree']['extends']}, which is outside the repository; "
                "a baseline must live in the project"]
    if p and not p.exists():
        return [f"attacktree.extends names {model['attacktree']['extends']}, which does not exist "
                "(create it with `attacktree.sh baseline init`, or set extends: null)"]
    return []


ENTITY_LISTS = ("actors", "assets", "goals", "nodes", "controls", "requirements", "verification", "decisions")
HISTORY_LISTS = ("verification", "decisions")


def merged_view(model: Dict[str, Any], baseline: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Union of baseline and feature tree for reference resolution; the feature wins on id clash."""
    if not baseline:
        return model
    view = copy.deepcopy(model)
    for key in ENTITY_LISTS:
        ids = {i.get("id") for i in view.get(key) or [] if isinstance(i, dict)}
        for item in baseline.get(key) or []:
            if isinstance(item, dict) and item.get("id") not in ids:
                view.setdefault(key, []).append(item)
    return view


def baseline_conflicts(model: Dict[str, Any], baseline: Optional[Dict[str, Any]]) -> List[str]:
    """Feature requirements that reuse a baseline CR id: the clash would silently replace the baseline requirement
    in the merged view and re-point the baseline's references."""
    if not baseline:
        return []
    base_ids = set(index_by_id(baseline.get("requirements")))
    clashes = sorted(set(index_by_id(model.get("requirements"))) & base_ids)
    if not clashes:
        return []
    highest = max((int(m.group(1)) for i in base_ids if (m := re.match(r"CR-(\d+)$", str(i)))), default=0)
    return [f"requirements[{rid}] redefines baseline requirement {rid}; feature CR ids continue after the "
            f"baseline's highest (CR-{highest:03d})" for rid in clashes]


def index_by_id(items: Optional[List[Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    return {i["id"]: i for i in (items or []) if isinstance(i, dict) and "id" in i}


def strip_managed_blocks(text: str) -> str:
    """Remove every extension-managed block so no extension's render counts as drift."""
    return MANAGED_BLOCK_RE.sub("", text)


def source_hash(path: Path) -> str:
    """Content hash used for drift detection, stable across platforms: universal newlines, every extension-managed
    block removed from Markdown, trailing newlines trimmed."""
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".md":
        text = strip_managed_blocks(text)
    return hashlib.sha256(text.rstrip("\n").encode("utf-8")).hexdigest()


HEADING_RE = re.compile(r"^(#{1,3})\s+(.+?)\s*#*\s*$")
# Spec sections whose edits change wording, not what is modelled: drift there is a rehash candidate.
WORDING_SECTION_RE = re.compile(r"requirement|scenario|stor(?:y|ies)|acceptance|success|criteria|edge case|"
                                r"clarification|assumption|overview|summary|testing|notes", re.I)


def section_hashes(path: Path) -> Dict[str, str]:
    """Short hash per Markdown heading (levels 1–3, outside code fences), keyed `Parent › Child`; text before the
    first heading is `(top)`. Same normalisation as `source_hash`."""
    text = strip_managed_blocks(path.read_text(encoding="utf-8"))
    sections: Dict[str, List[str]] = {"(top)": []}
    trail: List[str] = []
    current, fence = "(top)", False
    for line in text.splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            fence = not fence
        m = None if fence else HEADING_RE.match(line)
        if m:
            level = len(m.group(1))
            trail = trail[:level - 1] + [re.sub(r"\s*\*\([^)]*\)\*$", "", m.group(2))]  # Spec Kit's *(mandatory)*
            name = " › ".join(t for t in trail[1:] or trail)  # the document title is not part of the path
            current = name
            n = 2
            while current in sections:
                current = f"{name} ({n})"
                n += 1
            sections[current] = []
        else:
            sections[current].append(line)
    return {k: hashlib.sha256("\n".join(v).strip().encode("utf-8")).hexdigest()[:16]
            for k, v in sections.items() if k != "(top)" or "".join(v).strip()}


def sources_for(paths: Paths) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for p in (paths.spec, paths.plan, paths.otm):
        if p and p.exists():
            entry: Dict[str, Any] = {"path": p.name, "sha256": source_hash(p)}
            if p.suffix == ".md":
                entry["sections"] = section_hashes(p)
            out.append(entry)
    return out


def recorded_sources(model: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Recorded `attacktree.sources` by path. Malformed entries are skipped: A1 reports them."""
    return {s["path"]: s for s in (model.get("attacktree") or {}).get("sources") or []
            if isinstance(s, dict) and s.get("path")}


def section_changes(recorded: Dict[str, Any], current: Dict[str, Any]) -> Optional[List[str]]:
    """Changed, added (+), and removed (−) section names, or None when the record predates section hashes."""
    old, new = recorded.get("sections"), current.get("sections")
    if not isinstance(old, dict) or not isinstance(new, dict):
        return None
    return ([k for k in new if k in old and new[k] != old[k]] + [f"+{k}" for k in new if k not in old]
            + [f"−{k}" for k in old if k not in new])


def drift_advice(path: str, changes: Optional[List[str]], feature_dir: str) -> str:
    rehash = f"`attacktree.sh rehash --feature-dir {feature_dir}`"
    if not path.endswith(".md"):
        return (f"Re-run the model command (the OTM file changed: seed again and compare goals); if the edit touches "
                f"nothing the tree links to, run {rehash}")
    if changes is None:
        return ("Re-run the model command; if you reviewed the edit and it changes no asset, attack path, actor, or "
                f"control, run {rehash} (it also starts tracking sections)")
    if path == "spec.md" and changes and all(WORDING_SECTION_RE.search(c.lstrip("+−")) and "entit" not in c.lower()
                                            for c in changes):
        return (f"Only wording sections changed: if the edit adds no asset, actor, entry point, or attack path, run "
                f"{rehash}; otherwise re-run the model command")
    return ("Re-run the model command" + (" with --from-plan" if path == "plan.md" else "")
            + f"; if you reviewed the edit and it changes nothing modelled, run {rehash}")


def source_drift(paths: Paths, model: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Sources that changed since the tree recorded them, with the changed sections and what to do."""
    records = recorded_sources(model)
    out = []
    for src in sources_for(paths):
        rec = records.get(src["path"]) or {}
        if rec.get("sha256") == src["sha256"]:
            continue
        if not rec.get("sha256"):
            out.append({"path": src["path"], "sections": None, "never_hashed": True,
                        "advice": "never hashed: re-run the model command, or `attacktree.sh rehash` if the tree "
                                  "already accounts for it"})
            continue
        changes = section_changes(rec, src)
        out.append({"path": src["path"], "sections": changes, "never_hashed": False,
                    "advice": drift_advice(src["path"], changes, feature_label(paths.repo, paths.feature))})
    return out


def active(items: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    return [i for i in items or [] if i.get("status") != "retired"]


# --------------------------------------------------------------------------- tree structure

class Tree:
    """Structural view of goals and nodes: children, leaves, ancestors, cycle detection."""

    def __init__(self, view: Dict[str, Any]):
        all_goals = index_by_id(view.get("goals"))
        all_nodes = index_by_id(view.get("nodes"))
        self.errors: List[str] = []
        # a retired goal or node takes its whole subtree with it
        retired = {i for i, g in all_goals.items() if g.get("status") == "retired"}
        retired |= {i for i, n in all_nodes.items() if n.get("status") == "retired"}
        self.goal_of: Dict[str, Optional[str]] = {}
        for nid in sorted(all_nodes):
            root, chain = self._root(nid, all_nodes, all_goals)
            self.goal_of[nid] = root
            if any(x in retired for x in chain) or root in retired:
                retired.add(nid)
        self.goals = {i: g for i, g in all_goals.items() if i not in retired}
        self.nodes = {i: n for i, n in all_nodes.items() if i not in retired}
        self.children: Dict[str, List[str]] = {}
        for nid in sorted(self.nodes):
            self.children.setdefault(self.nodes[nid].get("parent"), []).append(nid)

    def _root(self, nid: str, nodes: Dict[str, Dict[str, Any]], goals: Dict[str, Dict[str, Any]]) -> Tuple[Optional[str], List[str]]:
        seen: List[str] = []
        cur: Optional[str] = nid
        while cur is not None and cur in nodes:
            if cur in seen:
                self.errors.append(f"node {nid} is part of a parent cycle: {' -> '.join(seen + [cur])}")
                return None, seen
            seen.append(cur)
            cur = nodes[cur].get("parent")
        if cur in goals:
            return cur, seen
        if cur is not None and cur not in nodes:
            self.errors.append(f"node {nid} parent chain reaches unknown id '{cur}'")
        return None, seen

    def is_leaf(self, nid: str) -> bool:
        return nid in self.nodes and not self.children.get(nid)

    def gate(self, nid: str) -> str:
        item = self.goals.get(nid) or self.nodes.get(nid) or {}
        return "and" if item.get("gate") == "and" else "or"

    def ancestors(self, nid: str) -> List[str]:
        out: List[str] = []
        cur = self.nodes.get(nid, {}).get("parent")
        while cur in self.nodes:
            out.append(cur)
            cur = self.nodes[cur].get("parent")
        if cur in self.goals:
            out.append(cur)
        return out

    def leaves_under(self, root: str) -> List[str]:
        out: List[str] = []
        stack = list(self.children.get(root, []))
        while stack:
            n = stack.pop()
            if self.is_leaf(n):
                out.append(n)
            else:
                stack.extend(self.children.get(n, []))
        return sorted(out)


# --------------------------------------------------------------------------- validation

# The schema uses a small subset of JSON Schema 2020-12. The engine validates that subset itself, so the result
# never depends on which Python packages a machine has; tests pin the subset (SCHEMA_KEYWORDS) to the schema.
SCHEMA_KEYWORDS = {"$schema", "$id", "$defs", "$ref", "title", "description", "type", "properties", "required",
                   "additionalProperties", "items", "pattern", "enum", "minLength", "minimum", "maximum", "minItems",
                   "maxItems", "minProperties", "oneOf"}
_JSON_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}
_SCHEMA_CACHE: Dict[str, Any] = {}


def load_schema() -> Dict[str, Any]:
    if "schema" not in _SCHEMA_CACHE:
        _SCHEMA_CACHE["schema"] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return _SCHEMA_CACHE["schema"]


def _type_ok(value: Any, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    t = _JSON_TYPES.get(name)
    return t is not None and isinstance(value, t) and not (name != "boolean" and isinstance(value, bool))


def _validate_node(value: Any, node: Dict[str, Any], root: Dict[str, Any], path: List[str], errors: List[str]) -> None:
    loc = "/".join(path) or "<root>"
    if "$ref" in node:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            raise ValueError(f"unsupported $ref {ref}")
        target: Any = root
        for part in ref[2:].split("/"):
            target = target[part]
        _validate_node(value, target, root, path, errors)
    if "oneOf" in node:
        passing = 0
        for option in node["oneOf"]:
            sub: List[str] = []
            _validate_node(value, option, root, path, sub)
            passing += not sub
        if passing != 1:
            errors.append(f"{loc}: {value!r} is not valid under {'any' if not passing else 'exactly one'} of the given schemas")
            return
    if "type" in node:
        types = node["type"] if isinstance(node["type"], list) else [node["type"]]
        if not any(_type_ok(value, t) for t in types):
            errors.append(f"{loc}: {value!r} is not of type {' or '.join(repr(t) for t in types)}")
            return
    if "enum" in node and value not in node["enum"]:
        errors.append(f"{loc}: {value!r} is not one of {node['enum']}")
    if isinstance(value, str):
        if "minLength" in node and len(value) < node["minLength"]:
            errors.append(f"{loc}: {value!r} is shorter than {node['minLength']}")
        if "pattern" in node and not re.search(node["pattern"], value):
            errors.append(f"{loc}: {value!r} does not match {node['pattern']!r}")
    if _type_ok(value, "number"):
        if "minimum" in node and value < node["minimum"]:
            errors.append(f"{loc}: {value!r} is less than the minimum of {node['minimum']}")
        if "maximum" in node and value > node["maximum"]:
            errors.append(f"{loc}: {value!r} is greater than the maximum of {node['maximum']}")
    if isinstance(value, list):
        if "minItems" in node and len(value) < node["minItems"]:
            errors.append(f"{loc}: {value!r} should be non-empty" if node["minItems"] == 1
                          else f"{loc}: needs at least {node['minItems']} items")
        if "maxItems" in node and len(value) > node["maxItems"]:
            errors.append(f"{loc}: has more than {node['maxItems']} items")
        if "items" in node:
            for i, item in enumerate(value):
                _validate_node(item, node["items"], root, path + [str(i)], errors)
    if isinstance(value, dict):
        if "minProperties" in node and len(value) < node["minProperties"]:
            errors.append(f"{loc}: needs at least {node['minProperties']} properties")
        for key in node.get("required") or []:
            if key not in value:
                errors.append(f"{loc}: {key!r} is a required property")
        props = node.get("properties") or {}
        extra = node.get("additionalProperties", True)
        for key, item in value.items():
            if key in props:
                _validate_node(item, props[key], root, path + [str(key)], errors)
            elif extra is False:
                hint = " (an unquoted ': ' or ',' in flow style?)" if item is None else ""
                errors.append(f"{loc}: additional property {key!r} is not allowed{hint}")
            elif isinstance(extra, dict):
                _validate_node(item, extra, root, path + [str(key)], errors)


def schema_validate(model: Any) -> List[str]:
    """Validate against schemas/attack-tree.schema.json with the engine's own validator (same result everywhere)."""
    if not isinstance(model, dict):
        return ["<root>: the tree is not a mapping"]
    schema = load_schema()
    errors: List[str] = []
    _validate_node(model, schema, schema, [], errors)
    return errors


GWT_COMMA_RE = re.compile(r"^\s*given\b[\s:]*(?P<given>.+?),\s*when\b[\s:]*(?P<when>.+?),\s*then\b[\s:]*(?P<then>.+?)\s*$",
                          re.I | re.S)
GWT_RE = re.compile(r"^\s*given\b[\s:]*(?P<given>.+?)[,;]?\s+when\b[\s:]*(?P<when>.+?)[,;]?\s+then\b[\s:]*(?P<then>.+?)\s*$",
                    re.I | re.S)


def normalize_acceptance(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Split acceptance scenarios written as one sentence ("Given …, when …, then …") into {given, when, then}.
    A string that does not follow the form is left for the schema to reject."""
    def fix(items: Any) -> Any:
        if not isinstance(items, list):
            return items
        out = []
        for ac in items:
            m = (GWT_COMMA_RE.match(ac) or GWT_RE.match(ac)) if isinstance(ac, str) else None
            out.append({k: m.group(k).strip() for k in ("given", "when", "then")} if m else ac)
        return out
    for r in doc.get("requirements") or []:
        if isinstance(r, dict) and "acceptance" in r:
            r["acceptance"] = fix(r["acceptance"])
    append = doc.get("append")
    for r in ((append.get("requirements") or {}).values() if isinstance(append, dict) and isinstance(append.get("requirements"), dict) else []):
        if isinstance(r, dict) and "acceptance" in r:
            r["acceptance"] = fix(r["acceptance"])
    return doc


def reference_errors(view: Dict[str, Any], scales: Optional[Dict[str, Any]] = None) -> List[str]:
    errs: List[str] = []
    actors = index_by_id(view.get("actors"))
    assets = index_by_id(view.get("assets"))
    goals = index_by_id(view.get("goals"))
    nodes = index_by_id(view.get("nodes"))
    controls = index_by_id(view.get("controls"))
    reqs = index_by_id(view.get("requirements"))
    targets = set(goals) | set(nodes)

    def need(ref: Any, table: Dict[str, Any], where: str, kind: str) -> None:
        if ref is not None and ref not in table:
            errs.append(f"{where} references unknown {kind} '{ref}'")

    for g in view.get("goals") or []:
        for a in g.get("assets") or []:
            need(a, assets, f"goal {g.get('id')}", "asset")
    for n in view.get("nodes") or []:
        where = f"node {n.get('id')}"
        if n.get("parent") not in targets:
            errs.append(f"{where} parent '{n.get('parent')}' is not a known goal or node")
        for a in (n.get("attack") or {}).get("actors") or []:
            need(a, actors, where, "actor")
        if scales:
            for tag in (n.get("attack") or {}).get("requires") or []:
                if tag not in (scales.get("requires") or {}):
                    errs.append(f"{where} attack.requires tag '{tag}' is not defined by the profile")
    for c in view.get("controls") or []:
        where = f"control {c.get('id')}"
        for t in c.get("nodes") or []:
            if t not in targets:
                errs.append(f"{where} is attached to unknown node or goal '{t}'")
        for t in c.get("effects") or {}:
            if t not in (c.get("nodes") or []):
                errs.append(f"{where} has an effect for '{t}' but is not attached to it")
        for r in c.get("requirements") or []:
            need(r, reqs, where, "requirement")
    for r in view.get("requirements") or []:
        for c in r.get("controls") or []:
            need(c, controls, f"requirement {r.get('id')}", "control")
    for v in view.get("verification") or []:
        need(v.get("requirement"), reqs, f"verification {v.get('id')}", "requirement")
    for d in view.get("decisions") or []:
        if d.get("target") not in targets:
            errs.append(f"decision {d.get('id')} target '{d.get('target')}' is not a known goal or node")
    tree = Tree(view)
    errs += tree.errors
    for nid, n in tree.nodes.items():
        if tree.children.get(nid) and n.get("attack"):
            errs.append(f"node {nid} has children and an attack block; attack vectors are leaves")
    return errs


# --------------------------------------------------------------------------- tasks & spec parsing

def parse_tasks(path: Optional[Path]) -> List[Dict[str, Any]]:
    if not path or not path.exists():
        return []
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = TASK_RE.match(line)
        if not m:
            continue
        done, tid, rest = m.group(1).lower() == "x", m.group(2), m.group(3)
        tagged = {cr for group in CR_TAG_RE.findall(rest) for cr in CR_RE.findall(group)}
        out.append({"id": tid, "done": done, "line": n, "text": rest.strip(), "crs": sorted(tagged),
                    "mentions": sorted(set(CR_RE.findall(rest)) - tagged)})
    return out


def tasks_for_requirement(tasks: List[Dict[str, Any]], req: Dict[str, Any]) -> List[Dict[str, Any]]:
    declared = set(req.get("tasks") or [])
    rid = req.get("id")
    return [t for t in tasks if t["id"] in declared or rid in t["crs"]]


TEST_TASK_RE = re.compile(r"\b(?:tests?|testing|tested|specs?|fuzz(?:ing|er)?|property[- ]based|e2e|"
                          r"end-to-end|assert(?:s|ion)?|red[- ]team(?:ing)?|eval(?:uation)?s?)\b", re.I)


def is_test_task(text: str, cfg: Dict[str, Any]) -> bool:
    """A task that writes or extends a test: it says so, or it names a test source."""
    if TEST_TASK_RE.search(text):
        return True
    dirs, pats = test_dir_parts(cfg), test_patterns(cfg)
    return any(is_test_path(Path(evidence_path(m.group(1))).parts, dirs, pats)
               for m in PATH_TOKEN_RE.finditer(text.replace("\\", "/")))


# --------------------------------------------------------------------------- simulation

def active_decisions(view: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Decisions whose expiry has not passed; expired ones protect nothing."""
    return [d for d in view.get("decisions") or [] if str(d.get("expires", "0000")) >= str(today())]


def control_factor(control: Dict[str, Any], scales: Dict[str, Any], node: Optional[str] = None) -> float:
    """Fraction of the attached node's likelihood that survives the control (1.0 = no effect).

    A measured `bypass_rate` wins; otherwise `effects[node]` (per-node level) or the control's `effect`.
    """
    if control.get("bypass_rate") is not None:
        return max(0.0, min(1.0, float(control["bypass_rate"]) / 100.0))
    level = (control.get("effects") or {}).get(node) if node else None
    eff = scales["control_effect"].get(level or control.get("effect") or "medium", 0.5)
    return max(0.0, 1.0 - float(eff))


def active_control_ids(view: Dict[str, Any], scenario: str, apply: Iterable[str] = (), remove: Iterable[str] = ()) -> Set[str]:
    statuses = STATUS_SETS.get(scenario, STATUS_SETS["current"])
    ids = {c["id"] for c in view.get("controls") or [] if (c.get("status") or "proposed") in statuses}
    ids |= {a for a in apply if a}
    ids -= set(remove)
    rejected = {c["id"] for c in view.get("controls") or [] if c.get("status") == "rejected"}
    return ids - rejected


def leaf_feasible(leaf: Dict[str, Any], actor: Dict[str, Any], scales: Dict[str, Any]) -> bool:
    at = leaf.get("attack") or {}
    if at.get("actors") and actor["id"] not in at["actors"]:
        return False
    caps = actor.get("capabilities") or {}
    # a missing capability is unconstrained (check A15 reports unrated or partially rated actors)
    cx = scales["complexity"].get(at.get("complexity") or "medium") or {}
    need_skill = cx.get("skill") if isinstance(cx, dict) else None
    if need_skill and caps.get("skill") and rank(scales["skill"], caps["skill"]) < rank(scales["skill"], need_skill):
        return False
    cost = at.get("cost")
    if isinstance(cost, (int, float)) and caps.get("resources"):
        for tier in scales["resources"]:
            bound = scales["cost_tiers"].get(tier)
            if bound is None or cost <= bound:
                if rank(scales["resources"], caps["resources"]) < rank(scales["resources"], tier):
                    return False
                break
    for tag in at.get("requires") or []:
        for cap, minimum in (scales["requires"].get(tag) or {}).items():
            if caps.get(cap) and rank(scales.get(cap, []), caps[cap]) < rank(scales.get(cap, []), minimum):
                return False
    return True


def base_likelihood(leaf: Dict[str, Any], scales: Dict[str, Any]) -> float:
    at = leaf.get("attack") or {}
    if at.get("likelihood") is not None:
        return float(at["likelihood"])
    cx = scales["complexity"].get(at.get("complexity") or "medium") or {}
    return float(cx.get("likelihood", 50)) if isinstance(cx, dict) else 50.0


class SimContext:
    def __init__(self, view: Dict[str, Any], scales: Dict[str, Any], controls: Set[str], max_paths: int,
                 leaf_overrides: Optional[Dict[str, float]] = None, factor_overrides: Optional[Dict[str, float]] = None):
        self.view = view
        self.decided_nodes = {d.get("target") for d in active_decisions(view) if str(d.get("target", "")).startswith("node.")}
        self.scales = scales
        self.tree = Tree(view)
        self.actors = active(view.get("actors"))
        self.controls = index_by_id(view.get("controls"))
        self.active = controls
        self.max_paths = max_paths
        self.truncated: Set[str] = set()
        self.leaf_overrides = leaf_overrides or {}
        self.factor_overrides = factor_overrides or {}
        self.by_node: Dict[str, List[str]] = {}
        for cid in sorted(controls):
            c = self.controls.get(cid)
            if c:
                for t in c.get("nodes") or []:
                    self.by_node.setdefault(t, []).append(cid)

    def factor_at(self, nid: str) -> float:
        f = 1.0
        for cid in self.by_node.get(nid, []):
            base = control_factor(self.controls[cid], self.scales, nid)
            if cid in self.factor_overrides and 0.0 < base < 1.0:
                base = max(0.0, min(1.0, base + self.factor_overrides[cid]))  # sampled jitter, per node effect kept
            f *= base
        return f

    def weight(self, actors: Set[str]) -> float:
        """Occurrence of the most active actor able to run the path (1.0 when actors carry no occurrence)."""
        if not actors or "*" in actors:
            return 1.0
        best = 0.0
        for a in self.actors:
            if a["id"] in actors:
                occ = a.get("occurrence")
                best = max(best, (float(occ) / 100.0) if isinstance(occ, (int, float)) else 1.0)
        return best

    def feasible_actors(self, leaf: Dict[str, Any]) -> Set[str]:
        if not self.actors:
            return {"*"}
        return {a["id"] for a in self.actors if leaf_feasible(leaf, a, self.scales)}


def _prune(paths: List[Dict[str, Any]], ctx: SimContext, nid: str) -> List[Dict[str, Any]]:
    """Cap the path list while keeping, for every actor, that actor's most likely paths (so a parent AND never
    loses the paths its actor intersection needs)."""
    if len(paths) <= ctx.max_paths:
        return paths
    ctx.truncated.add(nid)
    keep: Dict[int, Dict[str, Any]] = {}
    for actor in sorted({a for p in paths for a in p["actors"]}):
        mine = sorted((p for p in paths if actor in p["actors"]), key=lambda p: (-p["raw_likelihood"], p["cost"], p["leaves"]))
        for p in mine[: ctx.max_paths]:
            keep[id(p)] = p
    return list(keep.values())


def _combine_and(groups: List[List[Dict[str, Any]]], ctx: SimContext, nid: str) -> List[Dict[str, Any]]:
    result: Optional[List[Dict[str, Any]]] = None
    for group in groups:
        if result is None:
            result = [dict(p) for p in group]
            continue
        combos: List[Dict[str, Any]] = []
        for p in result:
            for q in group:
                actors = set(p["actors"]) & set(q["actors"])
                if not actors:
                    continue
                raw = p["raw_likelihood"] * q["raw_likelihood"] / 100.0
                combos.append({"leaves": sorted(set(p["leaves"]) | set(q["leaves"])), "nodes": sorted(set(p["nodes"]) | set(q["nodes"])),
                               "likelihood": raw, "raw_likelihood": raw, "cost": p["cost"] + q["cost"], "actors": actors})
        result = _prune(combos, ctx, nid)
        if not result:
            return []
    return result or []


def evaluate(ctx: SimContext, nid: str) -> Dict[str, Any]:
    """Returns {feasible, likelihood (0–100), cost, paths[]} for a goal or node id.

    Path `likelihood` is the actor-weighted value the tree reports; `raw_likelihood` is before the
    strongest feasible actor's occurrence weight is applied.
    """
    tree = ctx.tree
    if tree.is_leaf(nid):
        leaf = tree.nodes[nid]
        if leaf.get("status") == "needs-clarification":
            # an open question, not a rated step: the rest of the tree is evaluated without it
            return {"feasible": False, "unknown": True, "likelihood": 0.0, "cost": None, "paths": [], "assumed": [nid]}
        if not leaf.get("attack"):
            return {"feasible": False, "likelihood": 0.0, "cost": None, "paths": []}
        actors = ctx.feasible_actors(leaf)
        if not actors:
            return {"feasible": False, "likelihood": 0.0, "cost": None, "paths": []}
        raw = ctx.leaf_overrides.get(nid, base_likelihood(leaf, ctx.scales)) * ctx.factor_at(nid)
        lk = raw * ctx.weight(actors)
        cost = int((leaf.get("attack") or {}).get("cost") or 0)
        paths = [{"leaves": [nid], "nodes": [nid], "likelihood": lk, "raw_likelihood": raw, "cost": cost, "actors": actors}]
        return {"feasible": True, "likelihood": lk, "cost": cost, "paths": paths}

    if nid in tree.nodes and tree.nodes[nid].get("status") == "needs-clarification":
        return {"feasible": False, "unknown": True, "likelihood": 0.0, "cost": None, "paths": [], "assumed": [nid]}
    kids = [evaluate(ctx, k) for k in tree.children.get(nid, [])]
    assumed = sorted({a for k in kids for a in k.get("assumed", [])})
    rated = [k for k in kids if not k.get("unknown")]        # unknown subtrees are left out of the gate
    feasible_kids = [k for k in rated if k["feasible"]]
    gate = tree.gate(nid)
    if kids and not rated:
        return {"feasible": False, "unknown": True, "likelihood": 0.0, "cost": None, "paths": [], "assumed": assumed}
    if not kids or (gate == "and" and len(feasible_kids) != len(rated)) or (gate == "or" and not feasible_kids):
        return {"feasible": False, "likelihood": 0.0, "cost": None, "paths": [], "assumed": assumed}
    factor = ctx.factor_at(nid)
    if gate == "or":
        paths = [dict(p) for k in feasible_kids for p in k["paths"]]
        lk = max(k["likelihood"] for k in feasible_kids)
        cost = min(k["cost"] for k in feasible_kids if k["cost"] is not None)
    else:
        paths = _combine_and([k["paths"] for k in feasible_kids], ctx, nid)
        if not paths:
            return {"feasible": False, "likelihood": 0.0, "cost": None, "paths": []}
    for p in paths:
        p["raw_likelihood"] *= factor
        p["likelihood"] = p["raw_likelihood"] * ctx.weight(p["actors"])
        p["nodes"] = sorted(set(p["nodes"]) | {nid})
    paths = _prune(paths, ctx, nid)
    paths.sort(key=lambda p: (-p["likelihood"], p["cost"], p["leaves"]))
    lk = max(p["likelihood"] for p in paths)
    cost = min(p["cost"] for p in paths)
    return {"feasible": True, "likelihood": lk, "cost": cost, "paths": paths, "assumed": assumed}


def goal_snapshot(ctx: SimContext, gid: str) -> Dict[str, Any]:
    goal = ctx.tree.goals[gid]
    res = evaluate(ctx, gid)
    scales = ctx.scales
    imp = impact_level(goal, scales)
    paths = res["paths"]
    n = len(paths)
    all_nodes = [set(p["nodes"]) - {gid} for p in paths]
    choke = sorted(set.intersection(*all_nodes)) if all_nodes else []
    leaf_stats: Dict[str, Dict[str, float]] = {}
    for p in paths:
        for l in p["leaves"]:
            st = leaf_stats.setdefault(l, {"count": 0, "lk": 0.0})
            st["count"] += 1
            st["lk"] += p["likelihood"]
    achilles = sorted(
        ({"node": l, "paths": int(st["count"]), "share": st["count"] / n, "criticality": (st["count"] / n) * (st["lk"] / st["count"])}
         for l, st in leaf_stats.items()),
        key=lambda x: (-x["criticality"], x["node"]))[:5]
    per_actor = {}
    actor_ids = [a["id"] for a in ctx.actors] or ["*"]
    for aid in actor_ids:
        ap = [p for p in paths if aid in p["actors"]]
        if ap:
            w = ctx.weight({aid})
            ml = max(ap, key=lambda p: (p["raw_likelihood"] * w, -p["cost"]))
            ch = min(ap, key=lambda p: (p["cost"], -p["raw_likelihood"]))
            per_actor[aid] = {"paths": len(ap), "likelihood": round(ml["raw_likelihood"] * w, 1), "most_likely": ml["leaves"],
                              "cheapest": ch["leaves"], "cheapest_cost": ch["cost"]}
    under = {gid} | {n for n, g in ctx.tree.goal_of.items() if g == gid}
    strongest = max(per_actor.items(), key=lambda kv: (kv[1]["likelihood"], kv[0]), default=(None, None))
    lk = round(res["likelihood"] if res["feasible"] else 0.0, 1)
    unknown = bool(res.get("unknown"))
    uncontrolled = [p for p in paths if not any(ctx.by_node.get(x) for x in p["nodes"])]
    accepted = [p for p in paths if any(x in ctx.decided_nodes for x in p["nodes"])]
    undecided_lk = round(max((p["likelihood"] for p in paths if p not in accepted), default=0.0), 1)
    return {
        "id": gid, "name": goal.get("name"), "impact": imp, "feasible": res["feasible"], "unknown": unknown,
        "assumed": res.get("assumed", []),
        "likelihood": lk, "likelihood_level": "unknown" if unknown else likelihood_level(lk, scales),
        "risk": "unknown" if unknown else (risk_level(lk, imp, scales) if res["feasible"] else "low"),
        "accepted_paths": len(accepted),
        "residual_risk": "unknown" if unknown else (risk_level(undecided_lk, imp, scales) if paths else "low"),
        "paths": [{"leaves": p["leaves"], "nodes": p["nodes"], "likelihood": round(p["likelihood"], 1),
                   "raw_likelihood": round(p["raw_likelihood"], 1), "cost": p["cost"],
                   "actors": sorted(p["actors"]),
                   "controls": sorted({c for x in p["nodes"] for c in ctx.by_node.get(x, [])}),
                   "accepted": p in accepted} for p in paths],
        "path_count": n, "truncated": bool(ctx.truncated & under),
        "choke_points": choke, "achilles_heels": achilles, "per_actor": per_actor,
        "strongest_actor": strongest[0],
        "most_likely_path": strongest[1]["most_likely"] if strongest[1] else [],
        "cheapest_path": min(paths, key=lambda p: (p["cost"], -p["likelihood"]))["leaves"] if paths else [],
        "cheapest_cost": min((p["cost"] for p in paths), default=None),
        "uncontrolled_paths": len(uncontrolled),
    }


def goal_likelihoods(view: Dict[str, Any], scales: Dict[str, Any], controls: Set[str], max_paths: int,
                     **kw: Any) -> Dict[str, float]:
    ctx = SimContext(view, scales, controls, max_paths, **kw)
    return {gid: evaluate(ctx, gid)["likelihood"] for gid in sorted(ctx.tree.goals)}


def goal_path_sums(view: Dict[str, Any], scales: Dict[str, Any], controls: Set[str], max_paths: int) -> Dict[str, float]:
    """Sum of path likelihoods per goal: what a control cuts even when it does not lower the goal's best path."""
    ctx = SimContext(view, scales, controls, max_paths)
    return {gid: sum(p["likelihood"] for p in evaluate(ctx, gid)["paths"]) for gid in sorted(ctx.tree.goals)}


def risk_weight(view: Dict[str, Any], scales: Dict[str, Any]) -> Dict[str, float]:
    return {g["id"]: float(scales["impact_weight"].get(impact_level(g, scales), 1)) for g in active(view.get("goals"))}


def pearson(xs: List[float], ys: List[float]) -> float:
    n = len(xs)
    if n < 2:
        return 0.0
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    syy = sum((y - my) ** 2 for y in ys)
    if sxx == 0 or syy == 0:
        return 0.0
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / math.sqrt(sxx * syy)


def monte_carlo(view: Dict[str, Any], scales: Dict[str, Any], controls: Set[str], cfg: Dict[str, Any]) -> Dict[str, Any]:
    sim_cfg = cfg.get("simulation") or {}
    iterations = int(sim_cfg.get("iterations", 2000) or 0)
    if iterations <= 0:
        return {"iterations": 0, "goals": {}}
    rng = random.Random(int(sim_cfg.get("seed", 42)))
    max_paths = int((cfg.get("risk") or {}).get("max_paths", 200))
    spread = float(sim_cfg.get("likelihood_spread", 15))
    tree = Tree(view)
    leaves = [n for n in sorted(tree.nodes) if tree.is_leaf(n) and tree.nodes[n].get("attack")]
    ctrl_index = index_by_id(view.get("controls"))
    prob_controls = [c for c in sorted(controls) if c in ctrl_index and ctrl_index[c].get("probabilistic")]
    samples: Dict[str, List[float]] = {gid: [] for gid in tree.goals}
    leaf_samples: Dict[str, List[float]] = {l: [] for l in leaves}
    for _ in range(iterations):
        lo_: Dict[str, float] = {}
        for l in leaves:
            at = tree.nodes[l].get("attack") or {}
            base = base_likelihood(tree.nodes[l], scales)
            rng_ = at.get("likelihood_range")
            lo, hi = (float(rng_[0]), float(rng_[1])) if rng_ else (max(0.0, base - spread), min(100.0, base + spread))
            mode = min(max(base, lo), hi)
            lo_[l] = rng.triangular(lo, hi, mode) if hi > lo else base
            leaf_samples[l].append(lo_[l])
        fo: Dict[str, float] = {c: rng.triangular(-0.15, 0.15, 0.0) for c in prob_controls}
        res = goal_likelihoods(view, scales, controls, max_paths, leaf_overrides=lo_, factor_overrides=fo)
        for gid, lk in res.items():
            samples[gid].append(lk)
    out: Dict[str, Any] = {}
    high_threshold = float(scales["likelihood_levels"].get("high", 40))
    for gid, xs in samples.items():
        if not xs:
            continue
        s = sorted(xs)
        drivers = sorted(((l, pearson(leaf_samples[l], xs)) for l in leaves if leaf_samples[l]),
                         key=lambda kv: (-kv[1], kv[0]))
        out[gid] = {"mean": round(sum(xs) / len(xs), 1), "p50": round(s[len(s) // 2], 1),
                    "p90": round(s[min(len(s) - 1, int(len(s) * 0.9))], 1),
                    "p_at_least_high": round(sum(1 for x in xs if x >= high_threshold) / len(xs), 3),
                    "drivers": [{"node": l, "correlation": round(r, 2)} for l, r in drivers if r > 0.05][:5]}
    return {"iterations": iterations, "seed": int(sim_cfg.get("seed", 42)), "spread": spread,
            "probabilistic_controls": prob_controls, "goals": out}


def simulate(view: Dict[str, Any], cfg: Dict[str, Any], scales: Dict[str, Any], scenario: Optional[str] = None,
             apply: Iterable[str] = (), remove: Iterable[str] = (), with_monte_carlo: bool = True) -> Dict[str, Any]:
    risk_cfg = cfg.get("risk") or {}
    scenario = scenario or risk_cfg.get("scenario") or "current"
    max_paths = int(risk_cfg.get("max_paths", 200))
    apply, remove = list(apply), list(remove)
    ctrl_index = index_by_id(view.get("controls"))
    unknown = [c for c in apply + remove if c not in ctrl_index]
    if unknown:
        raise SystemExit(f"attacktree: unknown control(s): {', '.join(unknown)}")
    rejected = [c for c in apply if ctrl_index[c].get("status") == "rejected"]
    if rejected:
        raise SystemExit(f"attacktree: cannot apply rejected control(s): {', '.join(rejected)}; change the status first")
    controls = active_control_ids(view, scenario, apply, remove)
    ctx = SimContext(view, scales, controls, max_paths)
    goals = [goal_snapshot(ctx, gid) for gid in sorted(ctx.tree.goals)]
    weights = risk_weight(view, scales)
    before = goal_likelihoods(view, scales, controls, max_paths)  # unrounded, so deltas compare like with like
    decided = {d.get("target"): d for d in active_decisions(view)}
    block_on = set(risk_cfg.get("block_on") or ["critical"])

    def total(lk: Dict[str, float]) -> float:
        return sum(weights.get(g, 1.0) * lk.get(g, 0.0) / 100.0 for g in weights)

    # what-if per inactive control, then a greedy roadmap
    what_if = []
    sums_before = goal_path_sums(view, scales, controls, max_paths)
    for cid in sorted(ctrl_index):
        c = ctrl_index[cid]
        if cid in controls or c.get("status") == "rejected":
            continue
        after = goal_likelihoods(view, scales, controls | {cid}, max_paths)
        delta = total(before) - total(after)
        sums_after = goal_path_sums(view, scales, controls | {cid}, max_paths)
        depth = sum(weights.get(g, 1.0) * (sums_before[g] - sums_after.get(g, 0.0)) / 100.0 for g in weights)
        cw = float(scales["control_cost"].get(c.get("cost") or "medium", 3))
        affected = sorted(g for g in before if after.get(g, 0) < before[g] - 1e-9)
        deepened = sorted(g for g in weights if sums_after.get(g, 0.0) < sums_before[g] - 1e-9)
        what_if.append({"control": cid, "name": c.get("name"), "status": c.get("status", "proposed"), "cost": c.get("cost", "medium"),
                        "risk_reduction": round(delta, 3), "depth_reduction": round(depth, 3), "efficiency": round(delta / cw, 4),
                        "goals": affected, "goals_deepened": deepened, "residual": {g: round(after[g], 1) for g in affected}})
    positive = [w["risk_reduction"] for w in what_if if w["risk_reduction"] > 0]
    median = sorted(positive)[len(positive) // 2] if positive else 0.0
    for w in what_if:
        cheap = float(scales["control_cost"].get(w["cost"], 3)) <= 3
        if w["risk_reduction"] <= 0 and w["depth_reduction"] > 0:
            w["class"] = "defence in depth"
        elif w["risk_reduction"] <= 0:
            w["class"] = "no effect"
        elif w["risk_reduction"] >= median and cheap:
            w["class"] = "quick win"
        elif w["risk_reduction"] >= median:
            w["class"] = "strategic"
        elif cheap:
            w["class"] = "fill-in"
        else:
            w["class"] = "deprioritize"
    what_if.sort(key=lambda w: (-w["efficiency"], -w["risk_reduction"], -w["depth_reduction"], w["control"]))

    roadmap = []
    cur = set(controls)
    cur_lk = dict(before)
    candidates = [w["control"] for w in what_if if w["risk_reduction"] > 0]
    for step in range(1, min(len(candidates), 10) + 1):
        best = None
        for cid in candidates:
            if cid in cur:
                continue
            after = goal_likelihoods(view, scales, cur | {cid}, max_paths)
            delta = total(cur_lk) - total(after)
            cw = float(scales["control_cost"].get(ctrl_index[cid].get("cost") or "medium", 3))
            if delta > 1e-9 and (best is None or delta / cw > best[1]):
                best = (cid, delta / cw, delta, after)
        if not best:
            break
        cid, eff, delta, after = best
        cur.add(cid)
        cur_lk = after
        roadmap.append({"step": step, "control": cid, "risk_reduction": round(delta, 3), "efficiency": round(eff, 4),
                        "residual": {g: {"likelihood": round(after[g], 1),
                                         "risk": risk_level(after[g], impact_level(ctx.tree.goals[g], scales), scales)}
                                     for g in sorted(after)}})

    # single points of failure among active controls
    spof = []
    for cid in sorted(controls):
        if cid not in ctrl_index:
            continue
        after = goal_likelihoods(view, scales, controls - {cid}, max_paths)
        raised = [g for g in before if RISK_ORDER[risk_level(after[g], impact_level(ctx.tree.goals[g], scales), scales)]
                  > RISK_ORDER[risk_level(before[g], impact_level(ctx.tree.goals[g], scales), scales)]]
        if raised:
            spof.append({"control": cid, "goals": raised, "without": {g: round(after[g], 1) for g in raised}})

    blocking = [g["id"] for g in goals if g["residual_risk"] in block_on and g["id"] not in decided]
    unknown_goals = [g["id"] for g in goals if g["unknown"]]
    by_risk: Dict[str, int] = {}
    for g in goals:
        by_risk[g["risk"]] = by_risk.get(g["risk"], 0) + 1
    result = {
        "scenario": scenario, "applied": apply, "removed": remove, "active_controls": sorted(controls),
        "block_on": sorted(block_on), "blocking_goals": blocking, "unknown_goals": unknown_goals, "decided_goals": sorted(decided),
        "goals": goals, "goals_by_risk": by_risk, "what_if": what_if, "roadmap": roadmap,
        "single_points_of_failure": spof, "truncated": sorted(ctx.truncated),
        "uncovered_choke_points": sorted({(g["id"], n) for g in goals for n in g["choke_points"] if not ctx.by_node.get(n)}),
    }
    result["uncovered_choke_points"] = [{"goal": g, "node": n} for g, n in result["uncovered_choke_points"]]
    if with_monte_carlo:
        result["monte_carlo"] = monte_carlo(view, scales, controls, cfg)
    return result


def simulation_md(sim: Dict[str, Any], feature: Optional[str]) -> str:
    L = [f"## AttackTree Simulation — {feature}", "",
         f"Scenario: `{sim['scenario']}` · Active controls: {len(sim['active_controls'])}"
         + (f" · Applied: {', '.join(f'`{c}`' for c in sim['applied'])}" if sim["applied"] else "")
         + (f" · Removed: {', '.join(f'`{c}`' for c in sim['removed'])}" if sim["removed"] else ""), ""]
    L += ["### Goals", "", "| Goal | Impact | Likelihood | Risk | Strongest actor | Paths | Uncontrolled | Choke points | Most likely path |",
          "|---|---|---|---|---|---|---|---|---|"]
    for g in sim["goals"]:
        acc = f" ({g['accepted_paths']} accepted)" if g.get("accepted_paths") else ""
        L.append(f"| `{g['id']}` | {g['impact']} | {g['likelihood']} ({g['likelihood_level']}) | **{g['risk']}** | "
                 f"{g['strongest_actor'] or '—'} | {g['path_count']}{' (truncated)' if g['truncated'] else ''}{acc} | {g['uncontrolled_paths']} | "
                 f"{', '.join(f'`{c}`' for c in g['choke_points']) or '—'} | {' + '.join(f'`{l}`' for l in g['most_likely_path']) or '—'} |")
    L.append("")
    if sim["blocking_goals"]:
        L.append(f"**Blocking** (risk in {', '.join(sim['block_on'])} without an unexpired decision): "
                 + ", ".join(f"`{g}`" for g in sim["blocking_goals"]))
        L.append("")
    if sim["unknown_goals"]:
        L.append("**Unknown** (every path runs through an open question; answer it before rating): "
                 + ", ".join(f"`{g}`" for g in sim["unknown_goals"]))
        L.append("")
    assumed = sorted({(g["id"], n) for g in sim["goals"] for n in g["assumed"] if not g["unknown"]})
    if assumed:
        L.append("Evaluated without these open questions (needs-clarification nodes): "
                 + ", ".join(f"`{n}` ({g})" for g, n in assumed))
        L.append("")
    for g in sim["goals"]:
        if not g["paths"]:
            continue
        L += [f"### Paths — `{g['id']}`", "", "| # | Leaves | Likelihood | Cost | Feasible for | Controls on path |", "|---|---|---|---|---|---|"]
        for i, p in enumerate(g["paths"][:10], 1):
            L.append(f"| P{i} | {' + '.join(f'`{l}`' for l in p['leaves'])}{' (accepted)' if p.get('accepted') else ''} | {p['likelihood']} | {p['cost']} | "
                     f"{', '.join(p['actors'])} | {', '.join(f'`{c}`' for c in p['controls']) or '— none —'} |")
        if len(g["paths"]) > 10:
            L.append(f"| … | {len(g['paths']) - 10} more paths | | | | |")
        if g["achilles_heels"]:
            L.append("")
            L.append("Achilles heels: " + ", ".join(f"`{a['node']}` ({a['paths']}/{g['path_count']} paths)" for a in g["achilles_heels"]))
        L.append("")
    if sim["uncovered_choke_points"]:
        L += ["### Uncovered choke points", "", "Every feasible path to the goal crosses this node and no control is attached to it in this scenario:", ""]
        for u in sim["uncovered_choke_points"]:
            L.append(f"- `{u['goal']}` → `{u['node']}`")
        L.append("")
    if sim["single_points_of_failure"]:
        L += ["### Single points of failure", "", "Removing this control alone raises a goal's risk level:", ""]
        for s in sim["single_points_of_failure"]:
            L.append(f"- `{s['control']}` protects {', '.join(f'`{g}`' for g in s['goals'])} (likelihood without it: "
                     + ", ".join(f"{g} {v}" for g, v in s["without"].items()) + ")")
        L.append("")
    if sim["what_if"]:
        L += ["### What-if: inactive controls", "",
              "Risk reduction lowers a goal's best path; depth reduction cuts alternative paths the attacker would take once the best one is closed.", "",
              "| Rank | Control | Status | Cost | Risk reduction | Depth reduction | Efficiency | Class | Goals |", "|---|---|---|---|---|---|---|---|---|"]
        for i, w in enumerate(sim["what_if"], 1):
            L.append(f"| {i} | `{w['control']}` | {w['status']} | {w['cost']} | {w['risk_reduction']} | {w['depth_reduction']} | {w['efficiency']} | {w['class']} | "
                     f"{', '.join(f'`{g}`' for g in (w['goals'] or w['goals_deepened'])) or '—'} |")
        L.append("")
    if sim["roadmap"]:
        L += ["### Roadmap (greedy, most risk reduction per cost first)", "", "| Step | Control | Risk reduction | Residual risk per goal |", "|---|---|---|---|"]
        for r in sim["roadmap"]:
            L.append(f"| {r['step']} | `{r['control']}` | {r['risk_reduction']} | "
                     + ", ".join(f"{g} {v['likelihood']} ({v['risk']})" for g, v in r["residual"].items()) + " |")
        L.append("")
    mc = sim.get("monte_carlo") or {}
    if mc.get("iterations"):
        L += [f"### Monte Carlo ({mc['iterations']} iterations, seed {mc['seed']}, ±{mc['spread']} points"
              + (f", probabilistic controls: {', '.join(f'`{c}`' for c in mc['probabilistic_controls'])}" if mc.get("probabilistic_controls") else "") + ")", "",
              "| Goal | Mean | P50 | P90 | P(≥ high) | Drivers |", "|---|---|---|---|---|---|"]
        for gid, m in sorted(mc["goals"].items()):
            L.append(f"| `{gid}` | {m['mean']} | {m['p50']} | {m['p90']} | {m['p_at_least_high']} | "
                     + (", ".join(f"`{d['node']}` ({d['correlation']})" for d in m["drivers"]) or "—") + " |")
        L.append("")
    if sim["truncated"]:
        L.append(f"Path enumeration truncated at `risk.max_paths` under: {', '.join(f'`{t}`' for t in sim['truncated'])}.")
        L.append("")
    return "\n".join(L)


# --------------------------------------------------------------------------- checks

class Finding:
    def __init__(self, check: str, severity: str, location: str, summary: str, recommendation: str):
        self.check, self.severity, self.location, self.summary, self.recommendation = (
            check, severity, location, summary, recommendation)

    def as_dict(self) -> Dict[str, str]:
        return {"check": self.check, "severity": self.severity, "location": self.location,
                "summary": self.summary, "recommendation": self.recommendation}


CHECK_NAMES = {
    "A1": "Schema validation", "A2": "Dangling reference or broken tree", "A3": "Goal without attack path",
    "A4": "Attack vector without rating", "A5": "Degenerate gate", "A6": "Uncontrolled feasible path",
    "A7": "Control without requirement", "A8": "Requirement without task", "A9": "Requirement without verification",
    "A10": "Incomplete or expired decision", "A11": "Source drift", "A12": "Control status without evidence",
    "A13": "Link to unknown OTM entity", "A14": "Node needs clarification", "A15": "Actor without capabilities",
    "A16": "Path enumeration truncated", "A17": "Configuration problem",
    "A18": "Bare CR id in source shared by several features",
}


def run_checks(paths: Paths, cfg: Dict[str, Any]) -> Tuple[List[Finding], Dict[str, Any]]:
    findings: List[Finding] = []
    if not paths.model or not paths.model.exists():
        findings.append(Finding("A1", "critical", MODEL_FILE, "attack-tree.yaml is missing", "Run the model command first"))
        return findings, {}
    model = load_model(paths.model)
    loc = MODEL_FILE
    for e in schema_validate(model):
        findings.append(Finding("A1", "critical", loc, f"Schema: {e}", "Fix the tree structure"))
    baseline = load_baseline(model, paths.model)
    view = merged_view(model, baseline)
    profiles = load_profiles((model.get("attacktree") or {}).get("profiles") or cfg.get("profiles") or ["default"])
    scales = scales_of(profiles)
    for e in reference_errors(view, scales):
        findings.append(Finding("A2", "critical", loc, e, "Point the reference at an existing id or add the entity"))
    for e in baseline_conflicts(model, baseline):
        findings.append(Finding("A2", "critical", loc, e, "Renumber the feature requirement (and its tags in tasks.md and tests)"))
    for e in baseline_missing(model, paths.model):
        findings.append(Finding("A2", "critical", loc, e, "Point extends at the project baseline"))
    structural = any(f.check in ("A1", "A2") for f in findings)

    tree = Tree(view)
    ctrl_by_node: Dict[str, List[str]] = {}
    for c in view.get("controls") or []:
        if c.get("status") != "rejected":
            for t in c.get("nodes") or []:
                ctrl_by_node.setdefault(t, []).append(c["id"])
    decided = {d.get("target"): d for d in active_decisions(view)}
    reqs_by_ctrl: Dict[str, List[str]] = {}
    for r in view.get("requirements") or []:
        for c in r.get("controls") or []:
            reqs_by_ctrl.setdefault(c, []).append(r["id"])
    for c in view.get("controls") or []:
        for r in c.get("requirements") or []:
            reqs_by_ctrl.setdefault(c["id"], []).append(r)

    # A3 goals without nodes, A14 clarification nodes, A4/A5 node ratings and gates
    for g in active(model.get("goals")):
        if not tree.children.get(g["id"]):
            findings.append(Finding("A3", "medium", f"{loc}#{g['id']}", f"Goal '{g['id']}' has no attack path modelled",
                                    "Add nodes under the goal or retire it with a reason"))
        elif g.get("gate") == "and" and len(tree.children.get(g["id"], [])) == 1:
            findings.append(Finding("A5", "low", f"{loc}#{g['id']}", f"Goal '{g['id']}' has a single child; its AND gate is meaningless",
                                    "Add the missing step or make the goal an OR"))
    for n in active(model.get("nodes")):
        nid = n["id"]
        if n.get("status") == "needs-clarification":
            findings.append(Finding("A14", "medium", f"{loc}#{nid}", f"Node '{nid}' needs clarification: {n.get('name', '')}",
                                    "Resolve the question in the spec (clarify command), then re-run the model command"))
            continue
        if tree.is_leaf(nid):
            at = n.get("attack") or {}
            missing = [k for k in ("actors", "complexity") if not at.get(k)]
            if not n.get("attack") or missing:
                findings.append(Finding("A4", "high", f"{loc}#{nid}",
                                        f"Attack vector '{nid}' is missing {', '.join(missing) if missing else 'its attack block'}",
                                        "Rate the leaf: actors, complexity, likelihood, cost, requires"))
        elif len(tree.children.get(nid, [])) == 1:
            findings.append(Finding("A5", "low", f"{loc}#{nid}", f"Node '{nid}' has a single child; its {tree.gate(nid).upper()} gate is meaningless",
                                    "Merge the node with its child or add the missing alternative or step"))

    # A6 uncontrolled feasible paths (any non-rejected control counts)
    if not structural:
        try:
            sim = simulate(view, cfg, scales, scenario="all", with_monte_carlo=False)
        except SystemExit:
            sim = None
        for g in (sim or {}).get("goals", []):
            if g["truncated"]:
                findings.append(Finding("A16", "low", f"{loc}#{g['id']}",
                                        f"Path enumeration for '{g['id']}' was truncated at risk.max_paths; choke points and coverage are computed on a sample",
                                        "Raise risk.max_paths or split the goal into smaller subgoals"))
            if g["id"] in decided or not g["feasible"]:
                continue
            open_paths = [p for p in g["paths"] if not p["controls"] and not p.get("accepted")]
            if open_paths:
                sev = "critical" if g["impact"] == "critical" else "high"
                sample = " + ".join(open_paths[0]["leaves"])
                findings.append(Finding("A6", sev, f"{loc}#{g['id']}",
                                        f"Goal '{g['id']}' ({g['impact']} impact) has {len(open_paths)} feasible path(s) without any control, e.g. {sample}",
                                        "Attach a control to a node on the path (a choke point covers every path) or record a decision"))

    # A7 controls without requirement, A12 status claims
    verifications: Dict[str, List[Dict[str, Any]]] = {}
    for v in view.get("verification") or []:
        verifications.setdefault(v.get("requirement"), []).append(v)
    latest = latest_verification(view)
    for c in model.get("controls") or []:
        cid = c["id"]
        if c.get("status") == "rejected":
            continue
        if not reqs_by_ctrl.get(cid):
            findings.append(Finding("A7", "high", f"{loc}#{cid}", f"Control '{cid}' has no control requirement",
                                    "Derive a CR-### with acceptance criteria"))
        if c.get("status") == "verified":
            ok = any(is_verified(latest.get(r)) for r in reqs_by_ctrl.get(cid, []))
            if not ok:
                findings.append(Finding("A12", "high", f"{loc}#{cid}", f"Control '{cid}' is marked verified but no requirement of it has a passing verification entry",
                                        "Run the converge command; claims are not evidence"))

    # A8/A9 requirements
    tasks = parse_tasks(paths.tasks)
    converged_once = bool(model.get("verification")) or bool(
        paths.security and (paths.security / "attacktree-convergence-report.json").exists())
    ctrl_index = index_by_id(view.get("controls"))
    goal_impact = {g["id"]: impact_level(g, scales) for g in active(view.get("goals"))}
    for r in model.get("requirements") or []:
        rid = r["id"]
        ctrls = [ctrl_index.get(c) for c in r.get("controls") or []]
        if ctrls and all(c and c.get("status") == "rejected" for c in ctrls):
            continue
        worst = "low"
        for c in ctrls:
            for t in (c or {}).get("nodes") or []:
                gid = t if t in tree.goals else tree.goal_of.get(t)
                lvl = goal_impact.get(gid or "", "low")
                if RISK_ORDER[lvl] > RISK_ORDER[worst]:
                    worst = lvl
        rtasks = tasks_for_requirement(tasks, r)
        if paths.tasks and paths.tasks.exists() and not rtasks:
            untagged = [t for t in tasks if rid in t["mentions"] and not t["crs"]]  # tagged for another CR: a cross-reference
            if untagged:
                where = ", ".join(f"tasks.md:{t['line']} ({t['id']})" for t in untagged)
                findings.append(Finding("A8", "medium", f"{loc}#{rid}", f"Requirement '{rid}' appears untagged in {where}",
                                        f"Write the tag `[{rid}]` in the task; a prose mention does not link it"))
            else:
                findings.append(Finding("A8", "high", f"{loc}#{rid}", f"Requirement '{rid}' has no task in tasks.md",
                                        f"Add a task tagged [{rid}] or list task ids under requirements[].tasks"))
        elif paths.tasks and paths.tasks.exists() and (r.get("method") or "test") == "test":
            if not any(is_test_task(t["text"], cfg) for t in rtasks):
                findings.append(Finding("A8", "low", f"{loc}#{rid}",
                                        f"Requirement '{rid}' (method: test) has task(s) {', '.join(t['id'] for t in rtasks)} "
                                        "but none of them writes a test",
                                        f"Tag the task that writes its test `[{rid}]`, or add one"))
        if not verifications.get(rid):
            if rtasks and all(t["done"] for t in rtasks):
                # Phase-aware: HIGH only once converge has run for the feature; before that it is a reminder.
                sev = "high" if RISK_ORDER[worst] >= 2 and converged_once else "medium"
                note = "all tasks are done but nothing verifies it"
                if RISK_ORDER[worst] >= 2 and not converged_once:
                    note += "; HIGH once converge has run"
            elif rtasks and any(t["done"] for t in rtasks):
                sev, note = "medium", "implementation in progress"
            else:
                sev, note = "low", "implementation not started"
            findings.append(Finding("A9", sev, f"{loc}#{rid}", f"Requirement '{rid}' has no verification entry ({note})",
                                    "Run the converge command after implementation or record evidence"))

    # A10 decisions
    max_days = int((cfg.get("risk_acceptance") or {}).get("max_duration_days", 180))
    require_owner = bool((cfg.get("risk_acceptance") or {}).get("require_owner", True))
    for d in model.get("decisions") or []:
        did = d.get("id")
        missing = [k for k in ("owner", "rationale", "expires") if not d.get(k)]
        if not require_owner and "owner" in missing:
            missing.remove("owner")
        if missing:
            findings.append(Finding("A10", "high", f"{loc}#{did}", f"Decision '{did}' is missing {', '.join(missing)}", "Complete the decision record"))
            continue
        try:
            exp = _dt.date.fromisoformat(str(d["expires"]))
        except ValueError:
            findings.append(Finding("A10", "high", f"{loc}#{did}", f"Decision '{did}' has an invalid expiry", "Use YYYY-MM-DD"))
            continue
        if exp < today():
            findings.append(Finding("A10", "high", f"{loc}#{did}", f"Decision '{did}' expired on {exp}", "Re-decide, control, or extend with a new rationale"))
        elif (exp - today()).days > max_days:
            latest_ok = today() + _dt.timedelta(days=max_days)
            findings.append(Finding("A10", "medium", f"{loc}#{did}",
                                    f"Decision '{did}' expires {exp}, beyond risk_acceptance.max_duration_days "
                                    f"({max_days} days from today: {latest_ok} at the latest)",
                                    f"Set expires to {latest_ok} or earlier in attack-tree.yaml (decisions are human-owned: "
                                    "a re-merge never changes them)"))

    # A11 drift
    records = recorded_sources(model)
    recorded = {k: v.get("sha256") for k, v in records.items()}
    for src in sources_for(paths):
        if recorded.get(src["path"]) and recorded[src["path"]] != src["sha256"]:
            changes = section_changes(records[src["path"]], src)
            what = f": {', '.join(changes)}" if changes else ""
            findings.append(Finding("A11", "medium", src["path"], f"{src['path']} changed since the tree was generated{what}",
                                    drift_advice(src["path"], changes, feature_label(paths.repo, paths.feature))))
        elif not recorded.get(src["path"]):
            findings.append(Finding("A11", "low", src["path"], f"{src['path']} was not hashed when the tree was generated", "Re-run the model command"))

    # A13 links into the threat model
    if paths.otm and paths.otm.exists():
        tm = load_yaml(paths.otm)
        known = {"threats": {t.get("id") for t in tm.get("threats") or []},
                 "mitigations": {m.get("id") for m in tm.get("mitigations") or []}}
        for kind in ("goals", "nodes"):
            for item in active(model.get(kind)):
                for key, ids in (item.get("links") or {}).items():
                    for ref in ids or []:
                        if key in known and ref not in known[key]:
                            findings.append(Finding("A13", "medium", f"{loc}#{item['id']}",
                                                    f"'{item['id']}' links to unknown {key[:-1]} '{ref}' in {paths.otm.name}",
                                                    "Fix the link or re-run the model command after the OTM file changed"))

    # A15 actors
    for a in active(model.get("actors")):
        missing = [k for k in ("skill", "resources", "access", "risk_appetite") if not (a.get("capabilities") or {}).get(k)]
        if missing:
            findings.append(Finding("A15", "medium", f"{loc}#{a['id']}",
                                    f"Actor '{a['id']}' is not rated for {', '.join(missing)}; that capability never limits which attack vectors it can run",
                                    "Rate skill, resources, access, and risk_appetite (see the profile's actor_archetypes)"))

    findings += bare_shared_ids(paths, cfg, [r["id"] for r in model.get("requirements") or []])

    # A17 configuration that is silently ignored or contradicts the repository
    for sev, where, summary, rec in config_problems(paths.repo, cfg, model):
        findings.append(Finding("A17", sev, where, summary, rec))

    findings = aggregate_a9(findings, loc)
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.check, f.location))
    metrics = summarize(view, model, tasks, verifications, findings, cfg, scales)
    return findings, metrics


def aggregate_a9(findings: List[Finding], loc: str) -> List[Finding]:
    pending = [f for f in findings if f.check == "A9" and f.severity == "low"]
    if len(pending) <= 3:
        return findings
    ids = [f.location.split("#", 1)[1] for f in pending]
    rest = [f for f in findings if f not in pending]
    rest.append(Finding("A9", "low", f"{loc}#requirements",
                        f"{len(ids)} requirements have no verification entry yet (implementation not started): {', '.join(ids)}",
                        "Expected before implementation; run the converge command afterwards"))
    return rest


def summarize(view: Dict[str, Any], model: Dict[str, Any], tasks: List[Dict[str, Any]],
              verifications: Dict[str, List[Dict[str, Any]]], findings: List[Finding], cfg: Dict[str, Any],
              scales: Dict[str, Any]) -> Dict[str, Any]:
    tree = Tree(view)
    goals = active(model.get("goals"))
    nodes = active(model.get("nodes"))
    leaves = [n for n in nodes if tree.is_leaf(n["id"]) and n.get("status") != "needs-clarification"]
    by_status: Dict[str, int] = {}
    for c in model.get("controls") or []:
        by_status[c.get("status", "proposed")] = by_status.get(c.get("status", "proposed"), 0) + 1
    by_risk: Dict[str, int] = {}
    if not any(f.check in ("A1", "A2") for f in findings):
        try:
            for g in simulate(view, cfg, scales, with_monte_carlo=False)["goals"]:
                by_risk[g["risk"]] = by_risk.get(g["risk"], 0) + 1
        except SystemExit:
            pass
    reqs = model.get("requirements") or []
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "goals": len(goals), "goals_by_risk": by_risk, "nodes": len(nodes), "attack_vectors": len(leaves),
        "needs_clarification": sum(1 for n in nodes if n.get("status") == "needs-clarification"),
        "controls": len(model.get("controls") or []), "controls_by_status": by_status,
        "requirements": len(reqs), "requirements_with_tasks": sum(1 for r in reqs if tasks_for_requirement(tasks, r)),
        "requirements_verified": sum(1 for r in reqs if is_verified(latest_verification(view).get(r["id"]))),
        "decisions": len(model.get("decisions") or []), "findings": counts,
    }


def worst_severity(findings: List[Finding]) -> str:
    return max((f.severity for f in findings), key=lambda s: SEVERITY_ORDER.get(s, 0), default="none")


def exit_code_for(findings: List[Finding], strict: bool) -> int:
    worst = worst_severity(findings)
    if worst == "critical":
        return 2
    if worst == "high" or (strict and worst == "medium"):
        return 1
    return 0


def report_md(findings: List[Finding], metrics: Dict[str, Any], paths: Paths, enforcement: str) -> str:
    lines = ["## AttackTree Check Report", ""]
    lines.append(f"Feature: `{feature_label(paths.repo, paths.feature) if paths.feature else '?'}` (from {FEATURE_SOURCE['how']}) · "
                 f"Tree: `{MODEL_FILE}` · Enforcement: `{enforcement}`")
    lines.append("")
    if findings:
        lines += ["| ID | Check | Severity | Location | Summary | Recommendation |", "|---|---|---|---|---|---|"]
        for i, f in enumerate(findings, 1):
            lines.append(f"| F{i} | {f.check} | {f.severity.upper()} | `{f.location}` | {md_escape(f.summary)} | {md_escape(f.recommendation)} |")
    else:
        lines.append("No findings. The control chain is structurally complete.")
    lines += ["", "**Metrics**", ""]
    for k in ("goals", "attack_vectors", "controls", "requirements", "requirements_with_tasks", "requirements_verified", "decisions"):
        lines.append(f"- {k.replace('_', ' ')}: {metrics.get(k, 0)}")
    if metrics.get("goals_by_risk"):
        lines.append("- goals by residual risk: " + ", ".join(f"{k} {v}" for k, v in sorted(metrics["goals_by_risk"].items(), key=lambda kv: -RISK_ORDER.get(kv[0], 0))))
    if metrics.get("controls_by_status"):
        lines.append("- controls by status: " + ", ".join(f"{k} {v}" for k, v in sorted(metrics["controls_by_status"].items())))
    if metrics.get("findings"):
        lines.append("- findings: " + ", ".join(f"{k} {v}" for k, v in sorted(metrics["findings"].items(), key=lambda kv: -SEVERITY_ORDER.get(kv[0], 0))))
    worst = worst_severity(findings)
    lines += ["", "**Next actions**", ""]
    if worst == "critical":
        lines.append("- CRITICAL findings exist. " + ("Do NOT proceed to implement until resolved (enforcement: strict)." if enforcement == "strict" else "Resolve before implementing."))
    elif worst in ("high", "medium"):
        lines.append("- Resolve HIGH findings before implementation; MEDIUM may proceed with a note.")
    else:
        lines.append("- Proceed.")
    return "\n".join(lines) + "\n"


def report_sarif(findings: List[Finding], paths: Paths) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules: Dict[str, Any] = {}
    results = []
    for f in findings:
        rules.setdefault(f.check, {"id": f.check, "name": f"attacktree/{f.check}", "shortDescription": {"text": CHECK_NAMES.get(f.check, f.check)}})
        uri = f.location.split("#", 1)[0]
        if paths.feature and (paths.feature / uri).exists():
            try:
                uri = (paths.feature / uri).relative_to(paths.repo).as_posix()
            except ValueError:
                uri = (paths.feature / uri).as_posix()
        physical: Dict[str, Any] = {"artifactLocation": {"uri": uri.replace(os.sep, "/")}}
        line = re.fullmatch(r"L(\d+)", f.location.split("#", 1)[1]) if "#" in f.location else None
        if line:
            physical["region"] = {"startLine": int(line.group(1))}
        results.append({
            "ruleId": f.check, "level": level.get(f.severity, "warning"),
            "message": {"text": f"{f.summary}. {f.recommendation}"},
            "locations": [{"physicalLocation": physical}],
            "properties": {"severity": f.severity, "fragment": f.location.split("#", 1)[1] if "#" in f.location else ""},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "attacktree", "version": VERSION,
                                       "informationUri": "https://github.com/hupe1980/spec-kit-attacktree",
                                       "rules": list(rules.values())}},
                  "results": results}],
    }
    return json.dumps(sarif, indent=2) + "\n"


# --------------------------------------------------------------------------- merge

HUMAN_GOAL_FIELDS = ("retired_reason", "notes")
HUMAN_NODE_FIELDS = ("retired_reason", "notes")
HUMAN_CONTROL_FIELDS = ("status", "evidence", "bypass_rate", "notes")


RETIRED_DEFAULT = "Not present in the regenerated tree"
RETIRABLE = ("goals", "nodes")  # removed by a patch: retired with their subtree, never deleted


def merge_patch(target: Any, patch: Any) -> Any:
    """RFC 7396 JSON Merge Patch: mappings merge recursively, `null` removes a key, everything else replaces."""
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    out = copy.deepcopy(target) if isinstance(target, dict) else {}
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        else:
            out[k] = merge_patch(out.get(k), v)
    return out


def _entity_fields(key: str) -> Set[str]:
    return set(load_schema()["properties"][key]["items"].get("properties") or {})


def apply_patch(existing: Dict[str, Any], patch: Dict[str, Any]) -> Tuple[Dict[str, Any], Set[str], List[str]]:
    """Turn a partial document into a complete incoming tree.

    Entity lists are keyed by `id`: a listed entry is merged into the existing one (RFC 7396), an unknown id is
    added, and entries the patch does not mention stay as they are. `attacktree.exclusions` are upserted by
    `entity`; `profiles` and `extends` replace. `append: {<list>: {<id>: {<field>: [items]}}}` adds list items
    without restating the list. `remove:` lists ids to retire (goals and nodes, with their subtree), to delete
    (actors, assets, controls, requirements), or `exclusion:<entity>` to drop. History (`verification`,
    `decisions`) is append-only.

    Returns (incoming, removed ids, errors).
    """
    errors: List[str] = []
    known = set(ENTITY_LISTS) | {"attacktree", "project", "remove", "append"}
    for key in patch:
        if key not in known:
            errors.append(f"patch: unknown top-level key '{key}'")
    out = copy.deepcopy(existing)
    if isinstance(patch.get("project"), dict):
        out["project"] = merge_patch(out.get("project") or {}, patch["project"])

    fields_of = {key: _entity_fields(key) for key in ENTITY_LISTS}
    for key in ENTITY_LISTS:
        entries = patch.get(key)
        if entries is None or entries == {}:
            continue  # `goals:`, `goals: {}` and `goals: []` all mean "no entries"
        if not isinstance(entries, list):
            errors.append(f"patch: {key} must be a list of entries with an id, e.g. `{key}: [{{id: ...}}]`, "
                          f"or `{key}: []` for none")
            continue
        current = index_by_id(out.get(key))
        for n, entry in enumerate(entries):
            if not isinstance(entry, dict) or not entry.get("id"):
                errors.append(f"patch: {key}[{n}] has no id")
                continue
            if key in HISTORY_LISTS and entry["id"] in current:
                if entry != current[entry["id"]]:
                    errors.append(f"patch: {key}[{entry['id']}] already exists; history is append-only "
                                  "(add a new entry instead of rewriting one)")
                continue
            # RFC 7396 drops null values, so the null-valued junk key of an unquoted flow-style comma
            # (`{name: Read, write}`) would vanish and leave a truncated value: refuse it before merging.
            junk = [k for k, v in entry.items() if v is None and k not in fields_of[key]]
            if junk:
                errors += [f"patch: {key}[{entry['id']}]: additional property {k!r} is not allowed "
                           "(an unquoted ': ' or ',' in flow style?)" for k in junk]
                continue
            current[entry["id"]] = merge_patch(current.get(entry["id"]), entry)
        out[key] = list(current.values())

    append = patch.get("append") or {}
    if not isinstance(append, dict):
        errors.append("patch: append must map an entity list to {id: {field: [items]}}")
        append = {}
    for key, by_id in append.items():
        if key not in ENTITY_LISTS or key in HISTORY_LISTS or not isinstance(by_id, dict):
            errors.append(f"patch: append.{key} is not an entity list that can be appended to")
            continue
        current = index_by_id(out.get(key))
        fields_ok = _entity_fields(key) | {"actors", "requires"}
        for eid, fields in by_id.items():
            if eid not in current:
                errors.append(f"patch: append.{key}.{eid} matches nothing in the tree")
                continue
            if not isinstance(fields, dict):
                errors.append(f"patch: append.{key}.{eid} must map fields to lists")
                continue
            for field, items in fields.items():
                entry = current[eid]
                # attack.actors and attack.requires live in a leaf's attack block
                target = entry.setdefault("attack", {}) if key == "nodes" and field in ("actors", "requires") else entry
                if field not in fields_ok:
                    errors.append(f"patch: append.{key}.{eid}.{field} is not a field of {key}")
                    continue
                have = target.get(field, [])
                if not isinstance(have, list) or not isinstance(items, list):
                    errors.append(f"patch: append.{key}.{eid}.{field}: both sides must be lists")
                    continue
                target[field] = have + [i for i in items if i not in have]

    ts = out.setdefault("attacktree", {})
    pts = patch.get("attacktree") or {}
    if not isinstance(pts, dict):
        errors.append("patch: attacktree must be a mapping")
        pts = {}
    for key, value in pts.items():
        if key == "exclusions":
            current_ex = {i.get("entity"): i for i in ts.get("exclusions") or [] if isinstance(i, dict)}
            for n, entry in enumerate(value or []):
                if not isinstance(entry, dict) or not entry.get("entity"):
                    errors.append(f"patch: attacktree.exclusions[{n}] has no entity")
                    continue
                current_ex[entry["entity"]] = merge_patch(current_ex.get(entry["entity"]), entry)
            ts["exclusions"] = list(current_ex.values())
        elif key in ("profiles", "extends"):
            ts[key] = copy.deepcopy(value)
        elif key not in ("version", "generated", "sources"):  # engine-owned, recomputed on every merge
            errors.append(f"patch: unknown attacktree key '{key}'")

    removed: Set[str] = set()
    remove = patch.get("remove") or []
    if not isinstance(remove, list):
        errors.append("patch: remove must be a list of ids")
        remove = []
    owner = {i: key for key in ENTITY_LISTS for i in index_by_id(out.get(key))}
    for rid in remove:
        rid = str(rid)
        prefix, _, rest = rid.partition(":")
        if prefix == "exclusion" and rest:
            before = ts.get("exclusions") or []
            ts["exclusions"] = [i for i in before if i.get("entity") != rest]
            if len(ts["exclusions"]) == len(before):
                errors.append(f"patch: remove '{rid}' matches no exclusion")
            else:
                removed.add(rid)  # merge_models must not carry the exclusion over from the existing tree
        elif rid not in owner:
            errors.append(f"patch: remove '{rid}' matches nothing in the tree")
        elif owner[rid] in HISTORY_LISTS:
            errors.append(f"patch: remove '{rid}' rejected; {owner[rid]} entries are history and are never deleted")
        else:
            out[owner[rid]] = [i for i in out[owner[rid]] if i.get("id") != rid]  # goals and nodes come back retired
            removed.add(rid)
    return out, removed, errors


def merge_models(existing: Dict[str, Any], incoming: Dict[str, Any], paths: Paths, removed: Iterable[str] = (),
                 notes: Optional[List[str]] = None, record_sources: bool = True) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Merge a complete incoming tree. `removed` names entries a patch deleted (controls, requirements, actors,
    assets: not carried over; goals and nodes: retired); `notes` collects what the merge kept or dropped on its own.
    With `record_sources` false the recorded source hashes are kept, so the merge acknowledges no drift."""
    removed = set(removed)
    notes = notes if notes is not None else []
    stats: Dict[str, Any] = {"added": 0, "updated": 0, "retired": 0, "kept": 0, "removed": 0}
    result = copy.deepcopy(incoming)
    result["project"] = deep_update(copy.deepcopy(existing.get("project") or {}), incoming.get("project") or {})
    ts_old = existing.get("attacktree") or {}
    ts_new = result.setdefault("attacktree", {})
    ts_new["version"] = "0.2"
    ts_new["generated"] = now_iso()
    ts_new["profiles"] = ts_new.get("profiles") or ts_old.get("profiles") or ["default"]
    ts_new["extends"] = ts_new.get("extends") or ts_old.get("extends")  # an agent never unlinks the baseline
    current = sources_for(paths)
    if record_sources or not ts_old.get("sources"):
        ts_new["sources"] = current
    else:
        ts_new["sources"] = copy.deepcopy(list(recorded_sources(existing).values()))  # malformed entries dropped
        recorded = {k: v.get("sha256") for k, v in recorded_sources(existing).items()}
        changed = [x["path"] for x in current if recorded.get(x["path"]) != x["sha256"]]
        if changed:
            notes.append(f"source hashes kept; {', '.join(changed)} changed since they were recorded, so A11 stays "
                         "until the tree accounts for the edit (`merge --patch --record-sources`) or `rehash`")
    seen_ex = {str(e.get("entity")) for e in ts_new.get("exclusions") or [] if isinstance(e, dict)}
    ts_new["exclusions"] = list(ts_new.get("exclusions") or []) + [
        e for e in ts_old.get("exclusions") or [] if isinstance(e, dict) and str(e.get("entity")) not in seen_ex
        and f"exclusion:{e.get('entity')}" not in removed]

    newly_retired: Set[str] = set()

    def merge_list(key: str, human: Tuple[str, ...], retire: bool, keep_statuses: Tuple[str, ...] = ()) -> None:
        old = index_by_id(existing.get(key))
        new = index_by_id(result.get(key))
        carried: List[str] = []
        for iid, o in old.items():
            if iid in new:
                n = new[iid]
                for f in human:  # human-owned fields: the existing tree wins, whatever the incoming file says
                    if f in o:
                        n[f] = o[f]
                    elif f in n and n[f] is None:
                        del n[f]
                if o.get("status") == "retired":  # it came back: revive it
                    n["status"] = "open"
                    n.pop("retired_reason", None)
                elif o.get("status") in keep_statuses:
                    n["status"] = o["status"]
            elif retire:
                r = copy.deepcopy(o)
                if r.get("status") != "retired":
                    r["status"] = "retired"
                    r.setdefault("retired_reason", "Retired by patch" if iid in removed else RETIRED_DEFAULT)
                    newly_retired.add(iid)
                result.setdefault(key, []).append(r)
            elif iid not in removed:
                # An incoming tree that forgets an entry must not lose it (it may carry status, evidence, tasks);
                # deleting one is explicit: `merge --patch` with `remove:`.
                result.setdefault(key, []).append(o)
                carried.append(iid)
        if carried and key in ("controls", "requirements"):
            notes.append(f"{key} kept although absent from the incoming tree: " + ", ".join(sorted(carried))
                         + " (to delete one, use `merge --patch` with a `remove:` list)")

    merge_list("goals", HUMAN_GOAL_FIELDS, retire=True, keep_statuses=("open", "accepted", "transferred", "mitigated"))
    merge_list("nodes", HUMAN_NODE_FIELDS, retire=True, keep_statuses=("open", "needs-clarification"))
    merge_list("controls", HUMAN_CONTROL_FIELDS, retire=False, keep_statuses=("proposed", "planned", "implemented", "verified", "rejected"))
    merge_list("actors", ("occurrence", "notes"), retire=False)
    merge_list("assets", (), retire=False)
    old_r = index_by_id(existing.get("requirements"))
    for r in result.get("requirements") or []:
        o = old_r.get(r["id"])
        if o and o.get("tasks") and not r.get("tasks"):
            r["tasks"] = o["tasks"]
    merge_list("requirements", (), retire=False)
    for key in HISTORY_LISTS:
        merged = index_by_id(existing.get(key))
        for item in result.get(key) or []:
            kept = merged.setdefault(item["id"], item)
            if key == "decisions" and kept is not item and kept != item:
                fields = sorted(k for k in set(kept) | set(item) if kept.get(k) != item.get(k))
                notes.append(f"{item['id']} differs from the incoming tree in {', '.join(fields)}; decisions are "
                             "human-owned, so the existing one was kept: edit attack-tree.yaml to change it")
        result[key] = list(merged.values())
    for g in result.get("goals") or []:
        g.setdefault("status", "open")
    for n in result.get("nodes") or []:
        n.setdefault("status", "open")
        if n["status"] != "needs-clarification" and str(n.get("name", "")).startswith("[NEEDS CLARIFICATION"):
            n["status"] = "needs-clarification"
    retired = {g["id"] for g in result.get("goals") or [] if g.get("status") == "retired"}
    retired |= {n["id"] for n in result.get("nodes") or [] if n.get("status") == "retired"}
    changed = True
    while changed:  # a retired subtree root takes its descendants with it
        changed = False
        for n in result.get("nodes") or []:
            if n.get("parent") in retired and n.get("status") != "retired":
                n["status"] = "retired"
                n.setdefault("retired_reason", f"Parent {n.get('parent')} was retired")
                retired.add(n["id"])
                newly_retired.add(n["id"])
                changed = True
    for c in result.get("controls") or []:
        c.setdefault("status", "proposed")
        c.setdefault("evidence", "assumed")
    for key in ("actors", "assets", "goals", "nodes", "controls", "requirements"):
        result.setdefault(key, [])

    # stats cover every entity kind, so a patch that only touches one control is visible
    sections: Dict[str, Dict[str, int]] = {}

    def count(section: str, old: Dict[Any, Any], new: Dict[Any, Any], retired_ids: Set[str]) -> None:
        c = {"added": len(set(new) - set(old)), "removed": len(set(old) - set(new)), "updated": 0, "kept": 0,
             "retired": len(retired_ids & set(new))}
        for i in set(old) & set(new):
            if i not in retired_ids:
                c["updated" if new[i] != old[i] else "kept"] += 1
        for k in ("added", "removed", "updated", "kept", "retired"):
            stats[k] += c[k]
        if any(c[k] for k in ("added", "removed", "updated", "retired")):
            sections[section] = {k: v for k, v in c.items() if v}

    defaults = {"goals": {"status": "open"}, "nodes": {"status": "open"},
                "controls": {"status": "proposed", "evidence": "assumed"}}

    def as_merged(key: str, entity: Dict[str, Any]) -> Dict[str, Any]:
        """An existing entry with the defaults the merge fills in, so filling them is not an update."""
        filled = {**defaults.get(key, {}), **entity}
        if key == "nodes" and filled["status"] == "open" and str(filled.get("name", "")).startswith("[NEEDS CLARIFICATION"):
            filled["status"] = "needs-clarification"
        return filled

    for key in ENTITY_LISTS:
        count(key, {i: as_merged(key, e) for i, e in index_by_id(existing.get(key)).items()},
              index_by_id(result.get(key)), newly_retired if key in RETIRABLE else set())
    count("attacktree.exclusions", {e.get("entity"): e for e in ts_old.get("exclusions") or [] if isinstance(e, dict)},
          {e.get("entity"): e for e in ts_new.get("exclusions") or [] if isinstance(e, dict)}, set())
    stats["sections"] = sections
    return result, stats


# --------------------------------------------------------------------------- seed from OTM

def seed_from_otm(otm: Dict[str, Any], project_id: str, name: str, profiles: List[str]) -> Dict[str, Any]:
    """Assets and candidate goals from an Open Threat Model document; the LLM defines actors and builds the paths."""
    model = empty_model(project_id, name, profiles, None)
    src = otm.get("_source", "otm")
    for a in otm.get("assets") or []:
        at = a.get("attributes") or {}
        aid = a["id"] if re.match(r"^asset\.[a-z0-9.-]+$", str(a["id"])) else "asset." + slug(str(a["id"]))
        model["assets"].append({"id": aid, "name": a.get("name", a["id"]),
                                "type": "technical" if at.get("type") in ("tool", "model", "configuration", "source-code") else "data",
                                **({"classification": at["classification"]} if at.get("classification") else {}),
                                "source": at.get("source", src)})
    asset_ids = {a["id"] for a in model["assets"]}
    asset_alias = {str(a["id"]): (a["id"] if re.match(r"^asset\.[a-z0-9.-]+$", str(a["id"])) else "asset." + slug(str(a["id"])))
                   for a in otm.get("assets") or []}
    for t in otm.get("threats") or []:
        at = t.get("attributes") or {}
        if at.get("status") == "retired" or at.get("disposition") == "needs-clarification":
            continue
        imp = int((t.get("risk") or {}).get("impact", 50))
        level = "critical" if imp >= 85 else "high" if imp >= 67 else "medium" if imp >= 34 else "low"
        model["goals"].append({"id": "goal." + slug(str(t["id"]).split(".", 1)[1] if "." in str(t["id"]) else str(t["id"])),
                               "name": t.get("name", t["id"]), "gate": "or",
                               "impact": {"business": level},
                               "assets": sorted({asset_alias.get(a, a) for a in at.get("assets") or [] if asset_alias.get(a, a) in asset_ids}),
                               "links": {"threats": [t["id"]]}, "source": at.get("source", src), "status": "open"})
    return model


# --------------------------------------------------------------------------- render

def mermaid_goal(tree: Tree, gid: str, controls: List[Dict[str, Any]], active_ids: Set[str], scales: Dict[str, Any]) -> str:
    def nid(i: str) -> str:
        return re.sub(r"[^A-Za-z0-9_]", "_", i)

    def label(text: str) -> str:
        return str(text).replace('"', "'")

    lines = ["flowchart TD", f'    {nid(gid)}(["{label(tree.goals[gid].get("name", gid))}"])']
    stack = [gid]
    seen: Set[str] = set()
    while stack:
        cur = stack.pop()
        for k in tree.children.get(cur, []):
            n = tree.nodes[k]
            name = label(n.get("name", k))
            if tree.is_leaf(k):
                at = n.get("attack") or {}
                lines.append(f'    {nid(k)}["{name}<br/>{at.get("complexity", "?")} · {int(base_likelihood(n, scales))} %"]')
            elif tree.gate(k) == "and":
                lines.append(f'    {nid(k)}{{{{"AND · {name}"}}}}')
            else:
                lines.append(f'    {nid(k)}("OR · {name}")')
            lines.append(f"    {nid(cur)} --> {nid(k)}")
            seen.add(k)
            stack.append(k)
    scope = seen | {gid}
    for c in controls:
        targets = [t for t in c.get("nodes") or [] if t in scope]
        if not targets:
            continue
        cid = nid(c["id"])
        lines.append(f'    {cid}[/"{label(c.get("name", c["id"]))}<br/>{c.get("status", "proposed")}"/]')
        for t in targets:
            lines.append(f"    {cid} -.-> {nid(t)}")
        lines.append(f"    class {cid} {'active' if c['id'] in active_ids else 'inactive'}")
    lines.append("    classDef active fill:#d4edda,stroke:#2e7d32,color:#1b5e20")
    lines.append("    classDef inactive fill:#fff3cd,stroke:#b26a00,color:#663c00,stroke-dasharray: 4 3")
    return "\n".join(lines)


def outline(tree: Tree, root: str, ctrl_by_node: Dict[str, List[Dict[str, Any]]], scales: Dict[str, Any], depth: int = 0) -> List[str]:
    out: List[str] = []
    for k in tree.children.get(root, []):
        n = tree.nodes[k]
        pad = "  " * depth
        ctrls = " ".join(f"🛡 `{c['id']}` ({c.get('status', 'proposed')})" for c in ctrl_by_node.get(k, []))
        if tree.is_leaf(k):
            at = n.get("attack") or {}
            bits = [", ".join(f"`{a}`" for a in at.get("actors") or []) or "any actor", str(at.get("complexity", "?")),
                    f"{int(base_likelihood(n, scales))} %"]
            if at.get("cost") is not None:
                bits.append(f"cost {at['cost']}")
            if at.get("requires"):
                bits.append("requires " + ", ".join(at["requires"]))
            refs = ", ".join(f"{k2}: {', '.join(v)}" for k2, v in (at.get("references") or {}).items())
            if refs:
                bits.append(refs)
            flag = " ❓" if n.get("status") == "needs-clarification" else ""
            out.append(f"{pad}- `{k}` {md_escape(n.get('name'))}{flag} — {' · '.join(bits)}{(' · ' + ctrls) if ctrls else ''}")
        else:
            out.append(f"{pad}- **{tree.gate(k).upper()}** `{k}` {md_escape(n.get('name'))}{(' · ' + ctrls) if ctrls else ''}")
            out += outline(tree, k, ctrl_by_node, scales, depth + 1)
    return out


def render_markdown(model: Dict[str, Any], view: Dict[str, Any], paths: Paths, cfg: Dict[str, Any]) -> str:
    ts = model.get("attacktree") or {}
    proj = model.get("project") or {}
    profiles = load_profiles(ts.get("profiles") or cfg.get("profiles") or ["default"])
    scales = scales_of(profiles)
    tree = Tree(view)
    scenario = (cfg.get("risk") or {}).get("scenario") or "current"
    valid = not schema_validate(model) and not reference_errors(view, scales)
    sim = simulate(view, cfg, scales, scenario=scenario, with_monte_carlo=False) if valid else None
    planned = simulate(view, cfg, scales, scenario="planned", with_monte_carlo=False) if valid else None
    sim_goals = {g["id"]: g for g in (sim or {}).get("goals", [])}
    planned_goals = {g["id"]: g for g in (planned or {}).get("goals", [])}
    active_ids = set((sim or {}).get("active_controls", []))
    controls = active(view.get("controls"))
    ctrl_by_node: Dict[str, List[Dict[str, Any]]] = {}
    for c in controls:
        for t in c.get("nodes") or []:
            ctrl_by_node.setdefault(t, []).append(c)
    reqs = view.get("requirements") or []
    tasks = parse_tasks(paths.tasks)
    ver: Dict[str, List[Dict[str, Any]]] = {}
    for v in view.get("verification") or []:
        ver.setdefault(v.get("requirement"), []).append(v)
    decisions = {d.get("target"): d for d in view.get("decisions") or []}

    L: List[str] = [f"# Attack Tree: {proj.get('name', proj.get('id', ''))}", "",
                    f"**Feature**: `{paths.feature.name if paths.feature else proj.get('id', '')}` · **Generated**: {ts.get('generated', '')} · "
                    f"**Profiles**: {', '.join(ts.get('profiles') or [])} · **Scenario**: {scenario} · **Canonical**: `{MODEL_FILE}`", "",
                    "> Rendered by AttackTree. Edit `attack-tree.yaml`, not this file.", ""]
    goals = active(view.get("goals"))
    by_risk: Dict[str, int] = {}
    for g in goals:
        r = sim_goals.get(g["id"], {}).get("risk", "?")
        by_risk[r] = by_risk.get(r, 0) + 1
    leaves = [n for n in active(view.get("nodes")) if tree.is_leaf(n["id"]) and n.get("status") != "needs-clarification"]
    st: Dict[str, int] = {}
    for c in controls:
        st[c.get("status", "proposed")] = st.get(c.get("status", "proposed"), 0) + 1
    L += ["## Summary", "",
          "| Goals | Critical | High | Medium | Low | Attack vectors | Controls (active / planned / proposed) | Requirements | Decisions |",
          "|---|---|---|---|---|---|---|---|---|",
          f"| {len(goals)} | {by_risk.get('critical', 0)} | {by_risk.get('high', 0)} | {by_risk.get('medium', 0)} | {by_risk.get('low', 0)} | "
          f"{len(leaves)} | {len(active_ids)} / {st.get('planned', 0)} / {st.get('proposed', 0)} | {len(reqs)} | {len(view.get('decisions') or [])} |", ""]
    if not valid:
        L += ["> The tree has schema or reference errors; risk columns are empty until `attacktree.sh validate` passes.", ""]
    questions = [n for n in active(view.get("nodes")) if n.get("status") == "needs-clarification"]
    if questions:
        L += ["### Needs clarification", ""]
        for n in questions:
            L.append(f"- `{n['id']}` — {md_escape(n.get('name'))} ({md_escape(n.get('source', ''))})")
        L.append("")
    if view.get("actors"):
        L += ["## Threat Actors", "", "| ID | Name | Skill | Resources | Access | Risk appetite | Occurrence | Motivation |", "|---|---|---|---|---|---|---|---|"]
        for a in active(view.get("actors")):
            c = a.get("capabilities") or {}
            L.append(f"| `{a['id']}` | {md_escape(a.get('name'))} | {c.get('skill', '')} | {c.get('resources', '')} | {c.get('access', '')} | "
                     f"{c.get('risk_appetite', '')} | {a.get('occurrence', 100)} | {md_escape(a.get('motivation', ''))} |")
        L.append("")
    if view.get("assets"):
        L += ["## Assets", "", "| ID | Name | Type | Classification | Source |", "|---|---|---|---|---|"]
        for a in view["assets"]:
            L.append(f"| `{a['id']}` | {md_escape(a.get('name'))} | {a.get('type', '')} | {a.get('classification', '')} | {md_escape(a.get('source', ''))} |")
        L.append("")
    L += ["## Goals", ""]
    if not goals:
        L += ["No goals recorded yet.", ""]
    for g in sorted(goals, key=lambda x: (-RISK_ORDER.get(sim_goals.get(x["id"], {}).get("risk", "low"), 0), x["id"])):
        gid = g["id"]
        sg, pg = sim_goals.get(gid), planned_goals.get(gid)
        imp = g.get("impact")
        imp_txt = ", ".join(f"{k} {v}" for k, v in imp.items()) if isinstance(imp, dict) else str(imp)
        L.append(f"### `{gid}` — {md_escape(g.get('name'))}")
        L.append("")
        head = [f"**Impact**: {imp_txt} → **{impact_level(g, scales)}**"]
        if sg:
            head.append(f"**Residual risk ({scenario})**: **{sg['risk']}** (likelihood {sg['likelihood']}"
                        + (f", strongest actor `{sg['strongest_actor']}`" if sg.get("strongest_actor") and sg["strongest_actor"] != "*" else "") + ")")
        if pg and sg and pg["risk"] != sg["risk"]:
            head.append(f"**With planned controls**: {pg['risk']} ({pg['likelihood']})")
        if gid in decisions:
            expired = str(decisions[gid].get("expires", "9999")) < str(today())
            head.append(f"**Decision**: {decisions[gid].get('status')} until {decisions[gid].get('expires')}{' (expired)' if expired else ''}")
        if (g.get("links") or {}).get("threats"):
            head.append("**Threats**: " + ", ".join(f"`{t}`" for t in g["links"]["threats"]))
        if g.get("source"):
            head.append(f"**Source**: {md_escape(g['source'])}")
        L.append(" · ".join(head))
        L.append("")
        if g.get("description"):
            L += [md_escape(g["description"]), ""]
        gctrls = " ".join(f"🛡 `{c['id']}` ({c.get('status', 'proposed')})" for c in ctrl_by_node.get(gid, []))
        L.append(f"- **{tree.gate(gid).upper()}** {md_escape(g.get('name'))}{(' · ' + gctrls) if gctrls else ''}")
        L += outline(tree, gid, ctrl_by_node, scales, 1)
        L.append("")
        if (cfg.get("model") or {}).get("diagram", "mermaid") == "mermaid" and tree.children.get(gid):
            L += ["```mermaid", mermaid_goal(tree, gid, controls, active_ids, scales), "```", ""]
        if sg and sg["paths"]:
            L.append(f"**Most likely path**: {' + '.join(f'`{l}`' for l in sg['most_likely_path'])} (likelihood {sg['likelihood']}) · "
                     f"**Cheapest path**: {' + '.join(f'`{l}`' for l in sg['cheapest_path'])} (cost {sg['cheapest_cost']})")
            L.append(f"**Choke points**: {', '.join(f'`{c}`' for c in sg['choke_points']) or '— none —'} · "
                     "**Achilles heels**: " + (", ".join(f"`{a['node']}` ({a['paths']}/{sg['path_count']} paths)" for a in sg["achilles_heels"]) or "—"))
            L += ["", "| Path | Leaves | Likelihood | Cost | Feasible for | Controls on path |", "|---|---|---|---|---|---|"]
            for i, p in enumerate(sg["paths"][:10], 1):
                L.append(f"| P{i} | {' + '.join(f'`{l}`' for l in p['leaves'])} | {p['likelihood']} | {p['cost']} | {', '.join(p['actors'])} | "
                         f"{', '.join(f'`{c}`' for c in p['controls']) or '— none —'} |")
            if sg["path_count"] > 10:
                L.append(f"| … | {sg['path_count'] - 10} more | | | | |")
            L.append("")
        elif sg and sg["unknown"]:
            L += ["Every path runs through an open question; the goal cannot be rated until it is answered.", ""]
        elif sg:
            L += ["No feasible path for the modelled actors in this scenario.", ""]
    if controls:
        L += ["## Controls", "", "| ID | Control | Kind | Attached to | Effect | Cost | Status | Evidence | Requirements | Touchpoints |", "|---|---|---|---|---|---|---|---|---|---|"]
        for c in controls:
            rs = sorted(set((c.get("requirements") or []) + [r["id"] for r in reqs if c["id"] in (r.get("controls") or [])]))
            eff = f"bypass {c['bypass_rate']} %" if c.get("bypass_rate") is not None else c.get("effect", "")
            if c.get("effects") and c.get("bypass_rate") is None:
                eff += " (" + ", ".join(f"{k}: {v}" for k, v in sorted(c["effects"].items())) + ")"
            if c.get("probabilistic"):
                eff += " (probabilistic)"
            L.append(f"| `{c['id']}` | {md_escape(c.get('name'))} | {c.get('kind', '')} | {', '.join(f'`{t}`' for t in c.get('nodes') or [])} | {eff} | "
                     f"{c.get('cost', '')} | {c.get('status', 'proposed')} | {c.get('evidence', 'assumed')} | {', '.join(rs)} | "
                     f"{', '.join(f'`{p}`' for p in c.get('touchpoints') or [])} |")
        L.append("")
    if sim and sim["what_if"]:
        L += ["## Roadmap (what-if)", "", "| Rank | Control | Status | Cost | Risk reduction | Depth reduction | Class | Goals affected |", "|---|---|---|---|---|---|---|---|"]
        for i, w in enumerate(sim["what_if"], 1):
            L.append(f"| {i} | `{w['control']}` | {w['status']} | {w['cost']} | {w['risk_reduction']} | {w['depth_reduction']} | {w['class']} | "
                     f"{', '.join(f'`{g}`' for g in (w['goals'] or w['goals_deepened'])) or '—'} |")
        L.append("")
    if sim and sim["single_points_of_failure"]:
        L += ["**Single points of failure**: " + "; ".join(f"`{s['control']}` for {', '.join(f'`{g}`' for g in s['goals'])}" for s in sim["single_points_of_failure"]), ""]
    L += ["## Control Requirements", ""]
    if reqs:
        for r in sorted(reqs, key=lambda x: x["id"]):
            rt = tasks_for_requirement(tasks, r)
            vs = ver.get(r["id"], [])
            last = latest_verification({"verification": vs}).get(r["id"])
            state = "verified" if is_verified(last) else ((last or {}).get("verdict") or "unverified")
            L += [f"### {r['id']} ({r.get('priority', 'P2')}) — {state}", "", r.get("statement", ""), ""]
            for ac in r.get("acceptance") or []:
                L.append(f"- **Given** {ac.get('given')}, **when** {ac.get('when')}, **then** {ac.get('then')}")
            L.append(f"- Controls: {', '.join(f'`{c}`' for c in r.get('controls') or [])}")
            L.append(f"- Tasks: {', '.join(t['id'] + (' ✓' if t['done'] else '') for t in rt) or '— none —'}")
            for v in vs:
                L.append(f"- Verification `{v.get('id')}`: {v.get('method')} → {v.get('result')} ({v.get('verdict', '')}) — `{v.get('evidence')}`")
            L.append("")
    else:
        L += ["No control requirements yet.", ""]
    if view.get("decisions"):
        L += ["## Risk Decisions", "", "| ID | Target | Status | Owner | Expires | Rationale |", "|---|---|---|---|---|---|"]
        for d in view["decisions"]:
            L.append(f"| `{d['id']}` | `{d.get('target')}` | {d.get('status')} | {d.get('owner')} | {d.get('expires')} | {md_escape(d.get('rationale'))} |")
        L.append("")
    return "\n".join(L)


def cr_block(model: Dict[str, Any]) -> str:
    reqs = sorted(model.get("requirements") or [], key=lambda r: r["id"])
    ctrls = index_by_id(model.get("controls"))
    tree = Tree(model)
    L = [BEGIN_MARK, "### Control Requirements *(managed by AttackTree — edit attack-tree.yaml)*", ""]
    if not reqs:
        L.append("- No control requirements derived yet. Run the AttackTree model command.")
    for r in reqs:
        L.append(f"- **{r['id']}** ({r.get('priority', 'P2')}): {r.get('statement', '')}")
        goals = sorted({(t if t in tree.goals else tree.goal_of.get(t)) or t for c in r.get("controls") or []
                        for t in (ctrls.get(c, {}).get("nodes") or [])})
        if goals:
            L.append(f"  - Cuts: {', '.join(f'`{g}`' for g in goals)} via {', '.join(f'`{c}`' for c in r.get('controls') or [])}")
        for ac in r.get("acceptance") or []:
            L.append(f"  - Given {ac.get('given')}, when {ac.get('when')}, then {ac.get('then')}")
    L.append(END_MARK)
    return "\n".join(L)


def upsert_cr_block(spec_path: Path, block: str) -> str:
    text = spec_path.read_text(encoding="utf-8")
    if BEGIN_MARK in text and END_MARK in text:
        start, end = text.index(BEGIN_MARK), text.index(END_MARK) + len(END_MARK)
        new = text[:start] + block + text[end:]
        action = "updated"
    else:
        anchor = re.search(r"^## Success Criteria.*$", text, re.M) or re.search(r"^## Assumptions.*$", text, re.M)
        if anchor:
            new = text[:anchor.start()] + block + "\n\n" + text[anchor.start():]
        else:
            new = text.rstrip("\n") + "\n\n" + block + "\n"
        action = "inserted"
    if new != text:
        spec_path.write_text(new, encoding="utf-8")
    return action


# --------------------------------------------------------------------------- converge

DEFAULT_TEST_DIRS = ["tests", "test", "spec", "__tests__", "fuzz", "benches"]


def test_dir_parts(cfg: Dict[str, Any]) -> List[Tuple[str, ...]]:
    """Configured test directories as path segments from the repository root (`backend/tests` → two segments)."""
    dirs = (cfg.get("verification") or {}).get("test_dirs") or DEFAULT_TEST_DIRS
    parts = (tuple(x for x in Path(str(d).replace("\\", "/")).parts if x not in ("", ".", "/")) for d in dirs)
    return [p for p in parts if p]


def under_test_dir(parts: Sequence[str], test_dirs: List[Tuple[str, ...]]) -> bool:
    """Whether a repository-relative path (as segments) lies inside one of the configured test directories."""
    return any(len(parts) > len(d) and tuple(parts[:len(d)]) == d for d in test_dirs)


# Colocated test files (`src/views/Panel.test.ts`, `pkg/auth_test.go`, `src/test_cli.py`), matched on the file name.
DEFAULT_TEST_PATTERNS = ["*.test.*", "*.spec.*", "*_test.*", "*_tests.*", "test_*.*", "*_spec.*", "*Test.*", "*Tests.*"]
IGNORE_PRAGMA_RE = re.compile(r"attacktree:\s*ignore", re.I)


def test_patterns(cfg: Dict[str, Any]) -> List[str]:
    pats = (cfg.get("verification") or {}).get("test_patterns")
    return DEFAULT_TEST_PATTERNS if pats is None else [str(x) for x in pats]


def is_test_path(parts: Sequence[str], test_dirs: List[Tuple[str, ...]], patterns: Sequence[str]) -> bool:
    """A test source: inside a configured test directory, or named like a colocated test file."""
    return under_test_dir(parts, test_dirs) or any(fnmatch.fnmatchcase(parts[-1], p) for p in patterns)


# ---- Rust: which code is test code, and which Cargo features gate it. A small lexer, not regexes over raw text:
# comments and literals are blanked first, `cfg` predicates are parsed (all/any/not), and an attribute covers exactly
# the item that follows it (to its matching brace), so `#[cfg(test)] use x;` at the top of a file covers one line.
RUST_RAW_STR_RE = re.compile(r'r(#*)"')
RUST_CHAR_RE = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.)|[^\\'\n])'")
RUST_CFG_ATTR_RE = re.compile(r"#(!?)\[\s*cfg\s*\(")
RUST_MOD_RE = re.compile(r"(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+(?:r#)?(\w+)\s*([{;])")


def rust_mask(src: str) -> str:
    """`src` with comments and string/char literals replaced by spaces (newlines kept, so offsets and lines stay true)."""
    out = list(src)
    n = len(src)

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "
    i = 0
    while i < n:
        c = src[i]
        if c == "/" and src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
        elif c == "/" and src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
        elif c == "r" and RUST_RAW_STR_RE.match(src, i) and not (i and (src[i - 1].isalnum() or src[i - 1] == "_")
                                                                  and src[i - 1] != "b"):
            m = RUST_RAW_STR_RE.match(src, i)
            end = src.find('"' + m.group(1), m.end())
            j = n if end < 0 else end + 1 + len(m.group(1))
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
        elif c == "'" and RUST_CHAR_RE.match(src, i):
            j = RUST_CHAR_RE.match(src, i).end()
        else:
            i += 1
            continue
        blank(i, j)
        i = j
    return "".join(out)


def _parse_cfg(s: str, i: int) -> Tuple[Any, int]:
    """One cfg predicate at s[i:]: ("id", name) | ("eq", name, value) | ("fn", name, [args])."""
    m = re.compile(r"\s*([A-Za-z_]\w*)\s*").match(s, i)
    if not m:
        raise ValueError("cfg predicate expected")
    name, i = m.group(1), m.end()
    if s.startswith("=", i):
        v = re.compile(r'=\s*"((?:[^"\\]|\\.)*)"\s*').match(s, i)
        if not v:
            raise ValueError("cfg value expected")
        return ("eq", name, v.group(1)), v.end()
    if s.startswith("(", i):
        args, i = [], i + 1
        while True:
            ws = re.compile(r"\s*").match(s, i)
            i = ws.end()
            if s.startswith(")", i):
                return ("fn", name, args), i + 1
            node, i = _parse_cfg(s, i)
            args.append(node)
            i = re.compile(r"\s*,?").match(s, i).end()
    return ("id", name), i


def _cfg_requires_test(n: Any) -> bool:
    if n[0] == "id":
        return n[1] == "test"
    if n[0] == "fn" and n[1] == "all":
        return any(_cfg_requires_test(a) for a in n[2])
    if n[0] == "fn" and n[1] == "any":
        return bool(n[2]) and all(_cfg_requires_test(a) for a in n[2])
    return False  # not(...) and anything else never requires the test build


def _cfg_required_features(n: Any) -> Set[str]:
    if n[0] == "eq":
        return {n[2]} if n[1] == "feature" else set()
    if n[0] == "fn" and n[1] == "all":
        return set().union(*(_cfg_required_features(a) for a in n[2]))
    if n[0] == "fn" and n[1] == "any" and n[2]:
        return set.intersection(*(_cfg_required_features(a) for a in n[2]))
    return set()


def _rust_close(mask: str, i: int, open_: str, close: str) -> int:
    """Offset just past the bracket matching mask[i] (end of text when unbalanced)."""
    depth = 0
    for j in range(i, len(mask)):
        if mask[j] == open_:
            depth += 1
        elif mask[j] == close:
            depth -= 1
            if not depth:
                return j + 1
    return len(mask)


def rust_cfg_items(src: str) -> List[Dict[str, Any]]:
    """Every `#[cfg(...)]`/`#![cfg(...)]` in a Rust source with the span it covers: {start, end, test, features, mod,
    inner}.
    An inner attribute covers the whole file; `mod` names an out-of-line module (`#[cfg(test)] mod tests;`)."""
    mask = rust_mask(src)
    out: List[Dict[str, Any]] = []
    for m in RUST_CFG_ATTR_RE.finditer(mask):
        try:
            node, i = _parse_cfg(src, m.end())
        except ValueError:
            continue
        close = re.compile(r"\s*,?\s*\)\s*\]").match(src, i)
        if not close:
            continue
        item = {"test": _cfg_requires_test(node), "features": sorted(_cfg_required_features(node)), "mod": None,
                "inner": bool(m.group(1))}
        if m.group(1):
            out.append({**item, "start": 0, "end": len(src)})
            continue
        i = close.end()
        while True:  # further attributes and whitespace before the item
            ws = re.compile(r"\s*").match(mask, i).end()
            if mask.startswith("#[", ws):
                i = _rust_close(mask, ws + 1, "[", "]")
                continue
            i = ws
            break
        mod = RUST_MOD_RE.match(mask, i)
        if mod and mod.group(2) == ";":
            out.append({**item, "start": m.start(), "end": mod.end(), "mod": mod.group(1)})
            continue
        brace, semi = mask.find("{", i), mask.find(";", i)
        if brace >= 0 and (semi < 0 or brace < semi):
            end = _rust_close(mask, brace, "{", "}")
        else:
            end = len(mask) if semi < 0 else semi + 1
        out.append({**item, "start": _rust_item_head(src, m.start()), "end": _rust_line_end(src, end)})
    return out


def _rust_line_end(src: str, i: int) -> int:
    """End of the line holding offset i: a marker after an item's closing brace (`fn t() {} // CR-001`) is its."""
    j = src.find("\n", i)
    return len(src) if j < 0 else j


def _rust_item_head(src: str, start: int) -> int:
    """Start of the comment and attribute lines directly above an attribute: `/// CR-001` over `#[cfg(...)]`
    documents the item, so it belongs to the item's span."""
    line_start = src.rfind("\n", 0, start) + 1
    while line_start > 0:
        prev = src.rfind("\n", 0, line_start - 1) + 1
        text = src[prev:line_start - 1].strip()
        if not (text.startswith("//") or text.startswith("#[")):
            break
        line_start = prev
    return line_start


class RustTests:
    """Test code in a repository's Rust sources, read lazily and cached: `#[cfg(test)]` items in a file, files that
    are test modules declared elsewhere (`#[cfg(test)] mod tests;` → src/tests.rs), and the Cargo features an
    evidence location is compiled under."""

    def __init__(self, repo: Path) -> None:
        self.repo = repo
        self._items: Dict[str, List[Dict[str, Any]]] = {}
        self._module: Dict[str, bool] = {}

    def items(self, rel: str) -> List[Dict[str, Any]]:
        if rel not in self._items:
            f = self.repo / rel
            try:
                src = f.read_text(encoding="utf-8", errors="ignore") if f.is_file() and f.stat().st_size <= 2_000_000 else ""
            except OSError:
                src = ""
            self._items[rel] = rust_cfg_items(src) if "cfg" in src else []
        return self._items[rel]

    def regions(self, rel: str) -> List[Tuple[int, int]]:
        """Spans of `rel` that only the test build compiles; [(0, end)] for a whole test module."""
        if self.is_test_module(rel):
            return [(0, sys.maxsize)]
        return [(it["start"], it["end"]) for it in self.items(rel) if it["test"]]

    def is_test_module(self, rel: str, depth: int = 0) -> bool:
        """`rel` is compiled only for tests: `#![cfg(test)]`, or its parent module declares it under cfg(test)
        (directly, or because the parent is itself a test module)."""
        if rel in self._module:
            return self._module[rel]
        self._module[rel] = False  # cycle guard
        f = Path(rel)
        result = False
        if any(it["test"] and it["inner"] for it in self.items(rel)):
            result = True
        elif f.name not in ("lib.rs", "main.rs") and depth < 8:
            name, d = (f.parent.name, f.parent.parent) if f.name == "mod.rs" else (f.stem, f.parent)
            for parent in (d / "lib.rs", d / "main.rs", d / "mod.rs", d.parent / f"{d.name}.rs"):
                prel = parent.as_posix()
                if prel == rel or not (self.repo / parent).is_file():
                    continue
                decl = [it for it in self.items(prel) if it["mod"] == name]
                if any(it["test"] for it in decl) or (self._declares(prel, name) and self.is_test_module(prel, depth + 1)):
                    result = True
                    break
        self._module[rel] = result
        return result

    def _declares(self, rel: str, name: str) -> bool:
        try:
            mask = rust_mask((self.repo / rel).read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            return False
        return any(m.group(1) == name and m.group(2) == ";" for m in RUST_MOD_RE.finditer(mask))

    def features(self, rel: str, offsets: Sequence[int]) -> List[str]:
        """Cargo features the code at `offsets` (marker positions) is compiled under: file-wide `#![cfg(feature)]`
        plus any `#[cfg(feature)]` item that encloses an offset. `cfg_attr` never gates code; `not(...)` never
        requires a feature."""
        feats: Set[str] = set()
        for it in self.items(rel):
            if not it["features"] or it["mod"]:
                continue
            if it["inner"] or any(it["start"] <= o < it["end"] for o in offsets):
                feats.update(it["features"])
        return sorted(feats)


def blank_spans(content: str, spans: Sequence[Tuple[int, int]], keep: bool) -> str:
    """`content` with the text inside `spans` (keep=False) or outside them (keep=True) replaced by spaces; newlines
    stay, so offsets and line numbers are unchanged."""
    inside = [False] * len(content)
    for a, b in spans:
        for k in range(max(a, 0), min(b, len(content))):
            inside[k] = True
    return "".join(c if c == "\n" or inside[k] == keep else " " for k, c in enumerate(content))


def test_sources(repo: Path, cfg: Dict[str, Any], rust_tests: Optional["RustTests"] = None) -> List[Tuple[str, str]]:
    """(path, searchable text) of every test source in the repository: files under `test_dirs` (whole file), colocated
    test files matching `test_patterns` (whole file), Rust test modules (`#[cfg(test)] mod tests;` → whole file), and
    the `#[cfg(test)]` items of any other Rust source. Read once per scan; the text outside a Rust test item is
    blanked so line numbers stay true."""
    rt = rust_tests or RustTests(repo)
    dirs = test_dir_parts(cfg)
    pats = test_patterns(cfg)
    out: List[Tuple[str, str]] = []
    seen: Set[str] = set()
    for f in evidence_files(repo, repo):
        rel = f.relative_to(repo).as_posix()
        if rel in seen:
            continue
        seen.add(rel)
        parts = tuple(rel.split("/"))
        if parts[0] in ("specs", ".specify") or any(x in EVIDENCE_SKIP_DIRS or x.startswith(".") for x in parts[:-1]):
            continue
        suffix = f.suffix.lower()
        in_dir = under_test_dir(parts, dirs)
        colocated = not in_dir and suffix in TEST_SOURCE_SUFFIXES and any(fnmatch.fnmatchcase(parts[-1], p) for p in pats)
        rust = not in_dir and not colocated and suffix == ".rs"
        if not (in_dir or colocated or rust) or suffix in EVIDENCE_SKIP_SUFFIXES:
            continue
        try:
            if not f.is_file() or f.stat().st_size > 2_000_000:
                continue
            content = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if rust and not rt.is_test_module(rel):
            spans = rt.regions(rel)
            if not spans:
                continue
            content = blank_spans(content, spans, keep=True)
        out.append((rel, content))
    return out


def cargo_required_features(repo: Path) -> Dict[str, List[str]]:
    """`[[test]]` targets with `required-features` in any Cargo.toml: test file path → features. Cargo skips them
    silently unless the features are enabled."""
    out: Dict[str, List[str]] = {}
    for f in evidence_files(repo, repo):
        if f.name != "Cargo.toml":
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for block in re.split(r"^\s*\[", text, flags=re.M):
            if not block.startswith("[test]]"):
                continue
            name = re.search(r'^\s*name\s*=\s*"([^"]+)"', block, re.M)
            path = re.search(r'^\s*path\s*=\s*"([^"]+)"', block, re.M)
            feats = re.search(r"^\s*required-features\s*=\s*\[([^\]]*)\]", block, re.M)
            if not feats or not (name or path):
                continue
            target = Path(os.path.normpath(f.parent / (path.group(1) if path else f"tests/{name.group(1)}.rs")))
            try:
                rel = target.relative_to(repo).as_posix()
            except ValueError:
                continue  # a test target outside the repository is never evidence here
            out[rel] = re.findall(r'"([^"]+)"', feats.group(1))
    return out


EVIDENCE_SKIP_DIRS = {"__pycache__", "node_modules", "dist", "build", "target", "vendor", "coverage"}
EVIDENCE_SKIP_SUFFIXES = {".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".bin", ".so", ".dylib", ".dll",
                          ".zip", ".gz", ".tar", ".class", ".jar", ".wasm", ".lock"}


def _norm_name(s: str) -> str:
    """Case- and separator-insensitive form, so agent-assistant, Agent_Assistant and agent.assistant compare equal and
    a qualifier also works inside an identifier (test_agent_assistant_cr_001)."""
    return re.sub(r"[-_.]+", "_", s.lower()).strip("_")


def feature_slug(name: str) -> str:
    """Feature directory name without its numeric or timestamp prefix: 007-agent-assistant → agent-assistant."""
    return re.sub(r"^(?:\d+-)+", "", name) or name


def feature_dirs(repo: Path) -> List[str]:
    return sorted(feature_paths(repo))


def feature_alias_map(repo: Path, extra: Optional[str] = None) -> Dict[str, str]:
    """Normalised qualifier → feature directory. The full directory name always qualifies; the slug only while
    no other feature shares it (003-auth and 009-auth must be told apart by their full names)."""
    names = set(feature_dirs(repo)) | ({extra} if extra else set())
    slugs: Dict[str, List[str]] = {}
    for n in names:
        slugs.setdefault(_norm_name(feature_slug(n)), []).append(n)
    out = {a: ns[0] for a, ns in slugs.items() if len(ns) == 1}
    out.update({_norm_name(n): n for n in names})
    return out


def feature_marker(repo: Path, feature: str, rid: str) -> str:
    """The qualified marker converge prints: `<feature-dir>/CR-###`. The full name stays unique when a later
    feature shares the slug; the slug form (`agent-assistant/CR-001`) is still read while it is unique."""
    return f"{feature}/{rid}"


def resolve_qualifier(q: str, aliases: Dict[str, str]) -> Optional[str]:
    """Feature a marker qualifier names, or None. `q` may carry a prefix (test_agent_assistant in
    test_agent_assistant_cr_001); the longest alias it ends with wins. A qualifier naming no feature (docs in
    docs/CR-001) resolves to None and the marker counts as bare."""
    qn = _norm_name(q)
    best = None
    for a, feat in aliases.items():
        if (qn == a or qn.endswith("_" + a)) and (best is None or len(a) > len(best[0])):
            best = (a, feat)
    return best[1] if best else None


def requirement_index(repo: Path) -> Dict[str, List[str]]:
    """CR id → feature directories whose model defines it. CR ids are feature-local, so one number may belong to
    several features. Read once per scan; an unreadable sibling model is skipped, never fatal."""
    out: Dict[str, List[str]] = {}
    for name, d in feature_paths(repo).items():
        mp = d / MODEL_FILE
        if not mp.exists():
            continue
        try:
            reqs = (load_yaml(mp) or {}).get("requirements") or []
        except Exception:
            continue
        for r in reqs:
            if isinstance(r, dict) and r.get("id"):
                out.setdefault(str(r["id"]), []).append(name)
    return out


def features_defining(repo: Path, rid: str, exclude: Optional[Path] = None,
                      index: Optional[Dict[str, List[str]]] = None) -> List[str]:
    """Feature directories other than `exclude` whose model defines `rid`."""
    idx = index if index is not None else requirement_index(repo)
    return [n for n in idx.get(rid, []) if exclude is None or n != exclude.name]


def evidence_files(repo: Path, base: Path) -> Iterable[Path]:
    """Files under `base` worth searching for markers. In a git work tree: tracked and untracked files that no
    .gitignore excludes. Elsewhere: a walk that never descends into a skipped or hidden directory."""
    try:
        out = subprocess.run(["git", "-C", str(repo), "ls-files", "-z", "-co", "--exclude-standard", "--",
                              base.relative_to(repo).as_posix()], capture_output=True, timeout=60)
    except (OSError, ValueError, subprocess.SubprocessError):
        out = None
    if out is not None and out.returncode == 0:
        for rel in out.stdout.decode("utf-8", "surrogateescape").split("\0"):
            if rel:
                yield repo / rel
        return
    for root, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d not in EVIDENCE_SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            yield Path(root) / name


def specs_ignored(repo: Path) -> bool:
    """Whether git ignores specs/: planning ids then must not appear in tracked code. Tracked specs count as not
    ignored; `specs/`, `specs/*`, and `specs/**` patterns all count as ignored (the probe path catches the latter,
    which leave the directory itself unignored)."""
    if git(["ls-files", "--", "specs"], repo):
        return False
    try:
        # Exit 0 when at least one path is ignored (-q takes a single path only).
        return subprocess.run(["git", "-C", str(repo), "check-ignore", "--", "specs", "specs/attacktree-probe/spec.md"],
                              capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def evidence_markers(cfg: Dict[str, Any], repo: Optional[Path] = None) -> List[str]:
    """Configured markers; an empty list turns marker evidence off. Unset means `CR-`, or none when git ignores
    specs/ (a project that keeps its plans local keeps their ids out of its code)."""
    markers = (cfg.get("verification") or {}).get("evidence_markers")
    if markers is None:
        return [] if repo is not None and specs_ignored(repo) else ["CR-"]
    return [str(m) for m in markers if str(m).strip()]


# What may join two ids of one marker: `delivery/CR-001, CR-002`, `… CR-001 and CR-002`, `…_cr_001_and_cr_002`.
MARKER_JOIN_RE = re.compile(r"[\s,;&+|/_-]*(?:(?:and|or|und)[\s,;&+|/_-]*)?", re.I)


def marker_pattern(markers: List[str]) -> "re.Pattern[str]":
    """Any requirement id in a configured spelling (CR-001, CR_001, CR001, cr-001), optionally qualified by a
    feature name and '/' or '_': agent-assistant/CR-001, 007-agent-assistant/CR_001, test_agent_assistant_cr_001."""
    ids = "|".join(re.escape(m.rstrip("-_")) + r"[-_]?\d+(?!\d)" for m in markers)
    # The qualifier never contains an id itself, so `CR-001/CR-002` is two markers, not one qualified by `CR-001`.
    q = r"(?P<q>(?!(?:" + ids + r"))[A-Za-z0-9](?:(?!(?:" + ids + r"))[A-Za-z0-9._-])*?)"
    return re.compile(r"(?<![A-Za-z0-9])(?:" + q + r"[/_])?(?P<id>" + ids + ")", re.I)


def marker_owners(content: str, pat: "re.Pattern[str]", number: str, aliases: Dict[str, str],
                  definers: Optional[Set[str]] = None) -> Tuple[Set[str], bool, Optional[str]]:
    """Features the markers of requirement `number` in `content` name, whether a bare one remains, and the
    feature a bare one is inferred to belong to.

    A marker names a feature by its own qualifier, or by the qualifier of the id it is joined to
    (`delivery/CR-001 and CR-002`). A bare marker left over is inferred to belong to the file's feature when every
    qualified marker in the file names the same one, and that feature defines the id (`definers`, when given).
    An inference is a hint for the judge, never evidence by itself."""
    named: Set[str] = set()
    bare = False
    context: Set[str] = set()
    last_owner, last_end = None, -1
    for m in pat.finditer(content):
        owner = resolve_qualifier(m.group("q"), aliases) if m.group("q") else None
        if owner:
            context.add(owner)
        elif last_owner and last_end >= 0:
            gap = content[last_end:m.start("id")]
            if "\n" not in gap and len(gap) <= 16 and MARKER_JOIN_RE.fullmatch(gap):
                owner = last_owner
        last_owner, last_end = owner, m.end()
        if re.search(r"(\d+)$", m.group("id")).group(1) != number:
            continue
        if owner:
            named.add(owner)
        else:
            bare = True
    inferred = None
    if bare and len(context) == 1 and (definers is None or context <= definers):
        inferred = next(iter(context))
    return named, bare, inferred


TEST_SOURCE_SUFFIXES = {".py", ".rs", ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".java", ".kt", ".kts", ".rb",
                        ".cs", ".fs", ".cpp", ".cc", ".c", ".h", ".swift", ".php", ".scala", ".ex", ".exs", ".sh",
                        ".feature", ".robot"}
PATH_TOKEN_RE = re.compile(r"(?<![\w/.-])((?:[\w.-]+/)+[\w.-]+\.\w+)(?:::[\w.\[\]-]+)?")


def named_evidence(repo: Path, req: Dict[str, Any], tasks: List[Dict[str, Any]], cfg: Dict[str, Any]) -> Dict[str, List[str]]:
    """Paths a feature names as a requirement's evidence: its `evidence:` list, and test paths in the text of
    the tasks linked to it (`tests/a_test.py`, backticked or not). Path → how it was named."""
    test_dirs = test_dir_parts(cfg)
    pats = test_patterns(cfg)
    rust = RustTests(repo)
    out: Dict[str, List[str]] = {}

    def testish(path: str) -> bool:
        parts = Path(path).parts
        if Path(path).suffix.lower() not in TEST_SOURCE_SUFFIXES:
            return False
        if is_test_path(parts, test_dirs, pats):
            return True
        return Path(path).suffix == ".rs" and bool(rust.regions(Path(path).as_posix()))

    def inside(path: str) -> bool:
        return ".." not in Path(path).parts and (repo / path).resolve().is_relative_to(repo.resolve())

    for e in req.get("evidence") or []:
        path = evidence_path(e)
        if inside(path):
            out.setdefault(path, []).append("requirement evidence")
    for t in tasks_for_requirement(tasks, req):
        for m in PATH_TOKEN_RE.finditer(t["text"].replace("\\", "/")):
            path = evidence_path(m.group(1))
            if inside(path) and testish(path):
                out.setdefault(path, []).append(f"task {t['id']}")
    return out


def find_evidence(repo: Path, rid: str, cfg: Dict[str, Any], touchpoints: List[str],
                  feature: Optional[str] = None, other_features: Sequence[str] = (),
                  named_paths: Optional[Dict[str, List[str]]] = None,
                  sources: Optional[List[Tuple[str, str]]] = None,
                  required_features: Optional[Dict[str, List[str]]] = None) -> Dict[str, Any]:
    """Test sources that mention `rid`. A qualified marker (`agent-assistant/CR-001`, `test_agent_assistant_cr_001`)
    counts only for the feature it names. A bare marker (`CR-001`) counts only while no other feature defines the
    same id; otherwise the file is listed under `ambiguous_test_files` and is not evidence until it is qualified."""
    markers = evidence_markers(cfg, repo)
    hits: List[str] = []
    inferred_hits: List[Dict[str, Any]] = []
    ambiguous: List[Dict[str, Any]] = []
    foreign: List[Dict[str, Any]] = []
    number = rid.split("-", 1)[1]
    aliases = feature_alias_map(repo, feature)
    pat = marker_pattern(markers)
    definers = ({feature} if feature else set()) | set(other_features)
    if markers and sources is None:
        sources = test_sources(repo, cfg)
    texts = dict(sources or [])
    for rel, content in (sources or []) if markers else []:
        named, bare, inferred = marker_owners(content, pat, number, aliases, definers)
        if feature and feature in named:
            hits.append(rel)
        elif inferred and other_features:
            # Every qualified marker in the file names one feature: its bare id is that feature's, probably.
            (inferred_hits if inferred == feature else foreign).append(
                {"path": rel, "inferred_from": "file context"} if inferred == feature
                else {"path": rel, "features": [inferred]})
        elif bare and other_features:
            ambiguous.append({"path": rel, "also_defined_in": list(other_features)})
        elif bare:
            hits.append(rel)
        elif named:
            foreign.append({"path": rel, "features": sorted(named)})
    # A path the feature itself names counts for it, unless its markers name only another feature.
    named_paths = named_paths or {}
    present = {p for p in named_paths if (repo / p).is_file()}
    present -= {a["path"] for a in foreign}
    hits = sorted(set(hits) | present)
    ambiguous = [a for a in ambiguous if a["path"] not in present]
    inferred_hits = [a for a in inferred_hits if a["path"] not in present]
    tp = [{"path": t, "exists": (repo / t).exists()} for t in touchpoints]
    required_features = required_features if required_features is not None else cargo_required_features(repo)
    gated = []
    rust = RustTests(repo)
    for rel in hits:
        feats = set(required_features.get(rel, []))
        if rel.endswith(".rs"):
            text = texts.get(rel)
            if text is None and (repo / rel).is_file():
                text = (repo / rel).read_text(encoding="utf-8", errors="ignore")
            # Gating counts where this requirement's markers are; a file named without markers: file-wide gates only.
            offsets = [m.start() for m in pat.finditer(text or "")
                       if re.search(r"(\d+)$", m.group("id")).group(1) == number] if markers else []
            feats |= set(rust.features(rel, offsets))
        feats = sorted(feats)
        if feats:
            gated.append({"path": rel, "features": feats})
    out = {"test_files": hits, "ambiguous_test_files": sorted(ambiguous, key=lambda a: a["path"]),
           "other_feature_test_files": sorted(foreign, key=lambda a: a["path"]),
           "inferred_test_files": sorted(inferred_hits, key=lambda a: a["path"]), "touchpoints": tp,
           "named": [{"path": p, "by": by, "exists": p in present} for p, by in sorted(named_paths.items())],
           "feature_gated": gated}
    if feature:
        out["marker"] = feature_marker(repo, feature, rid) if markers else None
    return out


DOC_SUFFIXES = {".md", ".markdown", ".rst", ".txt", ".adoc"}


def bare_shared_ids(paths: Paths, cfg: Dict[str, Any], rids: List[str]) -> List[Finding]:
    """A18: a bare CR id in non-test source while several features define it. Scanned only when this feature has
    such an id; tests, docs, specs/, and .specify/ are skipped."""
    if not paths.feature:
        return []
    index = requirement_index(paths.repo)
    shared = {r: [f for f in index.get(r, []) if f != paths.feature.name] for r in rids}
    shared = {r: others for r, others in shared.items() if others}
    if not shared:
        return []
    test_dirs = test_dir_parts(cfg)
    test_names = {d[0] for d in test_dirs if len(d) == 1}  # a single name also matches nested (`crates/x/tests`)
    pats = test_patterns(cfg)
    aliases = feature_alias_map(paths.repo, paths.feature.name)
    pat = marker_pattern(["CR-"])
    rust = RustTests(paths.repo)
    out: List[Finding] = []
    for f in evidence_files(paths.repo, paths.repo):
        rel = f.relative_to(paths.repo)
        parts = rel.parts
        if (parts[0] in ("specs", ".specify") or any(p in test_names for p in parts[:-1])
                or is_test_path(parts, test_dirs, pats)
                or any(p in EVIDENCE_SKIP_DIRS or p.startswith(".") for p in parts[:-1])
                or f.suffix.lower() in DOC_SUFFIXES | EVIDENCE_SKIP_SUFFIXES or not f.is_file()
                or f.stat().st_size > 1_000_000):
            continue
        try:
            content = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if not re.search(r"cr[-_]?\d", content, re.I):
            continue
        if f.suffix == ".rs":
            if rust.is_test_module(rel.as_posix()):
                continue
            content = blank_spans(content, rust.regions(rel.as_posix()), keep=False)  # #[cfg(test)] items are test code
        # `attacktree: ignore` on a line exempts it (an example id in a comment, a fixture string)
        content = "\n".join("" if IGNORE_PRAGMA_RE.search(line) else line for line in content.split("\n"))
        hits = []
        for rid, others in sorted(shared.items()):
            _, bare, _ = marker_owners(content, pat, rid.split("-", 1)[1], aliases, {paths.feature.name, *others})
            if bare:
                number = rid.split("-", 1)[1]
                m = next((x for x in pat.finditer(content) if re.search(r"(\d+)$", x.group("id")).group(1) == number
                          and not (x.group("q") and resolve_qualifier(x.group("q"), aliases))), None)
                line = content.count("\n", 0, m.start("id")) + 1 if m else 1
                hits.append((rid, others, line))
        if hits:
            first = min(h[2] for h in hits)
            ids = ", ".join(h[0] for h in hits)
            others = sorted({o for h in hits for o in h[1]})
            out.append(Finding("A18", "low", f"{rel.as_posix()}#L{first}",
                               f"Bare {ids} in {rel.as_posix()}:{first}; also defined by {', '.join(others)}",
                               f"Qualify it as `{feature_marker(paths.repo, paths.feature.name, hits[0][0])}`; if the "
                               "line only mentions an id (an example, a fixture string), add `attacktree: ignore` to it"))
    return out


POINTER_NAME_RE = re.compile(r"::([\w.$-]+?)(?:\[.*\])?(?:\(\))?\s*$")
POINTER_LINE_RE = re.compile(r"(?::|#L)(\d+)(?:-L?\d+)?\s*$")


def check_evidence_pointer(repo: Path, rid: str, pointer: str) -> Optional[str]:
    """The file a positive verdict cites must exist in the repository, a `::name` pointer must name something in
    it, and a `:line` pointer must lie inside it. Returns the file's SHA-256, recorded beside the verdict."""
    rel = evidence_path(pointer)
    if not rel or rel == "none":
        raise SystemExit(f"attacktree: {rid}: evidence '{pointer}' names no file")
    f = (repo / rel).resolve()
    if not f.is_relative_to(repo.resolve()):
        raise SystemExit(f"attacktree: {rid}: evidence {rel} lies outside the repository")
    if not f.is_file():
        raise SystemExit(f"attacktree: {rid}: evidence {rel} does not exist (cite path::test_name or path:line of a file "
                         "in the repository)")
    data = f.read_bytes()
    text = data.decode("utf-8", errors="ignore")
    m = POINTER_NAME_RE.search(pointer)
    if m and not rel.endswith(".json"):
        name = m.group(1).split("::")[-1].split(".")[-1]
        if name and not re.search(r"(?<![\w])" + re.escape(name) + r"(?![\w])", text):
            raise SystemExit(f"attacktree: {rid}: evidence {pointer} names '{name}', which does not occur in {rel}")
    line = POINTER_LINE_RE.search(pointer) if not m else None
    if line and int(line.group(1)) > text.count("\n") + 1:
        raise SystemExit(f"attacktree: {rid}: evidence {pointer} points past the end of {rel} "
                         f"({text.count(chr(10)) + 1} lines)")
    return hashlib.sha256(data).hexdigest()


def latest_verification(model: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Most recent verification entry per requirement (by verified_at, then file order)."""
    latest: Dict[str, Dict[str, Any]] = {}
    for v in model.get("verification") or []:
        rid = v.get("requirement")
        if rid and (rid not in latest or str(v.get("verified_at", "")) >= str(latest[rid].get("verified_at", ""))):
            latest[rid] = v
    return latest


def is_verified(entry: Optional[Dict[str, Any]]) -> bool:
    """Whether a verification entry passes. An explicit `verdict` decides; `result: pass` counts only in older
    entries that carry no verdict."""
    if not entry:
        return False
    if entry.get("verdict"):
        return entry["verdict"] == "verified"
    return entry.get("result") == "pass"


def evidence_path(pointer: Any) -> str:
    """File part of an evidence pointer: tests/a.py::test_x, tests/a.py:12, ./tests/a.py#L12 → tests/a.py."""
    p = re.split(r"::|#|:(?=\d)", str(pointer or "").strip(), maxsplit=1)[0].strip().replace("\\", "/")
    return p[2:] if p.startswith("./") else p


# --------------------------------------------------------------------------- records

RECORDS_DIR = "records"
MAX_RECORD_OUTPUT = 200_000


def _tail(text: str, limit: int) -> Tuple[str, bool]:
    return (text, False) if len(text) <= limit else (text[-limit:], True)


def _option_value(argv: Sequence[str], *names: str) -> Optional[str]:
    for i, a in enumerate(argv):
        for n in names:
            if a == n and i + 1 < len(argv):
                return argv[i + 1]
            if a.startswith(n + "="):
                return a.split("=", 1)[1]
    return None


def adapt_cargo_mutants(cwd: Path, argv: Sequence[str], exit_code: int, stdout: str, stderr: str,
                        started: float = 0.0) -> Dict[str, Any]:
    """Summarise `mutants.out/outcomes.json`. cargo-mutants exits 0 when every mutant is caught, 2 when some are
    missed, 3 on timeouts (also when some were missed), 4 when the baseline fails. Fails closed: no outcomes
    written by this run (missing, unreadable, or older than the run, as after `--list`) is not a pass."""
    base = cwd / (_option_value(argv, "--dir", "-d") or ".")
    out_dir = _option_value(argv, "--output", "-o")
    path = (base / out_dir if out_dir else base) / "mutants.out" / "outcomes.json"
    summary: Dict[str, Any] = {"outcomes_file": str(path.relative_to(cwd)) if path.is_relative_to(cwd) else str(path)}
    try:
        if path.stat().st_mtime < started:
            raise ValueError("stale")
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        summary["error"] = ("outcomes.json predates this run" if str(exc) == "stale"
                            else f"cannot read outcomes.json ({exc.__class__.__name__})")
        return {"passed": False, "summary": summary}
    for k in ("total_mutants", "caught", "missed", "timeout", "unviable"):
        if isinstance(data.get(k), int):
            summary[k] = data[k]
    missed = []
    for o in data.get("outcomes") or []:
        sc = o.get("scenario")
        if o.get("summary") == "MissedMutant" and isinstance(sc, dict) and isinstance(sc.get("Mutant"), dict):
            m = sc["Mutant"]
            line = ((m.get("span") or {}).get("start") or {}).get("line", m.get("line"))
            fn = (m.get("function") or {}).get("function_name") if isinstance(m.get("function"), dict) else m.get("function")
            missed.append(f"{m.get('file')}:{line} {fn or ''} → {m.get('replacement', '')}".strip())
        if sc == "Baseline" and o.get("summary") != "Success":
            summary["baseline"] = o.get("summary")
    if missed:
        summary["missed_mutants"] = missed[:50]
    passed = exit_code == 0 and not summary.get("missed") and not summary.get("timeout") and "baseline" not in summary
    return {"passed": passed, "summary": summary}


def adapt_cargo_deny(cwd: Path, argv: Sequence[str], exit_code: int, stdout: str, stderr: str,
                     started: float = 0.0) -> Dict[str, Any]:
    """Summarise `cargo deny --format json check`: one JSON object per stderr line; the exit code is a bitmask of
    the checks with errors (advisories 1, bans 2, licenses 4, sources 8)."""
    advisories, codes, counts = set(), {}, {}
    seen_json = False
    for line in stderr.splitlines():
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        seen_json = True
        fields = obj.get("fields") or {}
        if obj.get("type") == "diagnostic":
            sev = fields.get("severity")
            counts[sev] = counts.get(sev, 0) + 1
            if fields.get("code"):
                codes[fields["code"]] = codes.get(fields["code"], 0) + 1
            if isinstance(fields.get("advisory"), dict) and fields["advisory"].get("id"):
                advisories.add(fields["advisory"]["id"])
        elif obj.get("type") == "summary":
            counts["summary"] = fields
    summary: Dict[str, Any] = {"failed_checks": [n for bit, n in ((1, "advisories"), (2, "bans"), (4, "licenses"),
                                                                  (8, "sources")) if exit_code > 0 and exit_code & bit]}
    if seen_json:
        summary.update({"advisories": sorted(advisories), "codes": codes, "diagnostics": counts})
    else:
        summary["note"] = "no JSON diagnostics; run `cargo deny --format json check` for advisory ids"
    return {"passed": exit_code == 0, "summary": summary}


ADAPTERS = {"cargo-mutants": adapt_cargo_mutants, "cargo-deny": adapt_cargo_deny}


def pick_adapter(name: str, argv: Sequence[str]) -> Optional[str]:
    if name != "auto":
        return None if name == "none" else name
    words = {a.lower() for a in argv}
    if "mutants" in words or any(a.endswith("cargo-mutants") for a in words):
        return "cargo-mutants"
    if "deny" in words or any(a.endswith("cargo-deny") for a in words):
        return "cargo-deny"
    return None


def read_record(repo: Path, rel: str, records_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """A record file, only if it lies in `records_dir` (this feature's `security/records/`)."""
    p = (repo / rel).resolve()
    if records_dir is not None and not p.is_relative_to(records_dir.resolve()):
        return None
    if p.suffix != ".json" or not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def record_current(rec: Dict[str, Any], state: Dict[str, Any]) -> bool:
    """Whether a record proves something about the code as it is now: taken at HEAD on the same tree (both clean,
    or both modified with the same digest). A CI record proves a pushed commit, so it is current only while both
    it and the working tree are clean."""
    if not state.get("commit") or rec.get("commit") != state["commit"]:
        return False
    if rec.get("kind") == "ci":
        return not rec.get("dirty") and not state.get("dirty")
    if not rec.get("dirty") and not state.get("dirty"):
        return True
    return bool(rec.get("dirty") and state.get("dirty") and rec.get("worktree_digest") == state.get("digest"))


def records_for(paths: Paths, rid: str, state: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Recorded runs for a requirement, newest first, with whether each still describes the working tree."""
    if not paths.security or not (paths.security / RECORDS_DIR).is_dir():
        return []
    state = state if state is not None else worktree_state(paths.repo)
    out = []
    for f in sorted((paths.security / RECORDS_DIR).glob(f"{rid}-*.json"), reverse=True):
        rel = f.relative_to(paths.repo).as_posix()
        rec = read_record(paths.repo, rel, paths.security / RECORDS_DIR) or {}
        if rec.get("requirement") != rid:
            continue
        out.append({"path": rel, "kind": rec.get("kind"), "passed": rec.get("passed"), "exit_code": rec.get("exit_code"),
                    "commit": rec.get("commit"), "dirty": bool(rec.get("dirty")), "current": record_current(rec, state),
                    "recorded_at": rec.get("recorded_at"), "command": rec.get("command"), "ci_url": rec.get("ci_url"),
                    "adapter": rec.get("adapter"), "summary": rec.get("summary")})
    return out


def run_record(paths: Paths, rid: str, argv: Sequence[str], adapter: str = "auto", ci_url: Optional[str] = None,
               result: Optional[str] = None, keep_output: bool = True, timeout: Optional[float] = None) -> Tuple[Path, Dict[str, Any]]:
    """Run `argv` once in the repository root (or record a CI run) and store the outcome as evidence."""
    if not argv and not ci_url:
        raise SystemExit("attacktree: record needs a command after `--`, or --ci-url")
    if ci_url and not argv and result not in ("pass", "fail"):
        raise SystemExit("attacktree: a CI record needs --result pass|fail (what the run at --ci-url concluded)")
    stamp = now_iso()
    state = worktree_state(paths.repo)
    rec: Dict[str, Any] = {"requirement": rid, "kind": "command" if argv else "ci", "recorded_at": stamp,
                           "commit": state["commit"], "dirty": state["dirty"]}
    if state["dirty"]:
        rec["worktree_digest"] = state["digest"]
        rec["changed"] = state["changed"][:MAX_LISTED_CHANGES]
        rec["changed_total"] = len(state["changed"])
    if ci_url:
        rec["ci_url"] = ci_url
    if argv:
        start = _dt.datetime.now(_dt.timezone.utc)
        started = start.timestamp() - 1  # filesystem mtime granularity
        try:
            proc = subprocess.run(list(argv), cwd=str(paths.repo), capture_output=True, text=True,
                                  errors="replace", timeout=timeout)
            code, so, se = proc.returncode, proc.stdout, proc.stderr
        except FileNotFoundError:
            raise SystemExit(f"attacktree: command not found: {argv[0]}") from None
        except subprocess.TimeoutExpired as exc:
            def text(b: Any) -> str:
                return b.decode(errors="replace") if isinstance(b, bytes) else (b or "")
            code, so, se = 124, text(exc.stdout), text(exc.stderr) + f"\n[attacktree: timed out after {timeout}s]"
        rec.update({"command": list(argv), "exit_code": code,
                    "duration_s": round((_dt.datetime.now(_dt.timezone.utc) - start).total_seconds(), 3)})
        name = pick_adapter(adapter, argv)
        if name and name not in ADAPTERS:
            raise SystemExit(f"attacktree: unknown adapter {name} (available: {', '.join(ADAPTERS)}, none, auto)")
        verdict = ADAPTERS[name](paths.repo, argv, code, so, se, started) if name else {"passed": code == 0, "summary": {}}
        rec.update({"adapter": name, "passed": bool(verdict["passed"]) and (result != "fail"), "summary": verdict["summary"]})
        if keep_output:
            rec["stdout"], rec["stdout_truncated"] = _tail(so, MAX_RECORD_OUTPUT)
            rec["stderr"], rec["stderr_truncated"] = _tail(se, MAX_RECORD_OUTPUT)
    else:
        rec["passed"] = result == "pass"
    out = paths.security / RECORDS_DIR / f"{rid}-{stamp.replace(':', '').replace('-', '')}.json"
    n = 2
    while out.exists():
        out = out.with_name(f"{rid}-{stamp.replace(':', '').replace('-', '')}-{n}.json")
        n += 1
    write_text(out, json.dumps(rec, indent=2) + "\n")
    return out, rec


def converge_scan(paths: Paths, cfg: Dict[str, Any]) -> Dict[str, Any]:
    if not paths.model or not paths.model.exists():
        raise SystemExit("attacktree: attack-tree.yaml not found; run the model command first")
    model = load_model(paths.model)
    view = merged_view(model, load_baseline(model, paths.model))
    tasks = parse_tasks(paths.tasks)
    ctrls = index_by_id(view.get("controls"))
    ver: Dict[str, List[Dict[str, Any]]] = {}
    for v in view.get("verification") or []:
        ver.setdefault(v.get("requirement"), []).append(v)
    items = []
    cr_index = requirement_index(paths.repo)
    state = worktree_state(paths.repo)
    sources = test_sources(paths.repo, cfg) if evidence_markers(cfg, paths.repo) else []
    required = cargo_required_features(paths.repo)
    for r in sorted(model.get("requirements") or [], key=lambda x: x["id"]):
        touch = sorted({t for c in r.get("controls") or [] for t in (ctrls.get(c, {}).get("touchpoints") or [])})
        validation = [s for c in r.get("controls") or [] for s in (ctrls.get(c, {}).get("validation") or [])]
        rt = tasks_for_requirement(tasks, r)
        items.append({
            "id": r["id"], "statement": r.get("statement"), "priority": r.get("priority", "P2"),
            "method": r.get("method") or "test",
            "records": records_for(paths, r["id"], state),
            "acceptance": r.get("acceptance") or [], "controls": r.get("controls") or [],
            "control_status": {c: ctrls.get(c, {}).get("status") for c in r.get("controls") or []},
            "probabilistic": any(ctrls.get(c, {}).get("probabilistic") for c in r.get("controls") or []),
            "validation_steps": validation,
            "tasks": [{"id": t["id"], "done": t["done"], "text": t["text"]} for t in rt],
            "all_tasks_done": bool(rt) and all(t["done"] for t in rt),
            "existing_verification": ver.get(r["id"], []),
            "evidence": find_evidence(paths.repo, r["id"], cfg, touch,
                                      feature=paths.feature.name if paths.feature else None,
                                      other_features=features_defining(paths.repo, r["id"], exclude=paths.feature,
                                                                       index=cr_index),
                                      named_paths=named_evidence(paths.repo, r, tasks, cfg),
                                      sources=sources, required_features=required),
        })
    findings, metrics = run_checks(paths, cfg)
    profiles = load_profiles((model.get("attacktree") or {}).get("profiles") or cfg.get("profiles") or ["default"])
    sim = (simulate(view, cfg, scales_of(profiles), scenario="verified", with_monte_carlo=False)
           if not any(f.check in ("A1", "A2") for f in findings) else None)
    notes = []
    gated = sorted({f for it in items for g in it["evidence"]["feature_gated"] for f in g["features"]})
    command = str((cfg.get("verification") or {}).get("test_command") or "")
    if gated and not re.search(r"--all-features|--features|(?<!\S)-F(?!\S)", command):
        notes.append(f"evidence is gated on Cargo feature(s) {', '.join(gated)}: `cargo test` without --all-features "
                     "(or --features) skips those tests silently; run them with the features enabled before judging "
                     + ("(verification.test_command does not enable them)" if command else "them"))
    return {
        "feature": paths.feature.name if paths.feature else None,
        "commit": state["commit"],
        "worktree": {"state": "modified" if state["dirty"] else "clean", "digest": state["digest"],
                     "changed": state["changed"][:MAX_LISTED_CHANGES], "changed_total": len(state["changed"])},
        "requirements": items,
        "residual_with_verified_controls": {g["id"]: {"likelihood": g["likelihood"], "risk": g["risk"]} for g in (sim or {}).get("goals", [])},
        "blocking_goals": (sim or {}).get("blocking_goals", []),
        "decisions": model.get("decisions") or [],
        "check_findings": [f.as_dict() for f in findings],
        "metrics": metrics, "notes": notes,
        "evidence_markers": evidence_markers(cfg, paths.repo),
        "config": {"verification": cfg.get("verification") or {}, "enforcement": cfg.get("enforcement", "warn"),
                   "block_on": (cfg.get("risk") or {}).get("block_on") or ["critical"],
                   "config_file": str(paths.repo / CONFIG_DIR / CONFIG_FILES[0])},
        "verdict_schema": {"requirement": "CR-###",
                           "verdict": "verified | pending-ci | implemented-unverified | partial | missing",
                           "method": "test | review | scan | simulation | ci | manual | evidence",
                           "evidence": "path::test, or a security/records/ file for scan, simulation, and ci",
                           "result": "pass | fail | partial | inconclusive | pending",
                           "bypass_rate": "0-100, optional, measured bypass of a probabilistic control",
                           "justification": "one sentence"},
    }


def open_convergence_tasks(tasks_text: str) -> Dict[str, List[str]]:
    """Unchecked tasks inside any '## Phase N: Control Convergence' section, keyed by CR id and goal id."""
    reqs: List[str] = []
    goals: List[str] = []
    in_section = False
    for line in tasks_text.splitlines():
        if line.startswith("## "):
            in_section = "Control Convergence" in line
            continue
        if not in_section:
            continue
        m = TASK_RE.match(line)
        if not m or m.group(1).lower() == "x":
            continue
        rest = m.group(3)
        reqs += [cr for group in CR_TAG_RE.findall(rest) for cr in CR_RE.findall(group)]
        goals += re.findall(r"`(goal\.[a-z0-9.-]+)`", rest)
    return {"requirements": sorted(set(reqs)), "goals": sorted(set(goals))}


def next_phase_number(tasks_text: str) -> int:
    nums = [int(n) for n in re.findall(r"^## Phase (\d+)", tasks_text, re.M)]
    return (max(nums) + 1) if nums else 1


def next_task_id(tasks: List[Dict[str, Any]], tasks_text: str) -> int:
    """Next free task number; suffixed ids such as T006a count by their digits."""
    ids = [int(TASK_NUM_RE.match(t["id"]).group(1)) for t in tasks] + [int(n) for n in TASK_NUM_RE.findall(tasks_text)]
    return (max(ids) + 1) if ids else 1


VERDICT_KEYS = {"requirement", "verdict", "method", "evidence", "result", "bypass_rate", "justification"}
VERDICTS = ("verified", "pending-ci", "implemented-unverified", "partial", "missing")
RESULT_FOR_VERDICT = {"verified": "pass", "pending-ci": "pending", "implemented-unverified": "inconclusive",
                      "partial": "partial", "missing": "fail"}


def check_record_verdict(paths: Paths, rid: str, need: str, verdict: str, evidence: str, state: Dict[str, Any]) -> None:
    """A `scan`, `simulation`, or `ci` requirement is decided by a record under this feature's security/records/.
    Refuses with the reason the cited record does not qualify."""
    cited = evidence_path(evidence)
    rec = read_record(paths.repo, cited, paths.security / RECORDS_DIR)
    record_cmd = f"`attacktree.sh record --requirement {rid} -- <command>`"
    ci_cmd = f"`attacktree.sh record --requirement {rid} --ci-url <run-url> --result pass`"
    head = f"attacktree: {rid} (method: {need}) cannot be '{verdict}' by {cited}: "
    if rec is None:
        where = paths.security.relative_to(paths.repo).as_posix() + "/" + RECORDS_DIR + "/"
        raise SystemExit(head + f"it is not a record file under {where}; run "
                         + (ci_cmd if need == "ci" and verdict == "verified" else record_cmd) + " and cite the file")
    if rec.get("requirement") != rid:
        raise SystemExit(head + f"the record is for {rec.get('requirement')}")
    if not rec.get("passed"):
        raise SystemExit(head + "the recorded run failed" + (f" (exit {rec['exit_code']})" if "exit_code" in rec else ""))
    if need == "ci" and verdict == "verified" and (rec.get("kind") != "ci" or not rec.get("ci_url")):
        raise SystemExit(head + "it is a command record (kind: command); method: ci needs a CI record (" + ci_cmd
                         + "). Before the first push, judge it 'pending-ci' with this record, or change the "
                         "requirement's method to scan if a local run is the proof you want")
    if verdict == "pending-ci" and rec.get("kind") != "command":
        raise SystemExit(head + "'pending-ci' cites a passing command record of the CI command; a CI record "
                         "already proves the requirement: judge it 'verified'")
    if not record_current(rec, state):
        why = ("it was taken on a modified tree that differs from the current one" if rec.get("dirty")
               and rec.get("commit") == state.get("commit") else
               f"it was taken at {rec.get('commit')}{' on a modified tree' if rec.get('dirty') else ''}, the tree is "
               f"now {describe_worktree(state).replace('`', '')}")
        print(f"note: {rid}'s record is not current: {why}; re-record it before relying on it", file=sys.stderr)


def converge_apply(paths: Paths, cfg: Dict[str, Any], verdicts_path: Path, commit: Optional[str],
                   only: Optional[List[str]] = None) -> Dict[str, Any]:
    model = load_model(paths.model)
    raw = load_yaml(verdicts_path)
    verdicts = raw.get("verdicts") if isinstance(raw, dict) else raw
    if not isinstance(verdicts, list):
        raise SystemExit("attacktree: verdicts file must be a list or {verdicts: [...]}")
    reqs = index_by_id(model.get("requirements"))
    if only:
        unknown = [r for r in only if r not in reqs]
        if unknown:
            raise SystemExit(f"attacktree: --only names unknown requirement(s): {', '.join(unknown)}")
        outside = [v.get("requirement") for v in verdicts if isinstance(v, dict) and v.get("requirement") not in only]
        if outside:
            raise SystemExit(f"attacktree: verdicts outside --only scope: {', '.join(map(str, outside))}")
    previous = latest_verification(model)
    state = worktree_state(paths.repo)
    commit = commit or state["commit"] or "unknown"
    stamp = now_iso()
    existing_ids = {v.get("id") for v in model.get("verification") or []}
    results: Dict[str, Dict[str, Any]] = {}
    ctrls = index_by_id(model.get("controls"))
    tasks_now = parse_tasks(paths.tasks)
    for v in verdicts:
        if not isinstance(v, dict):
            raise SystemExit(f"attacktree: verdict {v!r} is not a mapping")
        extra = sorted(set(v) - VERDICT_KEYS)
        if extra:
            raise SystemExit(f"attacktree: verdict for {v.get('requirement')} has unknown key(s) {', '.join(extra)} "
                             f"(allowed: {', '.join(sorted(VERDICT_KEYS))}); an unquoted ': ' or ',' in free text "
                             "splits it, so quote the justification")
        rid = v.get("requirement")
        if rid not in reqs:
            raise SystemExit(f"attacktree: verdict references unknown requirement {rid}")
        verdict = v.get("verdict")
        if verdict not in VERDICTS:
            raise SystemExit(f"attacktree: invalid verdict '{verdict}' for {rid} (one of: {', '.join(VERDICTS)})")
        need = reqs[rid].get("method") or "test"
        if verdict == "pending-ci" and need != "ci":
            raise SystemExit(f"attacktree: {rid}: 'pending-ci' is only for a requirement with method: ci (this one is "
                             f"{need})")
        if v.get("result") and (v["result"] == "pass") != (verdict == "verified"):
            raise SystemExit(f"attacktree: {rid}: result '{v['result']}' contradicts verdict '{verdict}' "
                             "(only a verified requirement passes; omit `result` to derive it)")
        if v.get("result") and (v["result"] == "pending") != (verdict == "pending-ci"):
            raise SystemExit(f"attacktree: {rid}: result '{v['result']}' contradicts verdict '{verdict}' "
                             "(result 'pending' belongs to verdict 'pending-ci' and only to it; omit `result` to derive it)")
        if v.get("bypass_rate") is not None and (not isinstance(v["bypass_rate"], int) or isinstance(v["bypass_rate"], bool)
                                                 or not 0 <= v["bypass_rate"] <= 100):
            raise SystemExit(f"attacktree: {rid}: bypass_rate must be an integer 0–100 (a measured percentage)")
        if verdict in ("verified", "pending-ci") and not v.get("evidence"):
            raise SystemExit(f"attacktree: {rid} cannot be '{verdict}' without an evidence pointer")
        evidence_digest = None
        if verdict in ("verified", "pending-ci") and need in RECORD_METHODS and paths.security:
            check_record_verdict(paths, rid, need, verdict, str(v.get("evidence")), state)
        if verdict == "verified" and paths.feature is not None:
            cited = evidence_path(v.get("evidence"))
            ev = find_evidence(paths.repo, rid, cfg, [], feature=paths.feature.name,
                               other_features=features_defining(paths.repo, rid, exclude=paths.feature),
                               named_paths=named_evidence(paths.repo, reqs[rid], tasks_now, cfg))
            clash = next((a for a in ev["ambiguous_test_files"] if a["path"] == cited), None)
            if clash:
                raise SystemExit(f"attacktree: {rid} cannot be 'verified' by {cited}: its bare {rid} marker is also "
                                 f"defined in {', '.join(clash['also_defined_in'])}; qualify it as {ev['marker']}")
            foreign = next((a for a in ev["other_feature_test_files"] if a["path"] == cited), None)
            if foreign:
                raise SystemExit(f"attacktree: {rid} cannot be 'verified' by {cited}: it is marked for "
                                 f"{', '.join(foreign['features'])}, not {paths.feature.name}")
        if verdict in ("verified", "pending-ci"):
            evidence_digest = check_evidence_pointer(paths.repo, rid, str(v.get("evidence")))
        n = 1
        vid = f"verification.{rid.lower()}.{stamp[:10]}"
        while vid in existing_ids:
            n += 1
            vid = f"verification.{rid.lower()}.{stamp[:10]}-{n}"
        existing_ids.add(vid)
        entry = {"id": vid, "requirement": rid, "method": v.get("method", "evidence"), "evidence": v.get("evidence") or "none",
                 "result": v.get("result") or RESULT_FOR_VERDICT[verdict], "verdict": verdict,
                 "justification": v.get("justification", ""), "verified_at": stamp, "commit": commit,
                 "worktree": "modified" if state["dirty"] else "clean"}
        if state["dirty"]:
            entry["worktree_digest"] = state["digest"]
        if evidence_digest:
            entry["evidence_sha256"] = evidence_digest
        if v.get("bypass_rate") is not None:
            entry["bypass_rate"] = int(v["bypass_rate"])
            for c in reqs[rid].get("controls") or []:
                if c in ctrls and ctrls[c].get("probabilistic"):  # a measured rate only means something for a probabilistic control
                    ctrls[c]["bypass_rate"] = int(v["bypass_rate"])
        model.setdefault("verification", []).append(entry)
        results[rid] = entry
    for rid in reqs:
        if rid in results:
            continue
        prev = previous.get(rid)
        if prev and prev.get("verdict"):
            results[rid] = {**prev, "carried_forward": True}
        else:
            results[rid] = {"requirement": rid, "verdict": "missing", "evidence": "none", "justification": "No verdict supplied", "synthetic": True}

    # control roll-up: verified when every requirement of the control is verified
    req_by_ctrl: Dict[str, List[str]] = {}
    for r in model.get("requirements") or []:
        for c in r.get("controls") or []:
            req_by_ctrl.setdefault(c, []).append(r["id"])
    for cid, c in ctrls.items():  # the reverse link counts too, as in check A7
        for r in c.get("requirements") or []:
            if r in reqs and r not in req_by_ctrl.get(cid, []):
                req_by_ctrl.setdefault(cid, []).append(r)
    for cid, c in ctrls.items():
        if c.get("status") == "rejected":
            continue
        rids = req_by_ctrl.get(cid, [])
        if rids and all(results.get(r, {}).get("verdict") == "verified" for r in rids):
            c["status"] = "verified"
            methods = {results[r].get("method") for r in rids}
            best = max((EVIDENCE_FOR_METHOD.get(m, "lab-validated") for m in methods), key=EVIDENCE_LEVELS.index)
            c["evidence"] = best if c.get("evidence") != "regression-tested" else "regression-tested"
        elif c.get("status") == "verified":
            c["status"] = "implemented"
            c["evidence"] = "design-reviewed" if any(results.get(r, {}).get("verdict") in ("implemented-unverified", "pending-ci")
                                                     for r in rids) else "assumed"
        elif rids and c.get("status") in ("proposed", "planned") and any(
                results.get(r, {}).get("verdict") in ("verified", "pending-ci", "implemented-unverified", "partial") for r in rids):
            c["status"] = "implemented"  # evidence of code at the touchpoint moves the roadmap forward
            c["evidence"] = "design-reviewed"

    profiles = load_profiles((model.get("attacktree") or {}).get("profiles") or cfg.get("profiles") or ["default"])
    scales = scales_of(profiles)
    view = merged_view(model, load_baseline(model, paths.model))
    sim = simulate(view, cfg, scales, scenario="verified", with_monte_carlo=False)
    block_on = set((cfg.get("risk") or {}).get("block_on") or ["critical"])
    decided = {d.get("target"): d for d in active_decisions(model)}
    for g in model.get("goals") or []:
        if g.get("status") == "retired":
            continue
        snap = next((x for x in sim["goals"] if x["id"] == g["id"]), None)
        if g["id"] in decided:  # an expired decision no longer holds the status
            g["status"] = decided[g["id"]].get("status")
        elif snap and not snap["unknown"] and snap["path_count"] > 0 and snap["risk"] not in block_on and snap["uncontrolled_paths"] == 0:
            g["status"] = "mitigated"
        else:
            g["status"] = "open"
    expired = [d["id"] for d in model.get("decisions") or [] if str(d.get("expires", "9999")) < str(today())]

    # A requirement is covered by a decision when every goal or node its controls attach to is accepted or
    # transferred by an unexpired decision (or lies under such a node). Partial coverage never covers.
    tree = Tree(view)
    live_targets = {d.get("target") for d in active_decisions(model) if d.get("status") in ("accepted", "transferred")}

    def target_decided(t: str) -> bool:
        return t in live_targets or any(a in live_targets for a in tree.ancestors(t))

    def covered_by_decision(rid: str) -> bool:
        targets = {t for c in reqs[rid].get("controls") or [] for t in (ctrls.get(c, {}).get("nodes") or [])}
        return bool(targets) and all(target_decided(t) for t in targets)

    rejected_only = {r for r in reqs if reqs[r].get("controls")
                     and all(ctrls.get(c, {}).get("status") == "rejected" for c in reqs[r]["controls"])}
    not_verified = [r for r, v in results.items() if v.get("verdict") != "verified" and r not in rejected_only]
    risk_accepted = sorted(r for r in not_verified if covered_by_decision(r))
    pending_ci = sorted(r for r in not_verified if r not in risk_accepted and results[r].get("verdict") == "pending-ci")
    unverified = sorted(r for r in not_verified if r not in risk_accepted and r not in pending_ci)
    # A goal that would stop blocking once the CI runs are recorded waits on CI: it stays open but gets no task.
    waiting_ctrls = sorted(cid for cid, rids in req_by_ctrl.items()
                           if ctrls.get(cid, {}).get("status") != "rejected" and rids
                           and all(results.get(r, {}).get("verdict") in ("verified", "pending-ci") for r in rids)
                           and any(r in pending_ci for r in rids))
    awaiting_ci: List[str] = []
    if waiting_ctrls and sim["blocking_goals"]:
        after_ci = simulate(view, cfg, scales, scenario="verified", apply=waiting_ctrls, with_monte_carlo=False)
        awaiting_ci = [g for g in sim["blocking_goals"] if g not in after_ci["blocking_goals"]]
    open_blocking = [g for g in sim["blocking_goals"] if g not in awaiting_ci]
    drift_details = source_drift(paths, model)
    drift = [d["path"] for d in drift_details]
    settled = not open_blocking and not unverified and not expired and not drift
    status = ("CONVERGED" if not pending_ci else "PENDING CI") if settled else "NOT CONVERGED"

    # append remediation tasks — idempotent: a gap that already has an open convergence task is not duplicated
    appended: List[str] = []
    already_open: List[str] = []
    if paths.tasks and paths.tasks.exists() and (unverified or open_blocking):
        text = paths.tasks.read_text(encoding="utf-8")
        open_conv = open_convergence_tasks(text)
        pending_reqs = [rid for rid in unverified if rid not in open_conv["requirements"]]
        pending_goals = [g for g in open_blocking if g not in open_conv["goals"]]
        already_open = sorted(set(unverified) & set(open_conv["requirements"])) + [g for g in open_blocking if g in open_conv["goals"]]
        tid = next_task_id(tasks_now, text)
        phase = next_phase_number(text)
        lines = ["", f"## Phase {phase}: Control Convergence", "",
                 f"**Purpose**: Close control gaps found by AttackTree converge on {stamp[:10]} (commit {commit}).", ""]
        for rid in pending_reqs:
            v = results[rid]
            req = reqs[rid]
            touch = sorted({p for c in req.get("controls") or [] for p in (ctrls.get(c, {}).get("touchpoints") or [])})
            method = req.get("method") or "test"
            proof = {"ci": "Run the CI check locally and record it for", "scan": "Run the check and record it for",
                     "simulation": "Run the attack simulation and record it for"}.get(method, "Add a test for")
            what = {"missing": "Implement", "partial": "Complete", "implemented-unverified": proof}.get(v.get("verdict"), "Address")
            where = f" — touchpoints: {', '.join(touch)}" if touch else ""
            why = f"; {v.get('justification')}" if v.get("justification") else ""
            statement = str(req.get("statement", "")).rstrip(".")
            if method == "ci":
                mark = (f"; `attacktree.sh record --requirement {rid} -- <the CI command>` (judged pending-ci until "
                        f"`record --requirement {rid} --ci-url <run-url> --result pass` replaces it after the push)")
            elif method in ("scan", "simulation"):
                mark = f"; `attacktree.sh record --requirement {rid} -- <command>`"
            elif paths.feature and evidence_markers(cfg, paths.repo):
                mark = f"; mark its test `{feature_marker(paths.repo, paths.feature.name, rid)}`"
            else:
                mark = "; name the test path in this task" + (f" and cover it in {touch[0]}" if touch else "")
            lines.append(f"- [ ] T{tid:03d} [{rid}] {what} {rid} ({statement}){where}{mark} [converge: {v.get('verdict')}{why}]")
            appended.append(f"T{tid:03d}")
            tid += 1
        for gid in pending_goals:
            lines.append(f"- [ ] T{tid:03d} [attacktree] Reduce residual risk of goal `{gid}` below {', '.join(sorted(block_on))}: add or verify a control on its paths, or record a decision in attack-tree.yaml")
            appended.append(f"T{tid:03d}")
            tid += 1
        if appended:
            paths.tasks.write_text(text.rstrip("\n") + "\n" + "\n".join(lines) + "\n", encoding="utf-8")

    # Written after the tasks append: a failure above leaves the tree untouched, so a re-run starts clean.
    write_text(paths.model, dump_yaml(model))

    summary = {
        "feature": paths.feature.name if paths.feature else None, "feature_source": FEATURE_SOURCE["how"],
        "commit": commit, "timestamp": stamp, "status": status,
        "worktree": {"state": "modified" if state["dirty"] else "clean", "digest": state["digest"],
                     "changed": state["changed"][:MAX_LISTED_CHANGES], "changed_total": len(state["changed"])},
        "goals": {"total": len(active(model.get("goals"))), "open_blocking": open_blocking, "pending_ci": awaiting_ci,
                  "residual": {g["id"]: {"likelihood": g["likelihood"], "risk": g["risk"]} for g in sim["goals"]}},
        "controls": {"verified": sorted(c for c, x in ctrls.items() if x.get("status") == "verified")},
        "requirements": {"total": len(reqs),
                         "verified": sorted(r for r, v in results.items() if v.get("verdict") == "verified"),
                         "implemented_unverified": sorted(r for r, v in results.items() if v.get("verdict") == "implemented-unverified"),
                         "partial": sorted(r for r, v in results.items() if v.get("verdict") == "partial"),
                         "missing": sorted(r for r, v in results.items() if v.get("verdict") == "missing"),
                         "pending_ci": pending_ci, "risk_accepted": risk_accepted},
        "expired_decisions": expired, "drift": drift, "drift_details": drift_details,
        "appended_tasks": appended, "already_open_tasks_for": already_open,
        "verdicts": {r: {k: v.get(k) for k in ("verdict", "method", "evidence", "justification", "commit", "worktree",
                                               "evidence_sha256") if v.get(k) is not None} for r, v in results.items()},
    }
    if paths.security:
        write_text(paths.security / "attacktree-convergence-report.json", json.dumps(summary, indent=2) + "\n")
        write_text(paths.security / "attacktree-convergence-report.md", convergence_md(summary))
    return summary


def summary_worktree(s: Dict[str, Any]) -> Dict[str, Any]:
    w = s.get("worktree") or {}
    return {"commit": s.get("commit"), "dirty": w.get("state") == "modified", "changed": w.get("changed") or [],
            "count": w.get("changed_total", len(w.get("changed") or [])), "digest": w.get("digest")}


def drift_lines(s: Dict[str, Any], indent: str) -> List[str]:
    out = []
    for d in s.get("drift_details") or []:
        what = ": " + ", ".join(d["sections"]) if d.get("sections") else ""
        out.append(f"{indent}{d['path']}{what}. {d['advice']}")
    return out


def convergence_md(s: Dict[str, Any]) -> str:
    r = s["requirements"]
    w = s.get("worktree") or {}
    L = [f"## Control Convergence — {s.get('feature')}", "",
         f"Judged on {describe_worktree(summary_worktree(s))} · {s.get('timestamp')}", ""]
    if w.get("state") == "modified":
        listed = w.get("changed") or []
        more = w.get("changed_total", len(listed)) - len(listed)
        L += ["The verdicts describe the working tree, not the commit alone. Paths that differ from it "
              f"(digest `{w.get('digest')}`):", ""]
        L += [f"- `{c}`" for c in listed] + ([f"- … and {more} more"] if more > 0 else []) + [""]
    L += ["| Metric | Value |", "|---|---|",
          f"| Goals (active) | {s['goals']['total']} |",
          f"| Goals at blocking residual risk (verified controls only) | {len(s['goals']['open_blocking'])} {', '.join(s['goals']['open_blocking'])} |",
          f"| Goals waiting only on CI | {len(s['goals'].get('pending_ci', []))} {', '.join(s['goals'].get('pending_ci', []))} |",
          f"| Control requirements | {r['total']} |",
          f"| verified | {len(r['verified'])} |",
          f"| pending CI (passing local run of the CI command) | {len(r.get('pending_ci', []))} {', '.join(r.get('pending_ci', []))} |",
          f"| implemented, unverified | {len(r['implemented_unverified'])} {', '.join(r['implemented_unverified'])} |",
          f"| partial | {len(r['partial'])} {', '.join(r['partial'])} |",
          f"| missing | {len(r['missing'])} {', '.join(r['missing'])} |",
          f"| covered by decision (not blocking) | {len(r.get('risk_accepted', []))} {', '.join(r.get('risk_accepted', []))} |",
          f"| Expired decisions | {len(s['expired_decisions'])} {', '.join(s['expired_decisions'])} |",
          f"| Planning drift (spec.md, plan.md, OTM) | {', '.join(s['drift']) or 'none'} |",
          "", f"**Status: {s['status']}**", ""]
    if s.get("drift_details"):
        L += ["Planning drift:", ""] + drift_lines(s, "- ") + [""]
    if r.get("pending_ci"):
        L += ["Pending CI: after the push, record each CI run: "
              + "; ".join(f"`attacktree.sh record --requirement {rid} --ci-url <run-url> --result pass`" for rid in r["pending_ci"]), ""]
    if s["goals"]["residual"]:
        L += ["| Goal | Likelihood (verified controls) | Residual risk |", "|---|---|---|"]
        for gid, v in sorted(s["goals"]["residual"].items()):
            L.append(f"| `{gid}` | {v['likelihood']} | {v['risk']} |")
        L.append("")
    if s["appended_tasks"]:
        L += [f"Appended tasks: {', '.join(s['appended_tasks'])}", ""]
    L += ["| Requirement | Verdict | Method | Evidence | Judged on | Justification |", "|---|---|---|---|---|---|"]
    for rid, v in sorted(s["verdicts"].items()):
        on = f"`{v.get('commit')}`" + (" + modified tree" if v.get("worktree") == "modified" else "") if v.get("commit") else ""
        L.append(f"| {rid} | {v.get('verdict')} | {v.get('method') or ''} | `{v.get('evidence') or ''}` | {on} | "
                 f"{md_escape(v.get('justification') or '')} |")
    return "\n".join(L) + "\n"


def scoreboard(s: Dict[str, Any]) -> str:
    r = s["requirements"]
    lines = [f"Control Convergence — {s.get('feature')} (from {s.get('feature_source', '?')})",
             f"Judged on {describe_worktree(summary_worktree(s)).replace('`', '')}", "",
             f"Goals (active)                 {s['goals']['total']:>4}",
             f"  at blocking residual risk    {len(s['goals']['open_blocking']):>4}   {' '.join(s['goals']['open_blocking'])}".rstrip(),
             f"  waiting on CI                {len(s['goals'].get('pending_ci', [])):>4}   {' '.join(s['goals'].get('pending_ci', []))}".rstrip(),
             f"Control requirements           {r['total']:>4}",
             f"  verified                     {len(r['verified']):>4}",
             f"  pending CI                   {len(r.get('pending_ci', [])):>4}   {' '.join(r.get('pending_ci', []))}".rstrip(),
             f"  implemented, unverified      {len(r['implemented_unverified']):>4}   {' '.join(r['implemented_unverified'])}".rstrip(),
             f"  partial                      {len(r['partial']):>4}   {' '.join(r['partial'])}".rstrip(),
             f"  missing                      {len(r['missing']):>4}   {' '.join(r['missing'])}".rstrip(),
             f"  covered by decision          {len(r.get('risk_accepted', [])):>4}   {' '.join(r.get('risk_accepted', []))}".rstrip(),
             f"Expired decisions              {len(s['expired_decisions']):>4}",
             f"Planning drift                 {'yes' if s['drift'] else 'no':>4}   {' '.join(s['drift'])}".rstrip()]
    lines += drift_lines(s, "  ")
    lines += ["", f"Status: {s['status']}"]
    if r.get("pending_ci"):
        lines.append("Pending CI: everything else converged. After the push, record the CI run for "
                     + ", ".join(r["pending_ci"]) + " (`attacktree.sh record --requirement CR-### --ci-url <run-url> --result pass`)")
    if s["appended_tasks"]:
        lines.append(f"Appended {len(s['appended_tasks'])} task(s) to tasks.md: {', '.join(s['appended_tasks'])}")
    if s.get("already_open_tasks_for"):
        lines.append(f"Open convergence tasks already exist for: {', '.join(s['already_open_tasks_for'])} (not duplicated)")
    return "\n".join(lines)


EXIT_FOR_STATUS = {"CONVERGED": 0, "NOT CONVERGED": 1, "PENDING CI": 3}


# --------------------------------------------------------------------------- CLI

def _model_scales(model: Dict[str, Any], cfg: Dict[str, Any]) -> Dict[str, Any]:
    return scales_of(load_profiles((model.get("attacktree") or {}).get("profiles") or cfg.get("profiles") or ["default"]))


def validation_errors(model: Dict[str, Any], model_path: Path, cfg: Dict[str, Any]) -> List[str]:
    """Schema, references and tree structure, baseline clashes, and a missing or outside baseline."""
    errors = schema_validate(model)
    if errors:
        return errors  # reference checks on a malformed tree only repeat the schema errors
    baseline = load_baseline(model, model_path)
    return (reference_errors(merged_view(model, baseline), _model_scales(model, cfg)) + baseline_conflicts(model, baseline)
            + baseline_missing(model, model_path))


def cmd_paths(args: argparse.Namespace) -> int:
    p = get_paths(args)
    d = p.as_dict()
    # paths runs first in every command, including the one that repairs a broken tree: never stop on a bad file.
    model = read_yaml(p.model)[0] if p.model and p.model.exists() else None
    problems = config_problems(p.repo, load_config(p.repo, strict=False), model if isinstance(model, dict) else None)
    d["CONFIG_WARNINGS"] = [f"{summary} — {rec}" for _, _, summary, rec in problems]
    for w in d["CONFIG_WARNINGS"]:
        print(f"warning: {w}", file=sys.stderr)
    if args.json:
        print(json.dumps(d, indent=2))
    else:
        for k, v in d.items():
            print(f"{k}: {v}")
    return 0 if p.feature else 1


def configured_baseline(repo: Path, cfg: Dict[str, Any]) -> Optional[Path]:
    value = (cfg.get("model") or {}).get("baseline")
    return (repo / value) if isinstance(value, str) and value else None


def default_extends(p: Paths, cfg: Dict[str, Any]) -> Optional[str]:
    """`extends` for a new feature tree: the configured baseline, relative to the feature, once it exists."""
    base = configured_baseline(p.repo, cfg)
    return os.path.relpath(base, p.feature).replace(os.sep, "/") if base and base.exists() and p.feature else None


def note_missing_baseline(p: Paths, cfg: Dict[str, Any]) -> None:
    base = configured_baseline(p.repo, cfg)
    if base and not base.exists():
        print(f"note: model.baseline is configured ({base.relative_to(p.repo).as_posix()}) but absent, so the tree gets "
              "`extends: null`; run `attacktree.sh baseline init --link` to create and link it", file=sys.stderr)


def cmd_config(args: argparse.Namespace) -> int:
    repo = repo_of(args)
    live = repo / CONFIG_DIR / CONFIG_FILES[0]
    if args.action == "show":
        cfg = load_config(repo)
        print(json.dumps({"effective": cfg, "evidence_markers": evidence_markers(cfg, repo),
                          "test_patterns": test_patterns(cfg),
                          "files": [(CONFIG_DIR / n).as_posix() for n in CONFIG_FILES if (repo / CONFIG_DIR / n).exists()],
                          "validator": "built-in (JSON Schema 2020-12 subset of schemas/attack-tree.schema.json)",
                          "engine": VERSION}, indent=2, default=str))
        return 0
    if args.action == "restore":
        backup = repo / CONFIG_BACKUP
        if not backup.exists():
            raise SystemExit(f"attacktree: no backup at {CONFIG_BACKUP.as_posix()}")
        old, new = flatten_config(load_yaml(live) or {}) if live.exists() else {}, flatten_config(load_yaml(backup) or {})
        for k in sorted(set(old) | set(new)):
            if old.get(k) != new.get(k):
                print(f"{k}: {old.get(k)!r} → {new.get(k)!r}")
        if args.dry_run:
            print("config restore: dry run, nothing written")
            return 0
        write_text(live, backup.read_text(encoding="utf-8"))
        print(f"restored: {live.relative_to(repo).as_posix()} from {CONFIG_BACKUP.as_posix()}")
    problems = config_problems(repo, load_config(repo, strict=False))
    for sev, _where, summary, rec in problems:
        print(f"{sev.upper()}: {summary} — {rec}")
    if not problems:
        print("config: no problems")
    return 1 if any(SEVERITY_ORDER[sev] >= 1 for sev, *_ in problems) else 0


def cmd_init(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature:
        raise SystemExit("attacktree: no feature directory found; pass --feature-dir")
    cfg = load_config(p.repo)
    if p.model.exists() and not args.force:
        print(f"exists: {p.model}")
        return 0
    note_missing_baseline(p, cfg)
    model = empty_model(args.project_id or p.feature.name, args.name or p.feature.name, cfg.get("profiles") or ["default"],
                        default_extends(p, cfg))
    model["attacktree"]["sources"] = sources_for(p)
    write_text(p.model, dump_yaml(model))
    print(f"created: {p.model}")
    return 0


def cmd_seed(args: argparse.Namespace) -> int:
    p = get_paths(args)
    cfg = load_config(p.repo)
    src = Path(args.otm) if args.otm else p.otm
    if not src or not src.exists():
        raise SystemExit("attacktree: no OTM file found; pass --otm <file> or set model.otm in the config")
    otm = load_yaml(src)
    otm["_source"] = src.name
    feature_name = p.feature.name if p.feature else (otm.get("project") or {}).get("id", "feature")
    model = seed_from_otm(otm, feature_name, (otm.get("project") or {}).get("name") or feature_name, cfg.get("profiles") or ["default"])
    text = dump_yaml(model)
    if args.output:
        write_text(Path(args.output), text)
        print(f"written: {args.output}")
    else:
        sys.stdout.write(text)
    print(json.dumps({"actors": len(model["actors"]), "assets": len(model["assets"]), "goals": len(model["goals"])}), file=sys.stderr)
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    if args.model:
        path = Path(args.model)
    else:
        p = get_paths(args)
        if not p.feature:
            raise SystemExit("attacktree: no feature directory found; pass a tree path or --feature-dir")
        path = p.model
    model = load_model(path)
    errors = validation_errors(model, path, load_config(find_repo_root(path.parent), strict=False))
    if args.json:
        print(json.dumps({"valid": not errors, "errors": errors}, indent=2))
    else:
        for e in errors:
            print(f"ERROR: {e}")
        print("valid" if not errors else f"{len(errors)} error(s)")
    return 0 if not errors else 1


def cmd_merge(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature:
        raise SystemExit("attacktree: no feature directory found; pass --feature-dir")
    cfg = load_config(p.repo)
    incoming_path = Path(args.incoming) if args.incoming else p.security / (PATCH_FILE if args.patch else INCOMING_FILE)
    if not incoming_path.exists():
        raise SystemExit(f"attacktree: {incoming_path} not found")
    incoming = normalize_acceptance(load_model(incoming_path))
    removed: Set[str] = set()
    notes: List[str] = []
    if args.patch:
        if not p.model.exists():
            raise SystemExit("attacktree: merge --patch needs an existing attack-tree.yaml; run a full merge first")
        existing = load_model(p.model)
        incoming, removed, patch_errors = apply_patch(existing, incoming)
        if patch_errors:
            for e in patch_errors:
                print(f"ERROR: {e}", file=sys.stderr)
            print(f"attacktree: patch rejected, {len(patch_errors)} error(s); nothing was written", file=sys.stderr)
            return 1
    else:
        if "remove" in incoming or "append" in incoming:
            raise SystemExit("attacktree: `remove:` and `append:` are only valid in a patch; re-run with `merge --patch`")
        if not p.model.exists():
            note_missing_baseline(p, cfg)
        existing = load_model(p.model) if p.model.exists() else empty_model(
            p.feature.name, p.feature.name, cfg.get("profiles") or ["default"], default_extends(p, cfg))
    merged, stats = merge_models(existing, incoming, p, removed, notes, record_sources=not args.patch or args.record_sources)
    errors = validation_errors(merged, p.model, cfg)
    if errors and not args.allow_invalid:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        print(f"attacktree: merge rejected, {len(errors)} validation error(s); nothing was written. Fix the incoming "
              "tree (write free text in block style and quote it)", file=sys.stderr)
        return 1
    if args.dry_run:
        print(dump_yaml(merged))
    else:
        write_text(p.model, dump_yaml(merged))
        print(f"{'patched' if args.patch else 'merged'}: {p.model}")
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    print(json.dumps(stats))
    return 0


def cmd_fmt(args: argparse.Namespace) -> int:
    """Normalise an agent-written incoming tree, patch, or verdicts file: block style, acceptance sentences split,
    unknown verdict keys reported."""
    if args.file:
        target = Path(args.file)
    else:
        p = get_paths(args)
        if not p.security:
            raise SystemExit("attacktree: no feature directory found; pass a file or --feature-dir")
        target = next((p.security / n for n in (PATCH_FILE, INCOMING_FILE) if (p.security / n).exists()), None)
        if target is None:
            raise SystemExit(f"attacktree: no {PATCH_FILE} or {INCOMING_FILE} under {p.security}")
    original = target.read_text(encoding="utf-8")
    doc = load_yaml(target)
    if not isinstance(doc, (dict, list)):
        raise SystemExit(f"attacktree: {target} is not a mapping or list")
    errors: List[str] = []
    verdicts = doc if isinstance(doc, list) else (doc.get("verdicts") if isinstance(doc.get("verdicts"), list) else None)
    if isinstance(doc, dict):
        doc = normalize_acceptance(doc)
    for v in verdicts or []:
        if isinstance(v, dict) and set(v) - VERDICT_KEYS:
            errors.append(f"verdict {v.get('requirement')}: unknown key(s) {', '.join(sorted(set(v) - VERDICT_KEYS))}")
    text = yaml.safe_dump(order_keys(doc, KEY_ORDER["root"]) if isinstance(doc, dict) else doc, sort_keys=False,
                          allow_unicode=True, width=110, default_flow_style=False)
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)
    if text == original:
        print(f"formatted: {target} (unchanged)")
    elif args.check:
        print(f"would reformat: {target}")
        return 1
    else:
        write_text(target, text)
        print(f"formatted: {target}")
    return 1 if errors else 0


def cmd_rehash(args: argparse.Namespace) -> int:
    """Re-record source hashes without touching the tree: for edits that change nothing modelled."""
    p = get_paths(args)
    if not p.feature or not p.model.exists():
        raise SystemExit("attacktree: attack-tree.yaml not found; run the model command first")
    model = load_model(p.model)
    records = recorded_sources(model)
    current = sources_for(p)
    changed = []
    for src in current:
        rec = records.get(src["path"]) or {}
        state = "unchanged" if rec.get("sha256") == src["sha256"] else ("changed" if rec.get("sha256") else "new")
        if state != "unchanged":
            changed.append(src["path"])
        sections = section_changes(rec, src) if state == "changed" else None
        print(f"{src['path']}: {state}" + (f" ({', '.join(sections)})" if sections else ""))
    for gone in sorted(set(records) - {x["path"] for x in current}):
        changed.append(gone)
        print(f"{gone}: removed")
    untracked = [x["path"] for x in current if "sections" in x and not isinstance((records.get(x["path"]) or {}).get("sections"), dict)]
    if not changed and not untracked:
        print("rehash: hashes already current")
        return 0
    if not changed:
        print(f"rehash: recording section hashes for {', '.join(untracked)}")
    if args.dry_run:
        print("rehash: dry run, nothing written")
        return 0
    model.setdefault("attacktree", {})["sources"] = current
    write_text(p.model, dump_yaml(model))
    if changed:
        print(f"rehashed: {p.model} ({', '.join(changed)}). This records that the tree still holds for the edited "
              "source; if the edit added an asset, actor, entry point, or attack path, re-run the model command instead.")
    return 0


def cmd_record(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature or not p.model.exists():
        raise SystemExit("attacktree: attack-tree.yaml not found; run the model command first")
    reqs = index_by_id(load_model(p.model).get("requirements"))
    if args.requirement not in reqs:
        raise SystemExit(f"attacktree: {args.requirement} is not a requirement of {p.feature.name}")
    argv = list(args.argv or [])
    if argv[:1] == ["--"]:
        argv = argv[1:]
    out, rec = run_record(p, args.requirement, argv, adapter=args.adapter, ci_url=args.ci_url, result=args.result,
                          keep_output=not args.no_output, timeout=args.timeout)
    state = "passed" if rec["passed"] else "failed"
    detail = f" (exit {rec['exit_code']})" if "exit_code" in rec else ""
    print(f"recorded: {out.relative_to(p.repo).as_posix()} — {args.requirement} {state}{detail}")
    if rec.get("dirty"):
        n = rec.get("changed_total", 0)
        print(f"note: taken on a modified working tree (base {rec.get('commit')}, {n} changed path{'s' if n != 1 else ''}, "
              f"{rec.get('worktree_digest')}); it stays current only while the tree is identical"
              + ("; a CI record is current only on a clean tree at its commit" if rec.get("kind") == "ci" else ""),
              file=sys.stderr)
    return 0 if rec["passed"] else 1


def cmd_baseline(args: argparse.Namespace) -> int:
    repo = repo_of(args)
    cfg = load_config(repo)
    base = configured_baseline(repo, cfg)
    if base is None:
        raise SystemExit("attacktree: model.baseline is not configured in attacktree-config.yml")
    rel = base.relative_to(repo).as_posix() if base.is_relative_to(repo) else str(base)
    if base.exists() and not args.force:
        print(f"exists: {rel}")
    else:
        model = empty_model(repo.name, f"{repo.name} baseline", cfg.get("profiles") or ["default"], None)
        model["attacktree"].pop("extends")
        write_text(base, dump_yaml(model))
        print(f"created: {rel}")
    if args.link:
        for name, d in feature_paths(repo).items():
            mp = d / MODEL_FILE
            if not mp.exists():
                continue
            m = load_model(mp)
            if not (m.get("attacktree") or {}).get("extends"):
                m.setdefault("attacktree", {})["extends"] = os.path.relpath(base, d).replace(os.sep, "/")
                write_text(mp, dump_yaml(m))
                print(f"linked: {name}")
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature or not p.model.exists():
        raise SystemExit("attacktree: attack-tree.yaml not found; run init or merge first")
    cfg = load_config(p.repo)
    model = load_model(p.model)
    view = merged_view(model, load_baseline(model, p.model))
    out = []
    if (cfg.get("model") or {}).get("render_markdown", True) and not args.no_markdown:
        write_text(p.render, render_markdown(model, view, p, cfg))
        out.append(str(p.render))
    if (cfg.get("model") or {}).get("write_requirements_to_spec", True) and not args.no_spec and p.spec.exists():
        action = upsert_cr_block(p.spec, cr_block(model))
        out.append(f"{p.spec} ({action} CR block)")
    for o in out:
        print(f"rendered: {o}")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature:
        raise SystemExit("attacktree: no feature directory found; pass --feature-dir")
    cfg = load_config(p.repo)
    enforcement = args.enforcement or cfg.get("enforcement", "warn")
    if args.strict:
        enforcement = "strict"  # the report must say what the exit code enforces
    findings, metrics = run_checks(p, cfg)
    if args.format == "json":
        text = json.dumps({"findings": [f.as_dict() for f in findings], "metrics": metrics,
                           "worst": worst_severity(findings), "enforcement": enforcement}, indent=2) + "\n"
    elif args.format == "sarif":
        text = report_sarif(findings, p)
    else:
        text = report_md(findings, metrics, p, enforcement)
    if args.output:
        write_text(Path(args.output), text)
        print(f"written: {args.output}")
    else:
        sys.stdout.write(text)
    if args.persist and p.security:
        write_text(p.security / "attacktree-check-report.md", report_md(findings, metrics, p, enforcement))
    return exit_code_for(findings, strict=enforcement == "strict")


def cmd_simulate(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature or not p.model.exists():
        raise SystemExit("attacktree: attack-tree.yaml not found; run the model command first")
    cfg = load_config(p.repo)
    model = load_model(p.model)
    view = merged_view(model, load_baseline(model, p.model))
    scales = _model_scales(model, cfg)
    errors = validation_errors(model, p.model, cfg)
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        raise SystemExit(f"attacktree: cannot simulate, {len(errors)} validation error(s)")
    if args.iterations is not None:
        cfg.setdefault("simulation", {})["iterations"] = args.iterations
    if args.seed is not None:
        cfg.setdefault("simulation", {})["seed"] = args.seed
    apply = [x.strip() for x in (args.apply or "").split(",") if x.strip()]
    remove = [x.strip() for x in (args.remove or "").split(",") if x.strip()]
    sim = simulate(view, cfg, scales, scenario=args.scenario, apply=apply, remove=remove, with_monte_carlo=not args.no_monte_carlo)
    text = json.dumps(sim, indent=2) + "\n" if args.format == "json" else simulation_md(sim, p.feature.name)
    if args.output:
        write_text(Path(args.output), text)
        print(f"written: {args.output}")
    else:
        sys.stdout.write(text)
    if args.persist and p.security:
        write_text(p.security / "attacktree-simulation.md", simulation_md(sim, p.feature.name))
        write_text(p.security / "attacktree-simulation.json", json.dumps(sim, indent=2) + "\n")
    return 1 if sim["blocking_goals"] else 0


def cmd_converge_scan(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature:
        raise SystemExit("attacktree: no feature directory found; pass --feature-dir")
    data = converge_scan(p, load_config(p.repo))
    if args.output:
        write_text(Path(args.output), json.dumps(data, indent=2) + "\n")
        print(f"written: {args.output}")
    else:
        print(json.dumps(data, indent=2))
    return 0


def cmd_converge_apply(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature or not p.model.exists():
        raise SystemExit("attacktree: attack-tree.yaml not found")
    cfg = load_config(p.repo)
    only = [x.strip() for x in args.only.split(",") if x.strip()] if args.only else None
    summary = converge_apply(p, cfg, Path(args.verdicts), args.commit, only)
    if not args.no_render:
        model = load_model(p.model)
        write_text(p.render, render_markdown(model, merged_view(model, load_baseline(model, p.model)), p, cfg))
    print(scoreboard(summary))
    return EXIT_FOR_STATUS[summary["status"]]


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="attacktree", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    repo_help = "Repository root (default: auto-detect from cwd)"
    feature_help = ("Feature directory (default: SPECIFY_FEATURE_DIRECTORY, .specify/feature.json, SPECIFY_FEATURE, "
                    "branch name, newest spec)")
    ap.add_argument("--version", action="version", version=f"attacktree {VERSION} (Python {sys.version.split()[0]}, "
                    f"PyYAML {yaml.__version__}, built-in schema validation)")
    ap.add_argument("--repo", help=repo_help)
    ap.add_argument("--feature-dir", help=feature_help)
    # The same options after the subcommand; SUPPRESS keeps a value given before it.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--repo", default=argparse.SUPPRESS, help=repo_help)
    common.add_argument("--feature-dir", default=argparse.SUPPRESS, help=feature_help)
    sub = ap.add_subparsers(dest="cmd", required=True)
    _add_parser = sub.add_parser
    sub.add_parser = lambda *a, **k: _add_parser(*a, parents=[common], **k)  # type: ignore[method-assign]

    s = sub.add_parser("paths", help="Resolve artifact paths"); s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_paths)
    s = sub.add_parser("init", help="Create an empty attack tree"); s.add_argument("--project-id"); s.add_argument("--name")
    s.add_argument("--force", action="store_true"); s.set_defaults(fn=cmd_init)
    s = sub.add_parser("seed", help="Derive assets and candidate goals from an Open Threat Model (OTM) file")
    s.add_argument("--otm", help="OTM file (default: model.otm from the config)"); s.add_argument("--output"); s.set_defaults(fn=cmd_seed)
    s = sub.add_parser("validate", help="Validate a tree file (default: the feature's attack-tree.yaml)")
    s.add_argument("model", nargs="?"); s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_validate)
    s = sub.add_parser("merge", help="Merge an incoming tree into the feature tree")
    s.add_argument("--incoming", help=f"Default: security/{INCOMING_FILE}, with --patch security/{PATCH_FILE}")
    s.add_argument("--patch", action="store_true", help="Incoming is a partial document keyed by id (RFC 7396 per entry, optional `append:` and `remove:`)")
    s.add_argument("--record-sources", action="store_true",
                   help="With --patch: re-record the source hashes (the patch accounts for their edits)")
    s.add_argument("--dry-run", action="store_true"); s.add_argument("--allow-invalid", action="store_true"); s.set_defaults(fn=cmd_merge)
    s = sub.add_parser("fmt", help="Normalise an agent-written incoming, patch, or verdicts file (default: the feature's patch, else incoming)")
    s.add_argument("file", nargs="?"); s.add_argument("--check", action="store_true", help="Exit 1 if the file would change")
    s.set_defaults(fn=cmd_fmt)
    s = sub.add_parser("rehash", help="Re-record spec.md/plan.md/OTM hashes after an edit that left the tree valid")
    s.add_argument("--dry-run", action="store_true"); s.set_defaults(fn=cmd_rehash)
    s = sub.add_parser("record", help="Run a command once (or record a CI run) and store its outcome as evidence for a requirement")
    s.add_argument("--requirement", required=True, help="CR-### of the feature")
    s.add_argument("--adapter", default="auto", help="cargo-mutants | cargo-deny | none | auto (from the command)")
    s.add_argument("--ci-url", help="URL of the CI run that proves the requirement")
    s.add_argument("--result", choices=["pass", "fail"], help="Outcome of the CI run (required with --ci-url alone)")
    s.add_argument("--no-output", action="store_true", help="Store exit code and summary, not stdout/stderr")
    s.add_argument("--timeout", type=float, help="Seconds before the command is stopped (default: none)")
    s.add_argument("argv", nargs=argparse.REMAINDER, help="-- <command> [args…]")
    s.set_defaults(fn=cmd_record)
    s = sub.add_parser("baseline", help="Create the project baseline at model.baseline")
    s.add_argument("action", choices=["init"])
    s.add_argument("--force", action="store_true", help="Overwrite an existing baseline")
    s.add_argument("--link", action="store_true", help="Set `extends` in every feature tree that has none")
    s.set_defaults(fn=cmd_baseline)
    s = sub.add_parser("config", help="check: report ignored or contradictory configuration; show: the effective "
                       "configuration; restore: bring back the configuration a reinstall backed up")
    s.add_argument("action", choices=["check", "show", "restore"])
    s.add_argument("--dry-run", action="store_true", help="With restore: show the difference, write nothing")
    s.set_defaults(fn=cmd_config)
    s = sub.add_parser("render", help="Render Markdown and the CR block"); s.add_argument("--no-spec", action="store_true")
    s.add_argument("--no-markdown", action="store_true"); s.set_defaults(fn=cmd_render)
    s = sub.add_parser("check", help="Run gap checks"); s.add_argument("--format", choices=["md", "json", "sarif"], default="md")
    s.add_argument("--output"); s.add_argument("--persist", action="store_true"); s.add_argument("--strict", action="store_true")
    s.add_argument("--enforcement", choices=["warn", "strict"]); s.set_defaults(fn=cmd_check)
    s = sub.add_parser("simulate", help="Attack paths, residual risk, choke points, what-if roadmap, Monte Carlo")
    s.add_argument("--format", choices=["md", "json"], default="md"); s.add_argument("--output"); s.add_argument("--persist", action="store_true")
    s.add_argument("--scenario", choices=list(SCENARIOS)); s.add_argument("--apply", help="Comma-separated control ids to add (what-if)")
    s.add_argument("--remove", help="Comma-separated control ids to remove (what-if)"); s.add_argument("--iterations", type=int); s.add_argument("--seed", type=int)
    s.add_argument("--no-monte-carlo", action="store_true"); s.set_defaults(fn=cmd_simulate)
    s = sub.add_parser("converge-scan", help="Collect evidence facts per requirement"); s.add_argument("--output"); s.set_defaults(fn=cmd_converge_scan)
    s = sub.add_parser("converge-apply", help="Record verdicts and write the convergence report"); s.add_argument("--verdicts", required=True)
    s.add_argument("--commit"); s.add_argument("--no-render", action="store_true")
    s.add_argument("--only", help="Comma-separated CR ids judged in this run; others keep their last verdict"); s.set_defaults(fn=cmd_converge_apply)
    return ap


def utf8_streams() -> None:
    """Reports carry →, —, × and ≥. On Windows a pipe (how agents read the engine) defaults to the ANSI code page,
    where printing them raises UnicodeEncodeError: write UTF-8 everywhere."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure") and (getattr(stream, "encoding", "") or "").lower().replace("-", "") != "utf8":
            try:
                stream.reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass


def main(argv: Optional[List[str]] = None) -> int:
    utf8_streams()
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
