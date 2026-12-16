#!/usr/bin/env python3
"""Keep the `attacktree` entry of Spec Kit's community catalog in step with this repository's catalog.json.

Spec Kit takes catalog additions and updates as issues filed with its Extension Submission form; its own workflow
validates the issue and opens the catalog pull request. So a release files such an issue:

  community_catalog.py issue-body catalog.json extension.yml --sha256 <hex>        # the form, as Markdown
  community_catalog.py apply <spec-kit>/extensions/catalog.community.json catalog.json --sha256 <hex>

`apply` rewrites the entry in a copy of the upstream catalog, to preview the exact change: fields the upstream
catalog owns (verified, downloads, stars, created_at) are kept, everything else comes from catalog.json, and only
the entry's text span and the top-level updated_at change.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

UPSTREAM_OWNED = ("verified", "downloads", "stars", "created_at")
REPO = "https://github.com/hupe1980/spec-kit-attacktree"

FEATURES = """- Builds a feature attack tree (`attack-tree.yaml`) from `spec.md` and `plan.md`: attacker profiles, goals with per-class impact, AND/OR paths with rated attack vectors (CAPEC, OWASP LLM/Agentic 2026, MITRE ATLAS)
- Simulates attack paths per actor with Schneier's propagation rules: residual risk, choke points, Achilles heels, a what-if control roadmap, and seeded Monte Carlo
- Derives testable control requirements (`CR-###`) with Given/When/Then acceptance and publishes them into `spec.md` for `/speckit-plan` and `/speckit-tasks`
- Deterministic gap checks A1–A18 (goal → path → control → requirement → task → verification), SARIF for code scanning, and a GitHub Action
- Evidence-based convergence: verdicts record commit, working-tree state, and evidence digest; `record` stores scanner, attack-simulation, and CI runs as evidence"""

TESTING = """CI runs the test suite on Linux and Windows (Python 3.9, 3.11, 3.13); the release workflow reruns it, builds the archive, installs it with the Spec Kit CLI from the download URL into a fresh `specify init` project, and runs the installed engine against the shipped example."""

EXAMPLE = """```bash
specify extension add attacktree
/speckit-specify …
/speckit-attacktree-model                 # attack-tree.yaml + CR-### block in spec.md
/speckit-plan
/speckit-attacktree-model --from-plan
/speckit-tasks
/speckit-attacktree-check                 # deterministic checks A1–A18 + semantic passes
/speckit-attacktree-simulate              # residual risk, roadmap, Monte Carlo
/speckit-implement
/speckit-attacktree-converge              # evidence-based verification, remediation tasks
```"""


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def ours(catalog: Path) -> dict:
    return json.loads(catalog.read_text(encoding="utf-8"))["extensions"]["attacktree"]


def proposed_entry(entry: dict, sha256: str, old: dict | None = None) -> dict:
    stamp = now()
    out = {k: v for k, v in entry.items() if k not in UPSTREAM_OWNED}
    out["sha256"] = sha256
    for k in UPSTREAM_OWNED:
        if old and k in old:
            out[k] = old[k]
    # Without the upstream entry (issue-body), the first publication date in catalog.json stands: an update must not
    # reset it to the release time.
    out.setdefault("created_at", entry.get("created_at") or stamp)
    out["updated_at"] = stamp
    if old:  # keep the upstream key order, then new keys in ours' order
        ordered = {k: out[k] for k in old if k in out}
        ordered.update({k: v for k, v in out.items() if k not in ordered})
        out = ordered
    return out


def entry_span(raw: str, key: str):
    """Start and end offsets of the object value of `"key":` directly under "extensions" (string-aware brace match)."""
    m = re.search(r'^    "' + re.escape(key) + r'"\s*:\s*\{', raw, re.M)
    if not m:
        return None, None
    start = m.end() - 1
    depth, i, in_str = 0, start, False
    while i < len(raw):
        c = raw[i]
        if in_str:
            if c == "\\":
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return start, i + 1
        i += 1
    raise SystemExit(f"unbalanced braces in the {key} entry")


def cmd_apply(args: argparse.Namespace) -> int:
    raw = args.community.read_text(encoding="utf-8")
    old = json.loads(raw)["extensions"].get("attacktree")
    entry = proposed_entry(ours(args.catalog), args.sha256, old)
    body = json.dumps(entry, indent=2, ensure_ascii=False).replace("\n", "\n    ")
    start, end = entry_span(raw, "attacktree")
    if start is None:  # not listed yet: insert it first; reviewers can move it
        start = end = raw.index("{", raw.index('"extensions"')) + 1
        body = f'\n    "attacktree": {body},'
    raw = raw[:start] + body + raw[end:]
    raw = re.sub(r'^(  "updated_at": )"[^"]*"', lambda m: f'{m.group(1)}"{entry["updated_at"]}"', raw, count=1, flags=re.M)
    json.loads(raw)  # still valid JSON
    with args.community.open("w", encoding="utf-8", newline="") as fh:  # keep upstream's LF on Windows too
        fh.write(raw)
    print(f"attacktree {(old or {}).get('version', '(new)')} → {entry['version']} in {args.community}")
    return 0


def cmd_issue_body(args: argparse.Namespace) -> int:
    import yaml  # the release job has PyYAML; `apply` needs only the standard library

    e = ours(args.catalog)
    manifest = yaml.safe_load(args.manifest.read_text(encoding="utf-8"))
    tools = "\n".join(f"- {t['name']}{' ' + t['version'] if t.get('version') else ''} "
                      f"({'required' if t.get('required') else 'optional'})" for t in e["requires"].get("tools", []))
    checks = lambda items: "\n".join(f"- [X] {i}" for i in items)  # noqa: E731
    fields = [
        ("Extension ID", e["id"]), ("Extension Name", e["name"]), ("Version", e["version"]),
        ("Description", e["description"]), ("Author", e["author"]), ("Repository URL", e["repository"]),
        ("Download URL", e["download_url"]), ("License", e["license"]),
        ("Homepage (optional)", e.get("homepage", "")), ("Documentation URL (optional)", e.get("documentation", "")),
        ("Changelog URL (optional)", e.get("changelog", "")),
        ("Required Spec Kit Version", e["requires"]["speckit_version"]),
        ("Required Tools (optional)", tools or "_No response_"),
        ("Number of Commands", str(e["provides"]["commands"])), ("Number of Hooks (optional)", str(e["provides"]["hooks"])),
        ("Tags", ", ".join(e["tags"])), ("Key Features", FEATURES),
        ("Testing Checklist", checks(["Extension installs successfully via download URL",
                                      "All commands execute without errors", "Documentation is complete and accurate",
                                      "No security vulnerabilities identified", "Tested on at least one real project"])),
        ("Submission Requirements", checks(["Valid `extension.yml` manifest included",
                                            "README.md with installation and usage instructions", "LICENSE file included",
                                            "GitHub release created with version tag",
                                            "All command files exist and are properly formatted",
                                            "Extension ID follows naming conventions (lowercase-with-hyphens)"])),
        ("Testing Details", TESTING), ("Example Usage", EXAMPLE),
        ("Proposed Catalog Entry", "```json\n" + json.dumps({e["id"]: proposed_entry(e, args.sha256)}, indent=2,
                                                             ensure_ascii=False) + "\n```"),
        ("Additional Context", f"Version update. Release notes: {REPO}/releases/tag/v{e['version']}; "
                               f"changes: {e.get('changelog', REPO)}. Manifest version {manifest['extension']['version']}."),
        ("SHA-256", args.sha256),
    ]
    if manifest["extension"]["version"] != e["version"]:
        raise SystemExit("catalog.json and extension.yml disagree on the version")
    print("\n\n".join(f"### {label}\n\n{value}" for label, value in fields))
    return 0


def main() -> int:
    # The issue body and messages carry non-ASCII text (→, —, ≥); a Windows console or pipe defaults to cp1252.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("apply", help="Rewrite the entry in a copy of the upstream catalog")
    a.add_argument("community", type=Path)
    a.add_argument("catalog", type=Path)
    a.add_argument("--sha256", required=True)
    a.set_defaults(fn=cmd_apply)
    i = sub.add_parser("issue-body", help="Print the Extension Submission form for this release")
    i.add_argument("catalog", type=Path)
    i.add_argument("manifest", type=Path)
    i.add_argument("--sha256", required=True)
    i.set_defaults(fn=cmd_issue_body)
    args = ap.parse_args()
    if not re.fullmatch(r"[0-9a-f]{64}", args.sha256):
        ap.error("--sha256 must be 64 lowercase hex digits")
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
