"""Product v0: identity risk investigation, access-review entry point.

Fan-out architecture (decision D25 and probes M6, M7): the scope is computed; each identity in scope is
investigated by its own ReAct agent (the agent scores 1.0 on one identity, but misses identities when
it must cover a whole campaign); the findings are then assembled. Recommendation and requirements
follow from the anomaly type and the organization's frameworks (SPECIFICATION.md §2.7, §2.8), and the
precedence of §2.4 is enforced on the assembled findings.

  access-review-product [task directory]     # inputs/ -> outputs/findings.json

Environment: OPENAI_BASE_URL, OPENAI_API_KEY (given by the measurement or the deployment);
PRODUCT_MODEL (default openai/gpt-6-luna); PRODUCT_WORKERS (parallel investigations, default 16).
"""
from __future__ import annotations

import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from access_review import spec
from access_review.spec.models.findings import FindingsOfOneAccessReviewCampaignOutput

from .agent import Meter, investigate
from .sources import Sources

DEFAULT_MODEL = "openai/gpt-6-luna"
IDENTITY_LEVEL = {"orphan_account", "inactive_account"}   # precedence 1 and 2: the only finding on the identity
ORDER = ["orphan_account", "inactive_account", "ownerless_non_human_identity", "forbidden_role_combination",
         "unjustified_admin_privilege", "job_profile_deviation"]


def complete(identity: str, raw: list[dict], policy: dict) -> list[dict]:
    """Closed-list fields from the specification; precedence; one finding per (type, right)."""
    types = {t["code"]: t for t in spec.anomaly_types()}
    framework_of = {r["code"]: r["framework"] for r in spec.requirements()}
    declared = set(policy["organization"]["frameworks"])
    found = {}
    for f in raw:
        t = types.get(f.get("anomaly_type"))
        if t is None or not f.get("owner"):
            continue
        right = f.get("right") if t["level"] == "right" else None
        if t["level"] == "right" and not right:
            continue
        found.setdefault((t["code"], right), {
            "identity": identity, "right": right, "anomaly_type": t["code"], "owner": str(f["owner"]),
            "recommendation": t["recommendation"],
            "requirements": [r for r in t["requirements"] if framework_of[r] in declared],
            "justification": (f.get("justification") or "").strip() or t["code"]})
    findings = sorted(found.values(), key=lambda f: (ORDER.index(f["anomaly_type"]), f["right"] or ""))
    first = findings[0]["anomaly_type"] if findings else None
    return [findings[0]] if first in IDENTITY_LEVEL else findings


def run(task_dir: Path, model: str | None = None, workers: int | None = None) -> Path:
    sources = Sources(task_dir / "inputs")
    model = model or os.environ.get("PRODUCT_MODEL", DEFAULT_MODEL)
    meter = Meter()

    def one(identity: str) -> list[dict]:
        for attempt in range(2):
            try:
                return complete(identity, investigate(identity, sources, model, meter), sources.policy)
            except Exception as exc:   # an identity that cannot be investigated is reported, not guessed
                error = exc
        print(f"{identity}: not investigated ({type(error).__name__}: {str(error)[:200]})", file=sys.stderr)
        return []

    scope = sources.scope()
    with ThreadPoolExecutor(max_workers=workers or int(os.environ.get("PRODUCT_WORKERS", "16"))) as pool:
        findings = [f for fs in pool.map(one, scope) for f in fs]
    result = FindingsOfOneAccessReviewCampaignOutput.model_validate(
        {"campaign_id": sources.campaign["campaign_id"], "findings": findings})
    out = task_dir / "outputs" / "findings.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(f"{len(scope)} identities, {len(findings)} findings, {meter.calls} LLM calls, {meter.tool_calls} tool calls",
          file=sys.stderr)
    return out


def main() -> None:
    run(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
