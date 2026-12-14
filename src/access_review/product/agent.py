"""One ReAct investigation of one identity: the model calls the campaign's tools until it can answer
which anomalies the identity has, on which right, and who must decide. The specification's domain
policies are the agent's instructions."""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

from access_review import spec

from .sources import Sources, call, tool_specs

MAX_STEPS = 30


def policies() -> str:
    text = (spec.data_dir() / "SPECIFICATION.md").read_text(encoding="utf-8")
    return text[text.index("### 2.4 Domain policies"):text.index("### 2.7 Recommendation")]


SYSTEM = """You are an IAM analyst. You investigate one identity of an access-review campaign and report
its anomalies. Apply these rules of the specification exactly, precedence included:

{policies}

Use the tools to establish the facts: who the account belongs to (bind it by email, else by unique name;
check employment status, contract period and dates against the campaign date), its last activity (given,
computed by the specification's rule: rely on it), its
owner if it is a service account or an agent, each right it holds against the policy, the job profile
of the person's position (duties against role descriptions) and the access requests that cover it.

Final answer, JSON only: {{"findings": [{{"anomaly_type": "...", "right": "client:<clientId>:<role>" or
"realm:<role>" or null, "owner": "<HR employee id>", "justification": "<the facts that establish the
anomaly, with dates and sources, for the owner who must decide>"}}]}}; an empty list if the identity
has no anomaly."""


class Meter:
    def __init__(self):
        self.calls, self.tool_calls, self._lock = 0, 0, threading.Lock()

    def add(self, calls=0, tool_calls=0):
        with self._lock:
            self.calls += calls
            self.tool_calls += tool_calls


def llm(model: str, messages: list[dict], tools: list[dict], meter: Meter) -> dict:
    """OpenAI-compatible chat completion on the endpoint the environment gives (SPECIFICATION.md §5)."""
    url = os.environ["OPENAI_BASE_URL"].rstrip("/") + "/chat/completions"
    payload = json.dumps({"model": model, "max_tokens": 8000, "messages": messages, "tools": tools}).encode()
    for attempt in range(4):
        request = urllib.request.Request(url, data=payload, method="POST", headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"})
        try:
            with urllib.request.urlopen(request, timeout=300) as response:
                answer = json.load(response)
            meter.add(calls=1)
            return answer["choices"][0]["message"]
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and "cost_fuse" in exc.read().decode(errors="ignore"):
                raise
            if attempt == 3 or (exc.code < 500 and exc.code != 429):
                raise
        except (urllib.error.URLError, TimeoutError, KeyError):
            if attempt == 3:
                raise
        time.sleep(2 * (attempt + 1))
    raise RuntimeError("unreachable")


def investigate(identity: str, sources: Sources, model: str, meter: Meter) -> list[dict]:
    c = sources.campaign
    opening = {"campaign": c, "policy": sources.policy, "account": sources.get_account(identity),
               "last_activity": sources.get_last_activity(identity)}
    messages = [{"role": "system", "content": SYSTEM.format(policies=policies())},
                {"role": "user", "content": f"Investigate the identity `{identity}` of campaign {c['campaign_id']} "
                                            f"(date {c['as_of']}).\n\n{json.dumps(opening, ensure_ascii=False, default=str)}"}]
    tools = tool_specs()
    for _ in range(MAX_STEPS):
        message = llm(model, messages, tools, meter)
        calls = message.get("tool_calls") or []
        messages.append({"role": "assistant", "content": message.get("content") or "", **({"tool_calls": calls} if calls else {})})
        if not calls:
            return parse(message.get("content") or "")
        meter.add(tool_calls=len(calls))
        for c in calls:
            try:
                arguments = json.loads(c["function"].get("arguments") or "{}")
            except json.JSONDecodeError:
                arguments = {}
            result = json.dumps(call(sources, c["function"]["name"], arguments), ensure_ascii=False, default=str)
            messages.append({"role": "tool", "tool_call_id": c["id"], "content": result[:12000]})
    raise RuntimeError(f"{identity}: no answer after {MAX_STEPS} steps")


def parse(text: str) -> list[dict]:
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        raise ValueError(f"no JSON in the answer: {text[:200]}")
    return json.loads(match.group(0))["findings"]
