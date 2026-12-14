"""Offline tests of product v0: scope, closed-list fields and precedence, and the fan-out end to end
with a fake LLM endpoint that answers the expected findings of each identity it is asked about."""
import json
import re
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from access_review.benchmark.tasks import load_practice_tasks

from access_review import product
from access_review.product import complete, run
from access_review.product.sources import Sources

SRC = Path(product.__file__).parent


def test_product_never_imports_the_benchmark():
    for path in SRC.rglob("*.py"):
        assert "access_review.benchmark" not in path.read_text(), path


def test_scope_holds_every_expected_identity_and_not_the_manager():
    for task in load_practice_tasks(range(1, 151)):
        sources = Sources(task.inputs)
        scope = set(sources.scope())
        assert {f["identity"] for f in task.expected()["findings"]} <= scope, task.id
        manager = next(p for p in sources.hr if p["employee_id"] == sources.campaign["manager"])
        assert not any((sources.users[u].get("email") or "").casefold() == manager["email"].casefold() for u in scope)


def test_complete_fills_closed_lists_and_applies_precedence():
    policy = {"organization": {"frameworks": ["NIS2", "ISO27001"]}}
    raw = [{"anomaly_type": "unjustified_admin_privilege", "right": "realm:admin", "owner": "E1", "justification": "x"},
           {"anomaly_type": "inactive_account", "right": "realm:admin", "owner": "E1", "justification": "y"}]
    [f] = complete("u", raw, policy)
    assert (f["anomaly_type"], f["right"], f["recommendation"]) == ("inactive_account", None, "disable_identity")
    assert f["requirements"] == ["NIS2-21.2.i", "ISO27001-2022-A.5.18"]
    kept = complete("u", [raw[0], {**raw[0], "anomaly_type": "nonsense"}, {**raw[0], "right": None}], policy)
    assert [(f["anomaly_type"], f["right"]) for f in kept] == [("unjustified_admin_privilege", "realm:admin")]


@pytest.fixture
def oracle_endpoint(monkeypatch):
    """Fake LLM: first turn calls get_account, second answers the expected findings of the identity."""
    expected = {}

    class Fake(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            identity = re.search(r"identity `([^`]+)`", body["messages"][1]["content"]).group(1)
            if not any(m["role"] == "tool" for m in body["messages"]):
                message = {"content": "", "tool_calls": [{"id": "1", "type": "function", "function": {
                    "name": "get_events", "arguments": json.dumps({"username": identity})}}]}
            else:
                message = {"content": json.dumps({"findings": [
                    {k: f[k] for k in ("anomaly_type", "right", "owner", "justification")}
                    for f in expected.get(identity, [])]})}
            data = json.dumps({"choices": [{"message": message}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("OPENAI_BASE_URL", f"http://127.0.0.1:{server.server_port}/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "k")
    yield expected
    server.shutdown()


@pytest.mark.parametrize("seed", [4, 10])   # a campaign of 56 identities and one of 177
def test_fan_out_reproduces_the_expected_findings(oracle_endpoint, tmp_path, seed):
    task = load_practice_tasks([seed])[0]
    for f in task.expected()["findings"]:
        oracle_endpoint.setdefault(f["identity"], []).append(f)
    shutil.copytree(task.inputs, tmp_path / "inputs")
    out = json.loads(run(tmp_path).read_text())
    key = lambda f: (f["identity"], f["anomaly_type"], f["right"], f["owner"], f["recommendation"], tuple(f["requirements"]))
    assert sorted(map(key, out["findings"])) == sorted(map(key, task.expected()["findings"]))


def test_last_activity_matches_the_expected_inactive_findings():
    """Over the 150 practice tasks: an identity in scope is over the inactivity threshold exactly when the
    expected findings call it inactive, unless it is an orphan (precedence 1)."""
    for task in load_practice_tasks(range(1, 151)):
        sources = Sources(task.inputs)
        by = {}
        for f in task.expected()["findings"]:
            by.setdefault(f["identity"], set()).add(f["anomaly_type"])
        for identity in sources.scope():
            if "orphan_account" in by.get(identity, ()):
                continue
            assert sources.get_last_activity(identity)["over_inactivity_threshold"] == \
                ("inactive_account" in by.get(identity, ())), (task.id, identity)


def test_find_people_finds_every_bound_person_by_name_or_email():
    """Over the 150 practice tasks: every human in scope that is not an expected orphan is found by its
    email or by its first and last name, whatever the order, letter case and accents in HR."""
    for task in load_practice_tasks(range(1, 151)):
        sources = Sources(task.inputs)
        orphans = {f["identity"] for f in task.expected()["findings"] if f["anomaly_type"] == "orphan_account"}
        for identity in sources.scope():
            u = sources.users[identity]
            if identity in orphans or sources.account_type(u) != "human":
                continue
            assert sources.find_people(u.get("email") or "@@") or \
                sources.find_people(f"{u.get('firstName', '')} {u.get('lastName', '')}"), (task.id, identity)
