"""The campaign's sources as tools an investigation agent can call: identity provider (realm export),
HR employees and contractors, access requests, identity-provider events, policy and role descriptions.
Read-only, from the campaign's `inputs/` directory."""
from __future__ import annotations

import csv
import datetime as dt
import json
import unicodedata
from pathlib import Path

import yaml


def _plain(text: str) -> str:
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().casefold()


def _name(text: str) -> tuple:
    return tuple(sorted(_plain(text).replace(",", " ").split()))


def _is(user: dict, person: dict, people: list[dict]) -> bool:
    """Whether an account belongs to a person: same email, else same name held by exactly one person."""
    email = (user.get("email") or "").casefold()
    if email and email in {(p.get("email") or "").casefold() for p in people}:
        return email == (person.get("email") or "").casefold()
    name = _name(f"{user.get('firstName', '')} {user.get('lastName', '')}")
    same = [p for p in people if _name(p.get("full_name", "")) == name]
    return len(same) == 1 and same[0] is person


class Sources:
    def __init__(self, inputs: Path):
        read = lambda name: (inputs / name).read_text(encoding="utf-8")
        self.campaign = yaml.safe_load(read("campaign.yaml"))
        self.policy = yaml.safe_load(read("policy.yaml"))
        self.realm = json.loads(read("realm-export.json"))
        self.hr = list(csv.DictReader(read("hr-export.csv").splitlines()))
        self.contractors = yaml.safe_load(read("contractors.yaml"))["contractors"]
        self.requests = yaml.safe_load(read("access-requests.yaml"))["requests"]
        self.events = [json.loads(line) for line in read("login-events.jsonl").splitlines() if line.strip()]
        self.users = {u["username"]: u for u in self.realm["users"]}

    def scope(self) -> list[str]:
        """Identities in scope (SPECIFICATION.md §2.4): direct members of a scope group, except the manager's own."""
        groups = set(self.campaign["scope"]["groups"])
        manager = next((p for p in self.hr if p["employee_id"] == self.campaign["manager"]), None)
        return sorted(u["username"] for u in self.realm["users"]
                      if groups & set(u.get("groups", [])) and not (manager and _is(u, manager, self.hr)))

    # --- tools -------------------------------------------------------------------------------------
    def list_role_descriptions(self) -> dict:
        return self.realm["roles"]

    def find_accounts(self, query: str, offset: int = 0) -> list[dict]:
        q = query.casefold()
        found = [{"username": u["username"], "email": u.get("email"), "firstName": u.get("firstName"),
                  "lastName": u.get("lastName"), "groups": u.get("groups")}
                 for u in self.realm["users"]
                 if q in " ".join(str(u.get(k, "")) for k in ("username", "email", "firstName", "lastName")).casefold()]
        page = found[offset:offset + 50]
        if offset + 50 < len(found):
            page.append({"more": f"{len(found)} accounts match; call again with offset {offset + 50}"})
        return page

    def get_account(self, username: str) -> dict:
        u = self.users.get(username)
        if u is None:
            return {"error": f"no account {username}"}
        created = dt.datetime.fromtimestamp(u["createdTimestamp"] / 1000, dt.UTC).date().isoformat()
        return {**{k: v for k, v in u.items() if k != "createdTimestamp"}, "created": created}

    def get_events(self, username: str, limit: int = 30) -> list[dict]:
        u = self.users.get(username)
        if u is None:
            return [{"error": f"no account {username}"}]
        mine = sorted((e for e in self.events if e["userId"] == u["id"]), key=lambda e: -e["time"])[:limit]
        return [{"type": e["type"], "date": dt.datetime.fromtimestamp(e["time"] / 1000, dt.UTC).isoformat(timespec="minutes"),
                 "client": e.get("clientId")} for e in mine]

    def account_type(self, user: dict) -> str:
        typing = self.policy["identity_typing"]
        if "serviceAccountClientId" in user:
            return "service_account"
        if typing["agent_value"] in user.get("attributes", {}).get(typing["agent_attribute"], []):
            return "agent"
        return "human"

    def get_last_activity(self, username: str) -> dict:
        """Last activity as SPECIFICATION.md §2.4 defines it: the most recent login (LOGIN for humans and
        agents, CLIENT_LOGIN for service accounts) at or before the campaign date; other events do not count."""
        u = self.users.get(username)
        if u is None:
            return {"error": f"no account {username}"}
        as_of = dt.date.fromisoformat(str(self.campaign["as_of"]))
        end_of_day = dt.datetime.combine(as_of, dt.time(23, 59, 59, 999000), dt.UTC).timestamp() * 1000
        kind = self.account_type(u)
        counted = "CLIENT_LOGIN" if kind == "service_account" else "LOGIN"
        logins = [e["time"] for e in self.events if e["userId"] == u["id"] and e["type"] == counted and e["time"] <= end_of_day]
        day = lambda ms: dt.datetime.fromtimestamp(ms / 1000, dt.UTC).date()
        reference = day(max(logins)) if logins else day(u["createdTimestamp"])
        idle = (as_of - reference).days
        return {"account_type": kind, "counted_event_type": counted,
                "last_activity": reference.isoformat() if logins else None, "created": day(u["createdTimestamp"]).isoformat(),
                "days_since_last_activity_or_creation": idle, "inactivity_days": self.policy["inactivity_days"],
                "over_inactivity_threshold": idle > self.policy["inactivity_days"]}

    def find_people(self, query: str) -> list[dict]:
        """Every word of the query must appear, in any order, letter case and accents aside
        ("Marc Garcia" finds "GARCIA, Marc"; "Andre" finds "André")."""
        words = _plain(query).replace(",", " ").split()
        people = [{"source": "hr", **r} for r in self.hr] + [{"source": "contractors", **c} for c in self.contractors]
        return [p for p in people if all(w in _plain(" ".join(str(v) for v in p.values())) for w in words)][:20]

    def get_requests(self, username: str) -> list[dict]:
        return [r for r in self.requests if r["identity"] == username]


TOOLS = [
    ("list_role_descriptions", "Every role of the realm with the description of its function.", {}),
    ("find_accounts", "Search the identity provider's accounts by username, email or name (substring), 50 per page.",
     {"query": {"type": "string"}, "offset": {"type": "integer"}}),
    ("get_account", "One account: email, names, groups, attributes, realm and client roles, creation date.",
     {"username": {"type": "string"}}),
    ("get_events", "The account's most recent identity-provider events (logins and other events), newest first.",
     {"username": {"type": "string"}, "limit": {"type": "integer"}}),
    ("get_last_activity", "The account's type and last activity computed by the specification's rule (counted login "
     "type, last login at or before the campaign date, days idle, whether the inactivity threshold is exceeded). "
     "Use it to judge inactivity; do not recompute it from raw events.", {"username": {"type": "string"}}),
    ("find_people", "Search HR employees and contractors by email, name, id or any field: every word must appear, "
     "in any order, letter case and accents aside (search a name as 'first last').",
     {"query": {"type": "string"}}),
    ("get_requests", "Access requests filed for an account.", {"username": {"type": "string"}}),
]


def tool_specs() -> list[dict]:
    return [{"type": "function", "function": {"name": n, "description": d, "parameters": {
        "type": "object", "properties": p, "required": [k for k in p if k not in ("limit", "offset")]}}}
            for n, d, p in TOOLS]


def call(sources: Sources, name: str, arguments: dict):
    if name not in {n for n, _, _ in TOOLS}:
        return {"error": f"unknown tool {name}"}
    try:
        return getattr(sources, name)(**arguments)
    except TypeError as exc:
        return {"error": str(exc)}
