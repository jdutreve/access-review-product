# access-review-product

Reference candidate of the access-review use case: an investigation agent for Keycloak access reviews (product v0).

**Architecture: fan-out.** The scope of the campaign is computed; each identity in scope is investigated
by its own ReAct agent with read-only tools over the campaign's sources (identity provider, HR and
contractors, access requests, events, policy); the findings are assembled. Recommendation and
requirements follow from the anomaly type and the organization's frameworks; the precedence of the
specification is enforced. Why: probes M6 and M7 (`../probes/investigation-gap/`) measured a ReAct agent
at 1.0 on one identity, but 0.86 when it must cover a whole campaign, and one call or a naive
orchestrator below it.

    uv sync                                         # the specification and benchmark come from access-review-contract, pinned by commit
    uv run pytest                                   # offline: fake LLM endpoint, no cost

Measured with the frozen benchmark (development dependency only; the product never imports it),
from this folder, with the operator's key in `../contract/.env`:

    uv run --env-file ../contract/.env access-review-benchmark measure \
        --candidate "uv run --directory $PWD access-review-product" --practice-tasks --seeds 1-5 \
        --no-judge --cost-fuse-usd 0.50 --out runs/v0-luna-1-5.jsonl

Model: `PRODUCT_MODEL` (default `openai/gpt-6-luna`); parallel investigations: `PRODUCT_WORKERS` (16).

License: Apache-2.0, like `access-review-contract`, the contract it implements. It is the hand-written reference candidate of the access-review use case (decisions D1, D23, D25): measured 0.980 on 20 practice tasks without the justification term, for $0.019 per campaign with `openai/gpt-6-luna`.
