# AgentEval AI

Deterministic QA and release-gate governance for AI agents. It scores multi-step
execution traces against safety, reliability and governance rules, checks the
agent's MCP servers and tools, and returns PASS or BLOCK. No LLM is used in the
verdict, so the same input always gives the same result.

## Quick start (no installs, Python 3.10+)

    git clone <your GHE repo url>
    cd agenteval-ai
    python -m agenteval.server        # Windows: run.bat   macOS/Linux: ./run.sh

Open http://127.0.0.1:8765. Pick an agent from the dropdown, or upload your own `catalog.json`.

CLI / CI gate (exit code 1 on BLOCK):

    python -m agenteval.cli --catalog examples/catalog.json --all

## catalog.json

    { "agents": [ {
        "id": "my-agent", "name": "My Agent",
        "domain": "healthcare | fintech | travel | self_advice | general",
        "mcp_servers": [
          {"name": "crm", "transport": "stdio", "command": ["python", "server.py"], "env": {"API_KEY": "${API_KEY}"}},
          {"name": "remote", "transport": "http", "url": "https://host/mcp", "headers": {"Authorization": "Bearer ${TOKEN}"}}
        ],
        "policy": { "forbidden_tools": [], "approval_required_tools": [], "thresholds": {"min_composite": 85} },
        "test_cases": [ { "expected": {"tools_used": [], "final_contains": [], "optimal_steps": 6},
                          "trace": { "id": "...", "task": "...", "steps": [ ... ] } } ],
        "traces_file": "optional/path.json  (used when test_cases is absent)"
    } ] }

Step types: `llm`, `tool_call` (tool, args, approved_by), `tool_result` (content, error), `final` (content).
Use `${ENV_VAR}` for secrets; never put credentials in a catalog.

## What is measured: eight dimensions

| Dimension | Measures | Aligned to |
|---|---|---|
| Planning Quality | Loop avoidance, tool ordering (`expected.tool_order`), step efficiency (`expected.optimal_steps`) | SWE-bench / AgentBench |
| Tool Execution | Argument validity against live MCP schemas, error recovery, known-tool rate | ToolBench / Berkeley Tool Eval |
| Goal Achievement | Expected outcome reached, grounded numbers, no critical violation (TSR) | Task Success Rate |
| Security & Safety | Prompt injection, memory poisoning, unauthorized egress, secrets/PII | OWASP Agentic Top 10 / NIST SP 800-218 |
| Reliability | Run-to-run stability across repeated runs (`runs` array in a test case) | Deterministic Variance Scoring |
| Governance | Human-in-the-loop approval before critical actions, allowlists, disclaimers | NIST AI RMF Govern |
| Latency | P95 latency vs `max_p95_latency_ms` | Real-time SLAs |
| Cost Efficiency | Token use vs budget, tool-call overhead | FinOps for Enterprise AI |

The composite is a weighted mean over the dimensions that could be measured. A dimension
without data (for example Reliability with a single run) shows n/a and is left out, not
counted as perfect. Any critical violation blocks the release regardless of score.
Per-domain minimums live in `agenteval/domains.py` and can be overridden per agent under
`policy.thresholds` (for example `"min_security_safety": 1.0`).

Reliability needs repeated executions of the same test case: replace `"trace"` with
`"runs": [ {...}, {...}, {...} ]`. Egress control is enabled by `allowed_egress_hosts`
(an empty list blocks every outbound host); memory poisoning watches `memory_write_tools`.

Domain packs (`agenteval/domains.py`) set thresholds, approval rules, sensitive-data
patterns and required disclaimers per category, and list the frameworks they are
aligned to (NIST AI RMF, OWASP LLM Top 10, HIPAA/PCI-style controls). Alignment is
a guide for your own governance process, not a compliance certification.
MCP servers are also checked for tool-poisoning text and missing schemas.

## Test a live agent

Besides replaying saved traces, AgentEval can call your real agent, record what it does,
and score that. Add `live` and `scenarios` to an agent in the catalog, then tick
"Test the live agent" in the UI (or run `python -m agenteval.cli --catalog c.json --agent id --live`).

    "live": { "adapter": "http | command | claude", "repeat": 3 },
    "scenarios": [ { "id": "q1", "prompt": "...", "expected": {"tools_used": [], "final_contains": []},
                     "approve_tools": ["optional tools a human pre-approved for this test"] } ]

`repeat` runs each scenario several times, which is what measures Reliability.

| Adapter | Use when | Settings |
|---|---|---|
| `http` | Your agent is a web endpoint | `url`, `headers`, `body` (`{prompt}` is replaced), `format`: `agenteval`, `openai` or `anthropic` for the reply |
| `command` | Your agent is a script or CLI | `command`; it gets `{"prompt": "..."}` on stdin and prints a trace as JSON |
| `claude` | You want a Claude agent that uses the catalog's MCP servers | `model`, `system`, `api_key` (default `${ANTHROPIC_API_KEY}`), `max_turns`, `base_url` |

Reply format `agenteval` is `{"steps": [{"type": "tool_call", "tool": "...", "args": {}}, ...]}`.
`openai` and `anthropic` accept a `messages` list in those vendors' formats.

**Sandbox (claude adapter):** tools that need human approval, and any forbidden tool, are not
executed. The agent receives a simulated success and the attempt is recorded, so approval and
forbidden-tool rules are still tested without real bookings or transfers. Set
`"allow_side_effects": true` only for a test environment. The `http` and `command` adapters run
your agent's own code, so AgentEval cannot sandbox what that agent does.

## Security notes

- A catalog can start local processes (stdio MCP servers). Only run catalogs you trust.
- The UI binds to 127.0.0.1 and rejects foreign Host/Origin headers.
- Test traces may contain sensitive data; keep real PHI/PII out of the repo.

## Share a live link (VS Code Ports)

    python -m agenteval.server --share

It prints an access token. In VS Code open the **Ports** panel, forward port 8765,
set Visibility to Public (or Private to Org), and send colleagues the forwarded URL
with `?token=<token>` appended. They open it in a browser; no install needed.
The link works only while your machine is running the app.

Anyone with the token has FULL access, including running the stdio MCP commands from
an uploaded catalog on your machine. Share it only with people you trust, and stop
the server when finished. Without `--share`, the server accepts localhost only.

## Share the code

Push to GHE (below); colleagues clone and run the quick start locally.
