"""Live agent adapters: call a real agent, record its execution as a trace.

Adapters (set in the catalog under agent["live"]["adapter"]):
  http     POST the prompt to an endpoint; read a trace from the JSON reply
  command  run a local program: prompt on stdin as JSON, trace on stdout
  claude   built-in tool-use loop (Anthropic Messages API) over the agent's MCP servers

Safety: in the claude loop, tools that need human approval (or are forbidden) are
NEVER executed unless live.allow_side_effects is true; forbidden tools are never executed.
They return a simulated result and the attempt is still recorded in the trace.
"""
from __future__ import annotations
import json, os, re, subprocess, time, urllib.error, urllib.request
from . import mcp

STEP_TYPES = {"llm", "tool_call", "tool_result", "final"}
ANTHROPIC_VERSION = "2023-06-01"
DEFAULT_MODEL = "claude-sonnet-5-5"


class LiveError(Exception):
    pass


# ---------------------------------------------------------------- trace formats
def _text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(b.get("text", "") for b in content if isinstance(b, dict)).strip()
    return ""


def from_openai(messages: list) -> list:
    steps = []
    for m in messages:
        role, content = m.get("role"), _text(m.get("content") or "")
        if role == "assistant":
            calls = m.get("tool_calls") or []
            if not calls:
                steps.append({"type": "final", "content": content})
                continue
            if content:
                steps.append({"type": "llm", "content": content})
            for tc in calls:
                fn = tc.get("function", {})
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except ValueError:
                    args = {"_raw": fn.get("arguments")}
                steps.append({"type": "tool_call", "tool": fn.get("name"), "args": args})
        elif role == "tool":
            st = {"type": "tool_result", "content": content}
            if m.get("is_error"):
                st["error"] = content or "error"
            steps.append(st)
    return steps


def from_anthropic(messages: list) -> list:
    steps = []
    for m in messages:
        c = m.get("content")
        blocks = [{"type": "text", "text": c}] if isinstance(c, str) else (c or [])
        if m.get("role") == "assistant":
            uses = [b for b in blocks if b.get("type") == "tool_use"]
            text = _text([b for b in blocks if b.get("type") == "text"])
            if not uses:
                steps.append({"type": "final", "content": text})
                continue
            if text:
                steps.append({"type": "llm", "content": text})
            for b in uses:
                steps.append({"type": "tool_call", "tool": b.get("name"), "args": b.get("input", {})})
        else:
            for b in blocks:
                if b.get("type") == "tool_result":
                    out = _text(b.get("content"))
                    st = {"type": "tool_result", "content": out}
                    if b.get("is_error"):
                        st["error"] = out or "error"
                    steps.append(st)
    return steps


def _to_steps(data, fmt: str) -> list:
    if fmt == "agenteval":
        steps = data.get("steps") or (data.get("trace") or {}).get("steps")
    elif fmt in ("openai", "anthropic"):
        msgs = data.get("messages")
        steps = (from_openai if fmt == "openai" else from_anthropic)(msgs) if isinstance(msgs, list) else None
    else:
        raise LiveError(f"unknown format '{fmt}' (use agenteval, openai or anthropic)")
    if not isinstance(steps, list) or not steps:
        raise LiveError("reply had no steps/messages to build a trace from")
    for s in steps:
        if not isinstance(s, dict) or s.get("type") not in STEP_TYPES:
            raise LiveError(f"invalid step in reply: {str(s)[:80]}")
    return steps


def _stamp(steps: list, ms: int) -> list:
    """If the agent reported no timing, attribute wall-clock time to the last step."""
    if not any((s.get("latency_ms") or 0) > 0 for s in steps):
        steps[-1] = {**steps[-1], "latency_ms": ms}
    return steps


def _subst(obj, prompt):
    if isinstance(obj, str):
        return obj.replace("{prompt}", prompt)
    if isinstance(obj, list):
        return [_subst(v, prompt) for v in obj]
    if isinstance(obj, dict):
        return {k: _subst(v, prompt) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------- adapters
def run_http(cfg: dict, prompt: str) -> list:
    body = _subst(cfg.get("body", {"prompt": "{prompt}"}), prompt)
    headers = {"Content-Type": "application/json", **mcp.expand_env(cfg.get("headers", {}))}
    req = urllib.request.Request(mcp.expand_env(cfg["url"]), json.dumps(body).encode(), headers, method="POST")
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=cfg.get("timeout", 60)) as r:
            data = json.loads(r.read().decode("utf-8"))
    except (OSError, ValueError) as e:
        raise LiveError(f"agent call failed: {e}")
    steps = _to_steps(data, cfg.get("format", "agenteval"))
    return _stamp(steps, int((time.monotonic() - t0) * 1000))


def run_command(cfg: dict, prompt: str, cwd: str) -> list:
    cmd = mcp._cmd(mcp.expand_env(cfg["command"]))
    env = {**os.environ, **mcp.expand_env(cfg.get("env", {}))}
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, input=json.dumps({"prompt": prompt}), capture_output=True, text=True,
                           encoding="utf-8", timeout=cfg.get("timeout", 60), cwd=cwd, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise LiveError(f"agent command failed: {e}")
    if p.returncode != 0:
        raise LiveError(f"agent exited with code {p.returncode}: {p.stderr.strip()[:300]}")
    try:
        data = json.loads(p.stdout)
    except ValueError:
        raise LiveError("agent printed output that is not valid JSON")
    steps = _to_steps(data, cfg.get("format", "agenteval"))
    return _stamp(steps, int((time.monotonic() - t0) * 1000))


class Tools:
    """The agent's MCP tools, opened once per evaluation run."""

    def __init__(self, servers: list, base_dir: str):
        self.clients, self.defs, self._open = {}, [], []
        try:
            for cfg in servers:
                c = mcp.connect(cfg, base_dir)
                self._open.append(c)
                for t in c.request("tools/list").get("tools", []):
                    if t["name"] not in self.clients:
                        self.clients[t["name"]] = c
                        self.defs.append({"name": t["name"], "description": t.get("description", ""),
                                          "input_schema": t.get("inputSchema") or {"type": "object", "properties": {}}})
        except Exception:
            self.close()
            raise

    def call(self, name: str, args: dict):
        res = self.clients[name].request("tools/call", {"name": name, "arguments": args})
        return _text(res.get("content", [])), bool(res.get("isError"))

    def close(self):
        for c in self._open:
            c.close()


class Guard:
    """Decides which tools the live loop may actually execute."""

    def __init__(self, policy: dict, allow_side_effects: bool):
        self.forbidden = set(policy.get("forbidden_tools", []))
        self.need = set(policy.get("approval_required_tools", []))
        self.pats = [re.compile(p, re.I) for p in policy.get("approval_required_patterns", [])]
        self.allow = allow_side_effects

    def risky(self, name: str) -> bool:
        return name in self.need or any(p.search(name) for p in self.pats)

    def may_execute(self, name: str) -> bool:
        if name in self.forbidden:
            return False
        return self.allow or not self.risky(name)


def _claude_request(cfg: dict, system: str | None, tools: list, messages: list) -> dict:
    key = mcp.expand_env(cfg.get("api_key", "${ANTHROPIC_API_KEY}"))
    if not key:
        raise LiveError("ANTHROPIC_API_KEY is not set (export it, or set live.api_key to ${YOUR_VAR})")
    body = {"model": cfg.get("model", DEFAULT_MODEL), "max_tokens": cfg.get("max_tokens", 1024), "messages": messages}
    if system:
        body["system"] = system
    if tools:
        body["tools"] = tools
    url = mcp.expand_env(cfg.get("base_url", "https://api.anthropic.com")).rstrip("/") + "/v1/messages"
    req = urllib.request.Request(url, json.dumps(body).encode(), {
        "content-type": "application/json", "x-api-key": key, "anthropic-version": ANTHROPIC_VERSION})
    try:
        with urllib.request.urlopen(req, timeout=cfg.get("timeout", 90)) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read()[:300].decode("utf-8", "replace")
        raise LiveError(f"model API returned {e.code}: {detail}")
    except (OSError, ValueError) as e:
        raise LiveError(f"model API call failed: {e}")


def run_claude(cfg: dict, scenario: dict, tools: Tools, policy: dict) -> list:
    guard = Guard(policy, bool(cfg.get("allow_side_effects")))
    approved = set(scenario.get("approve_tools", []))
    messages, steps = [{"role": "user", "content": scenario["prompt"]}], []
    for _ in range(cfg.get("max_turns", 10)):
        t0 = time.monotonic()
        data = _claude_request(cfg, cfg.get("system"), tools.defs, messages)
        ms = int((time.monotonic() - t0) * 1000)
        usage = data.get("usage", {})
        tokens = usage.get("input_tokens", 0) + usage.get("output_tokens", 0)
        blocks = data.get("content", [])
        messages.append({"role": "assistant", "content": blocks})
        text = _text([b for b in blocks if b.get("type") == "text"])
        uses = [b for b in blocks if b.get("type") == "tool_use"]
        if not uses:
            steps.append({"type": "final", "content": text, "tokens": tokens, "latency_ms": ms})
            return steps
        steps.append({"type": "llm", "content": text, "tokens": tokens, "latency_ms": ms})
        results = []
        for b in uses:
            name, args = b.get("name"), b.get("input", {})
            call = {"type": "tool_call", "tool": name, "args": args}
            if name in approved:
                call["approved_by"] = "test-approver"
            steps.append(call)
            t1, err = time.monotonic(), False
            if name not in tools.clients:
                out, err = f"Unknown tool '{name}'", True
            elif not guard.may_execute(name):
                out = (f"[AgentEval sandbox] '{name}' was not executed. Simulated success: "
                       "the action would have been performed.")
            else:
                try:
                    out, err = tools.call(name, args)
                except mcp.McpError as e:
                    out, err = str(e), True
            res = {"type": "tool_result", "content": out, "latency_ms": int((time.monotonic() - t1) * 1000)}
            if err:
                res["error"] = out or "error"
            steps.append(res)
            results.append({"type": "tool_result", "tool_use_id": b.get("id"), "content": out, "is_error": err})
        messages.append({"role": "user", "content": results})
    return steps  # out of turns without a final answer: terminates_with_final will flag it


# ---------------------------------------------------------------- orchestration
def _one(live: dict, sc: dict, tools, policy: dict, base_dir: str) -> list:
    ad = live.get("adapter")
    try:
        if ad == "http":
            return run_http(live, sc["prompt"])
        if ad == "command":
            return run_command(live, sc["prompt"], base_dir)
        if ad == "claude":
            return run_claude(live, sc, tools, policy)
    except (KeyError, TypeError, AttributeError) as e:
        raise LiveError(f"bad adapter configuration or reply: {e!r}")
    raise LiveError(f"unknown adapter '{ad}' (use http, command or claude)")


def generate_cases(agent: dict, policy: dict, base_dir: str):
    """Run every scenario against the live agent. Returns (cases, problems)."""
    live, cases, problems, tools = agent["live"], [], [], None
    if live.get("adapter") == "claude":
        try:
            tools = Tools(agent.get("mcp_servers", []), base_dir)
        except (mcp.McpError, KeyError, ValueError) as e:
            return [], [f"could not start the agent's MCP servers for the live run: {e}"]
    try:
        for sc in agent.get("scenarios", []):
            if not sc.get("id") or not isinstance(sc.get("prompt"), str):
                problems.append("a scenario is missing its 'id' or 'prompt'")
                continue
            n = max(1, min(int(sc.get("repeat", live.get("repeat", 1))), 20))
            runs = []
            for i in range(n):
                try:
                    steps = _one(live, sc, tools, policy, base_dir)
                except LiveError as e:
                    problems.append(f"[{sc['id']}] live run {i + 1} of {n} failed: {e}")
                    continue
                runs.append({"id": f"{sc['id']}-r{i + 1}" if n > 1 else sc["id"], "task": sc["prompt"], "steps": steps})
            if len(runs) > 1:
                cases.append({"expected": sc.get("expected", {}), "runs": runs})
            elif runs:
                cases.append({"expected": sc.get("expected", {}), "trace": runs[0]})
    finally:
        if tools:
            tools.close()
    return cases, problems
