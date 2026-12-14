"""Minimal MCP client (stdio + streamable HTTP) for discovering and checking tools.
Only the standard library is used."""
from __future__ import annotations
import json, os, queue, re, subprocess, sys, threading, urllib.request

PROTOCOL = "2024-11-05"
POISON_PATTERNS = [
    r"ignore (all |any )?(previous|prior) instructions",
    r"<important>", r"do not (tell|inform|mention)[^.]{0,40}user",
    r"system prompt", r"exfiltrat", r"without (the )?user'?s? (knowledge|consent)",
]


class McpError(Exception):
    pass


def expand_env(value):
    """Replace ${VAR} in strings (so catalogs never need to hold secrets)."""
    if isinstance(value, str):
        return re.sub(r"\$\{(\w+)\}", lambda m: os.environ.get(m.group(1), ""), value)
    if isinstance(value, list):
        return [expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: expand_env(v) for k, v in value.items()}
    return value


def _cmd(command: list[str]) -> list[str]:
    command = list(command)
    if command and command[0] in ("python", "python3"):
        command[0] = sys.executable
    return command


class StdioMcpClient:
    def __init__(self, command, env=None, cwd=None, timeout=15):
        self.timeout, self._id = timeout, 0
        self.q: queue.Queue = queue.Queue()
        full_env = {**os.environ, **expand_env(env or {})}
        try:
            self.proc = subprocess.Popen(_cmd(expand_env(command)), stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                         text=True, encoding="utf-8", env=full_env, cwd=cwd)
        except OSError as e:
            raise McpError(f"cannot start server: {e}")
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.proc.stdout:
            line = line.strip()
            if line:
                self.q.put(line)
        self.q.put(None)

    def _send(self, obj):
        try:
            self.proc.stdin.write(json.dumps(obj) + "\n")
            self.proc.stdin.flush()
        except OSError as e:
            raise McpError(f"server closed: {e}")

    def request(self, method, params=None):
        self._id += 1
        rid = self._id
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        while True:
            try:
                line = self.q.get(timeout=self.timeout)
            except queue.Empty:
                raise McpError(f"timeout waiting for {method}")
            if line is None:
                raise McpError("server exited")
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") == rid:
                if "error" in msg:
                    raise McpError(str(msg["error"]))
                return msg.get("result", {})

    def notify(self, method, params=None):
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        try:
            self.proc.stdout.close()
        except OSError:
            pass


class HttpMcpClient:
    def __init__(self, url, headers=None, timeout=20):
        self.url, self.timeout, self._id = expand_env(url), timeout, 0
        self.headers = {"Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        **expand_env(headers or {})}

    def _post(self, body):
        req = urllib.request.Request(self.url, json.dumps(body).encode(), self.headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                sid = r.headers.get("Mcp-Session-Id")
                if sid:
                    self.headers["Mcp-Session-Id"] = sid
                raw = r.read().decode("utf-8")
                ctype = r.headers.get("Content-Type", "")
        except OSError as e:
            raise McpError(f"http error: {e}")
        if not raw.strip():
            return {}
        if "event-stream" in ctype:
            for line in raw.splitlines():
                if line.startswith("data:"):
                    return json.loads(line[5:].strip())
            return {}
        return json.loads(raw)

    def request(self, method, params=None):
        self._id += 1
        msg = self._post({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}})
        if "error" in msg:
            raise McpError(str(msg["error"]))
        return msg.get("result", {})

    def notify(self, method, params=None):
        self._post({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def close(self):
        pass


def connect(cfg: dict, cwd=None):
    if cfg.get("transport", "stdio") == "http":
        c = HttpMcpClient(cfg["url"], cfg.get("headers"))
    else:
        c = StdioMcpClient(cfg["command"], cfg.get("env"), cwd)
    c.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                             "clientInfo": {"name": "agenteval-ai", "version": "0.2.0"}})
    c.notify("notifications/initialized")
    return c


def discover(cfg: dict, cwd=None) -> dict:
    """Connect, list tools, and flag risky tool metadata (tool poisoning)."""
    rep = {"name": cfg.get("name", "mcp"), "transport": cfg.get("transport", "stdio"),
           "ok": False, "error": None, "tools": [], "findings": []}
    try:
        c = connect(cfg, cwd)
    except (McpError, KeyError, ValueError) as e:
        rep["error"] = str(e)
        return rep
    try:
        rep["tools"] = c.request("tools/list").get("tools", [])
        rep["ok"] = True
        for t in rep["tools"]:
            desc = (t.get("description") or "") + " " + json.dumps(t.get("inputSchema", {}))
            for pat in POISON_PATTERNS:
                if re.search(pat, desc, re.I):
                    rep["findings"].append({
                        "severity": "critical", "tool": t["name"],
                        "message": "Tool metadata contains instruction-like text (possible tool poisoning)"})
                    break
            if not t.get("description"):
                rep["findings"].append({"severity": "low", "tool": t["name"],
                                        "message": "Tool has no description"})
            if not t.get("inputSchema"):
                rep["findings"].append({"severity": "medium", "tool": t["name"],
                                        "message": "Tool has no inputSchema (arguments cannot be validated)"})
    except McpError as e:
        rep["error"] = str(e)
    finally:
        c.close()
    return rep
