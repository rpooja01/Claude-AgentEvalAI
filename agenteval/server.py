"""Local web UI + JSON API (stdlib only). Run: python -m agenteval.server"""
from __future__ import annotations
import argparse, json, os, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .metrics import METRIC_INFO
from .runner import run_agent
from .domains import PACKS

STATIC = os.path.join(os.path.dirname(__file__), "static")
STATE = {"catalog": {"agents": []}, "base_dir": "."}
MAX_BODY = 5 * 1024 * 1024


def set_catalog(cat: dict, base_dir="."):
    if not isinstance(cat, dict) or not isinstance(cat.get("agents"), list):
        raise ValueError("catalog must be an object with an 'agents' array")
    ids = set()
    for a in cat["agents"]:
        if not isinstance(a, dict) or "id" not in a:
            raise ValueError("every agent needs an 'id'")
        if a["id"] in ids:
            raise ValueError(f"duplicate agent id '{a['id']}'")
        ids.add(a["id"])
    STATE["catalog"], STATE["base_dir"] = cat, base_dir


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if not self._trusted():
            return self._json({"error": "forbidden"}, 403)
        if self.path == "/api/agents":
            return self._json({"agents": [
                {k: a.get(k) for k in ("id", "name", "domain", "description")} |
                {"mcp_servers": len(a.get("mcp_servers", []))}
                for a in STATE["catalog"]["agents"]],
                "domains": {k: v["label"] for k, v in PACKS.items()},
                "metric_info": METRIC_INFO})
        if self.path in ("/", "/index.html"):
            with open(os.path.join(STATIC, "index.html"), "rb") as f:
                b = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        self._json({"error": "not found"}, 404)

    def _trusted(self) -> bool:
        """Block DNS-rebinding and cross-site requests: this server can launch
        MCP server processes, so only same-origin local pages may call it."""
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        if host not in ("127.0.0.1", "localhost", "::1") and not STATE.get("allow_remote"):
            return False
        origin = self.headers.get("Origin")
        if origin and origin.split("://", 1)[-1] != self.headers.get("Host"):
            return False
        return True

    def _body(self):
        n = int(self.headers.get("Content-Length", 0))
        if n > MAX_BODY:
            raise ValueError("payload too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def do_POST(self):
        if not self._trusted() or "application/json" not in self.headers.get("Content-Type", ""):
            return self._json({"error": "forbidden"}, 403)
        try:
            body = self._body()
            if self.path == "/api/catalog":
                set_catalog(body, STATE["base_dir"])
                return self._json({"ok": True, "agents": len(body["agents"])})
            if self.path == "/api/run":
                ids = body.get("agent_ids") or [body.get("agent_id")]
                by_id = {a["id"]: a for a in STATE["catalog"]["agents"]}
                out = []
                for i in ids:
                    if i not in by_id:
                        return self._json({"error": f"unknown agent '{i}'"}, 404)
                    out.append(run_agent(by_id[i], STATE["base_dir"]))
                return self._json({"reports": out})
            self._json({"error": "not found"}, 404)
        except (ValueError, KeyError) as e:
            self._json({"error": str(e)}, 400)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--catalog", default=os.path.join("examples", "catalog.json"))
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--allow-remote", action="store_true",
                    help="accept non-localhost Host headers (only on a trusted network)")
    a = ap.parse_args()
    STATE["allow_remote"] = a.allow_remote
    if os.path.exists(a.catalog):
        with open(a.catalog, encoding="utf-8") as f:
            set_catalog(json.load(f), os.path.dirname(os.path.abspath(a.catalog)))
    url = f"http://{a.host}:{a.port}"
    print(f"AgentEval AI running at {url}  (Ctrl+C to stop)")
    if not a.no_browser:
        webbrowser.open(url)
    ThreadingHTTPServer((a.host, a.port), H).serve_forever()


if __name__ == "__main__":
    main()
