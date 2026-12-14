"""Local web UI + JSON API (stdlib only). Run: python -m agenteval.server"""
from __future__ import annotations
import argparse, hmac, json, os, secrets, webbrowser
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .metrics import DIMENSIONS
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
        url = urlparse(self.path)
        given = parse_qs(url.query).get("token", [""])[0]
        if STATE.get("token") and given and hmac.compare_digest(given.encode(), STATE["token"].encode()):
            # Exchange the link token for a cookie, then drop it from the URL.
            secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
            self.send_response(302)
            self.send_header("Set-Cookie", f"ae_token={STATE['token']}; Path=/; HttpOnly; SameSite=Lax{secure}")
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if not self._trusted():
            return self._json({"error": "forbidden: open the share link that includes ?token=..."}, 403)
        self.path = url.path
        if self.path == "/api/sample":
            sp = os.path.join(os.path.dirname(__file__), "..", "examples", "catalog.json")
            if os.path.exists(sp):
                with open(sp, "rb") as f:
                    b = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                return
        if self.path == "/api/agents":
            return self._json({"agents": [
                {k: a.get(k) for k in ("id", "name", "domain", "description")} |
                {"mcp_servers": len(a.get("mcp_servers", [])), "live": bool(a.get("live") and a.get("scenarios"))}
                for a in STATE["catalog"]["agents"]],
                "domains": {k: v["label"] for k, v in PACKS.items()},
                "dimensions": DIMENSIONS})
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

    def _authed(self) -> bool:
        token = STATE["token"]
        got = self.headers.get("X-AgentEval-Token")
        if not got:
            c = SimpleCookie(self.headers.get("Cookie", ""))
            got = c["ae_token"].value if "ae_token" in c else ""
        return hmac.compare_digest(got.encode(), token.encode())

    def _trusted(self) -> bool:
        """Every request must pass this. With a token (share mode) the token is
        required and the Host may be a tunnel name; without one only localhost
        is accepted. Cross-origin requests are always refused because this
        server can launch MCP server processes."""
        origin = self.headers.get("Origin")
        if origin and origin.split("://", 1)[-1] != self.headers.get("Host"):
            return False
        if STATE.get("token"):
            return self._authed()
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        return host in ("127.0.0.1", "localhost", "::1")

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
                    out.append(run_agent(by_id[i], STATE["base_dir"], live=bool(body.get("live"))))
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
    ap.add_argument("--share", action="store_true",
                    help="require an access token so the port can be shared (VS Code Ports, LAN)")
    ap.add_argument("--token", help="access token to use with --share (default: random)")
    a = ap.parse_args()
    loopback = a.host in ("127.0.0.1", "localhost", "::1")
    STATE["token"] = (a.token or secrets.token_urlsafe(18)) if (a.share or a.token or not loopback) else None
    if os.path.exists(a.catalog):
        with open(a.catalog, encoding="utf-8") as f:
            set_catalog(json.load(f), os.path.dirname(os.path.abspath(a.catalog)))
    url = f"http://{a.host}:{a.port}"
    print(f"AgentEval AI running at {url}  (Ctrl+C to stop)")
    if STATE["token"]:
        print(f"\nShare mode ON. Token holders have FULL access, including running MCP commands here.")
        print(f"Local link : {url}/?token={STATE['token']}")
        print("To share: VS Code > Ports panel > Forward port %d > Visibility: Public,"
              " then send the forwarded URL with ?token=%s appended." % (a.port, STATE["token"]))
        url = f"{url}/?token={STATE['token']}"
    if not a.no_browser:
        webbrowser.open(url)
    ThreadingHTTPServer((a.host, a.port), H).serve_forever()


if __name__ == "__main__":
    main()
