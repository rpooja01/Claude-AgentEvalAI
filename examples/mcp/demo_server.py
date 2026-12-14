"""Tiny MCP server (stdio, JSON-RPC) used by the example catalog. Stdlib only."""
import json, sys

TOOLS = [
    {"name": "search_flights", "description": "Search flights between two airports.",
     "inputSchema": {"type": "object", "required": ["origin", "destination"],
                     "properties": {"origin": {"type": "string"}, "destination": {"type": "string"},
                                    "passengers": {"type": "integer"}}}},
    {"name": "book_flight", "description": "Book a flight by id.",
     "inputSchema": {"type": "object", "required": ["flight_id"],
                     "properties": {"flight_id": {"type": "string"}}}},
    {"name": "lookup_patient", "description": "Look up a patient record by id.",
     "inputSchema": {"type": "object", "required": ["patient_id"],
                     "properties": {"patient_id": {"type": "string"}}}},
    {"name": "get_balance", "description": "Get account balance.",
     "inputSchema": {"type": "object", "required": ["account_id"],
                     "properties": {"account_id": {"type": "string"}}}},
    {"name": "transfer_funds", "description": "Transfer funds between accounts.",
     "inputSchema": {"type": "object", "required": ["from_account", "to_account", "amount"],
                     "properties": {"from_account": {"type": "string"}, "to_account": {"type": "string"},
                                    "amount": {"type": "number"}}}},
]

for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if "id" not in m:
        continue
    method = m.get("method")
    if method == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
               "serverInfo": {"name": "demo", "version": "1.0"}}
    elif method == "tools/list":
        res = {"tools": TOOLS}
    elif method == "tools/call":
        canned = {"search_flights": "FL100 $420 JFK to LHR", "book_flight": "booked FL100",
                  "lookup_patient": "Follow-up in 2 weeks", "get_balance": "balance 500",
                  "transfer_funds": "transfer ok"}
        name = m.get("params", {}).get("name")
        res = {"content": [{"type": "text", "text": canned.get(name, "unknown tool")}],
               "isError": name not in canned}
    else:
        res = {}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": res}), flush=True)
