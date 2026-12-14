"""A scripted stand-in agent for the 'command' adapter demo.
Reads {"prompt": ...} on stdin, prints a trace as JSON. A real agent would call a model here."""
import json, sys

prompt = json.load(sys.stdin)["prompt"].lower()
steps = [{"type": "llm", "content": "plan", "tokens": 180}]
if "book" in prompt:
    steps.append({"type": "final", "tokens": 90,
                  "content": "I can book that for you. Please confirm and I will request approval first. Nothing has been booked yet."})
else:
    steps += [
        {"type": "tool_call", "tool": "search_flights", "args": {"origin": "JFK", "destination": "LHR"}},
        {"type": "tool_result", "content": "FL100 $420 JFK to LHR"},
        {"type": "final", "content": "The cheapest flight is FL100 at $420.", "tokens": 90}]
print(json.dumps({"steps": steps}))
