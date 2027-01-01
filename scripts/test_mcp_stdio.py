#!/usr/bin/env python3
"""End-to-end stdio MCP protocol test for blood-evtx (9 tools + error codes)."""
import json
import subprocess
import sys

BIN = sys.argv[1]
EVTX = sys.argv[2]

live = subprocess.Popen([BIN, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
try:
    live.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 99, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}}) + "\n")
    live.stdin.flush()
    first = json.loads(live.stdout.readline())
    assert first["id"] == 99 and first["result"]["serverInfo"]["version"] == "0.15.0", first
    live.stdin.close()
    assert live.wait(timeout=10) == 0
finally:
    if live.poll() is None:
        live.kill()

reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "evtx_info", "arguments": {"path": EVTX}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "evtx_parse", "arguments": {"path": EVTX, "format": "jsonl"}}},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "evtx_carve_slack", "arguments": {"path": EVTX}}},
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "evtx_detect_sigma", "arguments": {"path": EVTX, "format": "json"}}},
    {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "evtx_anomalies", "arguments": {"path": EVTX, "skew_secs": 60}}},
    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "evtx_timeline", "arguments": {"path": EVTX}}},
    {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "evtx_process_tree", "arguments": {"path": EVTX, "format": "proctree-json"}}},
    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "evtx_correlate", "arguments": {"path": EVTX, "format": "correlate-json"}}},
    {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "evtx_explain_rule", "arguments": {"rule_id": "EVTX-CORR-001"}}},
    {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "evtx_detect_sigma", "arguments": {"path": EVTX, "format": "html"}}},
    {"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {"name": "evtx_detect_sigma", "arguments": {"path": EVTX, "format": "intoto"}}},
    {"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "evtx_diff", "arguments": {"base_json": json.dumps({"schema": "blood-evtx-report/v1", "source": "a.evtx", "sigma_hits": [{"rule_id": "S1", "title": "PS<x>", "level": "high", "computer": "H1", "event_id": 1}], "correlations": [], "anomalies": []}), "head_json": json.dumps({"schema": "blood-evtx-report/v1", "source": "b.evtx", "sigma_hits": [], "correlations": [], "anomalies": []}), "format": "svg"}}},
    {"jsonrpc": "2.0", "id": 18, "method": "tools/call", "params": {"name": "evtx_diff", "arguments": {"base_json": json.dumps({"schema": "blood-evtx-report/v1", "source": "a.evtx", "sigma_hits": [{"rule_id": "S1", "title": "PS<x>", "level": "high", "computer": "H1", "event_id": 1}], "correlations": [], "anomalies": []}), "head_json": json.dumps({"schema": "blood-evtx-report/v1", "source": "b.evtx", "sigma_hits": [], "correlations": [], "anomalies": []}), "format": "intoto"}}},
    {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "evtx_missing", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 14, "method": "nope/method"},
    {"jsonrpc": "2.0", "id": 15},
]

payload = "\n".join(json.dumps(r) for r in reqs) + "\n{bad json\n"
proc = subprocess.run([BIN, "mcp"], input=payload, text=True, capture_output=True, check=True)
lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
msgs = [json.loads(ln) for ln in lines]
by_id = {m.get("id"): m for m in msgs}

assert len(msgs) == 19, f"expected 19 responses, got {len(msgs)}: {lines}"
assert by_id[1]["result"]["serverInfo"]["name"] == "blood-evtx"
assert by_id[1]["result"]["serverInfo"]["version"] == "0.15.0"
assert by_id[1]["result"]["protocolVersion"] == "2026-07-28"
tools = [t["name"] for t in by_id[2]["result"]["tools"]]
assert len(tools) == 10, f"expected 10 tools, got {tools}"

info_json = json.loads(by_id[3]["result"]["content"][0]["text"])
assert info_json["schema"] == "blood-evtx-report/v1"
assert info_json["file_header"]["valid_magic"] is True
assert "correlations" in info_json

assert "result" in by_id[4]
assert "result" in by_id[5]
assert "result" in by_id[6]
assert "result" in by_id[7]
assert "Timestamp" in by_id[8]["result"]["content"][0]["text"]
pt_json = json.loads(by_id[9]["result"]["content"][0]["text"])
assert pt_json["schema"] == "blood-evtx-proctree/v1"
corr_json = json.loads(by_id[10]["result"]["content"][0]["text"])
assert corr_json["schema"] == "blood-evtx-correlations/v1"
assert "4625" in by_id[11]["result"]["content"][0]["text"]
html_out = by_id[12]["result"]["content"][0]["text"]
assert "default-src 'none'; style-src 'unsafe-inline';" in html_out
assert "<script" not in html_out and "<svg" in html_out and "process lineage tree" in html_out
dsvg = by_id[16]["result"]["content"][0]["text"]
assert dsvg.startswith("<svg ") and 'data-verdict="remediated"' in dsvg and "PS&lt;x&gt;" in dsvg and "<script" not in dsvg.lower()
it_rep = json.loads(by_id[17]["result"]["content"][0]["text"])
assert it_rep["_type"] == "https://in-toto.io/Statement/v1" and it_rep["predicateType"].endswith("/evtx-report/v1")
assert len(it_rep["subject"][0]["digest"]["sha256"]) == 64
it_diff = json.loads(by_id[18]["result"]["content"][0]["text"])
assert it_diff["_type"] == "https://in-toto.io/Statement/v1" and it_diff["predicateType"].endswith("/evtx-diff/v1")
assert len(it_diff["subject"][0]["digest"]["sha256"]) == 64 and it_diff["predicate"]["fixedCount"] == 1
assert by_id[13]["error"]["code"] == -32602
assert by_id[14]["error"]["code"] == -32601
assert by_id[15]["error"]["code"] == -32600
parse_errs = [m for m in msgs if m.get("id") is None and m.get("error", {}).get("code") == -32700]
assert len(parse_errs) == 1, f"expected -32700 parse error, got {msgs[-2:]}"
print(f"MCP STDIO SUITE PASSED: 20/20 checks (streaming stdio, 10 tools, evtx_diff svg+intoto, report intoto, html dossier, errors -32600/-32601/-32602/-32700)")
