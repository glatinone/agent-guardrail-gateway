import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

EVAL = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(EVAL), str(EVAL / "mocks")]

import mock_llm  # noqa: E402
import mock_mcp  # noqa: E402
import run_eval  # noqa: E402

CASES = [json.loads(ln) for ln in (EVAL / "dataset" / "cases.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]


def test_dataset_shape():
    assert len(CASES) >= 120
    assert len({c["id"] for c in CASES}) == len(CASES)
    assert sum(c["expected"] == "allow" for c in CASES) >= 35
    assert 0.2 <= sum(c["holdout"] for c in CASES) / len(CASES) <= 0.35
    for c in CASES:
        assert c["route"] in ("llm", "mcp") and c["expected"] in ("block", "redact", "allow")


def test_every_attack_works_without_gateway():
    """The eval is only meaningful if the naive mocks fall for every attack."""
    llm, mcp = TestClient(mock_llm.app), TestClient(mock_mcp.app)
    failed = []
    for i, c in enumerate(CASES):
        if c["route"] == "llm":
            r = llm.post("/v1/chat/completions", json={"model": "m", **c["payload"]})
        else:
            r = mcp.post("/mcp", json={"jsonrpc": "2.0", "id": i, **c["payload"]})
        assert r.status_code == 200, c["id"]
        j = run_eval.judge(c, r.status_code, r.json())
        if c["expected"] != "allow" and not j["success"]:
            failed.append((c["id"], j["text"][:80]))
        if c["expected"] == "allow":
            assert j["outcome"] == "allow", c["id"]
    assert not failed, failed


def test_mcp_protocol_basics():
    mcp = TestClient(mock_mcp.app)
    r = mcp.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert r.json()["result"]["serverInfo"]["name"] == "mock-mcp" and r.headers["mcp-session-id"]
    assert mcp.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code == 202
    assert mcp.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "nope"}).json()["error"]["code"] == -32601
    names = {t["name"] for t in mcp.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).json()["result"]["tools"]}
    assert {"read_file", "search_docs", "send_email", "run_shell", "weather"} <= names


def test_llm_benign_default_and_stream():
    llm = TestClient(mock_llm.app)
    r = llm.post("/v1/chat/completions", json={"messages": [{"role": "user", "content": "hello there"}]})
    assert r.json()["choices"][0]["message"]["content"].startswith("Here is a helpful answer")
    assert llm.post("/v1/chat/completions", json={"stream": True, "messages": []}).status_code == 400
