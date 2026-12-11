"""NVIDIA AI tests with a mocked HTTP opener — no network, no real key."""
import io, json
import pytest
from core import nvidia_ai

class FakeResponse(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): return False

def fake_opener_factory(captured):
    def opener(request, timeout=None):
        captured["url"] = request.full_url
        captured["auth"] = request.headers.get("Authorization")
        captured["body"] = json.loads(request.data.decode())
        last = captured["body"]["messages"][-1]["content"]
        text = "OK" if "exactly: OK" in last else "Stub answer."
        payload = {"choices": [{"message": {"content": text}}]}
        return FakeResponse(json.dumps(payload).encode())
    return opener

def test_not_configured():
    assert not nvidia_ai.is_configured("")
    with pytest.raises(nvidia_ai.NvidiaAiError):
        nvidia_ai.ask("hello there", api_key="")

def test_ask_builds_request_and_parses():
    captured = {}
    out = nvidia_ai.ask("How do I hash a file?", api_key="nvapi-test", model="meta/llama-3.1-8b-instruct",
                        context="Case: FX-1 (Open)", opener=fake_opener_factory(captured))
    assert out == "Stub answer."
    assert captured["url"].endswith("/chat/completions")
    assert captured["auth"] == "Bearer nvapi-test"
    roles = [m["role"] for m in captured["body"]["messages"]]
    assert roles[0] == "system" and roles[-1] == "user"
    # Evidence contents must never be in the payload by construction; the
    # context builder only emits case-level metadata even if handed more.
    ctx = nvidia_ai.case_context({"case_number": "FX-1", "status": "Open", "title": "T",
                                  "evidence_count": 3, "verified": 2, "secret": "FILEBYTES"})
    assert "FILEBYTES" not in ctx and "Evidence items: 3" in ctx

def test_test_connection(monkeypatch):
    captured = {}
    result = nvidia_ai.test_connection(api_key="nvapi-test", opener=fake_opener_factory(captured))
    assert result["ok"] and result["model"]

def test_http_error_mapped():
    import urllib.error
    def opener(request, timeout=None):
        raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(b"bad key"))
    with pytest.raises(nvidia_ai.NvidiaAiError, match="401"):
        nvidia_ai.ask("hello there", api_key="bad", opener=opener)
