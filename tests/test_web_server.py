"""
Tests for Basilisk Ephemeral Dashboard Server.
"""

from __future__ import annotations

import hmac
import json
import re
import urllib.error
import urllib.request

import pytest

import basilisk.web_server as web_server
from basilisk.web_server import (
    MAX_LOG_ENTRIES,
    MAX_LOGIN_BODY_BYTES,
    EphemeralDashboardServer,
    SessionState,
    generate_passcode,
)


def _post_json(url: str, payload: object) -> tuple[int, dict, dict]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        return resp.status, dict(resp.headers.items()), json.loads(resp.read().decode("utf-8"))


def test_generate_passcode_format():
    code = generate_passcode()
    assert re.fullmatch(r"BSK-[A-Z]{2}[0-9]{4}", code)
    assert len(code) == 10  # 'BSK-' (4) + 2 letters + 4 digits (6)


def test_generate_passcode_custom_length_and_validation():
    code = generate_passcode(length=9)
    assert re.fullmatch(r"BSK-[A-Z]{3}[0-9]{6}", code)

    with pytest.raises(ValueError, match="at least 2"):
        generate_passcode(length=1)


def test_generate_passcode_uses_secrets_choice(monkeypatch):
    calls: list[str] = []

    def fake_choice(seq: str) -> str:
        calls.append(seq)
        return seq[0]

    monkeypatch.setattr(web_server.secrets, "choice", fake_choice)
    code = generate_passcode()

    assert code == "BSK-AA0000"
    assert len(calls) == 6
    assert not hasattr(web_server, "random")


def test_session_state_log_buffer_cap_default():
    state = SessionState(target_url="https://example.com", passcode="BSK-AB1234")
    total = MAX_LOG_ENTRIES + 40
    for idx in range(total):
        state.update_progress(f"step-{idx}")

    assert len(state.logs) == MAX_LOG_ENTRIES
    assert state.logs[0].endswith("step-40")
    assert state.logs[-1].endswith(f"step-{total - 1}")

    snapshot = state.to_dict()
    assert len(snapshot["logs"]) == 50
    assert snapshot["logs"][0].endswith(f"step-{total - 50}")
    assert snapshot["logs"][-1].endswith(f"step-{total - 1}")


def test_session_state_log_buffer_cap_custom_and_report():
    state = SessionState(target_url="https://example.com", passcode="BSK-AB1234", max_logs=3)
    for idx in range(4):
        state.update_progress(f"msg-{idx}")
    state.set_report({"pages_scanned": 5, "forms_found": 2, "findings": [{"title": "XSS"}]})

    assert len(state.logs) == 3
    assert state.logs[0].endswith("msg-2")
    assert state.logs[1].endswith("msg-3")
    assert state.logs[2].endswith("Scan completed.")
    assert state.completed is True
    assert state.pages_scanned == 5
    assert state.forms_found == 2

    with pytest.raises(ValueError, match="at least 1"):
        SessionState(target_url="https://example.com", passcode="BSK-AB1234", max_logs=0)


def test_session_state_uses_hmac_compare_digest(monkeypatch):
    state = SessionState(target_url="https://example.com", passcode="BSK-AB1234")
    token = state.issue_token()
    assert token.startswith("token_")
    assert len(token) > len("token_10000000")

    comparisons: list[tuple[bytes, bytes]] = []
    real_compare = hmac.compare_digest

    def spy_compare(a: bytes, b: bytes) -> bool:
        comparisons.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(web_server.hmac, "compare_digest", spy_compare)

    assert state.verify_passcode("BSK-AB1234") is True
    assert state.verify_passcode("BSK-WRONG") is False
    assert state.verify_passcode("BSK-éé1234") is False
    assert state.verify_passcode(None) is False

    assert state.verify_token(token) is True
    assert state.verify_token("token_wrong") is False
    assert state.verify_token("token_éé") is False
    assert state.verify_token(None) is False

    assert len(comparisons) >= 5


def test_ephemeral_server_lifecycle():
    server = EphemeralDashboardServer(target_url="https://example.com")
    server.start()
    try:
        # 1. Fetch Root HTML
        req = urllib.request.Request(server.url)
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            assert "no-store" in resp.headers.get("Cache-Control", "")
            content = resp.read().decode("utf-8")
            assert "BASILISK" in content
            assert "Ephemeral Session" in content

        # 2. Ping endpoint reports active session
        with urllib.request.urlopen(f"{server.url}/api/ping") as resp:
            assert resp.status == 200
            ping_data = json.loads(resp.read().decode("utf-8"))
            assert ping_data == {"active": True, "target": "https://example.com"}

        # 3. Unauthenticated session request returns 401
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{server.url}/api/session")
        assert exc_info.value.code == 401

        # 4. Login with incorrect, non-ASCII, non-string, and malformed payloads
        login_url = f"{server.url}/api/login"
        for bad_payload in ({"code": "WRONG"}, {"code": "BSK-éé1234"}, {"code": 12345}):
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                _post_json(login_url, bad_payload)
            assert exc_info.value.code == 401

        malformed_req = urllib.request.Request(
            login_url,
            data=b"{not-json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(malformed_req)
        assert exc_info.value.code == 400

        oversized_req = urllib.request.Request(
            login_url,
            data=b"x" * (MAX_LOGIN_BODY_BYTES + 1),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(oversized_req)
        assert exc_info.value.code == 413

        # 5. Login with correct passcode (case-insensitive & trimmed)
        status, headers, res_data = _post_json(login_url, {"code": f"  {server.passcode.lower()}  "})
        assert status == 200
        assert res_data["success"] is True
        token = res_data["token"]
        assert "HttpOnly" in headers.get("Set-Cookie", "")
        assert "SameSite=Strict" in headers.get("Set-Cookie", "")
        assert "no-store" in headers.get("Cache-Control", "")

        # 6. Update session state and access protected session API with cookie
        server.session.update_progress("Crawling target")
        server.session.add_finding({"title": "Missing CSP", "severity": "Low"})
        sess_req = urllib.request.Request(
            f"{server.url}/api/session",
            headers={"Cookie": f"bsk_token={token}"},
        )
        with urllib.request.urlopen(sess_req) as resp:
            assert resp.status == 200
            sess_data = json.loads(resp.read().decode("utf-8"))
            assert sess_data["target_url"] == "https://example.com"
            assert sess_data["findings"] == [{"title": "Missing CSP", "severity": "Low"}]
            assert any("Crawling target" in line for line in sess_data["logs"])

        # 7. Forged cookie or wrong query code is rejected
        forged_req = urllib.request.Request(
            f"{server.url}/api/session",
            headers={"Cookie": "bsk_token=token_forged"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(forged_req)
        assert exc_info.value.code == 401

        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{server.url}/api/session?code=WRONG")
        assert exc_info.value.code == 401

        # 8. Access session API via autologin code parameter
        with urllib.request.urlopen(f"{server.url}/api/session?code={server.passcode}") as resp:
            assert resp.status == 200

        # 9. Unknown routes return 404
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{server.url}/api/unknown")
        assert exc_info.value.code == 404

    finally:
        server.stop()

    # 10. Verify server is stopped and unreachable
    with pytest.raises((urllib.error.URLError, ConnectionRefusedError, OSError)):
        urllib.request.urlopen(server.url, timeout=1)
