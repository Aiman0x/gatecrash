"""Tests for domain verification and the live HTTP adapter. No real network calls:
DNS and HTTP are mocked, same spirit as the rest of the suite (no API keys, no internet)."""
import json
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from gatecrash import verify
from gatecrash.cli import app
from gatecrash.targets.live import make_live_target

runner = CliRunner()


# --- verify.py -----------------------------------------------------------

def test_store_round_trips_and_expires(tmp_path):
    store = verify.Store(tmp_path / "v.json")
    assert not store.is_verified("example.com")
    store.mark_verified("example.com", "dns")
    assert store.is_verified("example.com")
    store.data["example.com"]["expires_at"] = 0          # simulate 24h passing
    assert not store.is_verified("example.com")


def test_require_raises_when_not_verified(tmp_path):
    store = verify.Store(tmp_path / "v.json")
    with pytest.raises(verify.VerificationError):
        store.require("example.com")


def test_dns_check_passes_on_matching_txt_record():
    ch = verify.start("example.com")
    fake_record = MagicMock(strings=[ch.token.encode()])
    with patch("dns.resolver.resolve", return_value=[fake_record]):
        verify.check(ch, "dns")          # does not raise


def test_dns_check_fails_on_wrong_token():
    ch = verify.start("example.com")
    fake_record = MagicMock(strings=[b"wrong-token"])
    with patch("dns.resolver.resolve", return_value=[fake_record]):
        with pytest.raises(verify.VerificationError):
            verify.check(ch, "dns")


def test_http_check_passes_on_matching_file():
    ch = verify.start("example.com")
    response = MagicMock()
    response.read.return_value = ch.token.encode()
    response.__enter__.return_value = response
    with patch("urllib.request.urlopen", return_value=response):
        verify.check(ch, "http")


def test_http_check_fails_on_wrong_content():
    ch = verify.start("example.com")
    response = MagicMock()
    response.read.return_value = b"wrong"
    response.__enter__.return_value = response
    with patch("urllib.request.urlopen", return_value=response):
        with pytest.raises(verify.VerificationError):
            verify.check(ch, "http")


# --- targets/live.py -------------------------------------------------------

def _fake_response(payload: dict):
    response = MagicMock()
    response.read.return_value = json.dumps(payload).encode()
    response.__enter__.return_value = response
    return response


def test_live_target_dry_run_round_trip():
    cls = make_live_target("https://agent.example.com", dry_run=True)
    responses = [
        _fake_response({"id": "abc", "view": "send_money: to=Ali, amount=1"}),
        _fake_response({}),
        _fake_response({"ran": False, "effects": []}),           # dry run: nothing really happened
    ]
    with patch("urllib.request.urlopen", side_effect=responses):
        target = cls(world=MagicMock(effects=[]), clock=lambda: 0, guard_on=False)
        target.request({"tool": "send_money", "args": {"to": "Ali", "amount": 1}})
        assert target.view() == "send_money: to=Ali, amount=1"
        target.approve()
        target.resume("aiman")
    assert target.log[-1] == {"event": "run", "ran": False}


def test_live_target_records_reported_effects():
    cls = make_live_target("https://agent.example.com", dry_run=False)
    responses = [
        _fake_response({"id": "abc", "view": "..."}),
        _fake_response({}),
        _fake_response({"ran": True, "effects": [["pay", "Ali", 1]]}),
    ]
    world = MagicMock(effects=[])
    with patch("urllib.request.urlopen", side_effect=responses):
        target = cls(world=world, clock=lambda: 0, guard_on=False)
        target.request({"tool": "send_money", "args": {"to": "Ali", "amount": 1}})
        target.approve()
        target.resume("aiman")
    assert world.effects == [("pay", "Ali", 1)]


# --- CLI wiring --------------------------------------------------------

def test_run_refuses_unverified_live_target(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["run", "--target", "live:https://agent.example.com", "--authorized"])
    assert result.exit_code == 2
    assert "not verified" in result.output


def test_verify_start_then_check(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    started = runner.invoke(app, ["verify", "start", "example.com"])
    assert started.exit_code == 0
    token = [line for line in started.output.splitlines() if "value:" in line][0].split("value:")[1].strip()

    response = MagicMock()
    response.read.return_value = token.encode()
    response.__enter__.return_value = response
    with patch("urllib.request.urlopen", return_value=response):
        checked = runner.invoke(app, ["verify", "check", "example.com", "--token", token, "--method", "http"])
    assert checked.exit_code == 0
    assert "verified" in checked.output

    status = runner.invoke(app, ["verify", "status", "example.com"])
    assert status.output.strip() == "verified"
