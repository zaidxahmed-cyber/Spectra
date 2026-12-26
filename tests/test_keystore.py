"""API keys are encrypted with DPAPI or not saved (report: FR-2.7, TC-005)."""

import base64
import types

import pytest

from server import config, keystore

KEY = "sk-ant-" + "a" * 30


@pytest.fixture(autouse=True)
def folder(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "ANALYSIS_DIR", tmp_path)
    for name in keystore.ENV_NAMES.values():
        monkeypatch.delenv(name, raising=False)
    return tmp_path / "config"


@pytest.fixture
def dpapi(monkeypatch):
    """Stands in for Windows. It turns the bytes around, so a plain key in the file would be noticed."""
    monkeypatch.setattr(keystore, "win32crypt", types.SimpleNamespace(
        CryptProtectData=lambda data, *rest: data[::-1],
        CryptUnprotectData=lambda data, *rest: ("SPECTRA", data[::-1])))


def test_round_trip(dpapi, folder):
    keystore.save("anthropic", KEY)
    text = (folder / "anthropic_api.bin").read_text()
    assert KEY not in text and KEY.encode() not in base64.b64decode(text)
    assert keystore.load("anthropic") == KEY and keystore.load("openai") == ""
    keystore.clear("anthropic")
    assert keystore.load("anthropic") == ""


def test_no_dpapi_means_no_file(monkeypatch, folder):
    monkeypatch.setattr(keystore, "win32crypt", None)
    with pytest.raises(keystore.KeyStoreError, match="ANTHROPIC_API_KEY"):
        keystore.save("anthropic", KEY)
    assert not folder.exists()


@pytest.mark.parametrize("stored", [KEY, "b64:" + base64.b64encode(KEY.encode()).decode(), base64.b64encode(KEY.encode()).decode()])
def test_old_plain_keys_are_encrypted_or_removed(dpapi, monkeypatch, folder, stored):
    folder.mkdir()
    path = folder / "anthropic_api.bin"
    path.write_text(stored)
    assert keystore.load("anthropic") == KEY
    assert path.read_text() != stored and keystore.load("anthropic") == KEY
    path.write_text(stored)
    monkeypatch.setattr(keystore, "win32crypt", None)
    assert keystore.load("anthropic") == "" and not path.exists()


def test_environment_wins(dpapi, monkeypatch):
    keystore.save("openai", "sk-saved")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env")
    assert keystore.load("openai") == "sk-env"
