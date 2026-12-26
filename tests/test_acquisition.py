"""Process dumps and RAM images. The Windows tools themselves are replaced here."""

import hashlib
import os
import types

import psutil
import pytest

from server import acquisition


@pytest.fixture
def windows(monkeypatch):
    monkeypatch.setattr(acquisition, "os", types.SimpleNamespace(name="nt", environ=os.environ))
    monkeypatch.setattr(acquisition, "is_admin", lambda: True)


def test_next_method_is_tried_and_named(windows, monkeypatch, tmp_path):
    monkeypatch.setattr(acquisition, "DUMP_METHODS", (
        ("ProcDump", lambda pid, path: "access denied"),
        ("MiniDumpWriteDump", lambda pid, path: path.write_bytes(b"dump") and "")))
    dump = acquisition.dump_process(os.getpid(), tmp_path / "a.dmp")
    assert dump["method"] == "MiniDumpWriteDump" and dump["size"] == 4
    assert dump["sha256"] == hashlib.sha256(b"dump").hexdigest()


def test_failure_says_why(windows, monkeypatch, tmp_path):
    monkeypatch.setattr(acquisition, "DUMP_METHODS", (("ProcDump", lambda pid, path: "access denied"),))
    with pytest.raises(acquisition.AcquisitionError, match="access denied"):
        acquisition.dump_process(os.getpid(), tmp_path / "a.dmp")
    with pytest.raises(acquisition.AcquisitionError, match="not running"):
        acquisition.dump_process(99999999, tmp_path / "a.dmp")


@pytest.mark.parametrize("written, complete", [(1000, True), (500, False)])
def test_ram_image_must_be_complete(windows, monkeypatch, tmp_path, written, complete):
    image = tmp_path / "images" / "memory.raw"
    monkeypatch.setattr(psutil, "virtual_memory", lambda: types.SimpleNamespace(total=1000))
    monkeypatch.setattr(acquisition, "ram_tool", lambda: tmp_path / "winpmem_mini_x64.exe")
    monkeypatch.setattr(acquisition, "_start", lambda tool, path, log: path.write_bytes(b"x" * written) and types.SimpleNamespace(poll=lambda: 1, returncode=1))
    if complete:
        info = acquisition.capture_ram(image)
        assert info["size"] == written and info["started_at_epoch"] and info["tool"] == "winpmem_mini_x64.exe"
    else:
        with pytest.raises(acquisition.AcquisitionError, match="not a complete image"):
            acquisition.capture_ram(image)
        assert not image.exists()


def test_only_windows():
    if os.name != "nt":
        with pytest.raises(acquisition.AcquisitionError, match="Windows"):
            acquisition.dump_process(os.getpid(), None)
