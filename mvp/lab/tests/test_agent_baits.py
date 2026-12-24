"""Bait files of fake old logins (agent/baits.py): planted by a panel job, watched by the file watch."""
from __future__ import annotations

import os
import stat

import pytest

from agent import agent, baits, tasks, watch  # noqa: F401  (agent puts core/ on the path)


@pytest.fixture
def data(tmp_path):
    return tmp_path / "agent-data"


@pytest.fixture
def bait(tmp_path, monkeypatch):
    p = tmp_path / "root" / "notes" / "old-server-logins.txt"
    monkeypatch.setenv("SENTRAI_BAIT_PATHS", str(p))
    return p


def test_plant_writes_a_private_file_and_reports_the_decoys(data, bait):
    ok, out, err = tasks.run_job({"id": "j-1", "kind": "decoys_plant"}, data)
    assert ok and err is None
    assert out["files"] == [str(bait)] and len(out["users"]) == 2 and len(out["secrets"]) == 2
    text = bait.read_text()
    for value in out["users"] + out["secrets"]:
        assert value in text
    if os.name != "nt":
        assert stat.S_IMODE(bait.stat().st_mode) == 0o600
    # planting again keeps the same decoys, so the panel's list stays right
    assert baits.plant(data)["users"] == out["users"]


def test_someone_elses_file_is_never_replaced(data, bait):
    bait.parent.mkdir(parents=True)
    bait.write_text("my real notes")
    ok, out, err = tasks.run_job({"id": "j-1", "kind": "decoys_plant"}, data)
    assert not ok and "no bait file could be written" in err
    assert bait.read_text() == "my real notes"


def test_decoy_names_are_never_real_accounts(monkeypatch):
    seen = []

    def real(name):
        seen.append(name)
        return len(seen) < 4  # the first three names picked are real accounts here
    monkeypatch.setattr(baits, "_real_account", real)
    name = baits._name(set())
    assert name == seen[-1] and len(seen) == 4


def test_file_watch_reports_a_changed_or_deleted_bait_once(data, bait, tmp_path):
    baits.plant(data)
    w = watch.FileWatch(data, roots=[str(tmp_path / "nothing")], important=[], processes=lambda: [])
    assert w.check_baits() == []
    bait.write_text("edited")
    found = w.check_baits()
    assert [f["key"] for f in found] == ["bait-touched"] and found[0]["severity"] == "critical"
    assert "was changed" in found[0]["label"]
    assert w.check_baits() == []  # once, until planted again
    baits.plant(data)
    bait.unlink()
    assert "was deleted" in w.check_baits()[0]["label"]


def test_take_decoys_away(data, bait):
    baits.plant(data)
    ok, out, _ = tasks.run_job({"id": "j-2", "kind": "decoys_remove"}, data)
    assert ok and out["removed"] == [str(bait)] and not bait.exists()
    assert baits.check(data) == []


def test_bait_paths_off(monkeypatch):
    monkeypatch.setenv("SENTRAI_BAIT_PATHS", "off")
    assert baits.bait_paths() == []
