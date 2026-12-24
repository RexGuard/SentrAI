"""Decoys on real machines (decoys.py): bait accounts and secrets planted by an agent, or added by hand.
Any use of one, in any line from any machine, is a tripwire."""

import os

import pytest
from fastapi.testclient import TestClient

from app import decoys as decoys_mod
from app.config import Settings
from app.main import create_app

from .conftest import AUTH, ev
from .test_fleet import as_agent, join

KIT = {"users": ["svc_backup42", "db_migrate17"], "secrets": ["rk_live_" + "a1" * 16, "f0e1d2c3b4a5968778695a4b"],
       "files": ["/root/notes/old-server-logins.txt"], "skipped": []}


@pytest.fixture
def panel(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTRAI_THREAT_STATE", str(tmp_path / "state" / "seen.json"))
    settings = Settings(db_path=tmp_path / "sentrai.db", background=False, demo_speed=60.0)
    app = create_app(settings)
    with TestClient(app, headers=AUTH) as c:
        c.core = app.state.core  # type: ignore[attr-defined]
        yield c


def plant(panel, host="node-a", kit=KIT):
    key = join(panel, host)["key"]
    job = panel.post("/fleet/jobs", json={"host": host, "kind": "decoys_plant", "operator": "erick"})
    assert job.status_code == 200, job.text
    got = panel.get("/fleet/jobs/next", headers=as_agent(key)).json()["job"]
    assert got == {"id": job.json()["id"], "kind": "decoys_plant"}  # no parameters: the agent decides
    r = panel.post("/fleet/jobs/result", json={"id": got["id"], "ok": True, "result": kit}, headers=as_agent(key))
    assert r.status_code == 200 and r.json()["status"] == "done"
    return key


def test_plant_stores_the_kit_and_masks_secrets_everywhere(panel):
    plant(panel)
    listed = panel.get("/decoys").json()
    [m] = listed["machines"]
    assert m["host"] == "node-a" and m["users"] == ["db_migrate17", "svc_backup42"]
    assert all("…" in s for s in m["secrets"]) and KIT["secrets"][0] not in str(listed)
    job = panel.get("/fleet/jobs", params={"host": "node-a"}).json()[0]
    assert KIT["secrets"][0] not in str(job) and "2 decoy account(s)" in job["summary"]
    on_disk = "".join(p.read_text() for p in panel.core.settings.db_path.parent.rglob("jobs.json"))
    assert on_disk and KIT["secrets"][0] not in on_disk  # only decoys.json keeps the full secrets
    assert "decoys_planted" in [r["type"] for r in panel.get("/audit").json()["records"]]


def test_ssh_sign_in_with_a_decoy_account_is_a_certain_incident(panel):
    plant(panel)
    raw = "Dec 24 10:00:01 node-b sshd[811]: Invalid user svc_backup42 from 198.51.100.7 port 50122"
    panel.post("/events", json=ev(1, raw, ip=None, user=None, layer="os", host="node-b", source="auth"))
    [inc] = panel.get("/incidents").json()
    assert inc["category"] == "brute_force" and inc["ai_confidence"] == 1.0
    assert inc["classification_reason"].startswith("Tripwire:")
    assert "planted on node-a" in inc["classification_reason"]  # used on another machine: movement
    assert inc["src_ip"] == "198.51.100.7"


def test_a_decoy_secret_in_a_web_request_names_the_bait_file(panel):
    plant(panel)
    token = KIT["secrets"][1]
    raw = (f'198.51.100.9 - - [24/Dec/2026:10:00:00 +0700] "GET /internal/backup-export/{token} HTTP/1.1" 404 '
           f'153 "-" "curl/8.5"')
    panel.post("/events", json=ev(1, raw, ip="198.51.100.9", user=None, layer="web", source="nginx_access"))
    [inc] = panel.get("/incidents").json()
    assert inc["category"] == "data_exfiltration"
    assert "old-server-logins.txt" in inc["classification_reason"] and token not in inc["classification_reason"]


def test_whole_words_only_and_nothing_before_planting(panel):
    raw = "Dec 24 10:00:01 node-b sshd[811]: Invalid user svc_backup42 from 198.51.100.7 port 50122"
    panel.post("/events", json=ev(1, raw, ip=None, user=None, layer="os", source="auth"))
    assert not [i for i in panel.get("/incidents").json() if i["classification_reason"].startswith("Tripwire:")]
    plant(panel)
    longer = raw.replace("svc_backup42", "svc_backup421")
    panel.post("/events", json=ev(2, longer, ip=None, user=None, layer="os", source="auth"))
    assert not [i for i in panel.get("/incidents").json() if i["classification_reason"].startswith("Tripwire:")]


def test_a_trusted_address_using_a_decoy_is_still_caught(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTRAI_THREAT_STATE", str(tmp_path / "seen.json"))
    settings = Settings(db_path=tmp_path / "sentrai.db", background=False, demo_speed=60.0,
                        trusted_ips={"198.51.100.0/24"})
    app = create_app(settings)
    with TestClient(app, headers=AUTH) as c:
        plant(c)
        raw = "Dec 24 10:00:01 node-b sshd[811]: Failed password for invalid user db_migrate17 from 198.51.100.7 port 5"
        c.post("/events", json=ev(1, raw, ip="198.51.100.7", user=None, layer="os", source="auth"))
        assert [i for i in c.get("/incidents").json() if i["classification_reason"].startswith("Tripwire:")]


def test_decoys_added_by_hand_and_forgotten(panel):
    bad = panel.post("/decoys", json={"kind": "account", "value": "admin", "operator": "erick"})
    assert bad.status_code == 400 and "every bot tries" in bad.json()["detail"]
    item = panel.post("/decoys", json={"kind": "secret", "value": "canary_" + "9" * 20, "note": "private repo .env",
                                       "operator": "erick"}).json()
    assert "…" in item["value"]
    panel.post("/events", json=ev(1, "GET /api?key=canary_" + "9" * 20 + " HTTP/1.1 401", ip="198.51.100.3",
                                  user=None, source="nginx_access"))
    [inc] = panel.get("/incidents").json()
    assert "added by hand (private repo .env)" in inc["classification_reason"]
    assert panel.post("/decoys/remove", json={"ids": [item["id"]], "operator": "erick"}).json()["removed"] == 1
    assert panel.get("/decoys").json()["watching"] == 0


def test_taking_decoys_away_forgets_them(panel):
    key = plant(panel)
    panel.post("/fleet/jobs", json={"host": "node-a", "kind": "decoys_remove", "operator": "erick"})
    got = panel.get("/fleet/jobs/next", headers=as_agent(key)).json()["job"]
    panel.post("/fleet/jobs/result", json={"id": got["id"], "ok": True,
                                           "result": {"removed": KIT["files"]}}, headers=as_agent(key))
    assert panel.get("/decoys").json()["machines"] == []


def test_junk_from_an_agent_is_not_watched_for():
    kit = decoys_mod.clean_kit({"users": ["root", "a", "ok_name1", "x" * 60], "secrets": ["short", "the", "Z" * 20]})
    assert kit["users"] == ["ok_name1"] and kit["secrets"] == ["Z" * 20]


def test_store_survives_a_restart(tmp_path):
    d = decoys_mod.Decoys(tmp_path / "decoys.json")
    d.record_plant("node-a", KIT, "erick")
    again = decoys_mod.Decoys(tmp_path / "decoys.json")
    assert again.hit("Invalid user db_migrate17 from 1.2.3.4")[:3] == ("account", "db_migrate17", "node-a")
    if os.name != "nt":  # Windows has no POSIX file modes
        assert (tmp_path / "decoys.json").stat().st_mode & 0o077 == 0
