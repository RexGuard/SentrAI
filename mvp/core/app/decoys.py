"""Decoys on real machines: bait logins and secrets that no real person ever uses, so one use is enough.

SentrAI's first tripwires (rules.py, TRIPWIRE_SOURCES) live in the lab portal: a decoy page, a planted
password, bait database rows. A real server has none of that, so this plants bait the way an intruder
would find it, and watches every log line for it:

* **A bait file** on each machine (the agent writes it; see lab/agent/baits.py). It looks like a forgotten
  note of old logins: two decoy account names with passwords, an API key and a "backup export" link.
  None of them work anywhere. The agent makes them up itself and only reports them back here, so the
  panel never chooses what a machine writes, and only root (and the agent) can read the file.
* **Every log line, from every machine,** is checked for those account names and secrets (`hit`). An SSH
  or database sign-in with a decoy name, or a request carrying the decoy key or link, means someone read
  the bait and is trying it: an intruder already inside, or someone who copied files off a machine. A
  decoy from one machine used on another is movement between machines, and the incident says where the
  bait was planted.
* **Decoys added by hand** (`sentrai decoys add`): an account name or secret Erick plants somewhere the
  agent cannot, such as a fake admin in a web app or a canary key in a private repository.

A change to, or deletion of, the bait file itself is the agent's file watch's job (watch.py), reported as
a critical find. Reading it is not seen: nightly backups read every file, so an "opened" alarm would ring
every night. The use of what is in it is the signal.

Kept in decoys.json next to the database (SENTRAI home, core part). Standard library only.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

USER_RX = re.compile(r"^[a-z_][a-z0-9_.-]{3,31}$")
SECRET_RX = re.compile(r"^[A-Za-z0-9_\-]{16,96}$")
MAX_USERS = 6
MAX_SECRETS = 6
MAX_FILES = 12
MAX_MANUAL = 50
NOTE_LEN = 120
MANUAL = "(added by hand)"
# Names any bot tries on any SSH port: as decoys they would ring all day for nothing.
COMMON_NAMES = frozenset({"root", "admin", "administrator", "user", "test", "guest", "ubuntu", "oracle", "postgres",
                          "mysql", "ftp", "git", "pi", "support", "deploy", "backup", "www", "www-data", "nginx"})

# Kinds reported in the incident reason (rules.py prefixes them with "Tripwire:").
KINDS = {
    "account": ("brute_force", "sign-in tried with a decoy account that exists only in a bait file"),
    "secret": ("data_exfiltration", "a secret that exists only in a bait file was used, so someone read that file"),
}


class DecoyError(Exception):
    pass


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def _clean_note(text: Any) -> str:
    return re.sub(r"[^\w .,:/+\-()@#']", "", str(text or ""))[:NOTE_LEN].strip()


def mask(secret: str) -> str:
    """A secret as shown in lists and incidents: enough to recognise it, not enough to use it."""
    return f"{secret[:4]}…{secret[-4:]}" if len(secret) > 12 else "…"


def clean_kit(result: dict[str, Any] | None) -> dict[str, Any]:
    """What a machine's agent reported after planting: decoy names, secrets and where the file is.
    Anything that does not look like one is dropped, so a confused agent cannot make SentrAI watch
    for an everyday word."""
    r = result or {}
    users = [u for u in (str(x).strip().lower() for x in r.get("users") or []) if USER_RX.match(u)
             and u not in COMMON_NAMES][:MAX_USERS]
    found = [str(x).strip() for x in r.get("secrets") or []]
    keys = [s for s in found if SECRET_RX.match(s)][:MAX_SECRETS]
    files = [str(f)[:300] for f in r.get("files") or [] if str(f).strip()][:MAX_FILES]
    return {"users": sorted(set(users)), "secrets": sorted(set(keys)), "files": files,
            "skipped": [str(f)[:300] for f in r.get("skipped") or []][:MAX_FILES]}


class Decoys:
    """The decoys planted on each machine (by host) and the ones added by hand, and the check of each line."""

    def __init__(self, path: Path, clock=time.time) -> None:
        self.path = Path(path)
        self.clock = clock
        self.lock = threading.Lock()
        self._kits: dict[str, dict[str, Any]] = {}
        self._manual: list[dict[str, Any]] = []
        self._rx: re.Pattern[str] | None = None
        self._owner: dict[str, tuple[str, str, str]] = {}  # lowercased value -> (kind, host or MANUAL, note)
        self._load()

    # ------------------------------------------------------------------ storage
    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        self._kits = {str(h): k for h, k in (data.get("machines") or {}).items() if isinstance(k, dict)}
        self._manual = [m for m in data.get("manual") or [] if isinstance(m, dict)]
        self._build()

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"machines": self._kits, "manual": self._manual}, indent=1), encoding="utf-8")
        try:
            tmp.chmod(0o600)  # the secrets are fake, but a list of them tells an intruder what to avoid
        except OSError:
            pass
        tmp.replace(self.path)
        self._build()

    def _build(self) -> None:
        """One pattern for every decoy, rebuilt on each change: the check runs on every log line."""
        owner: dict[str, tuple[str, str, str]] = {}
        for host, kit in self._kits.items():
            where = ", ".join(kit.get("files") or []) or "a bait file"
            for u in kit.get("users") or []:
                owner[u.lower()] = ("account", host, where)
            for s in kit.get("secrets") or []:
                owner[s.lower()] = ("secret", host, where)
        for m in self._manual:
            owner[str(m["value"]).lower()] = (m["kind"], MANUAL, m.get("note") or "")
        self._owner = owner
        if not owner:
            self._rx = None
            return
        # Whole words only: "svc_backup7" must not match inside "svc_backup72". Longest first so a decoy
        # that contains another is reported as itself.
        alts = "|".join(re.escape(v) for v in sorted(owner, key=len, reverse=True))
        self._rx = re.compile(rf"(?<![\w.\-])(?:{alts})(?![\w\-])", re.I)

    # ------------------------------------------------------------------ the check
    @property
    def active(self) -> bool:
        return self._rx is not None

    def hit(self, *texts: str) -> tuple[str, str, str, str] | None:
        """(kind, value, planted on, where) for the first decoy found in any of the texts, or None."""
        rx = self._rx
        if rx is None:
            return None
        for text in texts:
            if not text:
                continue
            m = rx.search(text)
            if m:
                value = m.group(0).lower()
                kind, host, where = self._owner.get(value, ("secret", MANUAL, ""))
                return kind, value, host, where
        return None

    def reason(self, kind: str, value: str, host: str, where: str) -> str:
        """The incident's reason after "Tripwire:"; a secret is masked."""
        shown = value if kind == "account" else mask(value)
        planted = "added by hand" + (f" ({where})" if where else "") if host == MANUAL \
            else f"planted on {host}" + (f" in {where}" if where else "")
        return f"{KINDS[kind][1]} ({shown}, {planted})"

    # ------------------------------------------------------------------ changes
    def record_plant(self, host: str, result: dict[str, Any] | None, by: str) -> dict[str, Any]:
        kit = clean_kit(result)
        if not kit["users"] and not kit["secrets"]:
            raise DecoyError(f"{host} planted no usable decoys")
        with self.lock:
            self._kits[host] = {**kit, "planted_at": _iso(self.clock()), "by": by}
            self._save()
            return self.view(host)

    def forget(self, host: str) -> bool:
        with self.lock:
            if self._kits.pop(host, None) is None:
                return False
            self._save()
            return True

    def add(self, kind: str, value: str, note: str, by: str) -> dict[str, Any]:
        value = str(value or "").strip()
        if kind == "account":
            value = value.lower()
            if not USER_RX.match(value):
                raise DecoyError("a decoy account name is 4 to 32 letters, digits, _ . or -, starting with a letter")
            if value in COMMON_NAMES:
                raise DecoyError(f"{value!r} is a name every bot tries; pick one only the bait shows, like svc_backup7")
        elif kind == "secret":
            if not SECRET_RX.match(value):
                raise DecoyError("a decoy secret is 16 to 96 letters, digits, _ or -")
        else:
            raise DecoyError("add an account or a secret")
        with self.lock:
            if value.lower() in self._owner:
                raise DecoyError("SentrAI already watches for that one")
            if len(self._manual) >= MAX_MANUAL:
                raise DecoyError(f"at most {MAX_MANUAL} decoys added by hand; remove some first")
            item = {"id": f"d-{secrets.token_hex(4)}", "kind": kind, "value": value, "note": _clean_note(note),
                    "added_at": _iso(self.clock()), "by": by}
            self._manual.append(item)
            self._save()
            return self._public_manual(item)

    def remove(self, ids: Iterable[str]) -> int:
        want = set(ids)
        with self.lock:
            before = len(self._manual)
            self._manual = [m for m in self._manual if m["id"] not in want]
            n = before - len(self._manual)
            if n:
                self._save()
            return n

    # ------------------------------------------------------------------ views
    def view(self, host: str) -> dict[str, Any]:
        k = self._kits.get(host) or {}
        return {"host": host, "users": list(k.get("users") or []), "secrets": [mask(s) for s in k.get("secrets") or []],
                "files": list(k.get("files") or []), "skipped": list(k.get("skipped") or []),
                "planted_at": k.get("planted_at"), "by": k.get("by")}

    @staticmethod
    def _public_manual(m: dict[str, Any]) -> dict[str, Any]:
        return {**m, "value": m["value"] if m["kind"] == "account" else mask(m["value"])}

    def summary(self) -> dict[str, Any]:
        with self.lock:
            return {"machines": [self.view(h) for h in sorted(self._kits)],
                    "manual": [self._public_manual(m) for m in self._manual],
                    "watching": len(self._owner)}
