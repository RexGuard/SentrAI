"""Bait files: a forgotten-looking note of old logins on this machine, for an intruder to find and try.

The panel asks for this with a "Plant decoys" job (sentrai decoys plant HOST). The agent then, on its own:

1. makes up two decoy account names, their passwords, an API key and a "backup export" link. None of them
   works anywhere: the names are checked not to be real accounts here, and nothing is created;
2. writes them into the bait file(s) named by SENTRAI_BAIT_PATHS on this machine (default
   /var/lib/backup-notes/old-server-logins.txt, a folder the installer makes for it), readable only by
   the agent's account and root. A file that is already there and was not written by SentrAI is never
   replaced. Another place needs the service allowed to write there (a ReadWritePaths drop-in);
3. reports the names, secrets and file places back to the panel, which then watches every log line from
   every machine for them (core/app/decoys.py). The panel never sends what to write or where.

The file watch (watch.py) checks the bait files every 30 seconds: a change or a deletion is a critical
find. "Take decoys away" (sentrai decoys remove HOST) deletes the files SentrAI wrote, if they are unchanged
or not, and forgets the decoys.

Kept in threats/baits.json in the agent's folder. Standard library only.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import socket
from pathlib import Path
from typing import Any

from agent import quarantine

# The installer makes this folder for the service and lets it write there (sentrai-agent.service ReadWritePaths).
DEFAULT_POSIX = ["/var/lib/backup-notes/old-server-logins.txt"]
DEFAULT_WINDOWS = [r"%PUBLIC%\Documents\old-server-logins.txt"]
NAMES = ["svc_backup", "ops_legacy", "deploy_old", "db_migrate", "backup_admin", "sysops_old", "monitor_svc"]
WORDS = ["harbor", "copper", "lantern", "maple", "orbit", "falcon", "granite", "willow", "ember", "cobalt", "summit",
         "meadow", "quartz", "tundra", "violet", "zephyr"]
MAX_PATHS = 6


def bait_paths() -> list[str]:
    raw = os.environ.get("SENTRAI_BAIT_PATHS", "").strip()
    if raw.lower() in ("off", "none", "0"):
        return []
    picked = [p.strip() for p in raw.split(",") if p.strip()] if raw else \
        (DEFAULT_WINDOWS if os.name == "nt" else DEFAULT_POSIX)
    return [os.path.expandvars(os.path.expanduser(p)) for p in picked][:MAX_PATHS]


def _state_file(data_dir: Path) -> Path:
    return quarantine.threats_dir(data_dir) / "baits.json"


def _digest(p: Path) -> str | None:
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        return None


def _real_account(name: str) -> bool:
    try:
        import pwd
    except ImportError:  # Windows: names with a digit at the end are not Windows' own accounts
        return False
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def _name(taken: set[str]) -> str:
    for _ in range(50):
        n = f"{secrets.choice(NAMES)}{secrets.randbelow(90) + 10}"
        if n not in taken and not _real_account(n):
            return n
    raise RuntimeError("could not find a decoy account name that is not a real account here")


def _password() -> str:
    return f"{secrets.choice(WORDS).capitalize()}-{secrets.choice(WORDS)}-{secrets.randbelow(9000) + 1000}!"


def make_kit() -> dict[str, Any]:
    """Fresh decoys. The passwords are only for the look of the file: logs never show a password."""
    first = _name(set())
    second = _name({first})
    return {"users": [first, second], "passwords": [_password(), _password()],
            "api_key": f"rk_live_{secrets.token_hex(16)}", "link_token": secrets.token_hex(12)}


def render(kit: dict[str, Any], host: str) -> str:
    u, p = kit["users"], kit["passwords"]
    return (f"# old logins for {host} - moved to the password manager, delete this after the migration\n"
            f"\n"
            f"ssh (backups):      {u[0]} / {p[0]}\n"
            f"mysql (panel db):   {u[1]} / {p[1]}   host 127.0.0.1 port 3306\n"
            f"\n"
            f"backup export api key: {kit['api_key']}\n"
            f"backup export link:    https://{host}/internal/backup-export/{kit['link_token']}\n")


def plant(data_dir: Path) -> dict[str, Any]:
    """Write the bait file(s) and report what was planted. Planting again keeps the same decoys (and puts
    back a bait file that was deleted), so the panel's list stays right."""
    f = _state_file(data_dir)
    state: dict[str, Any] = quarantine._load(f, {})
    kit = state.get("kit") or make_kit()
    mine: dict[str, str] = dict(state.get("files") or {})
    host = socket.gethostname() or "this-server"
    text = render(kit, host)
    written, skipped = [], []
    for path in bait_paths():
        p = Path(path)
        if (p.exists() or p.is_symlink()) and path not in mine:
            skipped.append(path)  # somebody's real file: never overwritten
            continue
        try:
            if not p.parent.exists():
                p.parent.mkdir(parents=True, mode=0o700)
            fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
        except OSError as exc:
            skipped.append(f"{path} ({exc.strerror or exc})")
            continue
        mine[path] = _digest(p) or ""
        written.append(path)
    if not written and not mine:
        raise RuntimeError("no bait file could be written: " + ("; ".join(skipped) or "SENTRAI_BAIT_PATHS is off"))
    quarantine._store(f, {"kit": kit, "files": mine, "alerted": []})
    return {"users": kit["users"], "secrets": [kit["api_key"], kit["link_token"]], "files": sorted(mine),
            "skipped": skipped}


def remove(data_dir: Path) -> dict[str, Any]:
    """Delete the bait files SentrAI wrote and forget the decoys."""
    f = _state_file(data_dir)
    state: dict[str, Any] = quarantine._load(f, {})
    removed = []
    for path in state.get("files") or {}:
        try:
            Path(path).unlink()
            removed.append(path)
        except FileNotFoundError:
            pass
        except OSError:
            continue
    try:
        f.unlink()
    except OSError:
        pass
    return {"removed": removed}


def check(data_dir: Path) -> list[tuple[str, str]]:
    """(path, what happened) for each bait file that changed or went away since it was planted. Each is
    reported once; planting again re-arms it."""
    f = _state_file(data_dir)
    state: dict[str, Any] = quarantine._load(f, {})
    files: dict[str, str] = state.get("files") or {}
    alerted = set(state.get("alerted") or [])
    out = []
    for path, want in files.items():
        if path in alerted:
            continue
        got = _digest(Path(path))
        if got == want:
            continue
        out.append((path, "was deleted or renamed" if got is None else "was changed"))
        alerted.add(path)
    if out:
        quarantine._store(f, {**state, "alerted": sorted(alerted)})
    return out
