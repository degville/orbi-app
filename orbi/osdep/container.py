"""Container back end (the Docker image): Linux's networking, with secrets, the tamper-evidence copy and updates done
the way a container can, since there's no systemd, journal or desktop inside it.

- Secrets are sealed with a key file made on first use in its own volume (/keys), apart from /data, so a backup of
  /data alone doesn't give away the router password. ORBI_SECRET_KEY_FILE can point at a Docker secret instead.
- The tamper-evidence copy is a file in /data. It still catches history deleted from the database and settings
  changed while the app was stopped, but whoever can reach the volume can edit both, so keep the host locked down.
- The code changes only with a new image, never in place.
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from pathlib import Path

from .linux import (GECKODRIVER, SERVICE_CREATION_FLAGS, adapter_name, arp_lookup, arp_table, boot_time,  # Linux's own
                    dhcp_bind, firefox_binary, geckodriver_args, lan_adapter, local_macs, single_instance, venv_python)

log = logging.getLogger("orbi.osdep")

SYSTEM_LOG_NAME = "the tamper log file"
TOKEN_PREFIX = "sealed:"


# ---- secrets: HMAC-SHA256 in counter mode, encrypt-then-MAC, under keys derived per secret from the key file ----
def _key_file() -> Path:
    return Path(os.environ.get("ORBI_SECRET_KEY_FILE") or "/keys/secret.key")


def _master_key() -> bytes:
    path = _key_file()
    try:
        raw = path.read_bytes().strip()
    except FileNotFoundError:
        raw = base64.b64encode(secrets.token_bytes(32))
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raw = path.read_bytes().strip()
        else:
            with os.fdopen(fd, "wb") as f:
                f.write(raw + b"\n")
            log.warning("made a new secret key at %s: keep it with (but apart from) the backups of /data", path)
    if len(raw) < 32:
        raise OSError(f"{path} must hold at least 32 random bytes")
    return hashlib.sha256(raw).digest()


def _keys(nonce: bytes) -> tuple[bytes, bytes]:
    key = _master_key()
    return (hmac.new(key, b"orbi-control enc" + nonce, hashlib.sha256).digest(),
            hmac.new(key, b"orbi-control mac" + nonce, hashlib.sha256).digest())


def _xor_stream(key: bytes, data: bytes) -> bytes:
    """Every secret has its own key, so a plain block counter never repeats a keystream."""
    stream = b"".join(hmac.new(key, i.to_bytes(8, "big"), hashlib.sha256).digest() for i in range(-(-len(data) // 32)))
    return bytes(a ^ b for a, b in zip(data, stream))


def protect(text: str) -> str:
    nonce = secrets.token_bytes(16)
    enc, mac = _keys(nonce)
    ct = _xor_stream(enc, text.encode("utf-8"))
    return TOKEN_PREFIX + base64.b64encode(nonce + hmac.new(mac, nonce + ct, hashlib.sha256).digest() + ct).decode("ascii")


def unprotect(token: str) -> str:
    if not token.startswith(TOKEN_PREFIX):
        raise ValueError("not a sealed secret")
    blob = base64.b64decode(token[len(TOKEN_PREFIX):], validate=True)
    nonce, tag, ct = blob[:16], blob[16:48], blob[48:]
    enc, mac = _keys(nonce)
    if len(nonce) != 16 or not hmac.compare_digest(tag, hmac.new(mac, nonce + ct, hashlib.sha256).digest()):
        raise OSError("This secret was sealed with a different key, or it was changed")
    return _xor_stream(enc, ct).decode("utf-8")


# ---- tamper-evidence log: append-only JSON lines in the data folder ----
LOG_LOOKBACK_DAYS = 90  # tamper.WINDOW is 80 days; keep a little more


class SysLog:
    """One {"ts", "id", "text"} record per line, newest last; records past the lookback are dropped once a day."""

    def __init__(self, path: Path | None = None):
        self.path = Path(path or Path(os.environ.get("ORBI_DATA_DIR") or default_data_dir()) / "tamper-log.jsonl")
        self._lock = threading.Lock()
        self._pruned = 0.0

    def _records(self) -> list[dict]:
        out = []
        try:
            with open(self.path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(r, dict) and isinstance(r.get("text"), str):
                        out.append(r)
        except FileNotFoundError:
            pass
        return out

    def _prune(self):
        since = time.time() - LOG_LOOKBACK_DAYS * 86400
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text("".join(json.dumps(r) + "\n" for r in self._records() if r.get("ts", 0) >= since), "utf-8")
        os.replace(tmp, self.path)
        self._pruned = time.time()

    def write(self, event_id: int, text: str, warn: bool = False) -> bool:
        line = (json.dumps({"ts": time.time(), "id": event_id, "text": text}) + "\n").encode("utf-8")
        try:
            with self._lock:
                if time.time() - self._pruned > 86400:
                    self._prune()
                with open(self.path, "a+b") as f:
                    if f.seek(0, os.SEEK_END):
                        f.seek(-1, os.SEEK_END)
                        if f.read(1) != b"\n":  # a line cut short by a crash mustn't swallow this record
                            line = b"\n" + line
                    f.write(line)
        except OSError:
            return False
        return True

    def read(self, event_ids, count: int = 1):
        """Newest first: [(event id, text)]."""
        want = set(event_ids)
        with self._lock:
            records = self._records()
        return [(r["id"], r["text"]) for r in reversed(records) if r.get("id") in want][:count]


def notify(title: str, message: str) -> bool:
    """No desktop in a container: phone alerts are the way to hear about things."""
    return False


def default_data_dir() -> Path:
    return Path("/data")


def launch_update_helper(root: Path, task: str, data_dir: Path, bak: Path, port: int, req_changed: bool, version: str):
    raise OSError("A container is updated with a new image, not in place")
