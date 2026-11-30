"""The container back end: secrets sealed with a key file, and the tamper-evidence copy kept in a file."""
import base64
import json
import os
import sys
import time

import pytest

from orbi.osdep import container

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX back end")


@pytest.fixture
def key_file(tmp_path, monkeypatch):
    path = tmp_path / "keys" / "secret.key"
    path.parent.mkdir()
    monkeypatch.setenv("ORBI_SECRET_KEY_FILE", str(path))
    return path


def test_secrets_round_trip_with_a_key_made_on_first_use(key_file):
    token = container.protect("pässwörd")
    assert token.startswith("sealed:") and "pässwörd" not in token
    assert key_file.stat().st_mode & 0o777 == 0o600 and len(key_file.read_bytes().strip()) >= 32
    assert container.unprotect(token) == "pässwörd"
    assert container.protect("pässwörd") != token  # a fresh nonce every time
    assert container.unprotect(container.protect("")) == ""


def test_changed_secrets_and_other_keys_are_refused(key_file):
    token = container.protect("secret")
    raw = bytearray(base64.b64decode(token[len("sealed:"):]))
    raw[-1] ^= 1
    with pytest.raises(OSError, match="changed"):
        container.unprotect("sealed:" + base64.b64encode(bytes(raw)).decode())
    key_file.write_text(base64.b64encode(os.urandom(32)).decode())
    with pytest.raises(OSError, match="different key"):
        container.unprotect(token)
    with pytest.raises(ValueError):
        container.unprotect("creds:abc")


def test_a_short_key_file_is_refused(key_file):
    key_file.write_text("too short")
    with pytest.raises(OSError, match="32 random bytes"):
        container.protect("x")


def test_tamper_log_reads_newest_first_and_survives_a_cut_off_line(tmp_path):
    log = container.SysLog(tmp_path / "tamper-log.jsonl")
    for eid, text in [(1, "first"), (2, "second")]:
        assert log.write(eid, text)
    with open(log.path, "a") as f:
        f.write('{"ts": 1, "id": 1, "te')  # a crash mid-write
    assert log.write(1, "third")
    assert log.read((1,), count=5) == [(1, "third"), (1, "first")]
    assert log.read((1, 2), count=2) == [(1, "third"), (2, "second")]


def test_tamper_log_drops_records_past_the_lookback(tmp_path):
    log = container.SysLog(tmp_path / "tamper-log.jsonl")
    old = time.time() - (container.LOG_LOOKBACK_DAYS + 1) * 86400
    log.path.write_text(json.dumps({"ts": old, "id": 1, "text": "ancient"}) + "\n")
    assert log.write(1, "new")  # the day's first write prunes
    assert log.read((1,), count=5) == [(1, "new")]
    assert "ancient" not in log.path.read_text()


def test_no_in_place_updates_or_desktop():
    assert container.notify("t", "m") is False
    with pytest.raises(OSError, match="new image"):
        container.launch_update_helper(None, "", None, None, 0, False, "")
