"""Linux back end: systemd-creds secrets, the systemd journal for tamper-evidence, flock, a systemd user service.

Linux runs headless (no tray icon): the web app and phone alerts are the interface. Uses only what current
systemd-based distributions ship (systemd-creds, journalctl, systemd-run, iproute2, /proc and /sys), so there are no
extra dependencies to pin. The single-instance lock and the chunked log-record format are shared with macos.py.

Anti-tamper note: as with the macOS unified log, the journal is size-bounded and rotates, so old entries can age out
before 90 days on a busy machine. Unlike it, the journal files belong to root: a user can't erase their own entries,
and clearing them needs sudo.
"""
import json
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path

from .macos import _encode_chunks, _parse_messages, single_instance, venv_python  # the POSIX pieces both share

SYSTEM_LOG_NAME = "the systemd journal"
SERVICE_CREATION_FLAGS = 0  # POSIX: subprocess creationflags must be 0
SYSTEMD_UNIT = "orbi-control.service"  # the user service install-linux.sh sets up


# ---- secrets: systemd-creds, scoped to this user on this machine (like DPAPI) ----
CRED_NAME = "orbi-control"
CRED_PREFIX = "creds:"


def _creds(args: list[str], data: bytes) -> bytes:
    """systemd-creds with `data` on stdin: never on the command line, where other users could see it."""
    try:
        r = subprocess.run(["systemd-creds", "--user", "--no-ask-password", f"--name={CRED_NAME}", *args, "-", "-"],
                           input=data, capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise OSError(f"systemd-creds failed: {e}") from e
    if r.returncode != 0:
        raise OSError(f"systemd-creds failed: {r.stderr.decode('utf-8', 'replace').strip()}")
    return r.stdout


def protect(text: str) -> str:
    # The host key, not the TPM default, which ties secrets to Secure Boot state that a firmware update can change.
    out = _creds(["--with-key=host", "encrypt"], text.encode("utf-8"))
    return CRED_PREFIX + "".join(out.decode("ascii").split())


def unprotect(token: str) -> str:
    if not token.startswith(CRED_PREFIX):
        raise ValueError("not a systemd-creds token")
    return _creds(["--newline=no", "decrypt"], token[len(CRED_PREFIX):].encode("ascii")).decode("utf-8")


# ---- tamper-evidence log: the journal, written to journald's own socket and read back with journalctl ----
LOG_TAG = "OrbiControl"
JOURNAL_SOCKET = "/run/systemd/journal/socket"
LOG_LOOKBACK_DAYS = 90  # tamper.WINDOW is 80 days; read a little more


def journal_rows(out: str) -> list[tuple[str, str]]:
    """`journalctl -o json` output -> [(timestamp, message)], timestamps zero-padded so they sort as text."""
    rows = []
    for line in out.splitlines():
        try:
            obj = json.loads(line)
            ts, msg = int(obj["__REALTIME_TIMESTAMP"]), obj["MESSAGE"]
        except (ValueError, KeyError, TypeError):
            continue
        if isinstance(msg, str):  # binary messages come as byte lists; ours are always text
            rows.append((f"{ts:020d}", msg))
    return rows


class SysLog:
    """The journal. write() sends chunked records over journald's native protocol; read() reassembles them."""

    def write(self, event_id: int, text: str, warn: bool = False) -> bool:
        head = f"PRIORITY={4 if warn else 5}\nSYSLOG_IDENTIFIER={LOG_TAG}\n"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
                for line in _encode_chunks(event_id, text, secrets.token_hex(8)):
                    s.sendto(f"{head}MESSAGE={line}\n".encode("ascii"), JOURNAL_SOCKET)
        except OSError:
            return False
        return True

    def read(self, event_ids, count: int = 1):
        """Newest first: [(event id, text)]. Only this user's records: journald stamps _UID itself, so it can't be forged."""
        r = subprocess.run(["journalctl", "--quiet", "--no-pager", "--output=json", "--output-fields=MESSAGE",
                            f"--since=-{LOG_LOOKBACK_DAYS}d", f"SYSLOG_IDENTIFIER={LOG_TAG}", f"_UID={os.getuid()}"],
                           capture_output=True, text=True, timeout=300)
        want = set(event_ids)
        found = [(eid, text) for _ts, eid, text in _parse_messages(journal_rows(r.stdout)) if eid in want]
        return found[:count]

    def verify(self) -> bool:
        """Write a canary and read it straight back (install-linux.sh checks the journal is readable)."""
        nonce = secrets.token_hex(8)
        self.write(0, f"canary {nonce}")
        time.sleep(1.0)
        return any(text.endswith(nonce) for _eid, text in self.read((0,), count=50))


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _run(args: list[str], timeout: float) -> str:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def boot_time() -> float:
    """Epoch seconds the machine last booted (btime in /proc/stat)."""
    m = re.search(r"^btime (\d+)", _read("/proc/stat"), re.M)
    return float(m.group(1)) if m else time.time() - time.monotonic()


def notify(title: str, message: str) -> bool:
    """A desktop notification while someone is logged in to a desktop; otherwise phone alerts are the path."""
    try:
        return subprocess.run(["notify-send", "--app-name=Orbi Control", "--", title, message],
                              capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


FIREFOX_PATHS = ("/usr/bin/firefox", "/usr/bin/firefox-esr", "/snap/bin/firefox", "/usr/lib/firefox/firefox",
                 "/usr/lib/firefox-esr/firefox-esr", "/opt/firefox/firefox")


def firefox_binary() -> str:
    for p in FIREFOX_PATHS:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return shutil.which("firefox") or shutil.which("firefox-esr") or FIREFOX_PATHS[0]


def _is_snap(binary: str) -> bool:
    """The Firefox snap, or Ubuntu's /usr/bin/firefox script that hands over to it."""
    if binary.startswith("/snap/"):
        return True
    try:
        with open(binary, "rb") as f:
            head = f.read(1024)
    except OSError:
        return False
    return head.startswith(b"#!") and b"/snap/bin/firefox" in head


def geckodriver_args() -> list[str]:
    """The snap has its own /tmp, so it can't open a profile geckodriver makes there: make it where the snap can see."""
    if not _is_snap(firefox_binary()):
        return []
    root = Path.home() / "snap" / "firefox" / "common" / "tmp"
    root.mkdir(parents=True, exist_ok=True)
    return ["--profile-root", str(root)]


def default_data_dir() -> Path:
    return Path.home() / ".local" / "share" / "OrbiControl"


# ---- the pinned geckodriver for this machine: 64-bit Intel/AMD, or 64-bit ARM such as a Raspberry Pi ----
_GECKODRIVERS = {
    "x86_64": {
        "version": "0.37.1",
        "url": "https://github.com/mozilla/geckodriver/releases/download/v0.37.1/geckodriver-v0.37.1-linux64.tar.gz",
        "archive": "tar.gz",
        "member": "geckodriver",
        "exe_name": "geckodriver",
        "archive_sha256": "e815130ea95983e162ae91843b48d3a3ce991735635fce83a647afde21e09f7e",
        "binary_sha256": "f831b7e61454804e8a307edd951bf8a5f373efe3f718e75454a6485a51f6e39f",
    },
    "aarch64": {
        "version": "0.37.1",
        "url": "https://github.com/mozilla/geckodriver/releases/download/v0.37.1/geckodriver-v0.37.1-linux-aarch64.tar.gz",
        "archive": "tar.gz",
        "member": "geckodriver",
        "exe_name": "geckodriver",
        "archive_sha256": "8fd90b951422fbad5b56539fb344dff66eb3f986d615d8d6fde9f1f62dad610c",
        "binary_sha256": "aed949129c68c12ff52db53eab4a260bc865b63080c050342fb8dc6dd6e684ee",
    },
}
GECKODRIVER = _GECKODRIVERS["aarch64" if platform.machine() in ("aarch64", "arm64") else "x86_64"]


# ---- update / rollback helper (bash; runs from the old code, outlives this process) ----
HELPER = r'''#!/bin/bash
# args: AppPid Root Backup Port DataDir Version ReqChanged
APPPID="$1"; ROOT="$2"; BACKUP="$3"; PORT="$4"; DATADIR="$5"; VERSION="$6"; REQCHANGED="$7"
UNIT="%TASK%"
RESULT="$DATADIR/update-result.json"
PY="$ROOT/.venv/bin/python"
cd "$ROOT" || exit 1  # `-m orbi` imports from here
rm -f "$RESULT"
managed() {  # the user service exists and runs *this* copy
  [ "$(systemctl --user show -p WorkingDirectory --value "$UNIT" 2>/dev/null)" = "$ROOT" ]
}
start_app() {
  if managed; then
    systemctl --user start "$UNIT"
  else
    ORBI_DATA_DIR="$DATADIR" nohup "$PY" -m orbi --background >/dev/null 2>&1 &
  fi
}
stop_app() {
  if managed; then
    systemctl --user stop "$UNIT"
  else
    pkill -f "^$PY -m orbi" 2>/dev/null
  fi
}
test_app() {
  "$PY" -c 'import json, sys, urllib.request
r = urllib.request.urlopen(f"http://127.0.0.1:{int(sys.argv[1]) + 1}/api/session", timeout=5)
sys.exit(0 if json.load(r).get("version") == sys.argv[2] else 1)' "$PORT" "$VERSION" 2>/dev/null
}
# wait for the old app to exit (up to 30s), then make sure it's gone
for _ in $(seq 1 30); do kill -0 "$APPPID" 2>/dev/null || break; sleep 1; done
kill -9 "$APPPID" 2>/dev/null
sleep 2
start_app
deadline=$(( $(date +%s) + 120 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  if test_app; then printf '{"ok": true, "version": "%s"}' "$VERSION" > "$RESULT"; exit 0; fi
  sleep 3
done
# the new version didn't come up: put the old one back
stop_app
sleep 2
for d in "$BACKUP"/*/; do
  [ -d "$d" ] || continue
  name="$(basename "$d")"
  rm -rf "${ROOT:?}/$name" && cp -a "$d" "$ROOT/$name"
done
find "$BACKUP" -maxdepth 1 -type f -exec cp -f {} "$ROOT/" \;
if [ "$REQCHANGED" = "1" ]; then
  "$PY" -m pip install --quiet --disable-pip-version-check -r "$ROOT/requirements.txt"
fi
printf '{"ok": false, "version": "%s", "rolled_back": true}' "$VERSION" > "$RESULT"
start_app
'''


def launch_update_helper(root: Path, task: str, data_dir: Path, bak: Path, port: int, req_changed: bool, version: str):
    script = data_dir / "update-helper.sh"
    script.write_text(HELPER.replace("%TASK%", SYSTEMD_UNIT), "utf-8")
    script.chmod(0o755)
    args = ["/bin/bash", str(script), str(os.getpid()), str(root), str(bak), str(port), str(data_dir), version,
            "1" if req_changed else "0"]
    # Its own transient unit: when the app exits, systemd stops everything left in the app's service, this included.
    # KillMode=process keeps an app it starts by hand running after the helper itself finishes.
    try:
        started = subprocess.run(["systemd-run", "--user", "--collect", "--quiet", "-p", "KillMode=process", *args],
                                 capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        started = False
    if not started:  # no systemd user manager: the app isn't a service either
        subprocess.Popen(args, start_new_session=True, close_fds=True, cwd=str(root),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# ---- network: the ARP table (/proc/net/arp) and this machine's own adapters (iproute2, /sys/class/net) ----
ARP_FILE = "/proc/net/arp"
ATF_COM, ATF_PERM = 0x02, 0x04  # <net/if_arp.h>: the entry is complete; it was set by hand (static)


def parse_arp(out: str, dynamic_only: bool = True) -> dict[str, str]:
    """/proc/net/arp -> {ip: "AA:BB:CC:DD:EE:FF"}. Columns: IP address, HW type, Flags, HW address, Mask, Device.
    Incomplete entries and broadcast/multicast addresses are skipped, and so are static ones unless asked for."""
    table = {}
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6 or len(parts[3]) != 17:
            continue
        try:
            flags, first = int(parts[2], 16), int(parts[3][:2], 16)
        except ValueError:
            continue
        if not flags & ATF_COM or first & 1 or (dynamic_only and flags & ATF_PERM):
            continue
        table[parts[0]] = parts[3].upper()
    return table


def arp_table() -> dict[str, str]:
    """ip -> hardware address for every learned (dynamic) entry in this machine's ARP table."""
    return parse_arp(_read(ARP_FILE))


def arp_lookup(host: str) -> str | None:
    """The hardware address the ARP table has for `host` right now, or None."""
    return parse_arp(_read(ARP_FILE), dynamic_only=False).get(host)


def parse_ip_addr(out: str) -> dict[str, dict]:
    """`ip -j addr` -> {"eth0": {"index": 2, "mac": "AA:..", "ips": {"192.168.1.20": True}}, ...}. Each IPv4 address
    maps to whether it has a lease time (handed out by DHCP) rather than being set by hand."""
    try:
        links = json.loads(out or "[]")
    except ValueError:
        return {}
    ifaces = {}
    for link in links if isinstance(links, list) else []:
        if not isinstance(link, dict) or not link.get("ifname"):
            continue
        mac = str(link.get("address") or "").upper()
        ifaces[link["ifname"]] = {
            "index": link.get("ifindex"),
            "mac": mac if link.get("link_type") == "ether" and len(mac) == 17 else None,
            "ips": {a["local"]: bool(a.get("dynamic")) for a in link.get("addr_info") or []
                    if a.get("family") == "inet" and a.get("local")},
        }
    return ifaces


def _ifaces() -> dict[str, dict]:
    return parse_ip_addr(_run(["ip", "-j", "addr", "show"], 10))


def _iface_for(ip: str, ifaces: dict | None = None) -> str | None:
    ifaces = _ifaces() if ifaces is None else ifaces
    return next((name for name, i in ifaces.items() if ip in i["ips"]), None)


def local_macs() -> list[str]:
    """Hardware addresses of this machine's adapters (Wi-Fi shows the address it uses on the current network)."""
    return [i["mac"] for i in _ifaces().values() if i["mac"] and i["mac"] != "00:00:00:00:00:00"]


def adapter_name(ip: str) -> str:
    """The interface that has this address ("wlp2s0", or "wg0"/"tun0" for a VPN), or ""."""
    return _iface_for(ip) or ""


def parse_dhcp_server(out: str) -> str | None:
    """The DHCP server's address from `nmcli -t -f DHCP4 device show` output or a systemd-networkd lease file."""
    m = re.search(r"(?:dhcp_server_identifier\s*=\s*|^SERVER_ADDRESS=)(\d{1,3}(?:\.\d{1,3}){3})\b", out, re.M)
    return m.group(1) if m else None


def lan_adapter(local_ip: str) -> dict:
    """The interface that has `local_ip`: {"mac", "dhcp_enabled", "dhcp_server", "sent_bytes"}; {} if unknown."""
    ifaces = _ifaces()
    name = _iface_for(local_ip, ifaces)
    if not name:
        return {}
    iface, server = ifaces[name], None
    dhcp = iface["ips"][local_ip]
    if dhcp:
        server = (parse_dhcp_server(_run(["nmcli", "-t", "-f", "DHCP4", "device", "show", name], 10))
                  or parse_dhcp_server(_read(f"/run/systemd/netif/leases/{iface['index']}")))
    try:
        sent = int(_read(f"/sys/class/net/{name}/statistics/tx_bytes"))
    except ValueError:
        sent = None
    return {"mac": iface["mac"], "dhcp_enabled": dhcp, "dhcp_server": server, "sent_bytes": sent}


def dhcp_bind(sock, local_ip: str) -> None:
    """Binds the rogue-DHCP probe socket. Linux doesn't deliver broadcast replies to a socket bound to a unicast address,
    so bind the wildcard address and pin the socket to the home-network interface instead."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # the OS's own DHCP client may hold port 68 too
    try:
        iface = _iface_for(local_ip)
        if iface:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
        sock.bind(("", 68))
    except PermissionError as e:
        raise PermissionError("on Linux, the DHCP port (68) needs extra rights (CAP_NET_BIND_SERVICE)") from e
