"""The Linux back end: its parsers, the journal record path, secrets, the snap Firefox and the update helper.

Everything here fakes the system calls, so it runs on any POSIX machine; only dhcp_bind needs Linux itself.
"""
import json
import os
import shutil
import socket
import subprocess
import sys

import pytest

from orbi.osdep import linux

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX back end")

PROC_ARP = """\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         c8:9e:43:c2:e3:33     *        eth0
192.168.1.44     0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.20     0x1         0x6         3c:22:fb:01:02:03     *        eth0
224.0.0.251      0x1         0x6         01:00:5e:00:00:fb     *        eth0
"""


def test_arp_keeps_complete_learned_entries():
    assert linux.parse_arp(PROC_ARP) == {"192.168.1.1": "C8:9E:43:C2:E3:33"}
    # a lookup also accepts static entries, but never incomplete or multicast ones
    assert linux.parse_arp(PROC_ARP, dynamic_only=False) == {"192.168.1.1": "C8:9E:43:C2:E3:33",
                                                             "192.168.1.20": "3C:22:FB:01:02:03"}


IP_ADDR = json.dumps([
    {"ifindex": 1, "ifname": "lo", "link_type": "loopback", "address": "00:00:00:00:00:00",
     "addr_info": [{"family": "inet", "local": "127.0.0.1"}]},
    {"ifindex": 2, "ifname": "eth0", "link_type": "ether", "address": "3c:22:fb:01:02:03",
     "addr_info": [{"family": "inet", "local": "192.168.1.20", "dynamic": True}, {"family": "inet6", "local": "fe80::1"}]},
    {"ifindex": 3, "ifname": "wlan0", "link_type": "ether", "address": "6a:01:02:03:04:05",
     "addr_info": [{"family": "inet", "local": "192.168.1.21"}]},
    {"ifindex": 4, "ifname": "wg0", "link_type": "none", "addr_info": [{"family": "inet", "local": "10.64.0.2"}]},
])


def test_ip_addr_maps_interfaces_to_macs_and_addresses():
    ifaces = linux.parse_ip_addr(IP_ADDR)
    assert ifaces["eth0"] == {"index": 2, "mac": "3C:22:FB:01:02:03", "ips": {"192.168.1.20": True}}
    assert ifaces["wlan0"]["ips"] == {"192.168.1.21": False}  # set by hand
    assert ifaces["lo"]["mac"] is None and ifaces["wg0"]["mac"] is None
    assert linux._iface_for("10.64.0.2", ifaces) == "wg0" and linux._iface_for("192.168.1.99", ifaces) is None
    assert linux.parse_ip_addr("not json") == {}


def test_dhcp_server_from_networkmanager_or_networkd():
    nm = "DHCP4.OPTION[1]:broadcast_address = 192.168.1.255\nDHCP4.OPTION[4]:dhcp_server_identifier = 192.168.1.1\n"
    assert linux.parse_dhcp_server(nm) == "192.168.1.1"
    lease = "# This is private data. Do not parse.\nADDRESS=192.168.1.20\nSERVER_ADDRESS=192.168.1.1\n"
    assert linux.parse_dhcp_server(lease) == "192.168.1.1"
    assert linux.parse_dhcp_server("") is None


def test_lan_adapter(monkeypatch):
    monkeypatch.setattr(linux, "_run", lambda args, timeout: IP_ADDR if args[0] == "ip"
                        else "DHCP4.OPTION[4]:dhcp_server_identifier = 192.168.1.1\n")
    monkeypatch.setattr(linux, "_read", lambda path: "123456\n" if path.endswith("tx_bytes") else "")
    assert linux.lan_adapter("192.168.1.20") == {"mac": "3C:22:FB:01:02:03", "dhcp_enabled": True,
                                                 "dhcp_server": "192.168.1.1", "sent_bytes": 123456}
    assert linux.lan_adapter("192.168.1.21")["dhcp_server"] is None
    assert linux.lan_adapter("10.0.0.9") == {}
    assert linux.local_macs() == ["3C:22:FB:01:02:03", "6A:01:02:03:04:05"]
    assert linux.adapter_name("10.64.0.2") == "wg0"


def test_boot_time_from_proc_stat(monkeypatch):
    monkeypatch.setattr(linux, "_read", lambda path: "cpu  1 2 3\nbtime 1794816286\nprocesses 9\n")
    assert linux.boot_time() == 1794816286.0


def _journal(records):
    """What `journalctl -o json` prints for these records: one entry per chunk, oldest first."""
    lines, t = [], 1_790_000_000_000_000
    for i, (eid, text) in enumerate(records):
        for chunk in linux._encode_chunks(eid, text, f"uid{i}"):
            t += 1
            lines.append(json.dumps({"__REALTIME_TIMESTAMP": str(t), "MESSAGE": chunk}))
    return "\n".join(lines)


def test_journal_read_reassembles_this_users_records_newest_first(monkeypatch):
    out = _journal([(1, "first"), (2, "x" * 5000), (1, "third")])
    out += '\n{"__REALTIME_TIMESTAMP": "5", "MESSAGE": [79, 67]}\nnot json\n'
    seen = []
    monkeypatch.setattr(linux.subprocess, "run",
                        lambda args, **k: seen.append(args) or subprocess.CompletedProcess(args, 0, stdout=out, stderr=""))
    log = linux.SysLog()
    assert log.read((1,), count=5) == [(1, "third"), (1, "first")]
    assert log.read((1, 2), count=2) == [(1, "third"), (2, "x" * 5000)]
    assert f"_UID={os.getuid()}" in seen[0] and "SYSLOG_IDENTIFIER=OrbiControl" in seen[0]


def test_journal_write_uses_the_native_protocol(tmp_path, monkeypatch):
    path = str(tmp_path / "journal.sock")
    text = "é" * 3000  # several chunks
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as rx:
        rx.bind(path)
        monkeypatch.setattr(linux, "JOURNAL_SOCKET", path)
        assert linux.SysLog().write(3, text, warn=True)
        got = [rx.recv(65536).decode("ascii") for _ in linux._encode_chunks(3, text, "u")]
    assert all(g.startswith("PRIORITY=4\nSYSLOG_IDENTIFIER=OrbiControl\nMESSAGE=OC|3|") for g in got)
    rows = [(str(i), g.split("MESSAGE=", 1)[1].rstrip("\n")) for i, g in enumerate(got)]
    assert [(eid, t) for _ts, eid, t in linux._parse_messages(rows)] == [(3, text)]
    monkeypatch.setattr(linux, "JOURNAL_SOCKET", str(tmp_path / "missing.sock"))
    assert linux.SysLog().write(3, "no journald") is False


def test_secrets_go_through_systemd_creds_on_stdin(monkeypatch):
    calls = []

    def run(args, input=None, **k):
        calls.append((args, input))
        out = b"Q0lQSEVS\nVEVYVA==\n" if "encrypt" in args else "pässwörd".encode()
        return subprocess.CompletedProcess(args, 0, stdout=out, stderr=b"")
    monkeypatch.setattr(linux.subprocess, "run", run)
    token = linux.protect("pässwörd")
    assert token == "creds:Q0lQSEVSVEVYVA=="
    assert linux.unprotect(token) == "pässwörd"
    (enc, enc_in), (dec, dec_in) = calls
    assert enc[:2] == ["systemd-creds", "--user"] and {"--no-ask-password", "--name=orbi-control", "--with-key=host"} <= set(enc)
    assert enc_in == "pässwörd".encode() and not any("pässwörd" in a for a in enc)
    assert "decrypt" in dec and dec_in == b"Q0lQSEVSVEVYVA=="
    with pytest.raises(ValueError):
        linux.unprotect("keychain:abc")
    monkeypatch.setattr(linux.subprocess, "run",
                        lambda args, **k: subprocess.CompletedProcess(args, 1, stdout=b"", stderr=b"Name mismatch"))
    with pytest.raises(OSError, match="Name mismatch"):
        linux.unprotect(token)


def test_snap_firefox_gets_a_profile_folder_it_can_read(tmp_path, monkeypatch):
    wrapper = tmp_path / "firefox"
    wrapper.write_text('#!/bin/sh\nif ! [ -x /snap/bin/firefox ]; then exit 1; fi\nexec /snap/bin/firefox "$@"\n')
    deb = tmp_path / "firefox-deb"
    deb.write_bytes(b"\x7fELF" + b"\0" * 60)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(linux, "firefox_binary", lambda: str(wrapper))
    root = tmp_path / "snap" / "firefox" / "common" / "tmp"
    assert linux.geckodriver_args() == ["--profile-root", str(root)] and root.is_dir()
    monkeypatch.setattr(linux, "firefox_binary", lambda: str(deb))
    assert linux.geckodriver_args() == []
    assert linux._is_snap("/snap/bin/firefox")


def test_update_helper_runs_in_its_own_unit(tmp_path, monkeypatch):
    runs, popens = [], []
    monkeypatch.setattr(linux.subprocess, "run", lambda args, **k: runs.append(args) or subprocess.CompletedProcess(args, 0))
    monkeypatch.setattr(linux.subprocess, "Popen", lambda args, **k: popens.append(args))
    linux.launch_update_helper(tmp_path / "root", "Orbi Control", tmp_path, tmp_path / "bak", 8470, True, "1.3.0")
    script = tmp_path / "update-helper.sh"
    assert 'UNIT="orbi-control.service"' in script.read_text() and script.stat().st_mode & 0o111
    assert runs[0][:3] == ["systemd-run", "--user", "--collect"] and "KillMode=process" in runs[0]
    assert runs[0][-7:] == [str(os.getpid()), str(tmp_path / "root"), str(tmp_path / "bak"), "8470", str(tmp_path),
                            "1.3.0", "1"]
    assert not popens
    monkeypatch.setattr(linux.subprocess, "run", lambda args, **k: subprocess.CompletedProcess(args, 1))
    linux.launch_update_helper(tmp_path / "root", "Orbi Control", tmp_path, tmp_path / "bak", 8470, False, "1.3.0")
    assert popens[0][:2] == ["/bin/bash", str(script)]  # no systemd user manager: started directly


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_update_helper_is_valid_bash(tmp_path):
    script = tmp_path / "helper.sh"
    script.write_text(linux.HELPER.replace("%TASK%", linux.SYSTEMD_UNIT))
    assert subprocess.run(["bash", "-n", str(script)], capture_output=True).returncode == 0


@pytest.mark.skipif(sys.platform != "linux", reason="SO_BINDTODEVICE is Linux's")
def test_dhcp_bind_pins_the_interface_and_explains_the_privileged_port(monkeypatch):
    class Sock:
        def __init__(self):
            self.opts = {}

        def setsockopt(self, level, opt, value):
            self.opts[opt] = value

        def bind(self, addr):
            raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(linux, "_iface_for", lambda ip: "eth0")
    s = Sock()
    with pytest.raises(PermissionError, match="DHCP port"):
        linux.dhcp_bind(s, "192.168.1.20")
    assert s.opts[socket.SO_BINDTODEVICE] == b"eth0"
