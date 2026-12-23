#!/usr/bin/python3
"""Unit tests for cockpit-security-runner: each check against sample settings. Nothing on this machine is read or changed."""
import importlib.machinery
import importlib.util
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
HELPER = Path(__file__).resolve().parents[1] / "cockpit-security-runner"
loader = importlib.machinery.SourceFileLoader("security_runner_test", str(HELPER))
spec = importlib.util.spec_from_loader("security_runner_test", loader)
m = importlib.util.module_from_spec(spec)
sys.argv = [str(HELPER)]
loader.exec_module(m)

by_id = lambda items: {c["id"]: c for c in items}
ORIGINAL_READ = m.read

# SSH: no server, a hardened server and an open one.
assert by_id(m.ssh_checks(None))["ssh-server"]["status"] == "pass"
assert by_id(m.ssh_checks({}))["ssh-server"]["status"] == "warn", "sshd -T failing is a warning, not a pass"
good = by_id(m.ssh_checks({"passwordauthentication": "no", "permitrootlogin": "prohibit-password", "permitemptypasswords": "no",
                           "kbdinteractiveauthentication": "no", "maxauthtries": "3"}))
assert all(c["status"] == "pass" and not c["advice"] for c in good.values()), good
bad = by_id(m.ssh_checks({"passwordauthentication": "yes", "permitrootlogin": "yes", "permitemptypasswords": "yes", "maxauthtries": "6"}))
assert bad["ssh-passwords"]["status"] == bad["ssh-root"]["status"] == bad["ssh-empty"]["status"] == "fail", bad
assert bad["ssh-tries"]["status"] == "warn" and "MaxAuthTries" in bad["ssh-tries"]["advice"]
assert by_id(m.ssh_checks({"passwordauthentication": "no", "kbdinteractiveauthentication": "yes"}))["ssh-keyboard"]["status"] == "warn"
assert by_id(m.ssh_checks({"passwordauthentication": "no", "maxauthtries": "x"}))["ssh-tries"]["status"] == "warn", "a bad number counts as the default"

# Firewall
assert by_id(m.firewall_checks((False, False, "")))["firewall"]["status"] == "fail"
off = by_id(m.firewall_checks((True, False, "")))
assert off["firewall"]["status"] == "fail" and "firewall-incoming" not in off
assert by_id(m.firewall_checks((True, True, "deny")))["firewall-incoming"]["status"] == "pass"
assert by_id(m.firewall_checks((True, True, "allow")))["firewall-incoming"]["status"] == "fail"

# Accounts: extra user ID 0, accounts with no password, and sudo rules without a password (comments don't count).
passwd = "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/bash\n"
shadow = "root:*:19000:0:99999:7:::\nalice::19000:0:99999:7:::\nbob:!:19000::::::\n"
sudoers = {"/etc/sudoers": "%sudo ALL=(ALL:ALL) ALL\n# alice ALL=(ALL) NOPASSWD: ALL\n", "/etc/sudoers.d/deploy": "deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl\n"}
accounts = by_id(m.account_checks(passwd, shadow, sudoers))
assert accounts["uid0"]["status"] == "fail" and "toor" in accounts["uid0"]["detail"], accounts["uid0"]
assert accounts["empty-passwords"]["status"] == "fail" and "alice" in accounts["empty-passwords"]["detail"] and "bob" not in accounts["empty-passwords"]["detail"]
# A rule for named commands is how programs are let in, and passes; one for every command is the risk.
assert accounts["sudo-nopasswd"]["status"] == "pass" and "named commands in /etc/sudoers.d/deploy" in accounts["sudo-nopasswd"]["detail"]
every = by_id(m.account_checks(passwd, shadow, {**sudoers, "/etc/sudoers.d/90-cloud": "ubuntu ALL=(ALL) NOPASSWD:ALL\nDefaults:ubuntu !requiretty\n"}))
assert every["sudo-nopasswd"]["status"] == "warn" and "/etc/sudoers.d/90-cloud" in every["sudo-nopasswd"]["detail"] and "deploy" not in every["sudo-nopasswd"]["detail"]
clean = by_id(m.account_checks("root:x:0:0::/root:/bin/bash\n", "root:*:1:::::::\n", {"/etc/sudoers": "%sudo ALL=(ALL:ALL) ALL\n"}))
assert all(c["status"] == "pass" for c in clean.values()), clean
assert by_id(m.account_checks("", None, {}))["empty-passwords"]["status"] == "info", "an unreadable /etc/shadow isn't a pass"

# Kernel: a container leaves it to the host; on a machine, every setting is read.
host = m.kernel_checks(True)
assert {c["status"] for c in host} == {"host"} and len(host) == 4 and "host" in host[0]["detail"]
values = {"kernel/randomize_va_space": "2", "kernel/kptr_restrict": "2", "kernel/dmesg_restrict": "1", "net/ipv4/tcp_syncookies": "1",
          "net/ipv4/conf/all/accept_redirects": "0", "net/ipv4/conf/all/send_redirects": "0", "net/ipv4/conf/all/rp_filter": "2"}
m.read = lambda path, default=None: "Y\n" if path.endswith("apparmor/parameters/enabled") else default
m.service_active = lambda unit: False
machine = by_id(m.kernel_checks(False, value=lambda k: values[k]))
assert machine["kernel-memory"]["status"] == machine["kernel-network"]["status"] == "pass", machine
assert machine["apparmor"]["status"] == "pass" and machine["auditd"]["status"] == "info"
weak = by_id(m.kernel_checks(False, value=lambda k: {**values, "kernel/randomize_va_space": "0", "net/ipv4/tcp_syncookies": ""}[k]))
assert weak["kernel-memory"]["status"] == "warn" and "kernel.randomize_va_space is 0" in weak["kernel-memory"]["detail"]
assert "unset" in weak["kernel-network"]["detail"]

# Listening services: only ports reachable from other machines, once each.
m.tool = lambda argv, text=None, timeout=30: m.subprocess.CompletedProcess(argv, 0, "\n".join([
    'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))',
    'tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=1,fd=4))',
    'tcp LISTEN 0 4096 127.0.0.1:631 0.0.0.0:* users:(("cupsd",pid=2,fd=7))',
    'tcp LISTEN 0 4096 [::1]:5432 [::]:* users:(("postgres",pid=3,fd=5))',
    'udp UNCONN 0 0 [fe80::1%eth0]:546 [::]:*',
    'tcp LISTEN 0 4096 *:9090 *:* users:(("systemd",pid=1,fd=50))']), "")
listening = m.listening_services()
assert [(s["port"], s["proto"]) for s in listening] == [(22, "tcp"), (546, "udp"), (9090, "tcp")], listening
assert listening[0]["process"] == "sshd" and "22/tcp (sshd)" in m.service_checks(listening)[0]["detail"]

# Advice appears only when something needs fixing.
assert m.check("x", "A", "T", "pass", "d", "advice")["advice"] == "" and m.check("x", "A", "T", "fail", "d", "advice")["advice"] == "advice"

# fail2ban's log: bans and unbans after the start of the range.
now = time.time()
stamp = lambda seconds_ago: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - seconds_ago))
text = (f"{stamp(7200)},123 fail2ban.actions [811]: NOTICE  [sshd] Ban 203.0.113.9\n"
        f"{stamp(60)},456 fail2ban.actions [811]: NOTICE  [sshd] Ban 198.51.100.7\n"
        f"{stamp(30)},789 fail2ban.actions [811]: NOTICE  [sshd] Unban 198.51.100.7\n"
        "not a log line\n")
bans = m.fail2ban_entries(now - 3600, text)
assert [(b["title"], b["level"]) for b in bans] == [("Blocked 198.51.100.7", "warning"), ("Unblocked 198.51.100.7", "info")], bans

# ---------- Controls ----------
import json
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as folder:
    m.read = ORIGINAL_READ  # the kernel tests above replaced it
    base = Path(folder)
    m.SSHD_DROPIN = base / "sshd_config.d/00-cockpit-security.conf"
    m.STATE = base / "state"
    m.LOGS = base / "logs"
    m.ETC = base / "etc"
    m.SSH_PENDING = m.STATE / "ssh-pending.json"
    m.SYSCTL_FILE = base / "sysctl.d/60-cockpit-security.conf"
    m.F2B_JAIL = base / "fail2ban/jail.d/cockpit-security.local"
    calls = []
    m.tool = lambda argv, text=None, timeout=30: (calls.append(list(argv)), subprocess.CompletedProcess(argv, 0, "", ""))[1]
    m.has_systemd = lambda: True
    m.sshd_reload = lambda: calls.append(["reload"])
    base_ssh = {"passwordauthentication": "yes", "permitrootlogin": "yes", "permitemptypasswords": "no", "maxauthtries": "6",
                "kbdinteractiveauthentication": "no"}
    override = {}

    def effective():
        """sshd -T: our drop-in wins (first value read), unless a test overrides a value."""
        values = dict(base_ssh)
        for key, value in (line.split(" ", 1) for line in (m.read(m.SSHD_DROPIN) or "").splitlines() if line and not line.startswith("#")):
            values[key.lower()] = value.lower()
        return {**values, **override}
    m.sshd_config = effective

    # The drop-in names its controls, so they can be added and removed one at a time.
    text = m.ssh_dropin_text(["ssh-keys-only", "ssh-defaults"])
    assert m.ssh_dropin_controls(text) == ["ssh-defaults", "ssh-keys-only"] and "PasswordAuthentication no" in text and "MaxAuthTries 4" in text

    # Tightening starts the two-minute countdown, and keeping stops it.
    assert m.ssh_change(add=["ssh-defaults"]) is True
    assert effective()["permitrootlogin"] == "prohibit-password" and m.ssh_pending()["changes"] == ["ssh-defaults"]
    timer = next(c for c in calls if c[0] == "systemd-run")
    assert "--on-active=120s" in timer and timer[-2:] == ["ssh-revert", "timeout"], timer
    assert m.ssh_keep() == {"kept": True} and m.ssh_pending() is None and m.SSHD_DROPIN.exists()
    assert m.ssh_change(add=["ssh-defaults"]) is False, "nothing to change"

    # Undo now puts the drop-in back as it was before the countdown started; an early timer does nothing.
    m.ssh_change(add=["ssh-keys-only"])
    assert m.ssh_revert("timeout") == {"reverted": False}, "a timer that fires early leaves the change"
    assert m.ssh_revert() == {"reverted": True} and m.ssh_dropin_controls() == ["ssh-defaults"] and effective()["passwordauthentication"] == "yes"
    # Loosening (undo) needs no countdown; removing the last control deletes the file.
    calls.clear()
    m.ssh_change(remove=["ssh-defaults"])
    assert not m.SSHD_DROPIN.exists() and not any(c[0] == "systemd-run" for c in calls) and m.ssh_pending() is None

    # When another setting wins, the change is undone at once and reported.
    override = {"passwordauthentication": "yes"}
    try:
        m.ssh_change(add=["ssh-keys-only"])
    except RuntimeError as e:
        assert "Another SSH setting takes priority" in str(e) and "PasswordAuthentication is yes" in str(e), e
    else:
        raise AssertionError("an overridden setting was accepted")
    assert not m.SSHD_DROPIN.exists() and m.ssh_pending() is None
    override = {}

    # Without systemd there's no safety countdown, so SSH isn't tightened.
    m.has_systemd = lambda: False
    try:
        m.ssh_change(add=["ssh-defaults"])
    except RuntimeError as e:
        assert "safety countdown" in str(e)
    else:
        raise AssertionError("tightened SSH without a countdown")
    m.has_systemd = lambda: True

    # Keys only is refused when no account has an SSH key.
    homes = {"/root/.ssh/authorized_keys": "# a comment only\n", "/home/alice/.ssh/authorized_keys": "ssh-ed25519 AAAA test\n"}
    pw = "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nsvc:x:998:998::/var/svc:/usr/sbin/nologin\n"
    assert m.accounts_with_keys(pw, lambda p: homes.get(p, "")) == ["alice"]
    assert m.accounts_with_keys(pw, lambda p: "") == []

    # Kernel settings: the old values are kept and come back on undo.
    current = {k: "0" for k, _ in m.KERNEL_SETTINGS}
    m.sysctl_value = lambda key: current[key]
    calls.clear()
    m.kernel_apply()
    assert "kernel.randomize_va_space = 2" in m.SYSCTL_FILE.read_text() and ["sysctl", "-p", str(m.SYSCTL_FILE)] in calls
    assert json.loads((m.STATE / "kernel-previous.json").read_text())["kernel/randomize_va_space"] == "0"
    calls.clear()
    m.kernel_undo()
    assert not m.SYSCTL_FILE.exists() and ["sysctl", "-w", "kernel.randomize_va_space=0"] in calls

    # fail2ban: installed, its jail written and started; undo stops it and removes the jail.
    installed = []
    m.apt_install = lambda *p: installed.extend(p)
    m.service_active = lambda unit: True
    calls.clear()
    m.fail2ban_apply()
    assert installed == ["fail2ban"] and "backend = systemd" in m.F2B_JAIL.read_text() and ["systemctl", "restart", "fail2ban.service"] in calls
    m.fail2ban_undo()
    assert not m.F2B_JAIL.exists() and ["systemctl", "disable", "--now", "fail2ban.service"] in calls
    # Automatic updates belong to Updates: the check points there.
    assert m.CONTROL_FOR["auto-updates"] == "updates:security" and "auto-updates" not in m.CONTROL_TITLES

    # Apply refuses unknown and unavailable controls before changing anything.
    m.controls_state = lambda data=None: {"controls": [{"id": "kernel", "title": "Kernel protections", "available": False, "reason": "This is a container.", "changes": []},
                                                       {"id": "fail2ban", "title": "Block repeated failed sign-ins", "available": True, "reason": "", "changes": ["x"]}],
                                          "pending": None}
    for request, text in (({"ids": []}, "at least one"), ({"ids": ["nope"]}, "Unknown control"), ({"ids": ["kernel", "fail2ban"]}, "container"),
                          ({"ids": "fail2ban"}, "at least one")):
        try:
            m.controls_apply(request)
        except RuntimeError as e:
            assert text in str(e), (request, e)
        else:
            raise AssertionError(f"accepted {request}")
    assert m.controls_apply({"ids": ["fail2ban"]})["results"] == [{"id": "fail2ban", "ok": True}]
    for request in ({"id": "lock-empty"}, {"id": "nope"}, {"id": "auto-updates"}):
        try:
            m.controls_undo(request)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"undid {request}")
    records = [json.loads(p.read_text())["action"] for p in m.LOGS.glob("*.json")]
    assert "Security: applied Block repeated failed sign-ins" in records and "Security: SSH changes kept" in records, records

# Commands: anything unknown is refused; the version answers without administrative access.
assert m.main(["version"]) == {"version": m.VERSION}
for args in (["checks", "x"], ["logs", "5"], ["log", "../etc/shadow"], ["nope"]):
    try:
        m.main(args)
    except RuntimeError:
        pass
    else:
        raise AssertionError(f"accepted {args}")
print("Security helper: checks (SSH, firewall, accounts, kernel, listening ports, fail2ban log), controls (SSH keep and undo, key check, kernel, fail2ban, refusals) and commands tests passed.")
