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
assert accounts["sudo-nopasswd"]["status"] == "warn" and accounts["sudo-nopasswd"]["detail"].count("/etc/sudoers") == 1 and "deploy" in accounts["sudo-nopasswd"]["detail"]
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

# Commands: anything unknown is refused; the version answers without administrative access.
assert m.main(["version"]) == {"version": m.VERSION}
for args in (["checks", "x"], ["logs", "5"], ["log", "../etc/shadow"], ["nope"]):
    try:
        m.main(args)
    except RuntimeError:
        pass
    else:
        raise AssertionError(f"accepted {args}")
print("Security helper: SSH, firewall, accounts, kernel (container and machine), listening ports, fail2ban log and commands tests passed.")
