#!/usr/bin/python3
"""Tests for the controls added in Security 0.4.0, on temporary files with stand-in commands: who may use SSH, the
Cockpit idle sign-out (cockpit.conf kept as it is), the sudo change and what makes it refuse, password length, blocked
kernel modules, the weekly file check, the sign-in alerts, and the emergency lockdown's rules and undo. Nothing is
changed on this machine."""
import importlib.machinery
import json
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
m = importlib.machinery.SourceFileLoader("cockpit_security_controls_test", str(Path(__file__).resolve().parents[1] / "cockpit-security-runner")).load_module()


def fails(fn, text):
    try:
        fn()
    except RuntimeError as error:
        assert text in str(error), f"expected {text!r} in {error}"
        return
    raise AssertionError(f"expected an error containing {text!r}")


tmp = Path(tempfile.mkdtemp())
m.STATE, m.ETC = tmp / "state", tmp / "etc"
for name in ("SUDO_BACKUP", "INTEGRITY_FILE", "WATCH_FILE"):
    setattr(m, name, m.STATE / Path(getattr(m, name)).name)
m.COCKPIT_CONF, m.F2B_COCKPIT, m.F2B_JAIL = tmp / "cockpit/cockpit.conf", tmp / "f2b/cockpit.local", tmp / "f2b/ssh.local"
m.PWQUALITY_FILE, m.PWQUALITY_MAIN, m.PAM_PASSWORD = tmp / "security/pwquality.conf.d/60.conf", tmp / "security/pwquality.conf", tmp / "pam/common-password"
m.MODPROBE_FILE, m.MODPROBE_USB, m.UNITS, m.NSG_FILE = tmp / "modprobe/60.conf", tmp / "modprobe/usb.conf", tmp / "units", tmp / "etc/firewall.json"
m.SUDOERS_DIR = tmp / "sudoers.d"
for folder in (m.STATE, m.ETC, m.UNITS, m.SUDOERS_DIR, tmp / "pam"):
    folder.mkdir(parents=True)
m.ensure = lambda: None
ran, state = [], {"systemd": True, "active": {"fail2ban": False}, "visudo": 0, "restart": 0}
m.has_systemd = lambda: state["systemd"]
m.service_active = lambda unit: state["active"].get(unit, False)
m.apt_install = lambda *packages: ran.append(["apt", *packages]) or ""


def tool(argv, text=None, timeout=30):
    ran.append(list(argv))
    code, out = 0, ""
    if argv[0] == "visudo":
        code = state["visudo"]
    elif argv[:2] == ["systemctl", "restart"]:
        code = state["restart"]
        state["active"]["fail2ban"] = not code
    elif argv[0] == "dpkg":
        out = state.get("dpkg", "")
    elif argv[0] == m.NOTIFY:
        out = json.dumps(state.get("notify", {"enabled": True, "events": {"firewall": True}}))
    return m.subprocess.CompletedProcess(argv, code, out, "stand-in said no" if code else "")


m.tool = tool

# SSH: administrators only. The groups that exist are named, with root's own group so root's key still works.
groups = "root:x:0:\nsudo:x:27:alice,bob\nadm:x:4:carol\nwheel:x:10:\n"
assert m.admin_groups(groups) == {"sudo": ["alice", "bob"], "wheel": []}
real_groups = m.admin_groups
m.admin_groups = lambda text=None: real_groups(groups)
assert m.ssh_admin_setting() == [("AllowGroups", "sudo wheel root")]
m.admin_groups = lambda text=None: {}
assert m.ssh_admin_setting() == [], "no administrators group: nothing to offer"
m.admin_groups = lambda text=None: real_groups(groups)

# Cockpit's idle sign-out: one line of cockpit.conf, the rest untouched, and Undo puts back what was there.
conf = "# my settings\n[WebService]\nOrigins = https://nas.example.org\n\n[Session]\nBanner=/etc/issue\nIdleTimeout=60\n\n[Log]\nFatal = criticals\n"
assert m.cockpit_idle(conf) == 60 and m.cockpit_idle("") == 0 and m.cockpit_idle("[WebService]\nIdleTimeout=5\n") == 0, "only under [Session]"
changed = m.cockpit_conf_set(conf, 15)
assert changed == conf.replace("IdleTimeout=60", "IdleTimeout = 15"), changed
assert m.cockpit_conf_set("", 15) == "[Session]\nIdleTimeout = 15\n"
assert m.cockpit_conf_set("[WebService]\nOrigins = x\n", 15) == "[WebService]\nOrigins = x\n\n[Session]\nIdleTimeout = 15\n"
assert m.cockpit_conf_set("[Session]\nBanner=/etc/issue\n[Log]\nFatal = x\n", 15) == "[Session]\nBanner=/etc/issue\nIdleTimeout = 15\n[Log]\nFatal = x\n"
assert m.cockpit_conf_set(changed, None) == conf.replace("IdleTimeout=60\n", ""), "taken out again"
m.cockpit_idle_apply()
assert m.COCKPIT_CONF.read_text() == "[Session]\nIdleTimeout = 15\n" and m.cockpit_idle() == 15
m.cockpit_idle_undo()
assert not m.COCKPIT_CONF.exists() and not (m.STATE / "cockpit-idle.json").exists(), "a file Security made goes with the Undo"
m.COCKPIT_CONF.write_text(conf)
m.cockpit_idle_apply()
m.cockpit_idle_apply()
assert m.cockpit_idle() == 15
m.cockpit_idle_undo()
assert m.COCKPIT_CONF.read_text() == conf.replace("IdleTimeout=60", "IdleTimeout = 60"), "the earlier 60 minutes come back, even after applying twice"

# Cockpit sign-in failures: fail2ban's own PAM filter. A fail2ban that won't start with it takes the rule out again.
ran.clear()
m.cockpit_signin_apply()
assert "[pam-generic]\nenabled = true\nbackend = systemd" in m.F2B_COCKPIT.read_text() and ran[0] == ["apt", "fail2ban"]
m.F2B_JAIL.write_text("[sshd]\n")
ran.clear()
m.cockpit_signin_undo()
assert not m.F2B_COCKPIT.exists() and ran == [["systemctl", "restart", "fail2ban.service"]], "the SSH rule keeps fail2ban running"
m.F2B_JAIL.unlink()
ran.clear()
m.cockpit_signin_undo()
assert ran == [["systemctl", "disable", "--now", "fail2ban.service"]]
state["restart"] = 1
fails(m.cockpit_signin_apply, "taken out again")
assert not m.F2B_COCKPIT.exists()
state["restart"] = 0

# sudo: only rules for every command change, never one for named commands; and never when it would lock someone out.
passwd = "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\nubuntu:x:1002:1002::/home/ubuntu:/bin/bash\n"
group = "sudo:x:27:alice,bob\nubuntu:x:1002:\n"
shadow = "root:*:1::::::\nalice:$y$hash:1::::::\nbob:$y$hash:1::::::\nubuntu:!:1::::::\n"
cloud = m.SUDOERS_DIR / "90-cloud"
deploy = m.SUDOERS_DIR / "deploy"
files = {str(cloud): "# made by cloud-init\nalice ALL=(ALL) NOPASSWD:ALL\n%sudo ALL=(ALL:ALL) NOPASSWD: ALL  # everyone\n",
         str(deploy): "bob ALL=(root) NOPASSWD: /usr/bin/systemctl restart app\nDefaults:bob !requiretty\n"}
plan = m.sudo_plan(files, passwd, group, shadow)
assert list(plan["files"]) == [str(cloud)] and len(plan["files"][str(cloud)]) == 2 and plan["accounts"] == ["alice", "bob"] and plan["reason"] == "", plan
locked = m.sudo_plan({"x": "ubuntu ALL=(ALL) NOPASSWD:ALL\n"}, passwd, group, shadow)
assert "ubuntu has no password to type" in locked["reason"], "a key-only account would lose sudo altogether"
for who in ("ADMINS", "+netgroup", "ALL", "%nogroup", "ghost"):
    assert "can't be matched to accounts" in m.sudo_plan({"x": f"{who} ALL=(ALL) NOPASSWD: ALL\n"}, passwd, group, shadow)["reason"], who
assert m.sudo_plan({"x": "# alice ALL=(ALL) NOPASSWD: ALL\nalice ALL=(ALL) ALL\n"}, passwd, group, shadow) == {"files": {}, "accounts": [], "reason": ""}
for path, text in files.items():
    Path(path).write_text(text)
real_plan = m.sudo_plan
m.sudo_plan = lambda: real_plan(files, passwd, group, shadow)
m.shutil.which = lambda name, path=None: f"/usr/sbin/{name}"
ran.clear()
assert m.sudo_apply() == [str(cloud)]
assert cloud.read_text() == "# made by cloud-init\nalice ALL=(ALL) PASSWD: ALL\n%sudo ALL=(ALL:ALL) PASSWD: ALL  # everyone\n" and oct(cloud.stat().st_mode & 0o777) == "0o440"
assert deploy.read_text() == files[str(deploy)], "named commands are left alone"
assert [a[:2] for a in ran if a[0] == "visudo"] == [["visudo", "-cf"], ["visudo", "-c"]], "checked before and after"
backup = next(m.SUDO_BACKUP.iterdir())
assert backup.read_text() == files[str(cloud)] and oct(backup.stat().st_mode & 0o777) == "0o600"
m.sudo_undo()
assert cloud.read_text() == files[str(cloud)] and not m.SUDO_BACKUP.exists(), "Undo puts the file back as it was"
# visudo refusing a changed file changes nothing.
state["visudo"] = 1
fails(m.sudo_apply, "didn't pass visudo's check")
assert cloud.read_text() == files[str(cloud)]
state["visudo"] = 0
m.sudo_plan = lambda: {"files": {}, "accounts": [], "reason": ""}
fails(m.sudo_apply, "already asks for a password")
m.sudo_plan = lambda: locked
fails(m.sudo_apply, "no password to type")

# Passwords: length from pwquality's files, and nothing claimed when the check isn't part of the sign-in rules.
assert m.password_length() == 0
m.PAM_PASSWORD.write_text("password requisite pam_pwquality.so retry=3\n")
assert m.password_length() == 8, "pwquality's own default"
m.password_apply()
assert m.password_length() == 12 and "minlen = 12" in m.PWQUALITY_FILE.read_text()
m.password_undo()
assert m.password_length() == 8
m.PAM_PASSWORD.write_text("password [success=1 default=ignore] pam_unix.so\n")
fails(m.password_apply, "isn't part of this server's sign-in rules")
assert not m.PWQUALITY_FILE.exists()

# Kernel modules: one that is loaded is needed here, so it stays; USB storage in use is refused.
m.loaded_modules = lambda: {"hfsplus", "ext4"}
assert m.modules_apply() == ["hfsplus"]
text = m.MODPROBE_FILE.read_text()
assert "install dccp /bin/false\nblacklist dccp\n" in text and "hfsplus" not in text and "install hfs /bin/false" in text
m.loaded_modules = lambda: {"usb-storage"}
fails(m.usb_apply, "USB storage is in use")
m.loaded_modules = lambda: set()
m.usb_apply()
assert "install usb-storage /bin/false" in m.MODPROBE_USB.read_text() and "install uas /bin/false" in m.MODPROBE_USB.read_text()

# The weekly file check: changed program files, with settings files and other kinds of difference left out.
sent = []
m.notify_send = lambda title, message: sent.append((title, message)) or True
state["dpkg"] = ("??5?????? c /etc/ssh/sshd_config\n??5??????   /usr/bin/sudo\n??5?????? /usr/sbin/sshd\n.M.......   /usr/bin/chfn\n"
                 "missing     /usr/share/doc/x/copyright\n??5?????? d /usr/share/doc/y\n")
assert m.integrity_scan() == {"changed": 3} and json.loads(m.INTEGRITY_FILE.read_text())["changed"] == ["/usr/bin/sudo", "/usr/sbin/sshd", "/usr/share/doc/y"]
assert sent == [], "the first check has nothing to compare with"
state["dpkg"] += "??5??????   /usr/bin/passwd\n"
m.integrity_scan()
assert len(sent) == 1 and "/usr/bin/passwd" in sent[0][1] and "/usr/bin/sudo" not in sent[0][1], "only what is new is told"
ran.clear()
m.integrity_apply()
timer = (m.UNITS / "cockpit-security-integrity.timer").read_text()
assert "OnCalendar=weekly" in timer and "integrity-scan" in (m.UNITS / "cockpit-security-integrity.service").read_text()
assert ["systemctl", "start", "--no-block", "cockpit-security-integrity.service"] in ran
m.integrity_undo()
assert not list(m.UNITS.iterdir()) and not m.INTEGRITY_FILE.exists()
state["systemd"] = False
fails(m.integrity_apply, "needs systemd")
state["systemd"] = True

# Sign-in alerts: the first run only notes how things are; then root sign-ins, key changes and new root accounts, each once.
home = tmp / "home/alice/.ssh"
home.mkdir(parents=True)
(home / "authorized_keys").write_text("ssh-ed25519 AAAA first\n")
accounts = f"root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::{tmp}/home/alice:/bin/bash\nsvc:x:900:900::{tmp}/home/svc:/usr/sbin/nologin\n"
real_read = m.read
m.read = lambda path, default=None: accounts if str(path) == "/etc/passwd" else real_read(path, default)
sent.clear()
entry = lambda who, text: {"SYSLOG_IDENTIFIER": who, "MESSAGE": text}  # noqa: E731
journal = [entry("sshd", "Accepted publickey for root from 192.0.2.9 port 5 ssh2"), entry("sshd-session", "Accepted password for root from 2001:db8::1 port 5"),
           entry("sshd", "Accepted publickey for alice from 192.0.2.9 port 5 ssh2"), entry("cockpit-session", "pam_unix(cockpit:session): session opened for user root(uid=0) by (uid=0)"),
           entry("evil", "Accepted publickey for root from 203.0.113.1"), entry("cockpit-session", "pam_unix(cockpit:session): session opened for user alice(uid=1000)")]
assert m.watch(journal, now=1000) == {"alerts": 0, "sent": 0} and sent == [], "nothing is told about what was already so"
assert m.watch(journal, now=1300) == {"alerts": 3, "sent": 3}
assert [title for title, _ in sent] == ["root signed in over SSH", "root signed in over SSH", "root signed in to Cockpit"], sent
assert "From 192.0.2.9, with a key." in sent[0][1] and "with a password" in sent[1][1]
sent.clear()
(home / "authorized_keys").write_text("ssh-ed25519 AAAA first\nssh-ed25519 BBBB added\n")
(home / "authorized_keys2").write_text("ssh-rsa CCCC\n")
accounts += f"toor:x:0:0::{tmp}/home/toor:/bin/bash\n"
assert m.watch([], now=1600)["alerts"] == 3
assert sorted(title for title, _ in sent) == ["New account with full root rights", "SSH keys added for an account", "SSH keys changed for an account"], sent
sent.clear()
assert m.watch([], now=1900) == {"alerts": 0, "sent": 0}, "each is told once"
m.read = real_read
# Turning them on needs Updates' notifications, with Security ticked.
state["notify"] = {"enabled": True, "events": {"firewall": False}}
m.os.access = lambda path, mode: True
assert "Security ticked" in m.notify_ready()
state["notify"] = {"enabled": True, "events": {"firewall": True}}
assert m.notify_ready() == ""
m.watch = lambda: {}
m.alerts_apply()
assert "OnCalendar=*:0/5" in (m.UNITS / "cockpit-security-watch.timer").read_text()
m.alerts_undo()
assert not list(m.UNITS.iterdir())

# Emergency lockdown: inbound Allow rules go off, two rules let Tailscale and Cockpit in, and Undo puts everything back.
m.network_choices = lambda: [{"interface": "eth0", "addresses": ["192.0.2.10"]}]
m.ipv6_firewall = lambda: True
rule = lambda name, priority, direction="inbound", action="allow", ports="22": {  # noqa: E731
    "name": name, "priority": priority, "direction": direction, "action": action, "protocol": "tcp", "iface": "", "description": "",
    "source": {"kind": "any"}, "sourcePorts": "*", "destination": {"kind": "any"}, "destinationPorts": ports, "enabled": True, "log": ""}
rules = [rule("SSH", 100), rule("Web", 101, ports="80,443"), rule("Block-Telnet", 110, action="deny", ports="23"), rule("Out-DNS", 100, "outbound", ports="53"),
         rule("Slow-SSH", 120, action="limit", ports="2222")]
locked = m.lockdown_rules(rules, 9090)
by_name = {r["name"]: r for r in locked}
assert [by_name[n]["enabled"] for n in ("SSH", "Web", "Slow-SSH", "Block-Telnet", "Out-DNS")] == [False, False, False, True, True]
assert (by_name["Lockdown-Tailscale"]["source"], by_name["Lockdown-Tailscale"]["destinationPorts"], by_name["Lockdown-Tailscale"]["priority"]) == ({"kind": "tag", "tag": "Tailscale"}, "*", 102)
assert (by_name["Lockdown-Cockpit"]["destinationPorts"], by_name["Lockdown-Cockpit"]["protocol"], by_name["Lockdown-Cockpit"]["priority"]) == ("9090", "tcp", 103)
assert rules[0]["enabled"] is True, "the saved rules aren't touched"
assert [m.stays_in_lockdown(spec) for spec in ("allow 22/tcp", "allow in on eth0 to any port 80 proto tcp", "deny 23/tcp", "allow out 53", "route allow in on eth0 out on eth1")] == [False, False, True, True, True]
ufw_state = {"active": True, "added": ["allow 8096/tcp", "deny 23/tcp"], "incoming": "allow"}
applied, defaults = [], []
m.ufw_active = lambda: ufw_state["active"]
m.ufw_added = lambda: list(ufw_state["added"])
m.is_nsg = lambda spec: False
m.ufw_defaults = lambda: {"incoming": ufw_state["incoming"]}
m.cockpit_port = lambda: 9090
m.nsg_apply = lambda new, previous=None, keep_others=None: applied.append((new, keep_others)) or {"removed": 1, "added": 2}
m.ufw = lambda *args, timeout=120: defaults.append(args) or ""
m.with_rollback = lambda name, change: {**change(), "via": name}
m.save_nsg({"rules": rules})
assert m.lockdown_saved() is None
result = m.lockdown_apply()
assert result["locked"] is True and result["via"] == "lockdown" and defaults == [("default", "deny", "incoming")]
assert applied[0][1] == ["deny 23/tcp"], "an inbound allow made outside Security is closed too"
saved = m.lockdown_saved()
assert saved["rules"] == rules and saved["others"] == ["allow 8096/tcp", "deny 23/tcp"] and saved["incoming"] == "allow"
fails(m.lockdown_apply, "already locked down")
# A rule changed while locked down keeps what the lockdown saved.
m.save_nsg({"rules": m.nsg_data()["rules"] + [rule("Extra", 300, ports="8443")]})
assert m.lockdown_saved() == saved
ufw_state["added"] = ["deny 23/tcp", "allow out 123/udp"]
applied.clear()
defaults.clear()
result = m.lockdown_undo()
assert result["locked"] is False and applied[0][0] == rules and applied[0][1] == ["deny 23/tcp", "allow out 123/udp", "allow 8096/tcp"], applied[0][1]
assert defaults == [("default", "allow", "incoming")] and m.lockdown_saved() is None and m.nsg_data()["rules"] == rules
assert "lockdown" not in json.loads(m.NSG_FILE.read_text())
fails(m.lockdown_undo, "isn't locked down")
ufw_state["active"] = False
fails(m.lockdown_apply, "firewall is off")
# Every control, as the page gets them: the first six and the ten added here, each with what it changes.
ufw_state["active"] = True
m.sshd_config = lambda: {"permitrootlogin": "yes"}
m.ssh_dropin_controls = lambda text=None: []
m.accounts_with_keys = lambda *a: ["alice", "dave"]
m.empty_password_accounts = lambda: []
m.package_installed = lambda name: False
m.ssh_pending = lambda: None
m.sudo_plan = lambda: real_plan(files, passwd, group, shadow)
m.notify_ready = lambda: ""
data = {"checks": [{"id": "sudo-nopasswd", "status": "warn"}, {"id": "cockpit-idle", "status": "pass"}, {"id": "modules", "status": "host"}],
        "environment": {"container": False}}
controls = {c["id"]: c for c in m.controls_state(data)["controls"]}
assert len(controls) == 16 and all(c["title"] and c["description"] and c["changes"] and c["state"] in ("on", "off", "n/a") for c in controls.values()), list(controls)
assert controls["sudo-password"]["state"] == "off" and controls["sudo-password"]["available"] and "90-cloud" in controls["sudo-password"]["changes"][0]
assert controls["cockpit-idle"]["state"] == "on" and controls["modules"]["state"] == "n/a"
assert controls["lockdown"]["state"] == "off" and controls["lockdown"]["available"] and not controls["lockdown"]["recommended"]
assert "dave has an SSH key but isn't an administrator" in controls["ssh-admins-only"]["warning"] and "AllowGroups sudo wheel root" in controls["ssh-admins-only"]["changes"][0]
assert [c["id"] for c in controls.values() if not c["recommended"]] == ["ssh-keys-only", "auditd", "lockdown", "ssh-admins-only", "usb-storage", "integrity", "signin-alerts"]
assert set(m.APPLY) | set(m.SSH_SETTINGS) | {"lock-empty"} == set(controls) == set(m.CONTROL_TITLES), "every control can be applied"
assert [c["id"] for c in controls.values() if c["alone"]] == ["lockdown", "usb-storage"], "never part of Lock down's Strict choice"
ufw_state["active"] = False
assert "firewall is off" in {c["id"]: c for c in m.controls_state(data)["controls"]}["lockdown"]["reason"]
print("New controls: SSH administrators, Cockpit idle sign-out and sign-in blocking, sudo, passwords, kernel modules, the file check, "
      "sign-in alerts and the emergency lockdown tests passed.")
