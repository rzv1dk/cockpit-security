#!/usr/bin/python3
"""Unit tests for the firewall in cockpit-security-runner (moved here from Network): rule parsing, expansion into ufw
commands, the lockout check, editing other ufw rules, apply with rollback, match counts, Delete selected, and the open ports with
their process, unit and description.
Nothing is changed on this machine."""
import importlib.machinery
import importlib.util
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HELPER = Path(__file__).resolve().parents[1] / "cockpit-security-runner"
loader = importlib.machinery.SourceFileLoader("security_firewall_test", str(HELPER))
spec = importlib.util.spec_from_loader("security_firewall_test", loader)
m = importlib.util.module_from_spec(spec)
sys.argv = [str(HELPER)]
loader.exec_module(m)

m.network_choices = lambda: [{"interface": "eth0", "addresses": ["192.0.2.10"]}, {"interface": "tailscale0", "addresses": ["100.64.0.1"]}]


def fails(fn, text):
    try:
        fn()
    except RuntimeError as e:
        assert text in str(e), f"expected {text!r} in {e}"
        return
    raise AssertionError(f"expected an error containing {text!r}")


# Firewall: ufw rules read back, security rules expanded into ufw commands, and the lockout check.
rule = m.ufw_rule_parse("ufw allow in on eth0 from 10.0.0.0/8 port 1000:2000 to any port 9090 proto tcp comment 'nsg:Web'")
assert (rule["action"], rule["iface"], rule["from"], rule["fromPort"], rule["port"], rule["proto"], rule["comment"]) == \
    ("allow", "eth0", "10.0.0.0/8", "1000:2000", "9090", "tcp", "nsg:Web"), rule
assert m.ufw_rule_parse("ufw allow 22/tcp")["port"] == "22" and m.ufw_rule_parse("ufw allow OpenSSH")["app"] == "OpenSSH"
assert m.ufw_rule_parse("ufw route allow in on wg0 out on eth0")["route"] and m.ufw_rule_parse("echo hi") is None
m.ufw_defaults = lambda: {"incoming": "deny", "outgoing": "allow", "routed": "deny", "ipv6": True, "logging": "low"}
m.local_networks = lambda: ["192.0.2.0/24"]
web = {"name": "Web", "priority": 100, "direction": "inbound", "action": "allow", "protocol": "any", "iface": "", "enabled": True,
       "source": {"kind": "tag", "tag": "Tailscale"}, "sourcePorts": "*", "destination": {"kind": "ip", "addresses": ["192.0.2.10"]},
       "destinationPorts": "80,8000-8100"}
commands = m.nsg_expand(web) if Path("/proc/sys/net/ipv6").exists() else []
if commands:
    assert commands == [["allow", "in", "from", "100.64.0.0/10", "to", "192.0.2.10", "port", "80,8000:8100", "proto", "tcp", "comment", "nsg:Web"],
                        ["allow", "in", "from", "100.64.0.0/10", "to", "192.0.2.10", "port", "80,8000:8100", "proto", "udp", "comment", "nsg:Web"]], commands
rules = [{"name": "SSH", "priority": 100, "direction": "inbound", "action": "allow", "protocol": "tcp", "iface": "",
          "source": {"kind": "any"}, "sourcePorts": "*", "destination": {"kind": "any"}, "destinationPorts": "22"}]
d = m.ufw_defaults()
assert m.nsg_lockout(rules, d, 9090), "default deny with no Cockpit rule locks out"
cockpit = {**rules[0], "name": "Cockpit", "priority": 200, "destinationPorts": "9090", "source": {"kind": "tag", "tag": "Tailscale"}}
assert not m.nsg_lockout(rules + [cockpit], d, 9090)
assert m.nsg_lockout(rules + [{**cockpit, "enabled": False}], d, 9090), "a disabled rule doesn't count"
deny_all = {**rules[0], "name": "DenyAll", "priority": 150, "action": "deny", "protocol": "any", "destinationPorts": "*"}
assert m.nsg_lockout(rules + [deny_all, cockpit], d, 9090), "a deny for everyone before the allow locks out"
assert not m.nsg_lockout([], {**d, "incoming": "allow"}, 9090)
for bad in ({"destinationPorts": "70000"}, {"destinationPorts": "90-80"}, {"priority": 99}, {"name": "bad name"},
            {"source": {"kind": "tag", "tag": "Internet"}}, {"action": "maybe"}):
    try:
        m.nsg_rule_clean({**rules[0], "name": "X", "priority": 300, **bad}, rules)
    except RuntimeError:
        pass
    else:
        raise AssertionError(f"{bad} should be refused")
print("Firewall rule parsing, expansion and lockout tests passed.")

# Editing a ufw rule made outside the page: the text is checked word by word, then by ufw's dry run.
from types import SimpleNamespace
dry = []
m.tool = lambda argv, timeout=60: dry.append(argv) or SimpleNamespace(returncode=0, stdout="", stderr="")
assert m.ufw_spec_clean("sudo ufw allow in on eth0 to any port 8080 proto tcp comment 'Web app'") == \
    "allow in on eth0 to any port 8080 proto tcp comment 'Web app'"
assert dry[-1] == ["ufw", "--dry-run", "allow", "in", "on", "eth0", "to", "any", "port", "8080", "proto", "tcp", "comment", "Web app"]
assert m.ufw_spec_clean("route allow in on wg0 out on eth0") == "route allow in on wg0 out on eth0"
for text, message in [("", "Enter the ufw rule"), ("allow 22; reboot", "doesn't take"), ("delete allow 22", "Start with allow"),
                      ("allow 80 comment 'nsg:x'", "managed here"), ("allow 80 comment 'a' extra", "comment last"),
                      ("allow 80 comment", "comment last"), ("allow 'unterminated", "unmatched quote"), ("allow $(id)", "doesn't take"),
                      ("allow --force 80", "doesn't take"), ("allow from -x to any", "doesn't take")]:
    fails(lambda t=text: m.ufw_spec_clean(t), message)
m.tool = lambda argv, timeout=60: SimpleNamespace(returncode=1, stdout="ERROR: Bad port '99999'", stderr="")
fails(lambda: m.ufw_spec_clean("allow to any port 99999"), "ufw refused it: Bad port")
print("ufw rule editing checks passed.")

# Open ports: the program behind each one, who runs it, its unit and what it is for. Nothing real is read: ss, systemctl
# and docker answer from here, and /proc is a folder of the test's own.
import tempfile  # noqa: E402
proc = Path(tempfile.mkdtemp())


def process(pid, uid, cgroup, *args):
    (proc / str(pid)).mkdir()
    (proc / str(pid) / "status").write_text(f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (proc / str(pid) / "cgroup").write_text(f"0::{cgroup}\n")
    (proc / str(pid) / "cmdline").write_bytes(b"\0".join(a.encode() for a in args) + b"\0")


process(812, 0, "/system.slice/ssh.service", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups")
process(1200, 0, "/system.slice/nginx.service", "nginx: master process /usr/sbin/nginx")
process(1201, 33, "/system.slice/nginx.service", "nginx: worker process")
process(1500, 4242, "/system.slice/hass.service", "/usr/bin/python3", "-u", "/opt/hass/run.py", "--token", "s3cret")
process(1600, 0, "/system.slice/docker.service", "/usr/bin/docker-proxy", "-proto", "tcp", "-host-port", "8081")
process(1700, 1000, "/system.slice/docker-0123456789abcdef0123456789abcdef.scope", "/usr/bin/qbittorrent-nox", "--webui-port=8080")
process(1800, 1000, "/user.slice/user-1000.slice/session-3.scope", "/usr/bin/java", "-Xmx1g", "-jar", "/srv/app/server.jar", "--key=abc")
SS = [
    'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))',
    'tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=812,fd=4))',
    'tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1201,fd=6),("nginx",pid=1200,fd=6))',
    'tcp LISTEN 0 4096 *:9090 *:* users:(("systemd",pid=1,fd=50))',
    'tcp LISTEN 0 4096 192.0.2.10:8123 0.0.0.0:* users:(("python3",pid=1500,fd=9))',
    'tcp LISTEN 0 4096 0.0.0.0:8081 0.0.0.0:* users:(("docker-proxy",pid=1600,fd=4))',
    'tcp LISTEN 0 4096 0.0.0.0:6881 0.0.0.0:* users:(("docker-proxy",pid=1600,fd=5))',
    'tcp LISTEN 0 50 *:8080 *:* users:(("qbittorrent-nox",pid=1700,fd=20))',
    'tcp LISTEN 0 50 *:7000 *:* users:(("java",pid=1800,fd=20))',
    'tcp LISTEN 0 64 0.0.0.0:2049 0.0.0.0:*',
    'udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*',
    'udp UNCONN 0 0 0.0.0.0:40000 0.0.0.0:* users:(("mystery",pid=999999,fd=3))',
    'tcp LISTEN 0 4096 127.0.0.1:631 0.0.0.0:* users:(("cupsd",pid=2,fd=7))']
asked = []


def fake_tool(argv, text=None, timeout=30):
    asked.append(list(argv))
    out = ""
    if argv[0] == "ss":
        out = "\n".join(SS)
    elif argv[:2] == ["systemctl", "list-sockets"]:
        out = "[::]:9090 cockpit.socket cockpit.service\n/run/dbus/system_bus_socket dbus.socket dbus.service\nkobject-uevent 1 systemd-udevd-kernel.socket systemd-udevd.service\n"
    elif argv[:2] == ["systemctl", "show"]:
        assert "--" in argv and all(m.UNIT_NAME.fullmatch(u) for u in argv[argv.index("--") + 1:]), argv
        out = "Id=hass.service\nDescription=Home Assistant\n\nId=ssh.service\nDescription=OpenBSD Secure Shell server\n\nId=session-3.scope\nDescription=session-3.scope\n"
    elif argv[0] == "docker":
        out = "web\t0.0.0.0:8081->80/tcp, :::8081->80/tcp\ntorrents\t0.0.0.0:6881-6889->6881-6889/tcp, 6881/udp\n"
    return m.subprocess.CompletedProcess(argv, 0, out, "")


real, real_rules = (m.tool, m.PROC, m.has_systemd, m.shutil.which), m.added_rules
m.tool, m.PROC, m.has_systemd, m.shutil.which = fake_tool, proc, lambda: True, lambda name: f"/usr/bin/{name}"
ports = {(p["port"], p["proto"]): p for p in m.listening_ports()}
assert sorted(ports) == [(22, "tcp"), (80, "tcp"), (2049, "tcp"), (6881, "tcp"), (7000, "tcp"), (8080, "tcp"), (8081, "tcp"), (8123, "tcp"),
                         (9090, "tcp"), (40000, "udp"), (51820, "udp")], sorted(ports)
ssh = ports[22, "tcp"]
assert (ssh["process"], ssh["pid"], ssh["user"], ssh["unit"], ssh["count"], ssh["addresses"]) == ("sshd", 812, "root", "ssh.service", 1, ["all"]), ssh
assert ssh["description"] == "SSH: remote sign-in and file copy." and ssh["command"].startswith("sshd: /usr/sbin/sshd")
web = ports[80, "tcp"]
assert (web["process"], web["count"], web["unit"]) == ("nginx", 2, "nginx.service") and web["description"] == "Web server (nginx).", web
cockpit_row = ports[9090, "tcp"]  # systemd holds the port: the row names what it starts
assert (cockpit_row["process"], cockpit_row["unit"], cockpit_row["onDemand"], cockpit_row["pid"]) == ("cockpit", "cockpit.socket", True, 0), cockpit_row
assert cockpit_row["description"] == "Cockpit: this web console."
hass = ports[8123, "tcp"]  # a script: its unit's own description, the script but none of its other arguments, an account with no name
assert (hass["description"], hass["user"], hass["command"]) == ("Home Assistant", "4242", "/usr/bin/python3 /opt/hass/run.py"), hass
assert "s3cret" not in json.dumps(list(ports.values())) and "abc" not in ports[7000, "tcp"]["command"], "arguments can hold passwords"
assert ports[7000, "tcp"]["command"] == "/usr/bin/java /srv/app/server.jar" and ports[7000, "tcp"]["unit"] == "session-3.scope"
assert ports[7000, "tcp"]["description"] == "", "nothing is made up for a program and port that aren't known"
assert ports[8081, "tcp"]["description"] == "Docker container web, its port 80." and ports[6881, "tcp"]["description"] == "Docker container torrents, its port 6881."
qbit = ports[8080, "tcp"]
assert qbit["unit"] == "Docker container 0123456789ab" and qbit["description"].startswith("qBittorrent") and qbit["command"] == "/usr/bin/qbittorrent-nox"
nfs, wireguard = ports[2049, "tcp"], ports[51820, "udp"]  # the kernel listens itself: no process, so the port number is the only clue
assert (nfs["process"], nfs["pid"], nfs["description"]) == ("", 0, "Usually NFS file sharing.") and wireguard["description"] == "Usually WireGuard."
gone = ports[40000, "udp"]  # the process ended meanwhile
assert (gone["process"], gone["user"], gone["unit"], gone["description"]) == ("mystery", "", "", "")
assert sum(1 for a in asked if a[0] == "docker") == 1 and sum(1 for a in asked if a[:2] == ["systemctl", "list-sockets"]) == 1
# Without Docker's own tool the row still says what it is; SSH started on demand is still found as SSH.
m.shutil.which = lambda name: None if name == "docker" else f"/usr/bin/{name}"
assert {(p["port"]): p for p in m.listening_ports()}[8081]["description"] == "A port Docker publishes for a container."
SS[:] = ['tcp LISTEN 0 4096 *:2222 *:* users:(("systemd",pid=1,fd=60))']
sockets = "[::]:2222 ssh.socket ssh.service\n"
m.tool = lambda argv, text=None, timeout=30: m.subprocess.CompletedProcess(argv, 0, "\n".join(SS) if argv[0] == "ss" else sockets if "list-sockets" in argv else "", "")
only = m.listening_ports()
assert (only[0]["process"], only[0]["unit"], only[0]["description"]) == ("ssh", "ssh.socket", "SSH: remote sign-in and file copy.") and m.ssh_port(only) == 2222
# The ports-only refresh: the same rows with whether the rules let connections in.
m.added_rules = lambda: [m.ufw_rule_parse("ufw allow 2222/tcp")]
reply = m.firewall_ports()
assert reply["sshPort"] == 2222 and reply["ports"][0]["allowed"] == "anywhere" and abs(reply["at"] - m.time.time()) < 5, reply
m.added_rules = lambda: []
assert m.firewall_ports()["ports"][0]["allowed"] is None, "default deny and no rule: blocked"
m.tool, m.PROC, m.has_systemd, m.shutil.which = real
m.added_rules = real_rules

# Apply with rollback: a change made while the firewall is on is undone after 60 seconds unless it is kept.
import tempfile, time as _time
tmp = Path(tempfile.mkdtemp())
m.ROLLBACK, m.UFW_DIR, m.UFW_DEFAULTS = tmp / "state/rollback", tmp / "etc/ufw", tmp / "etc/default/ufw"
m.NSG_FILE, m.OPTIONS_FILE, m.ETC = tmp / "etc/cockpit-security/firewall.json", tmp / "etc/cockpit-security/firewall-options.json", tmp / "etc/cockpit-security"
m.ensure = lambda: m.ETC.mkdir(parents=True, exist_ok=True)
m.UFW_DIR.mkdir(parents=True); m.UFW_DEFAULTS.parent.mkdir(parents=True); m.ensure()
(m.UFW_DIR / "user.rules").write_text("before\n"); m.UFW_DEFAULTS.write_text("IPV6=yes\n"); m.NSG_FILE.write_text('{"rules": []}')
fw = {"active": True}
calls, logged = [], []
m.has_systemd = lambda: True
m.ufw_active = lambda: fw["active"]
m.tool = lambda argv, timeout=60: calls.append(argv) or SimpleNamespace(returncode=0, stdout="", stderr="")
m.ufw = lambda *a, timeout=120: calls.append(["ufw", *a]) or "Firewall is active"
m.log_change = lambda action, details, area="Network": logged.append(action)


def change():
    (m.UFW_DIR / "user.rules").write_text("after\n")
    m.NSG_FILE.write_text('{"rules": [1]}')
    return {"changed": "saved"}


result = m.with_rollback("firewall-rules save", change)
assert result["pending"]["seconds"] in (59, 60) and result["pending"]["changes"] == ["firewall-rules save"], result
timer = next(c for c in calls if c[0] == "systemd-run")
assert "--on-active=60s" in timer and timer[-3:] == [m.RUNNER, "firewall-revert", "timeout"], timer
assert m.rollback_pending()["changes"] == ["firewall-rules save"]
# A second change keeps the first copy and restarts the countdown.
m.with_rollback("firewall-settings", lambda: {"changed": []})
assert m.rollback_pending()["changes"] == ["firewall-rules save", "firewall-settings"]
# The countdown firing early (an old timer) does nothing; firing on time undoes everything.
assert m.firewall_revert("timeout") == {"reverted": False}
info = json.loads((m.ROLLBACK / "pending.json").read_text()); info["expires"] = int(_time.time()) - 1
(m.ROLLBACK / "pending.json").write_text(json.dumps(info))
calls.clear()
assert m.firewall_revert("timeout") == {"reverted": True}
assert (m.UFW_DIR / "user.rules").read_text() == "before\n" and m.NSG_FILE.read_text() == '{"rules": []}'
assert ["ufw", "--force", "enable"] in calls and m.rollback_pending() is None and "not kept" in logged[-1], (calls, logged)
# Kept: the copy is dropped and the change stays.
m.with_rollback("firewall-rules toggle", change)
assert m.firewall_confirm() == {"kept": True} and m.rollback_pending() is None and (m.UFW_DIR / "user.rules").read_text() == "after\n"
assert ["systemctl", "stop", f"{m.ROLLBACK_UNIT}.timer"] in calls and logged[-1] == "changes kept"
# Turning it on from off and asking to undo it at once turns it off again.
fw["active"] = False
(m.UFW_DIR / "user.rules").write_text("before\n")
def turn_on():
    fw["active"] = True
    return {"active": True, "added": []}
assert m.with_rollback("firewall-enable", turn_on)["pending"]
calls.clear()
assert m.firewall_revert() == {"reverted": True} and ["ufw", "disable"] in calls
# Nothing to undo: while the firewall is off, with confirmation turned off, or when the change fails.
fw["active"] = False
assert "pending" not in m.with_rollback("firewall-rules save", change) and m.rollback_pending() is None
fw["active"] = True
def broken():
    raise RuntimeError("ufw refused")
fails(lambda: m.with_rollback("firewall-rules save", broken), "ufw refused")
assert m.rollback_pending() is None
m.save_json(m.OPTIONS_FILE, {"confirmChanges": False})
assert "pending" not in m.with_rollback("firewall-rules save", change) and m.rollback_pending() is None
print("Firewall apply-with-rollback tests passed.")

# Deleting several rules at once: security rules in one apply; other ufw rules each checked before any is deleted.
saved = {k: getattr(m, k) for k in ("nsg_data", "firewall_status", "nsg_apply", "save_nsg", "log_change", "ufw_added", "ufw_delete_spec", "nsg_expand")}
data = {"rules": [{"name": n, "direction": "inbound", "priority": p} for n, p in (("ssh", 100), ("Web", 110), ("Old", 120))]}
applied, saved_rules, logged, gone = [], [], [], []
m.shutil.which = lambda name: "/usr/sbin/" + name
m.nsg_data = lambda: {"rules": list(data["rules"])}
m.firewall_status = lambda: {"active": False, "defaults": {}, "cockpitPort": 9090, "foreign": []}
m.nsg_apply = lambda new, old, keep=None: applied.append([r["name"] for r in new]) or []
m.save_nsg = lambda d: saved_rules.append([r["name"] for r in d["rules"]])
m.log_change = lambda *a, **k: logged.append(a[0])
m.ufw_added = lambda: ["allow 8080/tcp", "deny from 203.0.113.9", "allow 22/tcp comment 'nsg:ssh'"]
m.ufw_delete_spec = gone.append
m.nsg_expand = lambda r: []
try:
    result = m.nsg_change({"op": "delete", "names": ["Web", "Old"]})
    assert applied == [["ssh"]] and saved_rules == [["ssh"]] and result["changed"] == "deleted 2 rules: Web, Old", (applied, result)
    m.nsg_change({"op": "delete", "name": "ssh"})  # one rule, as before
    assert applied[-1] == ["Web", "Old"]
    for request in ({"op": "delete", "names": ["Web", "Gone"]}, {"op": "delete", "names": []}, {"op": "delete", "names": "Web"}):
        fails(lambda r=request: m.nsg_change(r), "")
    assert len(applied) == 2, "a refused request applies nothing"
    result = m.nsg_change({"op": "delete-other", "specs": ["allow 8080/tcp", "deny from 203.0.113.9"]})
    assert gone == ["allow 8080/tcp", "deny from 203.0.113.9"] and result["changed"] == "deleted 2 ufw rules" and "deleted 2 ufw rules" in logged
    gone.clear()
    for request in ({"op": "delete-other", "specs": ["allow 8080/tcp", "allow 9999/tcp"]}, {"op": "delete-other", "specs": ["allow 22/tcp comment 'nsg:ssh'"]},
                    {"op": "delete-other", "specs": ["allow 8080/tcp", "allow 8080/tcp"]}):
        fails(lambda r=request: m.nsg_change(r), "Reload the list")
    assert not gone, "nothing is deleted when one of them can't be"
finally:
    for k, v in saved.items():
        setattr(m, k, v)
print("Delete selected: several security rules in one change, several other ufw rules checked first tests passed.")

# Match counts: the n-th rule ufw's file adds to a chain is the n-th in the kernel; only security rules (nsg:) count.
import tempfile as _tf, types as _types
with _tf.TemporaryDirectory() as d:
    user = Path(d) / "user.rules"
    hexc = lambda t: t.encode().hex()
    user.write_text(f"""*filter
:ufw-user-input - [0:0]
### RULES ###

### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in comment={hexc('nsg:ssh')}
-A ufw-user-input -p tcp --dport 22 -j ACCEPT

### tuple ### allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in comment={hexc('mine')}
-A ufw-user-input -p tcp --dport 8080 -j ACCEPT

### tuple ### limit tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in comment={hexc('nsg:Limit-2222-tcp')}
-A ufw-user-input -p tcp --dport 2222 -m conntrack --ctstate NEW -m recent --set
-A ufw-user-input -p tcp --dport 2222 -m conntrack --ctstate NEW -m recent --update --seconds 30 --hitcount 6 -j ufw-user-limit
-A ufw-user-input -p tcp --dport 2222 -j ufw-user-limit-accept

### tuple ### allow any 53 0.0.0.0/0 any 0.0.0.0/0 out comment={hexc('nsg:DNS')}
-A ufw-user-output -p tcp --dport 53 -j ACCEPT
-A ufw-user-output -p udp --dport 53 -j ACCEPT

### END RULES ###
COMMIT
""")
    saved = """*filter
[3:180] -A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
[9:540] -A ufw-user-input -p tcp -m tcp --dport 8080 -j ACCEPT
[8:480] -A ufw-user-input -p tcp -m tcp --dport 2222 -m conntrack --ctstate NEW -m recent --set --name DEFAULT --mask 255.255.255.255 --rsource
[2:120] -A ufw-user-input -p tcp -m tcp --dport 2222 -m conntrack --ctstate NEW -m recent --update --seconds 30 --hitcount 6 --name DEFAULT --mask 255.255.255.255 --rsource -j ufw-user-limit
[6:360] -A ufw-user-input -p tcp -m tcp --dport 2222 -j ufw-user-limit-accept
[1:60] -A ufw-user-output -p tcp -m tcp --dport 53 -j ACCEPT
[4:240] -A ufw-user-output -p udp -m udp --dport 53 -j ACCEPT
COMMIT
"""
    real_tool, real_which, real_files = m.tool, m.shutil.which, m.UFW_USER_FILES
    m.UFW_USER_FILES = (user, Path(d) / "user6.rules")
    m.shutil.which = lambda name: "/usr/sbin/" + name
    m.tool = lambda argv, text=None, timeout=30: _types.SimpleNamespace(returncode=0, stdout=saved, stderr="")
    m.COUNTERS_FILE = Path(d) / "counters.json"
    try:
        c = m.rule_counters()
        assert c["available"] and c["hits"] == {"inbound:ssh": {"packets": 3, "bytes": 180}, "inbound:Limit-2222-tcp": {"packets": 8, "bytes": 480},
                                                "outbound:DNS": {"packets": 5, "bytes": 300}}, c
        saved = saved.replace("[1:60] -A ufw-user-output -p tcp -m tcp --dport 53 -j ACCEPT\n", "")  # the kernel lost a rule
        assert not m.rule_counters()["available"], "counts are not guessed when the kernel and the file disagree"
    finally:
        m.tool, m.shutil.which, m.UFW_USER_FILES = real_tool, real_which, real_files
print("Firewall match counts: matching ufw's rules to the kernel's counters tests passed.")

# Moving from Network: its rules and options are copied once, its copies renamed, and running again changes nothing.
import tempfile as _t2
with _t2.TemporaryDirectory() as d:
    base = Path(d)
    m.ETC, m.STATE, m.LOGS = base / "etc/cockpit-security", base / "state", base / "logs"
    m.NSG_FILE, m.OPTIONS_FILE, m.NETWORK_ETC = m.ETC / "firewall.json", m.ETC / "firewall-options.json", base / "etc/cockpit-network"
    m.ensure = lambda: [p.mkdir(parents=True, exist_ok=True) for p in (m.ETC, m.STATE, m.LOGS)]
    m.log_change = lambda *a, **k: None
    m.NETWORK_ETC.mkdir(parents=True)
    (m.NETWORK_ETC / "firewall.json").write_text('{"rules": [{"name": "ssh"}]}')
    (m.NETWORK_ETC / "firewall-options.json").write_text('{"confirmChanges": true}')
    assert m.migrate()["migrated"] == ["firewall.json", "firewall-options.json"]
    assert json.loads(m.NSG_FILE.read_text())["rules"][0]["name"] == "ssh" and m.NSG_FILE.stat().st_mode & 0o777 == 0o600
    assert not (m.NETWORK_ETC / "firewall.json").exists() and (m.NETWORK_ETC / "firewall.json.moved-to-security").exists()
    assert m.migrate()["migrated"] == [], "running again changes nothing"
    # Rules already here are never overwritten by an older copy from Network.
    (m.NETWORK_ETC / "firewall.json").write_text('{"rules": []}')
    assert m.migrate()["migrated"] == [] and json.loads(m.NSG_FILE.read_text())["rules"][0]["name"] == "ssh"
print("Moving the firewall from Network: copied once, Network's copies renamed, never overwritten tests passed.")
