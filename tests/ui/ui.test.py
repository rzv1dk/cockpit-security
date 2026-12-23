#!/usr/bin/python3
"""Browser test: every Security page in headless Chrome with the real scripts. The root helper is answered with
sample output; the commands the pages run are recorded and checked. Needs: pip install playwright, and Google Chrome."""
import functools
import http.server
import os
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

repo = Path(__file__).resolve().parents[2]
VERSION = (repo / "VERSION").read_text().strip()
PREFIX = "security"


def shots(page, name, ready="h1"):
    """With UI_SHOTS set to a folder: screenshots at two widths, light and dark, for reviewing layout."""
    folder = os.environ.get("UI_SHOTS")
    if not folder:
        return
    for scheme in ("light", "dark"):
        page.emulate_media(color_scheme=scheme)
        page.reload()
        page.wait_for_selector(ready, timeout=10000)
        page.wait_for_timeout(600)
        for width in (1280, 1700):
            page.set_viewport_size({"width": width, "height": 900})
            tall = page.evaluate("Math.max(900, ...[...document.querySelectorAll('*')].map(e => e.scrollHeight))")
            page.set_viewport_size({"width": width, "height": min(int(tall) + 40, 6000)})
            page.wait_for_timeout(200)
            page.screenshot(path=f"{folder}/{PREFIX}-{name}-{scheme}-{width}.png", full_page=True)
    page.emulate_media(color_scheme="light")
    page.set_viewport_size({"width": 1280, "height": 900})


SERVER = r"""
window.ranCommands = [];
const NOW = Math.floor(Date.now() / 1000);
const c = (id, area, title, status, detail, advice = "") => ({id, area, title, status, detail, advice});
window.checkReply = window.checkReply || {at: NOW, timezone: "Etc/UTC",
  environment: {container: !window.onMachine, virt: window.onMachine ? "kvm" : "lxc", os: "Ubuntu 26.10", kernel: "6.17.0-5-generic"},
  summary: {pass: 6, warn: 2, fail: 2, info: 1, host: window.onMachine ? 0 : 4, score: 60},
  listening: [{port: 22, proto: "tcp", process: "sshd"}, {port: 9090, proto: "tcp", process: "systemd"}],
  checks: [
    {...c("ssh-passwords", "SSH", "Password sign-in", "fail", "SSH accepts passwords, which can be guessed.", "Set PasswordAuthentication no once your SSH key works."), control: "ssh-keys-only"},
    c("ssh-root", "SSH", "root sign-in", "pass", "root can sign in over SSH with a key only."),
    {...c("firewall", "Firewall", "Firewall", "fail", "The firewall is off.", "Turn on the firewall in Network > Firewall."), control: "page:firewall"},
    {...c("auto-updates", "Updates", "Automatic security updates", "warn", "unattended-upgrades isn't installed.", "Turn on automatic security updates in Updates > Automatic Updates."), control: "updates:security"},
    c("reboot", "Updates", "Restart needed", "warn", "A restart is needed to finish installing updates (linux-libc-dev).", "Restart this server when convenient."),
    {...c("fail2ban", "Sign-in protection", "Repeated failed sign-ins", "warn", "Nothing blocks addresses that keep failing to sign in.", "Install fail2ban."), control: "fail2ban"},
    c("uid0", "Accounts", "Extra administrator accounts", "pass", "Only root has user ID 0."),
    c("empty-passwords", "Accounts", "Accounts without a password", "pass", "Every account has a password or is locked."),
    c("sudo-nopasswd", "Accounts", "sudo without a password", "pass", "sudo always asks for a password."),
    ...(window.onMachine ? [c("kernel-memory", "Kernel", "Memory protections", "pass", "All on.")] :
      ["kernel-memory", "kernel-network", "apparmor", "auditd"].map(id => c(id, "Kernel", id, "host", "Managed by the host."))),
    c("listening", "Services", "Open to the network", "info", "2 ports accept connections from other machines: 22/tcp (sshd), 9090/tcp (systemd)."),
  ]};
const ctl = (id, title, area, state, extra = {}) => ({id, title, area, state, description: `${title} description`, changes: [`change for ${id}`],
    checks: [], managed: false, available: true, reason: "", warning: "", canUndo: false, recommended: true, ...extra});
window.controlsReply = window.controlsReply || {pending: null, keys: ["alice"], environment: {container: true, virt: "lxc"}, controls: [
    ctl("ssh-defaults", "SSH: safe defaults", "SSH", "on", {managed: true, canUndo: true}),
    ctl("ssh-keys-only", "SSH: keys only", "SSH", "off", {recommended: false, warning: "Accounts with a key: alice."}),
    ctl("fail2ban", "Block repeated failed sign-ins", "Sign-in protection", "off"),
    ctl("kernel", "Kernel protections", "Kernel", "n/a", {available: false, reason: "This is a container: set these on the machine it runs on."}),
    ctl("auditd", "System auditing", "Kernel", "n/a", {available: false, reason: "This is a container.", recommended: false}),
    ctl("lock-empty", "Lock accounts with no password", "Accounts", "on", {available: false, reason: "Every account has a password or is locked."})]};
const rule = (name, priority, direction, action, ports, protocol, source, extra = {}) => ({name, priority, direction, action,
    destinationPorts: ports, protocol, source, sourcePorts: "*", destination: {kind: "any"}, iface: "", description: "", ...extra});
const FW = {installed: true, canInstall: true, firewalld: false, active: true, cockpitPort: 9090, sshPort: 22, timezone: "Etc/UTC",
    interfaces: ["lo", "eth0", "tailscale0"], lockout: false, access: {cockpit: "some", ssh: "anywhere"},
    defaults: {incoming: "deny", outgoing: "allow", routed: "deny", ipv6: true, logging: "low"},
    counters: {available: true, since: Math.floor(Date.now() / 1000) - 3600, hits: {"inbound:ssh": {packets: 1234, bytes: 74040}, "inbound:Limit-2222-tcp": {packets: 7, bytes: 420}}},
    tags: {Tailscale: ["100.64.0.0/10"], PrivateNetworks: ["10.0.0.0/8"], LocalNetwork: ["192.0.2.0/24"]},
    rules: [rule("ssh", 100, "inbound", "allow", "22", "tcp", {kind: "any"}), rule("Limit-2222-tcp", 110, "inbound", "limit", "2222", "tcp", {kind: "any"}),
            rule("AllowTailscaleCockpit", 120, "inbound", "allow", "9090", "tcp", {kind: "tag", tag: "Tailscale"})],
    foreign: [{spec: "route allow in on wg0 out on eth0", route: true, comment: "", fromApp: ""}], ports: [{port: 22, proto: "tcp", process: "sshd", pid: 812, count: 1, user: "root", unit: "ssh.service", command: "sshd: /usr/sbin/sshd -D", description: "SSH: remote sign-in and file copy.", onDemand: false, addresses: ["all"], allowed: "anywhere"}],
    blocked: [{at: NOW - 60, from: "203.0.113.50", to: "192.0.2.10", proto: "tcp", port: "3389", iface: "eth0"}]};
window.stubSpawn = (argv, input, opts) => {
    window.ranCommands.push({ argv, admin: opts.superuser === "require", input });
    if (argv[0] === "curl") return argv[argv.length - 1].includes("api.github.com") ? JSON.stringify({tag_name: "v0.1.0"}) : "0.1.0\n";
    if (argv[0] === "/usr/local/sbin/cockpit-security-runner") {
        const cmd = argv[1];
        if (cmd === "checks") return window.helperMissing ? { fail: "not found", status: 127 } : JSON.stringify(window.checkReply);
        if (cmd === "logs") { window.logArgs = argv.slice(2); return JSON.stringify({timezone: "Etc/UTC", hours: 24, truncated: false, entries: [
            {at: NOW - 300, type: "change", level: "info", title: "Security: log retention changed", message: "by tester", ref: "20261215T101500Z-0a1b2c3d"},
            {at: NOW - 600, type: "signin", level: "warning", title: "Failed sign-in from 203.0.113.9 (SSH)", message: "Failed password for invalid user admin from 203.0.113.9 port 50122 ssh2"},
            {at: NOW - 900, type: "ban", level: "warning", title: "Blocked 203.0.113.9", message: "fail2ban jail sshd"}]}); }
        const req = input ? JSON.parse(input) : null;
        if (cmd === "firewall") return JSON.stringify(FW);
        if (cmd === "firewall-ports") return JSON.stringify({at: NOW, sshPort: 22, ports: [FW.ports[0],
            {port: 80, proto: "tcp", process: "nginx", pid: 1200, count: 3, user: "root", unit: "nginx.service", command: "nginx: master process /usr/sbin/nginx", description: "Web server (nginx).", onDemand: false, addresses: ["all"], allowed: null},
            {port: 9090, proto: "tcp", process: "cockpit", pid: 0, count: 0, user: "root", unit: "cockpit.socket", command: "", description: "Cockpit: this web console.", onDemand: true, addresses: ["all"], allowed: "some"},
            {port: 51820, proto: "udp", process: "", pid: 0, count: 0, user: "", unit: "", command: "", description: "Usually WireGuard.", onDemand: false, addresses: ["192.0.2.10"], allowed: null},
            {port: 7000, proto: "tcp", process: "java", pid: 1800, count: 1, user: "pat", unit: "", command: "/usr/bin/java /srv/app/server.jar", description: "", onDemand: false, addresses: ["all"], allowed: null}]});
        if (cmd === "firewall-rules") FW.pending = {expires: NOW + 60, seconds: 60, changes: ["firewall-rules save"]};
        if (cmd === "firewall-counters-reset") { window.countersReset = true; FW.counters = {available: true, since: Math.floor(Date.now() / 1000), hits: {"inbound:ssh": {packets: 0, bytes: 0}}}; return JSON.stringify(FW.counters); }
        if (cmd === "firewall-confirm" || cmd === "firewall-revert") { (window.changes = window.changes || []).push({c: cmd, req: {}}); delete FW.pending; return JSON.stringify({kept: true}); }
        if (cmd === "firewall-rules") { (window.changes = window.changes || []).push({c: cmd, req}); return JSON.stringify({changed: "done"}); }
        if (cmd === "controls") return JSON.stringify(window.controlsReply);
        if (cmd === "apply" && JSON.parse(input).ids.includes("lockdown")) { window.applied = ["lockdown"]; FW.pending = {expires: NOW + 60, seconds: 60, changes: ["lockdown"]};
            return JSON.stringify({results: [{id: "lockdown", ok: true}], pending: null, firewallPending: FW.pending}); }
        if (cmd === "apply") { window.applied = JSON.parse(input).ids; const ssh = window.applied.some(i => i.startsWith("ssh"));
            window.controlsReply.pending = ssh ? {expires: NOW + 120, seconds: 120, changes: window.applied.filter(i => i.startsWith("ssh"))} : null;
            return JSON.stringify({results: window.applied.map(id => ({id, ok: true})), pending: window.controlsReply.pending}); }
        if (cmd === "undo") { window.undone = JSON.parse(input).id; return JSON.stringify({undone: window.undone, pending: null}); }
        if (cmd === "ssh-keep" || cmd === "ssh-revert") { window.sshAction = cmd; window.controlsReply.pending = null; return JSON.stringify({kept: true}); }
        if (cmd === "log") return JSON.stringify({text: "log retention changed\nBy: tester\n"});
        if (cmd === "logs-info") return JSON.stringify({keepDays: 90, choices: [7, 30, 90, 180, 365, 0], records: 1});
        if (cmd === "about") return JSON.stringify({version: "0.1.0", runner: "/usr/local/sbin/cockpit-security-runner", settings: "/etc/cockpit-security",
            state: "/var/lib/cockpit-security", logs: "/var/log/cockpit-security", timezone: "Etc/UTC", systemd: true, notify: true});
        return JSON.stringify({});
    }
    return "";
};
"""
PAGES = {"overview": "Overview", "controls": "Controls", "firewall": "Firewall", "logs": "Logs", "settings": "Settings"}

with tempfile.TemporaryDirectory() as folder:
    web = Path(folder)
    (web / "base1").mkdir()
    (web / "base1/cockpit.js").write_text((repo / "tests/ui/cockpit-stub.js").read_text())
    (web / "cockpit-security").symlink_to(repo)
    (web / "favicon.ico").write_bytes(b"")

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def end_headers(self):
            # Cockpit's policy: styles and scripts only from files, never added inline (eval is allowed only for the test's own checks).
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-eval'; connect-src 'self' ws: wss:; form-action 'self'; base-uri 'self'; object-src 'none'; font-src 'self' data:; img-src 'self' data:")
            super().end_headers()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(web)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/cockpit-security/index.html"
    errors = []
    with sync_playwright() as p:
        # UI_BROWSER=webkit runs the same checks in Safari's engine.
        browser = p.webkit.launch() if os.environ.get("UI_BROWSER") == "webkit" else \
            p.chromium.launch(channel=os.environ.get("UI_CHANNEL", "chrome"), args=["--no-sandbox"])

        def open_page(setup=""):
            page = browser.new_page(viewport={"width": 1280, "height": 900})
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
            page.on("dialog", lambda d: d.accept())
            page.add_init_script("window.kitTestConfirm = q => { (window.confirmed = window.confirmed || []).push(q.title); return true; };" + setup + SERVER)
            return page

        def changes(page):
            return page.evaluate("window.changes || []")

        def helper_calls(page):
            return [c for c in page.evaluate("window.ranCommands") if c["argv"][0] == "/usr/local/sbin/cockpit-security-runner"]

        page = open_page()
        for n, (name, heading) in enumerate(PAGES.items()):
            page.goto(f"{base}?n={n}#/{name}")
            page.wait_for_selector(f"h1:has-text('{heading}')", timeout=10000)
            assert page.locator(".topbar .brand:has-text('Security')").count() == 1
            assert page.locator(f".topbar .brand:has-text('v{VERSION}')").count() == 1
            # Overview is first in the sidebar, outside any section heading; Logs and Settings are under System.
            assert page.locator(".sidebar > a").first.inner_text().strip() == "Overview"
            assert [t.strip().lower() for t in page.locator(".sidebar .sec").all_inner_texts()] == ["system"], page.locator(".sidebar .sec").all_inner_texts()
            page.wait_for_timeout(300)
            shots(page, name)

        # Overview: the score, the container notice, the checks grouped by area with how to fix them, and filtering.
        page.goto(f"{base}?n=10#/overview")
        page.wait_for_selector(".check-table", timeout=10000)
        assert page.locator(".ck-tile:has-text('Score') :text('60%')").count() == 1
        assert page.locator(".banner:has-text('This server is a container (lxc)')").count() == 1
        assert page.locator(".banner:has-text('2 checks failed')").count() == 1
        assert page.locator(".check-table tr.area-row").count() == 7
        assert page.locator(".check-table .badge:has-text('Host')").count() == 4
        assert page.locator(".check-table .advice:has-text('PasswordAuthentication no')").count() == 1
        assert page.locator(".check-table .advice").count() == 5, "advice only where something needs fixing"
        page.click(".ck-tile:has-text('Firewall')")
        page.wait_for_function("document.querySelectorAll('.check-table tr.area-row').length === 1")
        assert page.locator(".check-table tr.area-row").inner_text().strip() == "Firewall"
        page.select_option("select[aria-label='Show checks']", "attention")
        page.wait_for_function("document.querySelectorAll('.check-table tbody tr:not(.area-row)').length === 5")
        before = len([c for c in helper_calls(page) if c["argv"][1] == "checks"])
        page.click("button:has-text('Check again')")
        page.wait_for_function(f"window.ranCommands.filter(c => c.argv[1] === 'checks').length > {before}", timeout=5000)
        assert all(c["admin"] for c in helper_calls(page)), "every helper call needs administrative access"
        assert not any(c["argv"][1] not in ("checks", "controls", "firewall", "logs", "log", "logs-info", "about") for c in helper_calls(page)), "nothing changes until asked"

        # Fix buttons: Security's own control, or the page that manages it.
        page.goto(f"{base}?n=13#/overview")
        page.wait_for_selector(".check-table .fix", timeout=10000)
        page.click(".check-table button:has-text('Open Firewall')")
        page.wait_for_selector("h1:has-text('Firewall')", timeout=5000)
        page.goto(f"{base}?n=13b#/overview")
        page.wait_for_selector(".check-table .fix", timeout=10000)
        page.click(".check-table button:has-text('Open Updates > Automatic Updates')")
        page.wait_for_function("window.jumped === '/cockpit-updates/schedule'", timeout=5000)
        page.click(".check-table button:has-text('Fix: Block repeated failed sign-ins')")
        page.wait_for_selector(".modal .lock-item", timeout=5000)
        assert page.locator(".modal .lock-item").count() == 1 and page.locator(".modal .lock-item:has-text('change for fail2ban')").count() == 1
        page.click(".modal button:has-text('Apply 1 control')")
        page.wait_for_function("window.applied && window.applied.join() === 'fail2ban'", timeout=5000)
        page.wait_for_selector(".modal", state="detached", timeout=5000)

        # Lock down: Recommended leaves out keys only; Strict adds it, then the SSH changes wait to be kept.
        page.click(".page-head button:has-text('Lock down')")
        page.wait_for_selector(".modal .lock-item", timeout=5000)
        assert page.locator(".modal .lock-item").count() == 2, "only controls that are off and can be applied"
        assert page.locator(".modal .lock-item.on").count() == 1 and page.locator(".modal .lock-item.on:has-text('Block repeated failed sign-ins')").count() == 1
        page.click(".modal button:has-text('Strict')")
        assert page.locator(".modal .lock-item.on").count() == 2 and page.locator(".modal .lock-warn:has-text('alice')").count() == 1
        page.click(".modal button:has-text('Apply 2 controls')")
        page.wait_for_function("window.applied && window.applied.length === 2", timeout=5000)
        assert sorted(page.evaluate("window.applied")) == ["fail2ban", "ssh-keys-only"]
        page.wait_for_selector(".banner.pending:has-text('Keep the SSH changes')", timeout=5000)
        first = page.locator("#ssh-countdown").inner_text()
        page.wait_for_timeout(1500)
        assert page.locator("#ssh-countdown").inner_text() != first, "the countdown runs"
        page.click(".banner.pending button:has-text('Keep changes')")
        page.wait_for_function("window.sshAction === 'ssh-keep'", timeout=5000)
        page.wait_for_selector(".banner.pending", state="detached", timeout=5000)

        # Controls: apply, undo, and why a control can't be applied here.
        page.goto(f"{base}?n=14#/controls")
        page.wait_for_selector(".control-table", timeout=10000)
        assert page.locator(".control-table tbody tr").count() == 6
        assert page.locator(".control-table :text('This is a container: set these on the machine it runs on.')").count() == 1
        assert page.locator(".control-table button:has-text('Undo')").count() == 1
        page.click(".control-table button:has-text('Undo')")
        page.wait_for_function("window.confirmed && window.confirmed.includes('Undo SSH: safe defaults')", timeout=5000)
        page.wait_for_function("window.undone === 'ssh-defaults'", timeout=5000)

        # The emergency lockdown is applied only by itself: it is never in Lock down's list, and applying it opens the
        # Firewall page, where the change is kept within its 60 seconds.
        locked = open_page("""
            window.controlsReply = {pending: null, keys: ["alice"], environment: {container: false}, controls: [
                {id: "fail2ban", title: "Block repeated failed sign-ins", area: "Sign-in protection", state: "off", description: "d", changes: ["c"], checks: [], managed: false, available: true, reason: "", warning: "", canUndo: false, recommended: true, alone: false},
                {id: "lockdown", title: "Emergency lockdown", area: "Firewall", state: "off", description: "Closes this server to everything except Tailscale and Cockpit.", changes: ["Turns off every inbound Allow rule"], checks: [], managed: false, available: true, reason: "", warning: "SSH stops being reachable except over Tailscale.", canUndo: false, recommended: false, alone: true}]};""")
        locked.goto(f"{base}?n=15#/controls")
        locked.wait_for_selector(".control-table", timeout=10000)
        locked.click(".page-head button:has-text('Lock down')")
        locked.wait_for_selector(".modal .lock-item", timeout=5000)
        locked.click(".modal button:has-text('Strict')")
        assert locked.locator(".modal .lock-item").count() == 1 and locked.locator(".modal:has-text('Emergency lockdown')").count() == 0, "never part of Strict"
        locked.click(".modal button:has-text('Cancel')")
        locked.click(".control-table tr:has-text('Emergency lockdown') button:has-text('Apply…')")
        locked.wait_for_selector(".modal .lock-warn:has-text('except over Tailscale')", timeout=5000)
        locked.click(".modal button:has-text('Apply 1 control')")
        locked.wait_for_function("location.hash === '#/firewall'", timeout=10000)
        locked.wait_for_selector(".fw-pending:has-text('Keep these firewall changes?')", timeout=10000)
        assert locked.evaluate("window.applied") == ["lockdown"]
        locked.close()

        # Logs: changes with details, failed sign-ins and blocked addresses, filtered by type.
        page.goto(f"{base}?n=11#/logs")
        page.wait_for_selector(".log-table", timeout=10000)
        assert page.evaluate("window.logArgs") == ["24"]
        assert page.locator(".log-table tbody tr").count() == 3
        page.click(".seg button:has-text('Failed sign-ins')")
        assert page.locator(".log-table tbody tr").count() == 1 and page.locator(".log-table:has-text('203.0.113.9 (SSH)')").count() == 1
        page.click(".seg button:has-text('All')")
        page.click(".linkbtn:has-text('Details')")
        page.wait_for_selector(".modal pre:has-text('By: tester')", timeout=5000)
        page.keyboard.press("Escape")
        page.select_option("select[aria-label='Time']", "168")
        page.wait_for_function("window.logArgs && window.logArgs[0] === '168'", timeout=5000)
        page.wait_for_selector(".ck-logs select:not([disabled])", timeout=5000)

        # A page whose script is missing (an older installer left firewall.js out) says so when its link is clicked.
        missing = browser.new_page(viewport={"width": 1280, "height": 900})
        missing_errors = []
        missing.on("pageerror", lambda e: missing_errors.append(str(e)))  # the 404 itself is expected, script errors aren't
        missing.add_init_script(SERVER)
        missing.route("**/firewall.js", lambda route: route.fulfill(status=404, body=""))
        missing.goto(f"{base}?n=29#/overview")
        missing.wait_for_selector(".sidebar a[href='#/firewall']", timeout=10000)
        missing.click(".sidebar a[href='#/firewall']")
        missing.wait_for_selector(".banner.bad:has-text('firewall.js') >> text=Reinstall Security", timeout=10000)
        assert not missing_errors, missing_errors
        missing.close()

        # Firewall (moved here from Network): rules table, rule editor, rollback, Delete selected and other ufw rules.
        page.goto(f"{base}?n=30#/overview")
        page.wait_for_selector(".sidebar a[href='#/firewall']", timeout=10000)
        page.click(".sidebar a[href='#/firewall']")
        page.wait_for_selector(".fw-table tr:has-text('AllowTailscaleCockpit') >> text=Tailscale", timeout=10000)
        assert page.locator(".fw-table tr:has-text('Limit-2222-tcp') >> text=\"Limit\"").count() == 1
        # Open ports: each with its process and what it is for, and a refresh that reads only the ports again.
        row = page.locator(".open-ports tbody tr")
        assert row.count() == 1 and "PID 812 \u00b7 root \u00b7 ssh.service" in row.first.inner_text() and "SSH: remote sign-in" in row.first.inner_text()
        assert row.first.locator("td").nth(2).get_attribute("title") == "sshd: /usr/sbin/sshd -D", "the program file shows on hover"
        loads = sum(1 for c in helper_calls(page) if c["argv"][1] == "firewall")
        page.locator(".ports-toolbar button:has-text('Refresh')").click()
        page.wait_for_function("document.querySelectorAll('.open-ports tbody tr').length === 5", timeout=10000)
        assert sum(1 for c in helper_calls(page) if c["argv"][1] == "firewall") == loads, "only the ports are read again"
        assert sum(1 for c in helper_calls(page) if c["argv"][1] == "firewall-ports") == 1
        text = [r.inner_text() for r in row.all()]
        assert "nginx \u00d73" in text[1] and "Web server (nginx)." in text[1] and "Blocked" in text[1]
        assert "started by systemd on demand" in text[2] and "cockpit.socket" in text[2] and "Some sources" in text[2]
        assert "No process" in text[3] and "Usually WireGuard." in text[3] and "Not known" in text[4]
        assert "5 open ports, checked" in page.inner_text(".ports-toolbar")
        shots(page, "open-ports", ".open-ports")
        # Match counts per rule (0 for a rule nothing has matched; none for ufw's built-in rules), and a reset.
        assert page.locator(".fw-table tr:has-text('ssh') td.num").first.inner_text() == f"{1234:,}"
        assert page.locator(".fw-table tr:has-text('AllowTailscaleCockpit') td.num").inner_text() == "0"
        assert page.locator(".fw-table tr:has-text('DenyAllInBound') td.num").inner_text() == "—"
        assert page.locator(".fw-counted >> text=Matches: new connections each rule decided since").count() == 1
        page.locator(".fw-toolbar button:text-is('Reset counts')").click()
        page.wait_for_function("window.countersReset === true", timeout=10000)
        assert page.evaluate("window.confirmed.includes('Reset match counts')")
        page.wait_for_function("document.querySelector(\".fw-table td.num\").textContent === '0'", timeout=10000)
        page.locator(".fw-toolbar button:text-is('Add')").click()
        page.select_option(".modal select[aria-label='Service']", "HTTPS")
        page.locator(".modal button:text-is('Add')").click()
        page.wait_for_function("(window.changes || []).some(c => c.c === 'firewall-rules')", timeout=10000)
        page.wait_for_selector(".overlay", state="detached", timeout=10000)
        # Apply with rollback: the change counts down until it is kept.
        page.wait_for_selector(".fw-pending >> text=Keep these firewall changes?", timeout=10000)
        first = int(page.text_content(".fw-pending .fw-secs"))
        page.wait_for_timeout(2200)
        assert 55 <= int(page.text_content(".fw-pending .fw-secs")) < first, "the countdown ticks"
        page.click(".fw-pending button:text-is('Keep changes')")
        page.wait_for_selector(".fw-pending", state="detached", timeout=10000)
        assert any(c["c"] == "firewall-confirm" for c in changes(page))
        # Delete selected: tick two security rules, then one other ufw rule.
        assert page.locator(".fw-toolbar button:has-text('Delete selected')").count() == 0
        page.check(".fw-table input[aria-label='Select ssh']")
        page.check(".fw-table input[aria-label='Select Limit-2222-tcp']")
        page.locator(".fw-toolbar button:has-text('Delete selected (2)')").click()
        page.wait_for_function("(window.changes || []).some(c => c.c === 'firewall-rules' && c.req.op === 'delete' && (c.req.names || []).join() === 'ssh,Limit-2222-tcp')", timeout=10000)
        assert page.evaluate("window.confirmed.includes('Delete 2 rules')")
        page.check(".fw-table input[aria-label='Select all inbound rules shown']")
        assert page.locator(".fw-toolbar button:has-text('Delete selected (3)')").count() == 1
        page.uncheck(".fw-table input[aria-label='Select all inbound rules shown']")
        page.check(".foreign input[aria-label='Select ufw route allow in on wg0 out on eth0']")
        page.locator(".panel button:has-text('Delete selected (1)')").click()
        page.wait_for_function("(window.changes || []).some(c => c.c === 'firewall-rules' && c.req.op === 'delete-other' && (c.req.specs || []).join() === 'route allow in on wg0 out on eth0')", timeout=10000)
        assert page.is_checked("input[aria-label='Confirm changes']")
        # A ufw rule made elsewhere is edited as its command.
        page.click(".foreign tr:has-text('route allow in on wg0') button:text-is('Edit')")
        assert page.input_value(".modal textarea[aria-label='ufw rule']") == "route allow in on wg0 out on eth0"
        page.fill(".modal textarea[aria-label='ufw rule']", "route deny in on wg0 out on eth0")
        page.locator(".modal button:text-is('Save')").click()
        page.wait_for_function("(window.changes || []).some(c => c.req.op === 'edit-other')", timeout=10000)
        edit = [c for c in changes(page) if c["req"].get("op") == "edit-other"][0]["req"]
        assert edit == {"op": "edit-other", "spec": "route allow in on wg0 out on eth0", "newSpec": "route deny in on wg0 out on eth0"}, edit
        # Settings: where things are kept, and the plugins that make the changes.
        page.goto(f"{base}?n=12#/settings")
        page.wait_for_selector(".about-grid:has-text('/var/log/cockpit-security')", timeout=10000)
        assert page.locator("button:has-text('Open Updates > Automatic Updates')").count() == 1
        page.close()

        # On a machine (not a container) there's no container notice and kernel checks count.
        page = open_page("window.onMachine = true;")
        page.goto(f"{base}#/overview")
        page.wait_for_selector(".check-table", timeout=10000)
        assert page.locator(".banner:has-text('container')").count() == 0
        assert page.locator(".check-table .badge:has-text('Host')").count() == 0
        page.close()

        # Without the helper, the page says how to fix it.
        page = open_page("window.helperMissing = true;")
        page.goto(f"{base}#/overview")
        page.wait_for_selector(".banner:has-text('helper isn')", timeout=10000)
        page.close()

        # Without administrative access, nothing is read and the lock screen shows.
        page = open_page("window.limitedAccess = true;")
        page.goto(f"{base}#/overview")
        page.wait_for_selector(".topbar .chip:has-text('Limited access')", timeout=10000)
        page.wait_for_timeout(300)
        assert page.locator(".sidebar").count() == 0 and not helper_calls(page)
        page.close()
        browser.close()
    server.shutdown()
    assert not errors, "\n".join(errors)
print("All 5 Security pages drew without errors; checks, score, filters, Fix buttons, Lock down (Recommended and Strict), the SSH keep countdown, Controls (apply and undo), the Firewall (rules, rollback, Delete selected, other ufw rules), Logs and Settings work.")
