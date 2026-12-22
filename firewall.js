/* Security – the Firewall page: ufw managed like an Azure network security group.
   Moved here from Network in Security 0.3.0 (and to Network from Settings before that); the rules carried over unchanged. */
"use strict";

const state = S;  // the firewall code (from Network) calls the page state "state"

/* ---------- Firewall: ufw managed like an Azure network security group ---------- */
async function loadFirewall() {
    if (state.fwBusy) return;
    state.fwBusy = true; render();
    try { state.fw = await SEC.firewall(); state.fwError = ""; state.fwLoadedAt = state.fwPortsAt = Date.now(); fwCountdown() }
    catch (e) { state.fwError = e.message }
    finally { state.fwBusy = false; render() }
}
/* Only the open ports, read again: quicker than loading the whole firewall. */
async function loadPorts() {
    if (state.fwPortsBusy || !state.fw) return;
    state.fwPortsBusy = true; render();
    try {
        const reply = await SEC.firewallPorts();
        Object.assign(state.fw, { ports: reply.ports, sshPort: reply.sshPort });
        state.fwPortsAt = Date.now();
    } catch (e) { toast(e.message, true) }
    finally { state.fwPortsBusy = false; render() }
}
/* Open ports: the program behind each one, who runs it, what it is for and whether the firewall lets connections in. */
function fwPortsPanel(fw) {
    const program = p => {
        const facts = [p.onDemand ? "started by systemd on demand" : p.pid ? `PID ${p.pid}` : null, p.user || null, p.unit || null].filter(Boolean);
        return h("td", { title: p.command || null },
            h("div", { title: p.process ? null : "The kernel itself listens here (as for NFS and WireGuard), or a program this server can\u2019t see." }, p.process || "No process", p.count > 1 ? h("span", { class: "sub" }, ` \u00d7${p.count}`) : null),
            facts.length ? h("div", { class: "sub" }, facts.join(" \u00b7 ")) : null);
    };
    return panel("Open ports on this server",
        h("div", { class: "toolbar ports-toolbar" },
            h("span", { class: "sub" }, `${fw.ports.length} open port${fw.ports.length === 1 ? "" : "s"}, checked ${new Date(state.fwPortsAt || state.fwLoadedAt || Date.now()).toLocaleTimeString()}`),
            h("span", { class: "spacer" }),
            button(state.fwPortsBusy ? "Checking\u2026" : "Refresh", () => void loadPorts(), { ic: "refresh", disabled: state.fwPortsBusy || state.fwBusy, title: "Read the open ports again" })),
        fw.ports.length ? h("table", { class: "grid ports-table open-ports" },
            h("thead", {}, h("tr", {}, ["Port", "Protocol", "Process", "Description", "Listening on", "Inbound", ""].map(t => h("th", {}, t)))),
            h("tbody", {}, fw.ports.map(p => h("tr", {},
                h("td", { class: "mono" }, String(p.port)), h("td", {}, p.proto.toUpperCase()), program(p),
                h("td", { class: "desc" }, p.description || h("span", { class: "sub" }, "Not known")),
                h("td", { class: "mono" }, p.addresses.join(", ")),
                h("td", {}, !fw.active ? h("span", { class: "sub" }, "Firewall off") : p.allowed === "anywhere" ? badge("Allowed", "ok")
                    : p.allowed === "some" ? badge("Some sources", "info") : badge("Blocked", "bad")),
                h("td", { class: "act" }, p.allowed === "anywhere" ? null : button("Add inbound rule", () => nsgEditor(fw, null, {
                    direction: "inbound", destinationPorts: String(p.port), protocol: p.proto, name: `Allow-${(p.process || "port").replace(/[^A-Za-z0-9_.-]/g, "")}-${p.port}` })))))))
            : h("p", { class: "empty" }, "No programs accept connections from other machines."),
        h("p", { class: "help" }, "Programs listening on this server's network addresses. Hover over a process for its program file. A description starting with \u201cUsually\u201d goes by the port number alone. Docker publishes container ports around ufw, so its rules don't apply to them."));
}
/* Runs a firewall change; a change that would cut off Cockpit is only made after the person confirms it. */
async function fwDo(call, done) {
    state.fwWorking = true; render();
    try {
        let result;
        try { result = await call({}) }
        catch (e) {
            if (!String(e.message).startsWith("LOCKOUT:")) throw e;
            if (!await ask(`${e.message.slice(9)}\n\nOnly continue if you can reach this server another way (a console, or a rule for your own address).`, { title: "You could lose access", label: "Continue anyway", danger: true })) return;
            result = await call({ acceptLockout: true });
        }
        if (done) toast(typeof done === "function" ? done(result) : done);
        await loadFirewall();
    } catch (e) { toast(e.message, true) }
    finally { state.fwWorking = false; render() }
}
/* Apply with rollback: while a change waits to be kept, count down and offer Keep or Undo; at zero the server undoes it. */
function fwSecondsLeft() {
    const p = state.fw?.pending;
    return p ? Math.max(0, p.seconds - Math.floor((Date.now() - (state.fwLoadedAt || Date.now())) / 1000)) : 0;
}
function fwCountdown() {
    clearInterval(state.fwTimer);
    if (!state.fw?.pending) return;
    state.fwTimer = setInterval(() => {
        if (!fwSecondsLeft()) { clearInterval(state.fwTimer); setTimeout(() => void loadFirewall(), 3000) }
        const n = document.querySelector(".fw-pending .fw-secs");
        if (n) n.textContent = String(fwSecondsLeft()); else render();
    }, 1000);
}
function fwPendingBanner(fw) {
    if (!fw.pending) return null;
    const left = fwSecondsLeft();
    return h("div", { class: "note warn fw-pending", role: "alert" },
        h("div", { class: "fw-pending-text" }, h("strong", {}, "Keep these firewall changes?"), " ",
            left ? ["They'll be undone in ", h("span", { class: "fw-secs" }, String(left)), " seconds unless you keep them, so a change that cuts off this page puts itself back."]
                : "The time ran out, so the changes are being undone."),
        h("div", { class: "row-actions" },
            button("Undo now", () => void fwDo(() => SEC.firewallRevert(), "Undid the firewall changes."), { disabled: state.fwWorking || !left }),
            button("Keep changes", () => void fwDo(() => SEC.firewallConfirm(), "Kept the firewall changes."), { kind: "primary", disabled: state.fwWorking || !left })));
}
const SERVICES = [["Custom", "", "any"], ["SSH", "22", "tcp"], ["HTTP", "80", "tcp"], ["HTTPS", "443", "tcp"], ["Cockpit", "9090", "tcp"],
    ["DNS", "53", "any"], ["RDP", "3389", "tcp"], ["SMB", "445", "tcp"], ["NFS", "2049", "tcp"], ["MySQL", "3306", "tcp"],
    ["PostgreSQL", "5432", "tcp"], ["Redis", "6379", "tcp"], ["Plex", "32400", "tcp"], ["Emby / Jellyfin", "8096", "tcp"],
    ["qBittorrent", "8080", "tcp"], ["WireGuard", "51820", "udp"], ["Tailscale (direct)", "41641", "udp"]];
const TAG_LABELS = { Tailscale: "Tailscale", PrivateNetworks: "Private networks", LocalNetwork: "Local network" };
const endpointText = e => e.kind === "any" ? "Any" : e.kind === "tag" ? h("span", {}, TAG_LABELS[e.tag] || e.tag, h("span", { class: "sub" }, " (tag)"))
    : h("span", { class: "mono", title: e.addresses.join("\n") }, e.addresses[0], e.addresses.length > 1 ? h("span", { class: "sub" }, ` +${e.addresses.length - 1}`) : "");
const ACTIONS = { allow: ["Allow", "ok"], deny: ["Deny", "bad"], reject: ["Reject", "bad"], limit: ["Limit", "ok"] };
const actionBadge = a => badge(...(ACTIONS[a] || ACTIONS.deny));
function defaultRules(fw, direction) {
    const d = fw.defaults;
    const rows = direction === "inbound"
        ? [[65000, "AllowLoopback", "Any", "Any", "This server (lo)", "Any", "allow", "Traffic within this server."],
           [65001, "AllowReplies", "Any", "Any", "Any", "Any", "allow", "Replies to connections this server made, and parts of connections already allowed."],
           [65002, "AllowICMP", "Any", "ICMP", "Any", "Any", "allow", "Ping and network error messages (ufw's before.rules)."],
           [65500, d.incoming === "allow" ? "AllowAllInBound" : "DenyAllInBound", "Any", "Any", "Any", "Any", d.incoming, "Everything not matched above. Change it under Settings."]]
        : [[65000, "AllowLoopback", "Any", "Any", "Any", "This server (lo)", "allow", "Traffic within this server."],
           [65001, "AllowReplies", "Any", "Any", "Any", "Any", "allow", "Replies to connections that were allowed in."],
           [65500, d.outgoing === "allow" ? "AllowAllOutBound" : "DenyAllOutBound", "Any", "Any", "Any", "Any", d.outgoing, "Everything not matched above. Change it under Settings."]];
    return rows.map(([p, name, port, proto, src, dst, action, note]) => h("tr", { class: "default-rule", title: note },
        h("td", { class: "sel" }),
        h("td", { class: "mono" }, String(p)), h("td", { title: name }, h("div", {}, name), h("div", { class: "sub" }, "Default rule")), h("td", { class: "mono" }, portText(port, proto)),
        h("td", {}, src), h("td", {}, dst), h("td", {}, actionBadge(action === "reject" ? "deny" : action)),
        h("td", { class: "num sub", title: "ufw's built-in rules aren't counted here" }, "—"), h("td", { class: "act" })));
}
/* Matches: new connections a rule decided, from the kernel's counters. */
function hitsCell(fw, r) {
    const c = fw.counters;
    if (!c || !c.available || r.enabled === false || !fw.active) return h("td", { class: "num sub" }, "—");
    const hit = c.hits[`${r.direction}:${r.name}`] || { packets: 0, bytes: 0 };
    return h("td", { class: "num", title: `${hit.packets.toLocaleString()} new connection${hit.packets === 1 ? "" : "s"}, ${formatBytes(hit.bytes)}` },
        hit.packets.toLocaleString());
}
function formatBytes(n) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++ }
    return `${i ? n.toFixed(1) : n} ${units[i]}`;
}
/* Port and protocol in one column: 22/TCP, Any/UDP, ICMP, Any. */
function portText(ports, protocol) {
    const port = ports === "*" || ports === "Any" ? "Any" : ports;
    const proto = protocol === "any" || protocol === "Any" ? "" : protocol.toUpperCase();
    return proto === "ICMP" ? "ICMP" : proto ? `${port}/${proto}` : port;
}
/* Rows chosen for Delete selected: security rules by direction and name, other ufw rules by their spec. */
const fwPicked = () => state.fwPick || (state.fwPick = new Set());
const otherPicked = () => state.fwOtherPick || (state.fwOtherPick = new Set());
const pickBox = (set, key, label, onchange) => h("input", { type: "checkbox", class: "pick", "aria-label": label, checked: set.has(key),
    disabled: state.fwWorking, onchange: e => { if (e.target.checked) set.add(key); else set.delete(key); onchange?.(); render() } });
const pickAll = (set, keys, label) => h("input", { type: "checkbox", class: "pick", "aria-label": label, disabled: state.fwWorking || !keys.length,
    checked: keys.length > 0 && keys.every(k => set.has(k)), onchange: e => { keys.forEach(k => e.target.checked ? set.add(k) : set.delete(k)); render() } });
async function deleteSelectedRules(fw, direction) {
    const names = fw.rules.filter(r => r.direction === direction && fwPicked().has(`${direction}:${r.name}`)).map(r => r.name);
    if (!names.length) return;
    if (!await ask(`${names.length} ${direction} rule${names.length === 1 ? "" : "s"} will be deleted: ${names.join(", ")}.`,
        { title: `Delete ${names.length} rule${names.length === 1 ? "" : "s"}`, label: "Delete", danger: true })) return;
    await fwDo(extra => SEC.firewallRules({ op: "delete", names, ...extra }), `Deleted ${names.length} rule${names.length === 1 ? "" : "s"}.`);
    names.forEach(n => fwPicked().delete(`${direction}:${n}`));
    render();
}
async function deleteSelectedOther(fw) {
    const specs = fw.foreign.map(r => r.spec).filter(s => otherPicked().has(s));
    if (!specs.length) return;
    if (!await ask(specs.map(s => `ufw ${s}`).join("\n"), { title: `Delete ${specs.length} ufw rule${specs.length === 1 ? "" : "s"}`, label: "Delete", danger: true })) return;
    await fwDo(extra => SEC.firewallRules({ op: "delete-other", specs, ...extra }), `Deleted ${specs.length} ufw rule${specs.length === 1 ? "" : "s"}.`);
    specs.forEach(s => otherPicked().delete(s));
    render();
}
function nsgRow(fw, r) {
    const busy = state.fwWorking;
    const del = async () => {
        if (!await ask(`The ${r.direction} rule ${r.name} (priority ${r.priority}) is deleted.`, { title: `Delete ${r.name}`, label: "Delete", danger: true })) return;
        void fwDo(extra => SEC.firewallRules({ op: "delete", name: r.name, ...extra }), `Deleted ${r.name}.`);
    };
    const off = r.enabled === false;
    const toggle = () => void fwDo(extra => SEC.firewallRules({ op: "toggle", name: r.name, enabled: off, ...extra }),
        `${off ? "Enabled" : "Disabled"} ${r.name}.`);
    return h("tr", { class: `${off ? "paused" : ""} ${fwPicked().has(`${r.direction}:${r.name}`) ? "picked" : ""}` },
        h("td", { class: "sel" }, pickBox(fwPicked(), `${r.direction}:${r.name}`, `Select ${r.name}`)),
        h("td", { class: "mono" }, String(r.priority)),
        h("td", { title: r.name }, h("div", { class: "name" }, r.name), r.description ? h("div", { class: "sub", title: r.description }, r.description) : null,
            r.iface || r.log ? h("div", { class: "sub" }, [r.iface ? `on ${r.iface}` : "", r.log ? (r.log === "log" ? "logs new connections" : "logs all packets") : ""].filter(Boolean).join(" · ")) : null),
        h("td", { class: "mono" }, portText(r.destinationPorts, r.protocol), r.sourcePorts !== "*" ? h("div", { class: "sub" }, `from port ${r.sourcePorts}`) : null),
        h("td", {}, endpointText(r.source)), h("td", {}, endpointText(r.destination)),
        h("td", {}, off ? badge("Disabled") : actionBadge(r.action)),
        hitsCell(fw, r),
        h("td", { class: "act" }, h("div", { class: "row-actions fw-actions" },
            button("Edit", () => nsgEditor(fw, r), { disabled: busy }),
            button(off ? "Enable" : "Disable", toggle, { disabled: busy }),
            button("Delete", del, { kind: "danger", disabled: busy }))));
}
function nsgMatches(r, q) {
    if (!q) return true;
    const text = [r.name, r.description, r.destinationPorts, r.protocol, r.action, r.iface, r.source.tag, r.destination.tag,
        ...(r.source.addresses || []), ...(r.destination.addresses || [])].join(" ").toLowerCase();
    return text.includes(q.toLowerCase());
}
function firewallPage() {
    const fw = state.fw;
    if (!fw) return [title("Firewall", "Network security rules for this server, applied with ufw."),
        state.fwError ? note("bad", state.fwError) : h("p", {}, state.fwBusy ? "Loading the firewall…" : "")];
    if (!fw.installed) return [title("Firewall", "Network security rules for this server, applied with ufw."),
        panel("ufw isn't installed", h("p", {}, "This page manages ufw (Uncomplicated Firewall), Ubuntu's standard firewall. Installing it doesn't turn it on."),
            fw.firewalld ? note("warn", "firewalld is running. Use one firewall only: manage firewalld in Cockpit's Networking page instead.") : null,
            h("div", { class: "toolbar" }, fw.canInstall ? button(state.fwWorking ? "Installing…" : "Install ufw",
                () => void fwDo(() => SEC.firewallInstall(), "Installed ufw."), { kind: "primary", disabled: state.fwWorking || fw.firewalld })
                : h("span", { class: "sub" }, "Install it with your package manager.")))];
    const direction = state.fwDirection;
    const rules = fw.rules.filter(r => r.direction === direction);
    const shown = rules.filter(r => nsgMatches(r, state.fwSearch));
    const shownKeys = shown.map(r => `${direction}:${r.name}`);
    const pickedHere = rules.filter(r => fwPicked().has(`${direction}:${r.name}`)).length;
    const otherKeys = fw.foreign.map(r => r.spec);
    const otherPickedCount = otherKeys.filter(k => otherPicked().has(k)).length;
    const count = d => fw.rules.filter(r => r.direction === d).length;
    const offCount = d => fw.rules.filter(r => r.direction === d && r.enabled === false).length;
    const turnOn = () => {
        const keep = [];
        const ask = [];
        if (!fw.access.cockpit) ask.push(["cockpit", `Add an inbound rule allowing Cockpit (port ${fw.cockpitPort}/tcp) from anywhere`]);
        if (!fw.access.ssh) ask.push(["ssh", `Add an inbound rule allowing SSH (port ${fw.sshPort}/tcp) from anywhere`]);
        const boxes = ask.map(([k, label]) => h("label", { class: "check" }, h("input", { type: "checkbox", value: k, checked: true }), " ", label));
        modal("Turn the firewall on", h("div", {},
            h("p", {}, `Incoming connections will be ${fw.defaults.incoming === "allow" ? "allowed" : "blocked"} unless a rule says otherwise, and the rules below apply in priority order.`),
            ask.length ? [h("p", {}, h("strong", {}, "Keep access to this server:")), ...boxes,
                h("p", { class: "help" }, "Without a rule for Cockpit you'd lose this page once your current connection ends.")]
                : h("p", { class: "help" }, "Rules already allow Cockpit and SSH.")),
            "Turn on", async () => {
                await fwDo(extra => SEC.firewallEnable({ keep: boxes.map(b => b.querySelector("input")).filter(i => i.checked).map(i => i.value), ...extra }),
                    r => r.added.length ? `The firewall is on. Added: ${r.added.join(", ")}.` : "The firewall is on.");
            });
    };
    const resetCounts = async () => {
        if (!await ask("Every security rule's match count goes back to 0 and counting starts again now. Rules are not changed.", { title: "Reset match counts", label: "Reset counts" })) return;
        state.fwWorking = true; render();
        try { fw.counters = await SEC.firewallCountersReset(); toast("Match counts reset.") }
        catch (e) { toast(e.message, true) }
        finally { state.fwWorking = false; render() }
    };
    const turnOff = async () => {
        if (!await ask("All traffic is allowed until it is turned on again. The rules are kept.", { title: "Turn the firewall off", label: "Turn off", danger: true })) return;
        void fwDo(() => SEC.firewallDisable(), "The firewall is off. Rules are kept.");
    };
    return [
        title("Firewall", "Inbound and outbound security rules for this server, checked in priority order like an Azure network security group, and applied with ufw."),
        state.fwError ? note("bad", state.fwError) : null,
        fwPendingBanner(fw),
        fw.firewalld ? note("warn", "firewalld is also running. Two firewalls give confusing results: turn one off.") : null,
        fw.active && fw.lockout ? note("bad", `No inbound rule allows Cockpit's port ${fw.cockpitPort}. New connections to Cockpit are blocked; add a rule.`) : null,
        /* The same status tiles as the Overview page. */
        Kit.tiles([
            { icon: icon("shield"), color: fw.active ? "green" : "red", label: "Firewall", value: fw.active ? "On" : "Off",
              sub: `Logging ${fw.defaults.logging}${fw.defaults.ipv6 ? " · IPv6 on" : " · IPv6 off"}` },
            { icon: icon("download"), color: "blue", label: "Inbound rules", value: String(count("inbound")),
              sub: `default ${fw.defaults.incoming === "allow" ? "Allow" : "Deny"}${offCount("inbound") ? ` · ${offCount("inbound")} disabled` : ""}`,
              onclick: () => { state.fwDirection = "inbound"; render() } },
            { icon: icon("upload"), color: "violet", label: "Outbound rules", value: String(count("outbound")),
              sub: `default ${fw.defaults.outgoing === "allow" ? "Allow" : "Deny"}${offCount("outbound") ? ` · ${offCount("outbound")} disabled` : ""}`,
              onclick: () => { state.fwDirection = "outbound"; render() } },
            { icon: icon("globe"), color: "teal", label: "Open ports", value: String(fw.ports.length), sub: "listening" },
            { icon: icon("warn"), color: fw.blocked.length ? "amber" : "slate", label: "Recently blocked", value: String(fw.blocked.length),
              sub: fw.blocked.length ? `last from ${fw.blocked[0].from}` : fw.defaults.logging === "off" ? "logging is off" : "none logged" }], "Status"),
        h("div", { class: "fw-switch-row" },
            h("span", { class: "sub" }, fw.active ? "The firewall is on: rules below apply in priority order."
                : "The firewall is off: all traffic is allowed. You can set up rules first and turn it on when they're ready."),
            fw.active ? button("Turn off", turnOff, { disabled: state.fwWorking })
                : button(state.fwWorking ? "Working…" : "Turn on", turnOn, { kind: "primary", disabled: state.fwWorking })),
        panel("Security rules",
            h("div", { class: "toolbar fw-toolbar" },
                h("div", { class: "seg" }, [["inbound", "Inbound"], ["outbound", "Outbound"]].map(([d, l]) =>
                    button(`${l} (${count(d)})`, () => { state.fwDirection = d; render() }, { kind: d === direction ? "on" : "" }))),
                h("input", { type: "search", placeholder: "Filter rules", value: state.fwSearch, "aria-label": "Filter rules",
                    oninput: e => { state.fwSearch = e.target.value; render(); const i = document.querySelector("input[aria-label='Filter rules']"); i?.focus(); i?.setSelectionRange(i.value.length, i.value.length) } }),
                h("span", { class: "spacer" }),
                button("Reset counts", resetCounts, { disabled: state.fwWorking || !fw.active || !fw.counters?.available }),
                button(state.fwBusy ? "Loading…" : "Refresh", () => void loadFirewall(), { disabled: state.fwBusy }),
                button("Import", () => fwImport(fw), { disabled: state.fwWorking }),
                button("Export", () => fwExport(fw), { disabled: !fw.rules.length }),
                pickedHere ? button(`Delete selected (${pickedHere})`, () => void deleteSelectedRules(fw, direction), { kind: "danger", disabled: state.fwWorking }) : null,
                button("Add", () => nsgEditor(fw, null, { direction }), { kind: "primary", disabled: state.fwWorking })),
            h("table", { class: "grid fw-table" },
                h("colgroup", {}, h("col", { class: "c-sel" }), h("col", { class: "c-prio" }), h("col"), h("col", { class: "c-port" }),
                    h("col", { class: "c-end" }), h("col", { class: "c-end" }), h("col", { class: "c-action" }), h("col", { class: "c-hits" }), h("col", { class: "c-fwact" })),
                h("thead", {}, h("tr", {}, h("th", { class: "sel" }, pickAll(fwPicked(), shownKeys, `Select all ${direction} rules shown`)),
                    ...["Priority", "Name", "Port", "Source", "Destination", "Action", "Matches", ""].map(t => h("th", { class: t === "Matches" ? "num" : null }, t)))),
                h("tbody", {}, shown.map(r => nsgRow(fw, r)),
                    !rules.length ? h("tr", {}, h("td", { colspan: 9, class: "empty" }, `No ${direction} rules yet. Add makes one.`)) : null,
                    state.fwSearch ? null : defaultRules(fw, direction))),
            fw.active ? h("p", { class: "help fw-counted" }, !fw.counters?.available
                ? "Match counts aren't available: the kernel's rules don't line up with ufw's files. Reload the firewall to count again."
                : `Matches: new connections each rule decided since ${new Date(fw.counters.since * 1000).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })}. Counting starts again when the server restarts, the firewall changes, or Reset counts is used.`) : null,
            h("p", { class: "help" }, "Rules are checked from the lowest priority number up; the first enabled rule that matches decides; disabled rules are kept but not applied. Each rule becomes one or more ufw rules (labelled nsg:NAME), applied in that order. The default rules (65000 and up) are built into ufw.")),
        fw.foreign.length ? panel("Other ufw rules",
            h("p", {}, `${fw.foreign.length} ufw rule${fw.foreign.length === 1 ? " was" : "s were"} made outside this page. They're kept, and checked after the security rules.`),
            fw.foreign.length > 1 || otherPickedCount ? h("div", { class: "toolbar" },
                h("label", { class: "check" }, pickAll(otherPicked(), otherKeys, "Select all other ufw rules"), " Select all"),
                h("span", { class: "spacer" }),
                otherPickedCount ? button(`Delete selected (${otherPickedCount})`, () => void deleteSelectedOther(fw), { kind: "danger", disabled: state.fwWorking }) : null) : null,
            h("table", { class: "grid ports-table foreign" }, h("tbody", {}, fw.foreign.map(r => h("tr", { class: otherPicked().has(r.spec) ? "picked" : "" },
                h("td", { class: "sel" }, pickBox(otherPicked(), r.spec, `Select ufw ${r.spec}`)),
                h("td", { class: "mono" }, `ufw ${r.spec}`), h("td", {}, r.route ? h("span", { class: "sub" }, "Routed (forwarding)") : r.fromApp ? h("span", { class: "sub" }, "Uses an application profile as the source") : ""),
                h("td", { class: "act" }, h("div", { class: "row-actions" },
                    button("Edit", () => otherRuleEditor(r), { disabled: state.fwWorking }),
                    button("Delete", async () => {
                        if (!await ask(`ufw ${r.spec}`, { title: "Delete this ufw rule", label: "Delete", danger: true })) return;
                        void fwDo(extra => SEC.firewallRules({ op: "delete-other", spec: r.spec, ...extra }), "Deleted the ufw rule.");
                    }, { kind: "danger", disabled: state.fwWorking }))))))),
            h("div", { class: "toolbar" }, button("Import as security rules", async () => {
                if (!await ask(`Turn ${fw.foreign.length} ufw rules into security rules (priorities after the existing ones, same order), so you can edit them here? Traffic is handled the same way afterwards.`)) return;
                void fwDo(extra => SEC.firewallRules({ op: "import", ...extra }), r => `Done: ${r.changed}.`);
            }, { disabled: state.fwWorking })),
            h("p", { class: "help" }, "Import keeps each rule's action (including Limit and Reject), logging and order; application profiles become their ports. Routed (forwarding) rules can't be security rules and stay here, where they can be edited or deleted.")) : null,
        fwPortsPanel(fw),
        fw.blocked.length ? panel("Recently blocked",
            h("table", { class: "grid ports-table" },
                h("thead", {}, h("tr", {}, ["When", "From", "To port", "Protocol", "Interface"].map(t => h("th", {}, t)))),
                h("tbody", {}, fw.blocked.slice(0, 20).map(b => h("tr", {}, h("td", {}, whenText(b.at)), h("td", { class: "mono" }, b.from),
                    h("td", { class: "mono" }, b.port || "—"), h("td", {}, (b.proto || "").toUpperCase()), h("td", { class: "mono" }, b.iface))))),
            h("p", { class: "help" }, "From the kernel log, when logging is on.")) : null,
        fwSettingsPanel(fw),
    ];
}
function fwSettingsPanel(fw) {
    const choose = (label, value, options) => h("select", { "aria-label": label }, options.map(([v, l]) => h("option", { value: v, selected: v === value }, l)));
    const incoming = choose("Default inbound", fw.defaults.incoming, [["deny", "Deny (recommended)"], ["reject", "Reject (refuse at once)"], ["allow", "Allow"]]);
    const outgoing = choose("Default outbound", fw.defaults.outgoing, [["allow", "Allow (recommended)"], ["deny", "Deny"], ["reject", "Reject"]]);
    const routed = choose("Default routed", fw.defaults.routed, [["deny", "Deny"], ["reject", "Reject"], ["allow", "Allow (for routers and VPN exit nodes)"]]);
    const logging = choose("Logging", fw.defaults.logging, [["off", "Off"], ["low", "Low (blocked connections)"], ["medium", "Medium"], ["high", "High"], ["full", "Full"]]);
    const confirm = h("label", { class: "check" }, h("input", { type: "checkbox", "aria-label": "Confirm changes", checked: fw.options?.confirmChanges !== false }),
        " Undo changes after 60 seconds unless I keep them");
    const row = (label, control, help) => h("div", { class: "frow" }, h("label", { class: "lbl" }, label), h("div", { class: "ctl" }, control, help ? h("span", { class: "help" }, help) : null));
    return panel("Settings",
        h("div", { class: "form" },
            row("Default inbound", incoming, "Rule 65500: what happens to incoming connections no rule matches."),
            row("Default outbound", outgoing, "Rule 65500 for outbound."),
            row("Routed traffic", routed, "Traffic this server forwards between networks."),
            row("Logging", logging, "Logged connections show under Recently blocked."),
            row("Safety", confirm, "While the firewall is on, each change has to be kept within 60 seconds, or it is put back. If a change cuts off this page, wait a minute and it undoes itself.")),
        h("div", { class: "toolbar" }, button("Save", () => void fwDo(extra => SEC.firewallSettings({ incoming: incoming.value, outgoing: outgoing.value,
            routed: routed.value, logging: logging.value, confirmChanges: confirm.querySelector("input").checked, ...extra }), r => r.changed.length ? "Saved the firewall settings." : "Nothing changed."),
            { kind: "primary", disabled: state.fwWorking })));
}
/* Export: the security rules and default settings as a JSON file. */
function fwExport(fw) {
    const strip = r => ({ name: r.name, priority: r.priority, direction: r.direction, action: r.action, protocol: r.protocol,
        source: r.source, sourcePorts: r.sourcePorts, destination: r.destination, destinationPorts: r.destinationPorts,
        iface: r.iface || "", description: r.description || "", enabled: r.enabled !== false, log: r.log || "" });
    const data = { format: "cockpit-settings-firewall", version: 1, exported: new Date().toISOString(),
        defaults: { incoming: fw.defaults.incoming, outgoing: fw.defaults.outgoing, routed: fw.defaults.routed, logging: fw.defaults.logging },
        rules: fw.rules.map(strip) };
    const blob = new Blob([JSON.stringify(data, null, 2) + "\n"], { type: "application/json" });
    const link = h("a", { href: URL.createObjectURL(blob), download: `firewall-rules-${new Date().toISOString().slice(0, 10)}.json` });
    document.body.append(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 5000);
    toast(`Exported ${data.rules.length} rules.`);
}

/* Azure NSG rules (az network nsg rule list, an NSG's JSON or an ARM template) as security rules here. */
function fromAzure(items) {
    const rules = [], skipped = [];
    const endpoint = (one, many) => {
        const list = (many && many.length ? many : [one]).filter(Boolean);
        if (!list.length || list.some(x => ["*", "Any", "Internet", "0.0.0.0/0"].includes(x))) return { kind: "any" };
        if (list.some(x => x === "VirtualNetwork")) return list.length === 1 ? { kind: "tag", tag: "LocalNetwork" } : null;
        if (list.some(x => !/^[0-9a-fA-F:.]+(\/\d+)?$/.test(x))) return null;
        return { kind: "ip", addresses: list };
    };
    const ports = (one, many) => { const list = (many && many.length ? many : [one]).filter(Boolean); return !list.length || list.includes("*") ? "*" : list.join(",") };
    for (const item of items) {
        const p = item.properties || item;
        const name = String(item.name || p.name || "").replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 80);
        const protocol = String(p.protocol || "*").toLowerCase();
        const source = endpoint(p.sourceAddressPrefix, p.sourceAddressPrefixes);
        const destination = endpoint(p.destinationAddressPrefix, p.destinationAddressPrefixes);
        if (!["*", "tcp", "udp"].includes(protocol)) { skipped.push(`${name}: protocol ${p.protocol} isn't supported by ufw rules`); continue }
        if (!source || !destination) { skipped.push(`${name}: uses a service tag or application security group that has no meaning here`); continue }
        rules.push({ name, priority: Number(p.priority), direction: String(p.direction).toLowerCase() === "outbound" ? "outbound" : "inbound",
            action: String(p.access).toLowerCase() === "deny" ? "deny" : "allow", protocol: protocol === "*" ? "any" : protocol,
            source, sourcePorts: ports(p.sourcePortRange, p.sourcePortRanges), destination,
            destinationPorts: ports(p.destinationPortRange, p.destinationPortRanges), iface: "", description: String(p.description || "Imported from Azure").slice(0, 140), enabled: true });
    }
    return { rules, skipped };
}
function readRulesFile(text) {
    let data;
    try { data = JSON.parse(text) } catch (_) { throw new Error("The file isn't JSON.") }
    if (data?.format === "cockpit-settings-firewall") return { kind: "Cockpit Settings", rules: data.rules || [], defaults: data.defaults || null, skipped: [] };
    const azure = Array.isArray(data) ? data
        : data?.properties?.securityRules || data?.securityRules
        || (data?.resources || []).flatMap(r => r.properties?.securityRules || []);
    if (Array.isArray(azure) && azure.length && azure.every(x => (x.properties || x).access)) return { kind: "Azure NSG", defaults: null, ...fromAzure(azure) };
    throw new Error("This isn't a firewall export from here or a list of Azure NSG security rules.");
}
function fwImport(fw) {
    const file = h("input", { type: "file", accept: ".json,application/json", "aria-label": "Rules file" });
    const preview = h("div", { class: "fw-import-preview" }, h("p", { class: "help" }, "Choose a file exported from this page on any server, or Azure NSG rules (az network nsg rule list -o json, an NSG's JSON, or an ARM template)."));
    const mode = h("select", { "aria-label": "Import mode" }, h("option", { value: "merge" }, "Add to the existing rules (a rule with the same name is replaced)"),
        h("option", { value: "replace" }, "Replace all the existing rules"));
    const withDefaults = h("input", { type: "checkbox" });
    const defaultsRow = h("label", { class: "check", hidden: true }, withDefaults, " Also use the file's default settings (default inbound, outbound, routed and logging)");
    let parsed = null;
    file.addEventListener("change", async () => {
        parsed = null;
        try {
            const f = file.files[0];
            if (!f) return;
            if (f.size > 1024 * 1024) throw new Error("The file is larger than 1 MB.");
            parsed = readRulesFile(await f.text());
            defaultsRow.hidden = !parsed.defaults;
            preview.replaceChildren(
                h("p", {}, h("strong", {}, `${parsed.rules.length} rule${parsed.rules.length === 1 ? "" : "s"}`), ` from ${parsed.kind.startsWith("A") ? "an" : "a"} ${parsed.kind} file.`),
                parsed.rules.length ? h("table", { class: "grid ports-table" }, h("thead", {}, h("tr", {}, ["Priority", "Name", "Direction", "Port", "Source", "Action"].map(t => h("th", {}, t)))),
                    h("tbody", {}, parsed.rules.slice(0, 50).map(r => h("tr", {}, h("td", { class: "mono" }, String(r.priority)), h("td", {}, r.name),
                        h("td", {}, r.direction), h("td", { class: "mono" }, r.destinationPorts === "*" ? "Any" : r.destinationPorts),
                        h("td", {}, endpointText(r.source)), h("td", {}, r.enabled === false ? badge("Disabled") : actionBadge(r.action)))))) : null,
                parsed.skipped.length ? note("warn", `${parsed.skipped.length} rule${parsed.skipped.length === 1 ? " is" : "s are"} left out: `, parsed.skipped.join("; ")) : null);
        } catch (e) { preview.replaceChildren(note("bad", e.message)) }
    });
    const row = (label, ...control) => h("div", { class: "frow" }, h("label", { class: "lbl" }, label), h("div", { class: "ctl" }, ...control));
    modal("Import security rules", h("div", { class: "form" }, row("File", file), row("", preview), row("How", mode), row("", defaultsRow)), "Import", async () => {
        if (!parsed || !parsed.rules.length) throw new Error("Choose a file with rules first.");
        if (mode.value === "replace" && !await ask(`All ${fw.rules.length} existing rules are replaced with the ${parsed.rules.length} in the file.`, { title: "Replace all rules", label: "Replace", danger: true })) throw new Error("Not imported.");
        const send = extra => SEC.firewallRules({ op: "load", mode: mode.value, rules: parsed.rules, ...extra });
        let result;
        try { result = await send({}) }
        catch (e) {
            if (!String(e.message).startsWith("LOCKOUT:")) throw e;
            if (!await ask(`${e.message.slice(9)}\n\nOnly continue if you can reach this server another way.`, { title: "You could lose access", label: "Continue anyway", danger: true })) throw new Error("Not imported.");
            result = await send({ acceptLockout: true });
        }
        if (withDefaults.checked && parsed.defaults) await SEC.firewallSettings({ ...parsed.defaults, acceptLockout: true });
        toast(`Done: ${result.changed}.`);
        await loadFirewall();
    });
}

/* Add or edit a security rule, laid out like Azure's "Add inbound security rule". */
function nsgEditor(fw, r, preset = {}) {
    const v = r || { direction: preset.direction || "inbound", action: "allow", protocol: preset.protocol || "any",
        source: { kind: "any" }, destination: { kind: "any" }, sourcePorts: "*", destinationPorts: preset.destinationPorts || "", iface: "", description: "" };
    const direction = v.direction;
    const taken = fw.rules.filter(x => x.direction === direction && x.name !== r?.name).map(x => x.priority);
    const nextPriority = r ? r.priority : (() => { let p = Math.max(90, ...taken) + 10; if (p > 4096) p = [...Array(3997).keys()].map(i => i + 100).find(x => !taken.includes(x)) || 4096; return p })();
    const row = (label, ...control) => h("div", { class: "frow" }, h("label", { class: "lbl" }, label), h("div", { class: "ctl" }, ...control));
    const seg = (label, value, options, onchange) => {
        const box = h("div", { class: "seg", role: "radiogroup", "aria-label": label });
        box.value = value;
        const draw = () => box.querySelectorAll("button").forEach(b => b.classList.toggle("on", b.dataset.v === box.value));
        box.append(...options.map(([val, text]) => h("button", { type: "button", class: "btn", "data-v": val, onclick: () => { box.value = val; draw(); onchange?.() } }, text)));
        draw();
        return box;
    };
    const endpoint = (label, e, tags) => {
        const kind = seg(label, e.kind, [["any", "Any"], ["ip", "IP addresses"], ...(tags ? [["tag", "Service tag"]] : [])], () => show());
        const addresses = h("textarea", { rows: 2, class: "mono", placeholder: "192.0.2.10, 198.51.100.0/24", "aria-label": `${label} IP addresses` }, (e.addresses || []).join(", "));
        const tag = h("select", { "aria-label": `${label} service tag` }, Object.entries(TAG_LABELS).map(([k, l]) =>
            h("option", { value: k, selected: e.tag === k }, `${l} (${(fw.tags[k] || []).join(", ") || "none found"})`)));
        const ipRow = row(`${label} IP addresses/CIDR ranges`, addresses);
        const tagRow = row(`${label} service tag`, tag);
        const show = () => { ipRow.hidden = kind.value !== "ip"; tagRow.hidden = kind.value !== "tag" };
        show();
        return { rows: [row(label, kind), ipRow, tagRow],
                 value: () => kind.value === "ip" ? { kind: "ip", addresses: addresses.value } : kind.value === "tag" ? { kind: "tag", tag: tag.value } : { kind: "any" } };
    };
    const src = endpoint("Source", v.source, true);
    const dst = endpoint("Destination", v.destination, false);
    const sourcePorts = h("input", { type: "text", value: v.sourcePorts || "*", "aria-label": "Source port ranges" });
    const service = h("select", { "aria-label": "Service" }, SERVICES.map(([n, p, pr]) => h("option", { value: n, selected: !r && !preset.destinationPorts ? n === "Custom" : SERVICES.find(s => s[1] === v.destinationPorts && s[2] === v.protocol)?.[0] === n }, n)));
    const ports = h("input", { type: "text", value: v.destinationPorts || "", placeholder: "8080, 80,443 or 8000-8100; * for any", "aria-label": "Destination port ranges" });
    const protocol = seg("Protocol", v.protocol, [["any", "Any"], ["tcp", "TCP"], ["udp", "UDP"]]);
    const action = seg("Action", v.action, [["allow", "Allow"], ["deny", "Deny"], ["reject", "Reject"], ...(direction === "inbound" ? [["limit", "Limit"]] : [])]);
    const logSel = h("select", { "aria-label": "Logging" }, [["", "Off (default)"], ["log", "New connections"], ["log-all", "All packets"]]
        .map(([val, l]) => h("option", { value: val, selected: val === (v.log || "") }, l)));
    const priority = h("input", { type: "number", class: "short", min: 100, max: 4096, value: nextPriority, "aria-label": "Priority" });
    const name = h("input", { type: "text", value: r?.name || preset.name || "", maxlength: 80, "aria-label": "Name" });
    const description = h("input", { type: "text", value: v.description || "", maxlength: 140, "aria-label": "Description" });
    const enabledBox = h("input", { type: "checkbox", checked: r ? r.enabled !== false : true });
    const iface = h("select", { "aria-label": "Interface" }, [["", "Any"], ...fw.interfaces.map(i => [i, i])].map(([val, l]) => h("option", { value: val, selected: val === (v.iface || "") }, l)));
    service.addEventListener("change", () => {
        const s = SERVICES.find(x => x[0] === service.value);
        if (s && s[1]) { ports.value = s[1]; protocol.value = s[2]; protocol.querySelectorAll("button").forEach(b => b.classList.toggle("on", b.dataset.v === s[2])) }
    });
    const autoName = () => {
        if (r || name.dataset.touched) return;
        const s = SERVICES.find(x => x[0] === service.value && x[1]);
        const what = s ? s[0].replace(/[^A-Za-z0-9]/g, "") : `Port_${(ports.value || "Any").replace(/[^0-9]+/g, "_")}`;
        name.value = `${(ACTIONS[action.value] || ACTIONS.allow)[0]}${src.value().kind === "tag" ? src.value().tag : src.value().kind === "ip" ? "Some" : "Any"}${what}${direction === "inbound" ? "Inbound" : "Outbound"}`;
    };
    name.addEventListener("input", () => { name.dataset.touched = "1" });
    if (!r && !preset.name) { autoName(); }
    for (const el of [service, ports]) el.addEventListener("change", autoName);
    action.addEventListener("click", autoName);
    const form = h("div", { class: "form nsg-form" },
        ...src.rows, row("Source port ranges", sourcePorts, h("span", { class: "help" }, "Usually * (any).")),
        ...dst.rows,
        row("Service", service, h("span", { class: "help" }, "Fills in the port and protocol.")),
        row("Destination port ranges", ports),
        row("Protocol", protocol),
        row("Action", action, h("span", { class: "help" }, "Deny drops silently; Reject refuses at once; Limit allows but blocks an address after 6 connections in 30 seconds (against password guessing).")),
        row("Priority", priority, h("span", { class: "help" }, "100 to 4096. Lower numbers are checked first.")),
        row("Name", name),
        row("Description", description),
        row("Interface", iface, h("span", { class: "help" }, "Only for traffic on this network interface. Usually Any.")),
        row("Logging", logSel, h("span", { class: "help" }, "Writes matching traffic to the firewall log (shown in Logs).")),
        row("", h("label", { class: "check" }, enabledBox, " Enabled")));
    modal(`${r ? "Edit" : "Add"} ${direction} security rule`, form, r ? "Save" : "Add", async () => {
        const rule = { name: name.value.trim(), priority: Number(priority.value), direction, action: action.value, protocol: protocol.value,
            iface: iface.value, description: description.value.trim(), source: src.value(), sourcePorts: sourcePorts.value.trim() || "*",
            destination: dst.value(), destinationPorts: ports.value.trim() || "*", enabled: enabledBox.checked, log: logSel.value };
        let result;
        try { result = await SEC.firewallRules({ op: "save", old: r?.name, rule }) }
        catch (e) {
            if (!String(e.message).startsWith("LOCKOUT:")) throw e;
            if (!await ask(`${e.message.slice(9)}\n\nOnly continue if you can reach this server another way.`, { title: "You could lose access", label: "Continue anyway", danger: true })) throw new Error("Not saved.");
            result = await SEC.firewallRules({ op: "save", old: r?.name, rule, acceptLockout: true });
        }
        toast(`Saved ${rule.name}: ${result.changed}.`);
        await loadFirewall();
    });
}


/* A ufw rule made outside this page, edited as its ufw command: the old rule is deleted and the new one added in its place. */
function otherRuleEditor(r) {
    const text = h("textarea", { class: "mono", rows: 3, style: "width: 100%", spellcheck: "false", "aria-label": "ufw rule" });
    text.value = r.spec;
    const row = (label, ...control) => h("div", { class: "frow" }, h("label", { class: "lbl" }, label), h("div", { class: "ctl" }, ...control));
    const form = h("div", { class: "form" },
        row("ufw", text, h("span", { class: "help" }, "The rule as you would type it after sudo ufw, such as: allow in on eth0 from 192.0.2.0/24 to any port 8080 proto tcp comment 'App'. Routed rules start with route."),
            h("span", { class: "help" }, "Saving checks the rule with ufw first, then deletes the old rule and adds this one in the same place, so the order is kept. If ufw refuses, the old rule is put back.")));
    modal("Edit ufw rule", form, "Save", async () => {
        const send = extra => SEC.firewallRules({ op: "edit-other", spec: r.spec, newSpec: text.value, ...extra });
        let result;
        try { result = await send({}) }
        catch (e) {
            if (!String(e.message).startsWith("LOCKOUT:")) throw e;
            if (!await ask(`${e.message.slice(9)}\n\nOnly continue if you can reach this server another way.`, { title: "You could lose access", label: "Continue anyway", danger: true })) throw new Error("Not saved.");
            result = await send({ acceptLockout: true });
        }
        toast(result.changed === "nothing changed" ? "Nothing changed." : "Saved the ufw rule.");
        await loadFirewall();
    });
}

PAGES.firewall = () => firewallPage();
