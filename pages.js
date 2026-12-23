/* Security – the pages: Overview (the lockdown checks), Logs and Settings. */
"use strict";

const STATUS = { pass: ["Pass", "ok"], warn: ["Warning", "warn"], fail: ["Fail", "bad"], info: ["Info", ""], host: ["Host", "info"] };
const RANK = { fail: 3, warn: 2, pass: 1, info: 0, host: 0 };
const AREAS = [["SSH", "key"], ["Firewall", "wall"], ["Updates", "sync"], ["Sign-in protection", "ban"], ["Accounts", "user"], ["Kernel", "chip"], ["Services", "plug"]];
const TILE_AREAS = ["SSH", "Firewall", "Updates", "Sign-in protection"];

const updateInfo = () => ({ name: "Security", repo: SEC.REPO, installer: "security", version: SEC.PLUGIN_VERSION, versionFile: "VERSION" });

function whenText(seconds, zone) {
    if (!seconds) return "—";
    let timeZone;
    try { if (zone) { new Intl.DateTimeFormat([], { timeZone: zone }); timeZone = zone } } catch (_) { /* unknown to this browser */ }
    return new Date(seconds * 1000).toLocaleString([], { timeZone, day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

/* ---------------- Overview: the checks ---------------- */

async function loadChecks() {
    if (S.busy.checks) return;
    S.busy.checks = true; render();
    try { S.checks = await SEC.checks(); delete S.err.checks }
    catch (e) { S.err.checks = e.message }
    finally { delete S.busy.checks; render() }
}

/* The worst result in an area: fail, then warn, then pass; an area with only Info or Host results is "info". */
function areaStatus(items) {
    const scored = items.filter(c => RANK[c.status] > 0);
    if (!scored.length) return items.some(c => c.status === "host") ? "host" : "info";
    return scored.reduce((worst, c) => RANK[c.status] > RANK[worst] ? c.status : worst, "pass");
}
const TILE_TEXT = { pass: ["All pass", "green"], warn: ["Needs attention", "amber"], fail: ["At risk", "red"], info: ["Info", "slate"], host: ["Host", "slate"] };

function checksTable(list) {
    const groups = AREAS.map(([area, ic]) => [area, ic, list.filter(c => c.area === area)]).filter(([, , items]) => items.length);
    if (!groups.length) return h("p", { class: "empty" }, "Nothing needs attention.");
    return h("table", { class: "grid check-table" },
        h("colgroup", {}, h("col", { class: "c-check" }), h("col", { class: "c-result" }), h("col")),
        h("thead", {}, h("tr", {}, h("th", {}, "Check"), h("th", {}, "Result"), h("th", {}, "What was found"))),
        groups.map(([area, ic, items]) => h("tbody", {},
            h("tr", { class: "area-row" }, h("th", { colspan: "3", scope: "colgroup" }, icon(ic), area)),
            items.map(c => h("tr", { class: `check-${c.status}` },
                h("td", {}, h("div", { class: "name" }, c.title)),
                h("td", {}, badge(...STATUS[c.status] || [c.status, ""])),
                h("td", {}, h("div", {}, c.detail),
                    c.advice ? h("div", { class: "sub advice" }, h("b", {}, "How to fix: "), c.advice) : null,
                    RANK[c.status] >= 2 ? fixButton(c) : null))))));
}

/* The button under a check that needs fixing: Security's own control, or the page that manages it. */
function fixButton(c) {
    if (c.control === "page:firewall") return h("div", { class: "fix" }, button("Open Firewall", () => cockpit.location.go(["firewall"]), { ic: "wall" }));
    if (c.control === "updates:security") return h("div", { class: "fix" }, button("Open Updates > Automatic Updates", () => cockpit.jump("/cockpit-updates/schedule")));
    if (c.control === "system:restart") return h("div", { class: "fix" }, button("Open Cockpit's Overview to restart", () => cockpit.jump("/system")));
    const control = S.controls?.controls.find(x => x.id === c.control);
    if (!control) return null;
    if (!control.available) return h("div", { class: "sub fix" }, control.reason);
    return h("div", { class: "fix" }, button(`Fix: ${control.title}…`, () => openLockdown([control.id]), { ic: "lock" }));
}

PAGES.overview = () => {
    const data = S.checks;
    const offerable = (S.controls?.controls || []).filter(c => c.available && c.state === "off");
    const head = pageHead("Overview", "How well this server is locked down. Checking only reads settings; Lock down shows exactly what it will change first.",
        button(S.busy.checks ? "Checking…" : "Check again", () => void loadChecks(), { ic: "refresh", disabled: S.busy.checks }),
        button("Lock down…", () => openLockdown(), { kind: "primary", ic: "lock", disabled: !offerable.length,
            title: offerable.length ? null : "Every control that applies here is on" }));
    if (!data) return [head, S.err.checks ? banner("bad", "warn", S.err.checks) : loading()];
    const env = data.environment || {}, sum = data.summary || {};
    const scored = (sum.pass || 0) + (sum.warn || 0) + (sum.fail || 0);
    const filter = S.area;
    const list = data.checks.filter(c => filter === "all" ? true : filter === "attention" ? RANK[c.status] >= 2 : c.area === filter);
    const pick = area => () => { S.area = S.area === area ? "all" : area; render() };
    const tiles = [
        { icon: icon("shieldCheck"), color: sum.fail ? "red" : sum.warn ? "amber" : "green", label: "Score", value: `${sum.score ?? 0}%`,
          sub: `${sum.pass || 0} of ${scored} checks pass`, onclick: () => { S.area = sum.fail || sum.warn ? "attention" : "all"; render() } },
        ...TILE_AREAS.map(area => {
            const status = areaStatus(data.checks.filter(c => c.area === area));
            const [value, color] = TILE_TEXT[status];
            const ic = AREAS.find(([name]) => name === area)[1];
            const issues = data.checks.filter(c => c.area === area && RANK[c.status] >= 2).length;
            return { icon: icon(ic), color, label: area, value, sub: issues ? `${issues} to fix` : "", onclick: pick(area) };
        }),
    ];
    const filters = [["all", "All"], ["attention", "Needs attention"], ...AREAS.map(([a]) => [a, a])];
    return [head,
        env.container ? banner("info", "info", h("b", {}, `This server is a container (${env.virt}). `),
            "Kernel protections, AppArmor and auditing are set on the machine it runs on, so they show as Host and don't count towards the score.") : null,
        sum.fail ? banner("bad", "warn", h("b", {}, `${sum.fail} check${sum.fail === 1 ? "" : "s"} failed. `), "Each one says how to fix it below.") : null,
        Kit.tiles(tiles, "Status"),
        panel("Checks",
            h("div", { class: "toolbar" },
                h("label", { class: "check-filter" }, "Show ",
                    h("select", { "aria-label": "Show checks", onchange: e => { S.area = e.target.value; render() } },
                        filters.map(([v, l]) => h("option", { value: v, selected: v === filter ? "" : null }, l)))),
                h("span", { class: "spacer" }),
                h("span", { class: "sub" }, `Checked ${whenText(data.at, data.timezone)}`)),
            checksTable(list)),
        panel("This server", h("div", { class: "about-grid" },
            h("div", { class: "about-row" }, h("div", { class: "sub" }, "System"), h("div", {}, env.os || "—")),
            h("div", { class: "about-row" }, h("div", { class: "sub" }, "Kernel"), h("div", { class: "mono" }, env.kernel || "—")),
            h("div", { class: "about-row" }, h("div", { class: "sub" }, "Runs as"),
                h("div", {}, env.container ? `Container (${env.virt})` : env.virt && env.virt !== "none" ? `Virtual machine (${env.virt})` : "Physical machine")),
            h("div", { class: "about-row" }, h("div", { class: "sub" }, "Open to the network"),
                h("div", {}, `${(data.listening || []).length} port${(data.listening || []).length === 1 ? "" : "s"}`)))),
        typeof PluginUpdate === "undefined" ? null : panel("Security version", PluginUpdate.panel(updateInfo())),
    ];
};

/* ---------------- Controls: what Security can change ---------------- */

const CONTROL_STATE = { on: ["On", "ok"], off: ["Off", "warn"], "n/a": ["Not here", ""] };

async function loadControls() {
    if (S.busy.controls) return;
    S.busy.controls = true;
    try { S.controls = await SEC.controls(); setPending(S.controls.pending); delete S.err.controls }
    catch (e) { S.err.controls = e.message }
    finally { delete S.busy.controls; render() }
}
async function reloadAll() { await Promise.all([loadChecks(), loadControls()]) }

function changesList(control) {
    return h("ul", { class: "changes" }, control.changes.map(line => h("li", {}, line)));
}

/* Lock down: choose controls, see what each changes, apply them together. preselect: control ids (else the recommended ones). */
function openLockdown(preselect) {
    // A control marked alone (the emergency lockdown, blocking USB storage) is only ever applied by itself, from its own row.
    const all = (S.controls?.controls || []).filter(c => c.available && (preselect ? preselect.includes(c.id) : c.state === "off" && !c.alone));
    if (!all.length) return toast("Every control that applies here is already on.");
    const chosen = new Set(preselect || all.filter(c => c.recommended).map(c => c.id));
    let busy = false;
    const pick = ids => { chosen.clear(); ids.forEach(id => chosen.add(id)); ctl.draw() };
    const ctl = dialog({
        title: preselect?.length === 1 ? all.find(c => c.id === preselect[0])?.title || "Lock down" : "Lock down this server", size: "wide",
        render: () => [
            h("p", {}, "Choose what to change. Each control shows exactly what it does. Everything except locking accounts can be undone on the Controls page."),
            preselect?.length === 1 ? null : h("div", { class: "toolbar presets" },
                h("span", { class: "sub" }, "Choose"),
                button("Recommended", () => pick(all.filter(c => c.recommended).map(c => c.id))),
                button("Strict", () => pick(all.map(c => c.id)), { title: "Everything that applies here, including SSH keys only" }),
                button("None", () => pick([]))),
            h("div", { class: "lock-list" }, all.map(c => h("label", { class: `lock-item ${chosen.has(c.id) ? "on" : ""}` },
                h("input", { type: "checkbox", checked: chosen.has(c.id), disabled: busy,
                    onchange: e => { if (e.target.checked) chosen.add(c.id); else chosen.delete(c.id); ctl.draw() } }),
                h("div", {},
                    h("div", { class: "name" }, c.title, " ", badge(c.area, ""), c.recommended ? null : [" ", badge("Strict", "info")]),
                    h("div", { class: "sub" }, c.description),
                    changesList(c),
                    c.warning ? h("div", { class: "lock-warn" }, icon("warn"), c.warning) : null)))),
        ],
        actions: close => [
            button("Cancel", () => close.close(), { disabled: busy }),
            button(busy ? "Applying…" : `Apply ${chosen.size} control${chosen.size === 1 ? "" : "s"}`, async () => {
                busy = true; ctl.setError(""); ctl.draw();
                try {
                    const result = await SEC.apply([...chosen]);
                    const failed = result.results.filter(r => !r.ok);
                    setPending(result.pending);
                    if (result.firewallPending && !failed.length) {
                        // The lockdown is a firewall change: it is kept, or undone, on the Firewall page within its 60 seconds.
                        ctl.close();
                        toast("Locked down. Keep the change here within 60 seconds, or it is undone.");
                        state.fw = null;
                        cockpit.location.go(["firewall"]);
                        return;
                    }
                    if (failed.length) {
                        ctl.setError(failed.map(r => `${all.find(c => c.id === r.id)?.title || r.id}: ${r.error}`).join(" "));
                        failed.length < result.results.length && toast(`Applied ${result.results.length - failed.length} of ${result.results.length}.`);
                    } else {
                        toast(result.pending ? "Applied. Check a new SSH sign-in, then keep the SSH changes." : `Applied ${result.results.length} control${result.results.length === 1 ? "" : "s"}.`);
                        ctl.close();
                    }
                } catch (e) { ctl.setError(e.message) }
                busy = false; ctl.draw();
                void reloadAll();
            }, { kind: "primary", ic: "lock", disabled: busy || !chosen.size }),
        ],
    });
}

async function undoControl(c) {
    const yes = await Kit.confirm({ title: `Undo ${c.title}`, confirmLabel: "Undo", danger: true,
        message: `Put this back as it was before Security changed it? ${c.id === "fail2ban" ? "fail2ban is stopped and its jail file removed (the package stays installed)." : c.id === "auditd" ? "auditd is stopped (the package stays installed)." : ""}` });
    if (!yes) return;
    S.busy[`undo-${c.id}`] = true; render();
    try {
        const r = await SEC.undo(c.id); setPending(r.pending); toast(`Undid ${c.title}.`);
        if (r.firewallPending) { state.fw = null; toast("The lockdown is lifted. Keep the change here within 60 seconds, or it comes back."); cockpit.location.go(["firewall"]) }
    }
    catch (e) { toast(e.message, true) }
    delete S.busy[`undo-${c.id}`];
    void reloadAll();
}

PAGES.controls = () => {
    const data = S.controls;
    const head = pageHead("Controls", "The changes Security can make. Each one fixes one or more checks on the Overview.",
        button("Lock down…", () => openLockdown(), { kind: "primary", ic: "lock",
            disabled: !(data?.controls || []).some(c => c.available && c.state === "off" && !c.alone) }));
    if (!data) return [head, S.err.controls ? banner("bad", "warn", S.err.controls) : loading()];
    return [head,
        data.environment?.container ? banner("info", "info", h("b", {}, "This server is a container. "), "Kernel protections and auditing belong to the machine it runs on, so they can't be applied here.") : null,
        panel("Controls", h("table", { class: "grid control-table" },
            h("colgroup", {}, h("col", { class: "c-control" }), h("col"), h("col", { class: "c-state" }), h("col", { class: "c-act" })),
            h("thead", {}, h("tr", {}, h("th", {}, "Control"), h("th", {}, "What it changes"), h("th", {}, "Status"), h("th", {}, ""))),
            h("tbody", {}, data.controls.map(c => h("tr", {},
                h("td", {}, h("div", { class: "name" }, c.title), h("div", { class: "sub" }, c.area), c.recommended ? null : badge("Strict", "info")),
                h("td", {}, h("div", {}, c.description), changesList(c),
                    !c.available && c.reason ? h("div", { class: "sub" }, c.reason) : null),
                h("td", {}, badge(...CONTROL_STATE[c.state]), c.managed ? h("div", { class: "sub" }, "Set by Security") : null),
                h("td", { class: "act" },
                    c.available && c.state !== "on" ? button("Apply…", () => openLockdown([c.id]), { kind: "primary" }) : null,
                    c.canUndo ? button(S.busy[`undo-${c.id}`] ? "Undoing…" : "Undo", () => void undoControl(c), { disabled: S.busy[`undo-${c.id}`] }) : null)))))),
        h("p", { class: "help" }, "The firewall has its own page here. Automatic security updates are turned on in Updates > Automatic Updates, and restarts done from Cockpit's Overview. Extra root accounts, sudo rules for named commands and AppArmor are left for you to change by hand."),
    ];
};

/* ---------------- SSH changes waiting to be kept ---------------- */

let pendingTimer = null;
function setPending(pending) {
    S.pending = pending && pending.seconds > 0 ? { ...pending, deadline: Date.now() + pending.seconds * 1000 } : null;
    clearInterval(pendingTimer);
    if (S.pending) pendingTimer = setInterval(() => {
        const left = Math.max(0, Math.round((S.pending.deadline - Date.now()) / 1000));
        const el = document.getElementById("ssh-countdown");
        if (el) el.textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
        if (!left) { clearInterval(pendingTimer); S.pending = null; setTimeout(() => void reloadAll(), 6000); render() }
    }, 1000);
}
function pendingBanner() {
    if (!S.pending) return null;
    const left = Math.max(0, Math.round((S.pending.deadline - Date.now()) / 1000));
    const act = (key, call, done) => async () => {
        S.busy[key] = true; render();
        try { await call(); toast(done); setPending(null) } catch (e) { toast(e.message, true) }
        delete S.busy[key];
        void reloadAll();
    };
    return h("div", { class: "banner warn pending" }, icon("clock"), h("div", { class: "txt" },
        h("b", {}, "Keep the SSH changes? "),
        "Open a new SSH session now and check you can still sign in. Unless you keep them, they're undone in ",
        h("b", { id: "ssh-countdown" }, `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`), ".",
        h("div", { class: "row mt" },
            button(S.busy.keep ? "Keeping…" : "Keep changes", act("keep", SEC.sshKeep, "SSH changes kept."), { kind: "primary", disabled: S.busy.keep || S.busy.revert }),
            button(S.busy.revert ? "Undoing…" : "Undo now", act("revert", SEC.sshRevert, "SSH changes undone."), { disabled: S.busy.keep || S.busy.revert }))));
}

/* ---------------- Logs: Security's changes, failed sign-ins and blocked addresses ---------------- */

const LOG_TYPES = { all: "All", change: "Changes", signin: "Failed sign-ins", ban: "fail2ban", firewall: "Firewall" };
const TYPE_BADGES = { change: ["Change", "info"], signin: ["Sign-in", "warn"], ban: ["fail2ban", ""], firewall: ["Firewall", "warn"] };
const LOG_HOURS = [[1, "Last hour"], [6, "6 hours"], [24, "24 hours"], [168, "7 days"], [720, "30 days"]];
async function loadLogs() {
    if (S.busy.logs) return;
    S.busy.logs = true; render();
    try { S.logs = await SEC.logs(S.logHours || 24); delete S.err.logs }
    catch (e) { S.err.logs = e.message }
    finally { delete S.busy.logs; render() }
}
async function showChangeLog(entry) {
    const out = h("pre", { class: "task-output" }, "Loading…");
    modal(entry.title, out);
    try { out.textContent = (await SEC.log(entry.ref)).text } catch (e) { out.textContent = e.message }
}
PAGES.logs = () => {
    const data = S.logs, type = S.logType || "all", q = (S.logSearch || "").trim().toLowerCase();
    const list = (data?.entries || []).filter(e => (type === "all" || e.type === type) && (!q || `${e.title} ${e.message}`.toLowerCase().includes(q)));
    const zone = data?.timezone;
    return [
        pageHead("Logs", "Every change made in Security with who made it (firewall included), failed sign-ins over SSH and to Cockpit, addresses fail2ban blocked, and what the firewall blocked."),
        zone ? h("p", { class: "help zone-note" }, `Times are in the server's time zone, ${zone}.`) : null,
        S.err.logs ? banner("bad", "warn", S.err.logs) : null,
        panel("Activity",
            h("div", { class: "toolbar log-toolbar" },
                h("div", { class: "seg", role: "group", "aria-label": "Show" }, Object.entries(LOG_TYPES).map(([key, label]) =>
                    h("button", { type: "button", class: `btn ${type === key ? "on" : ""}`, "aria-pressed": String(type === key),
                        onclick: () => { S.logType = key; render() } }, label))),
                h("select", { "aria-label": "Time", onchange: e => { S.logHours = Number(e.target.value); void loadLogs() } },
                    LOG_HOURS.map(([v, l]) => h("option", { value: v, selected: v === (S.logHours || 24) ? "" : null }, l))),
                h("input", { type: "search", placeholder: "Search", value: S.logSearch || "", "aria-label": "Search logs", "data-fk": "logsearch",
                    oninput: e => { S.logSearch = e.target.value; render() } }),
                h("span", { class: "spacer" }),
                button(S.busy.logs ? "Loading…" : "Refresh", () => void loadLogs(), { disabled: S.busy.logs })),
            !data ? h("p", {}, S.busy.logs ? "Loading…" : "")
                : list.length ? h("table", { class: "grid log-table" },
                    h("colgroup", {}, h("col", { class: "c-logwhen" }), h("col", { class: "c-logtype" }), h("col")),
                    h("thead", {}, h("tr", {}, h("th", {}, "When"), h("th", {}, "Type"), h("th", {}, "What"))),
                    h("tbody", {}, list.slice(0, 500).map(e => h("tr", { class: e.level === "error" ? "log-error" : "" },
                        h("td", { class: "nowrap" }, whenText(e.at, zone)),
                        h("td", {}, badge(...(TYPE_BADGES[e.type] || [e.type, ""])), e.level === "error" ? [" ", badge("Failed", "bad")] : null),
                        h("td", {}, h("div", { class: "name" }, e.title),
                            e.message ? h("div", { class: "sub" }, e.message) : null,
                            e.ref ? h("button", { type: "button", class: "linkbtn", onclick: () => void showChangeLog(e) }, "Details") : null)))))
                : h("p", { class: "empty" }, "Nothing in this time range."),
            data?.truncated || list.length > 500 ? h("p", { class: "help" }, "Showing the newest 500 entries. Choose a shorter time or search to narrow it.") : null),
        h("p", { class: "help" }, "Changes from every plugin, sign-ins and the whole system journal are together in Updates > Logs."),
        h("div", { class: "panel" }, h("div", { class: "panel-title" }, "Keep logs"),
            h("div", { class: "panel-body" }, Kit.logControls({ name: "Security", helper: [SEC.RUNNER], onChange: () => void loadLogs() }))),
    ];
};

/* ---------------- Settings: where Security keeps things, and the plugins it works with ---------------- */

async function loadAbout() {
    try { S.about = await SEC.about() } catch (e) { S.about = { error: e.message } }
    render();
}
PAGES.settings = () => {
    const a = S.about;
    const row = (label, value) => h("div", { class: "about-row" }, h("div", { class: "sub" }, label), h("div", { class: "mono" }, value || "—"));
    const open = (label, path) => button(label, () => cockpit.jump(path));
    return [
        pageHead("Settings", "Where Security keeps its records, and the plugins that make the other changes its checks suggest."),
        panel("Works with",
            h("p", {}, "Security manages the firewall (Firewall page) and its own controls (Controls page). Automatic security updates are turned on in Updates, and port forwarding stays in Network, which also shows the firewall read-only."),
            h("div", { class: "toolbar" }, open("Open Updates > Automatic Updates", "/cockpit-updates/schedule"), open("Open Network > Port forwarding", "/cockpit-network/forwarding"))),
        panel("About",
            a?.error ? banner("bad", "warn", a.error) : null,
            h("div", { class: "about-grid" },
                row("This page", `Security ${SEC.PLUGIN_VERSION}`),
                row("Helper", a ? `${a.runner || ""}${a.version ? ` (${a.version})` : ""}` : "Loading…"),
                row("Settings", a?.settings), row("State", a?.state), row("Change records", a?.logs)),
            a?.version && a.version !== SEC.PLUGIN_VERSION ? banner("warn", "warn", "This page and its helper are different versions. Update Security in Updates > Plugins.") : null,
            h("p", { class: "help" }, "Security is installed, updated and removed in ",
                h("a", { href: "#", onclick: e => { e.preventDefault(); cockpit.jump("/cockpit-updates/plugins") } }, "Updates > Plugins"),
                ". Removing it leaves the firewall and the controls you applied in place; undo them first if you want them gone.")),
    ];
};
