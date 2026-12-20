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
                    c.advice ? h("div", { class: "sub advice" }, h("b", {}, "How to fix: "), c.advice) : null))))));
}

PAGES.overview = () => {
    const data = S.checks;
    const head = pageHead("Overview", "How well this server is locked down. Checking only reads settings; it changes nothing.",
        button(S.busy.checks ? "Checking…" : "Check again", () => void loadChecks(), { ic: "refresh", disabled: S.busy.checks }));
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

/* ---------------- Logs: Security's changes, failed sign-ins and blocked addresses ---------------- */

const LOG_TYPES = { all: "All", change: "Changes", signin: "Failed sign-ins", ban: "Blocked" };
const TYPE_BADGES = { change: ["Change", "info"], signin: ["Sign-in", "warn"], ban: ["fail2ban", ""] };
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
        pageHead("Logs", "Every change made in Security with who made it, failed sign-ins over SSH and to Cockpit, and addresses fail2ban blocked."),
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
        pageHead("Settings", "Where Security keeps its records, and the plugins that make the changes its checks suggest."),
        panel("Works with",
            h("p", {}, "Security checks settings that other plugins manage, so there's one place to change each of them: the firewall in Network, and automatic updates in Updates."),
            h("div", { class: "toolbar" }, open("Open Network > Firewall", "/cockpit-network/firewall"), open("Open Updates", "/cockpit-updates"))),
        panel("About",
            a?.error ? banner("bad", "warn", a.error) : null,
            h("div", { class: "about-grid" },
                row("This page", `Security ${SEC.PLUGIN_VERSION}`),
                row("Helper", a ? `${a.runner || ""}${a.version ? ` (${a.version})` : ""}` : "Loading…"),
                row("Settings", a?.settings), row("State", a?.state), row("Change records", a?.logs)),
            a?.version && a.version !== SEC.PLUGIN_VERSION ? banner("warn", "warn", "This page and its helper are different versions. Update Security in Updates > Plugins.") : null,
            h("p", { class: "help" }, "Security is installed, updated and removed in ",
                h("a", { href: "#", onclick: e => { e.preventDefault(); cockpit.jump("/cockpit-updates/plugins") } }, "Updates > Plugins"),
                ". Removing it changes nothing on the server.")),
    ];
};
