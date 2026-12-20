/* Security – page shell: DOM helpers, icons, state, navigation and start-up (the same layout as the other plugins).
   Plain DOM; data from the server only ever goes into text nodes. */
"use strict";

function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") el.className = v;
        else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
        else if (k === "value") el.value = v;
        else if (k === "checked" || k === "disabled" || k === "readOnly") el[k] = !!v;
        else if (k === "style") el.style.cssText = v;  // CSSOM, which Cockpit's security policy allows; a style attribute is blocked
        else el.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat(Infinity)) {
        if (kid === null || kid === undefined || kid === false) continue;
        el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
}

const ICONS = {
    shield: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>',
    shieldCheck: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>',
    key: '<circle cx="8" cy="14" r="4"/><path d="M11 11l9-9M16 6l3 3"/>',
    wall: '<rect x="3" y="5" width="18" height="14" rx="1.5"/><path d="M3 10h18M3 14.5h18M9 5v5M15 10v4.5M9 14.5V19"/>',
    sync: '<path d="M20 12a8 8 0 0 1-14 5.3M4 12a8 8 0 0 1 14-5.3"/><path d="M18 3v4h-4M6 21v-4h4"/>',
    ban: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/>',
    chip: '<rect x="6" y="6" width="12" height="12" rx="1.5"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
    plug: '<path d="M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4"/>',
    logs: '<path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5M10 13h6M10 17h6"/>',
    gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9 7 7M17 17l2.1 2.1M4.9 19.1 7 17M17 7l2.1-2.1"/>',
    refresh: '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>',
    close: '<path d="M6 6l12 12M18 6L6 18"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    warn: '<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18h.01"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5h.01"/>',
    download: '<path d="M12 4v11M7 10l5 5 5-5"/><path d="M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"/>',
    upload: '<path d="M12 15V4M7 9l5-5 5 5"/><path d="M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z"/>',
    server: '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>',
    sliders: '<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
};
function icon(name) {
    const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("class", "ic");
    s.setAttribute("aria-hidden", "true");
    s.innerHTML = ICONS[name]; // constant strings only
    return s;
}
const button = (label, action, opts = {}) => h("button", {
    class: `btn ${opts.kind || ""}`, type: "button", onclick: action, disabled: opts.disabled, title: opts.title || null,
}, opts.ic ? icon(opts.ic) : null, label);
const iconBtn = (ic, title, onclick, kind = "", disabled) =>
    h("button", { class: `btn iconbtn ${kind}`, title, "aria-label": title, onclick, disabled, type: "button" }, icon(ic));
const badge = (text, kind = "", title) => h("span", { class: `badge ${kind}`, title }, text);
const panel = (title, ...content) => h("div", { class: "panel" }, h("div", { class: "panel-title" }, title), h("div", { class: "panel-body" }, ...content));
const banner = (kind, ic, ...content) => h("div", { class: `banner ${kind}` }, icon(ic), h("div", { class: "txt" }, ...content));
const loading = () => h("div", { class: "loading" }, "Loading…");
const toast = (msg, bad = false) => Kit.toast(msg, bad);
function pageHead(title, desc, ...right) {
    return h("div", { class: "page-head" }, h("div", {}, h("h1", {}, title), desc ? h("p", {}, desc) : null),
        h("span", { class: "spacer" }), ...right);
}
/* A dialog with its own buttons: render(draw) gives the body; actions(close) gives the footer buttons. */
function dialog({ title, render: body, actions, size = "" }) {
    const content = h("div", { class: "modal-body" });
    const foot = h("div", { class: "modal-foot" });
    const err = h("div", { class: "err", role: "alert" });
    const overlay = h("div", { class: "overlay" },
        h("div", { class: `modal ${size}`, role: "dialog", "aria-label": title },
            h("div", { class: "modal-head" }, title, h("span", { class: "spacer" }), iconBtn("close", "Close", () => close())),
            content, foot));
    const esc = e => { if (e.key === "Escape") close() };
    let closed = false;
    function close() { if (closed) return; closed = true; overlay.remove(); document.removeEventListener("keydown", esc) }
    const ctl = { close, draw, setError: m => { err.textContent = m || "" } };
    function draw() {
        if (closed) return;
        const scroll = content.scrollTop;
        content.replaceChildren(...[body(draw)].flat(Infinity).filter(x => x !== null && x !== undefined && x !== false));
        content.scrollTop = scroll;
        foot.replaceChildren(err, ...actions(ctl));
    }
    document.addEventListener("keydown", esc);
    document.body.append(overlay);
    draw();
    return ctl;
}
/* A simple dialog: with action, a button labelled label runs it (errors stay in the dialog); without, just Close. */
function modal(titleText, content, label, action) {
    const err = h("div", { class: "err", role: "alert" });
    const submit = action ? button(label, save, { kind: "primary" }) : null;
    const overlay = h("div", { class: "overlay" },
        h("div", { class: "modal", role: "dialog", "aria-label": titleText },
            h("div", { class: "modal-head" }, titleText, h("span", { class: "spacer" }), iconBtn("close", "Close", () => close())),
            h("div", { class: "modal-body" }, content),
            h("div", { class: "modal-foot" }, err, button(action ? "Cancel" : "Close", () => close()), submit)));
    const esc = e => { if (e.key === "Escape") close() };
    function close() { overlay.remove(); document.removeEventListener("keydown", esc) }
    async function save() {
        err.textContent = ""; submit.disabled = true;
        try { await action(); close() }
        catch (e) { err.textContent = e.message }
        finally { submit.disabled = false }
    }
    document.addEventListener("keydown", esc);
    document.body.append(overlay);
    return overlay;
}
/* Shared with the Firewall page (which came from Network): the same helpers under Network's names. */
const title = (name, description, ...right) => pageHead(name, description, ...right);
const note = (kind, ...content) => banner(kind, kind === "bad" || kind === "warn" ? "warn" : "info", ...content);
const btn = (label, onclick, { kind = "", ic, disabled, title: tip } = {}) => button(label, onclick, { kind, ic, disabled, title: tip });
const ask = (message, { title: heading = "Are you sure?", label = "OK", danger = false } = {}) => Kit.confirm({ title: heading, message, confirmLabel: label, danger });

/* ---------------- state and navigation ---------------- */

const S = { page: "overview", admin: null, checks: null, controls: null, pending: null, logs: null, about: null, err: {}, busy: {}, area: "all",
    fw: null, fwError: "", fwBusy: false, fwWorking: false, fwDirection: "inbound", fwSearch: "" };
const PAGES = {};
const NAV = [
    ["", [["overview", "Overview", "shield"], ["controls", "Controls", "sliders"], ["firewall", "Firewall", "wall"]]],
    ["System", [["logs", "Logs", "logs"], ["settings", "Settings", "gear"]]],
];

/* Without administrative access Security shows nothing about the server: everything is dropped from memory. */
function forgetData() {
    Object.assign(S, { checks: null, controls: null, pending: null, logs: null, about: null, fw: null });
    S.err = {};
}

function render() {
    const active = document.activeElement;
    const fk = active?.dataset?.fk, pos = active?.selectionStart;
    const adminChip = S.admin === false
        ? h("span", { class: "chip warn", title: "Turn on administrative access in Cockpit's top bar" }, icon("lock"), "Limited access")
        : S.admin ? h("span", { class: "chip" }, icon("shield"), "Administrator") : null;
    const updateInfo = { name: "Security", repo: SEC.REPO, installer: "security", version: SEC.PLUGIN_VERSION, versionFile: "VERSION" };
    document.getElementById("app").replaceChildren(
        h("header", { class: "topbar" },
            h("div", { class: "brand", title: `Security ${SEC.PLUGIN_VERSION}` }, h("span", { class: "logo" }, icon("shield")), "Security",
                h("span", { class: "sub" }, `v${SEC.PLUGIN_VERSION}`),
                typeof PluginUpdate === "undefined" || S.admin !== true ? null : PluginUpdate.badge(updateInfo)),
            h("span", { class: "spacer" }),
            adminChip,
            S.admin === true ? iconBtn("refresh", "Reload", () => loadPage(true)) : null),
        S.admin !== true
            ? h("div", { class: "main locked-main" }, S.admin === null ? loading()
                : Kit.lockScreen("Security", "checks how well this server is locked down and shows failed sign-ins"))
            : h("div", { class: "main" },
                h("nav", { class: "sidebar" }, NAV.map(([sec, items]) => [
                    sec ? h("div", { class: "sec" }, sec) : null,
                    items.map(([id, label, ic]) => h("a", {
                        class: S.page === id ? "active" : "", href: `#/${id}`,
                        onclick: e => { e.preventDefault(); cockpit.location.go([id]) },
                    }, icon(ic), h("span", {}, label))),
                ])),
                h("main", { class: "content" }, pendingBanner(), (PAGES[S.page] || missingPage(S.page))())));
    if (fk) {
        const el = document.querySelector(`#app [data-fk="${fk}"]`);
        if (el) { el.focus(); if (pos !== undefined && pos !== null && el.setSelectionRange) el.setSelectionRange(pos, pos) }
    }
}

/* ---------------- start ---------------- */

function applyTheme() {
    let style = "auto";
    try { style = localStorage.getItem("shell:style") || "auto" } catch (_) { }
    const dark = style === "dark" || (style === "auto" && matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.classList.toggle("dark", dark);
}

/* Each page loads its own data when opened; again forces a fresh read. */
function loadPage(again = false) {
    if (S.admin !== true) return;
    if (S.page === "overview" && (again || !S.checks)) void loadChecks();
    if ((S.page === "overview" || S.page === "controls") && (again || !S.controls)) void loadControls();
    if (S.page === "firewall" && typeof loadFirewall === "function") void loadFirewall();
    if (S.page === "logs") void loadLogs();
    if (S.page === "settings") void loadAbout();
}
/* A page in the sidebar whose script didn't load (for example, left out by an older installer) says so,
   rather than the link doing nothing. */
const PAGE_FILES = { firewall: "firewall.js" };
const missingPage = id => () => [pageHead(NAV.flatMap(([, items]) => items).find(([key]) => key === id)?.[1] || "Page", ""),
    banner("bad", "warn", h("strong", {}, "This page didn't load."), ` Its file (${PAGE_FILES[id] || `${id}.js`}) is missing from this install of Security. `,
        "Reinstall Security in Updates > Plugins to put it back.")];
function route() {
    const p = cockpit.location.path[0];
    const listed = NAV.some(([, items]) => items.some(([key]) => key === p));
    S.page = PAGES[p] || listed ? p : "overview";
    render();
    loadPage();
}

document.addEventListener("DOMContentLoaded", () => {
    applyTheme();
    window.addEventListener("storage", applyTheme);
    matchMedia("(prefers-color-scheme: dark)").addEventListener("change", applyTheme);
    cockpit.addEventListener("locationchanged", route);
    route();
    Kit.watchAdmin(admin => {
        S.admin = admin;
        if (admin !== true) forgetData();
        render();
        loadPage();
    });
});
