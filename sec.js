/* Security – system layer: runs the root helper (/usr/local/sbin/cockpit-security-runner), one command per call.
   Every answer is JSON; everything from the server only ever goes into text nodes. */
"use strict";

const SEC = (() => {
    const PLUGIN_VERSION = "0.3.2";
    const REPO = "rzv1dk/cockpit-security";
    const RUNNER = "/usr/local/sbin/cockpit-security-runner";

    function call(args, input = null) {
        return new Promise((resolve, reject) => {
            const proc = cockpit.spawn([RUNNER, ...args], { err: "message", environ: ["LC_ALL=C.UTF-8"], superuser: "require" });
            if (input !== null) proc.input(JSON.stringify(input));
            proc.then(out => {
                try { resolve(JSON.parse(out)) } catch (_) { reject(new Error("The helper gave an unexpected answer.")) }
            }, e => {
                const missing = e?.problem === "not-found" || e?.exit_status === 127;
                const error = new Error(missing ? "The Security helper isn't installed. Reinstall Security from Updates > Plugins."
                    : ((e && (e.message || e.problem)) || String(e)).trim());
                error.missing = missing;
                reject(error);
            });
        });
    }

    return {
        PLUGIN_VERSION, REPO, RUNNER,
        checks: () => call(["checks"]),
        about: () => call(["about"]),
        controls: () => call(["controls"]),
        apply: ids => call(["apply"], { ids }),
        undo: id => call(["undo"], { id }),
        sshKeep: () => call(["ssh-keep"]),
        sshRevert: () => call(["ssh-revert"]),
        // The firewall (moved here from Network): the same commands, answered by this plugin's helper.
        firewall: () => call(["firewall"]),
        firewallPorts: () => call(["firewall-ports"]),
        firewallRules: request => call(["firewall-rules"], request),
        firewallEnable: request => call(["firewall-enable"], request),
        firewallSettings: request => call(["firewall-settings"], request),
        firewallDisable: () => call(["firewall-disable"]),
        firewallInstall: () => call(["firewall-install"]),
        firewallConfirm: () => call(["firewall-confirm"]),
        firewallRevert: () => call(["firewall-revert"]),
        firewallCountersReset: () => call(["firewall-counters-reset"]),
        logs: hours => { if (![1, 6, 24, 168, 720].includes(hours)) throw new Error("Invalid log filter."); return call(["logs", String(hours)]) },
        log: id => { if (!/^\d{8}T\d{6}Z-[0-9a-f]{8}$/.test(id || "")) throw new Error("Invalid log ID."); return call(["log", id]) },
    };
})();
