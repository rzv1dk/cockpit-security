# Security for Cockpit

A [Cockpit](https://cockpit-project.org/) page that checks how well an Ubuntu server is locked down: SSH, the firewall, automatic updates, sign-in protection, accounts, kernel protections and what's open to the network. Each check says what it found and, when something needs attention, how to fix it. It uses the same layout as the other plugins in the collection (Updates, Network, Scheduled Tasks, Webhooks, Storage Console, Cloud Sync and Media Manager), and appears under **System** in Cockpit's menu as **Security**.

This first version only checks. Checking reads settings and changes nothing.

## Shared with the other plugins

- **Version and one-click update in the title bar.** Next to the version number, the title bar shows whether it is the newest on GitHub (the latest release, or the main branch when that is newer). When it isn't, **Update to vX.Y.Z** installs it, with the progress in a dialog, then **Reload to finish update**. The check is kept for an hour. One-click updates need [Updates](https://github.com/rzv1dk/cockpit-updates), which installs the collection's installer.
- **Keep logs.** Every change is recorded, with who made it, in `/var/log/cockpit-security`. On the Logs page, choose how long records are kept (7 days to a year, or forever; 90 days unless changed): older ones are deleted automatically. **Clear logs** deletes them all now and keeps one record saying who cleared them.

## Pages

### Overview

A score (the share of checks that pass), a tile for each of SSH, Firewall, Updates and Sign-in protection, and every check grouped by area with its result: **Pass**, **Warning**, **Fail**, **Info** (worth knowing, not scored) or **Host** (see below). Click a tile, or use **Show**, to see one area or only what needs attention. **Check again** reads everything afresh.

| Area | What is checked |
| --- | --- |
| SSH | Password sign-in, root sign-in, empty passwords, keyboard-interactive sign-in and attempts per connection, from the SSH server's effective settings (`sshd -T`). No SSH server installed counts as a pass. |
| Firewall | Whether ufw is installed and on, and whether new incoming connections are refused unless a rule allows them. The firewall itself is managed in **Network > Firewall**. |
| Updates | Whether automatic security updates (unattended-upgrades) are on, and whether a restart is waiting to finish installing updates. |
| Sign-in protection | Whether fail2ban is running to block addresses that keep failing to sign in. |
| Accounts | Accounts other than root with user ID 0, accounts with no password, and sudo rules that don't ask for a password. |
| Kernel | Memory protections (address layout randomisation, hidden kernel addresses, kernel log limited to administrators), network protections (SYN flood protection, ICMP redirects, spoofed source addresses), AppArmor and system auditing (auditd). |
| Services | The ports that accept connections from other machines, and which program owns each. |

**Containers.** In an LXC (or other) container, the kernel belongs to the machine the container runs on, such as a Proxmox host, so the kernel, AppArmor and auditing checks show as **Host** and don't count towards the score. Set those on the host.

### Logs

Every change made in Security with who made it, failed sign-ins over SSH and to Cockpit (from the journal), and addresses fail2ban blocked and unblocked (from `/var/log/fail2ban.log`), filtered by type, time and search.

### Settings

Where Security keeps its records, and links to the plugins that make the changes its checks suggest: the firewall in Network, and automatic updates in Updates.

## How it works

Security opens only with Cockpit's administrative access: in limited access it shows a lock screen and reads nothing. It is installed into your own account, so other accounts don't see it. The checks run a small root helper, `/usr/local/sbin/cockpit-security-runner`, through Cockpit's administrative access. It takes no input other than its command, never runs a shell, and in this version only reads settings.

## Planned

- **Lockdown profiles** (for example Baseline, Hardened and Emergency) that apply the changes the checks suggest, with a preview first and an undo.
- **Changes that can't lock you out.** Any change to SSH or the firewall has to be kept within 60 seconds or it is undone automatically, and Tailscale and Cockpit's own port stay reachable.
- **SSH** and **Sign-in protection** pages, and an **Audit** report against a published benchmark such as the CIS Ubuntu Benchmark.

## Install

The easiest way is **Updates → Plugins → Install** if you use [Updates](https://github.com/rzv1dk/cockpit-updates), which also updates and removes it. From the command line, for the account you sign in to Cockpit with:

```sh
curl -fsSL https://github.com/rzv1dk/cockpit-security/releases/latest/download/install.sh | sh
```

It uses the installer shared by all the plugins, asks for `sudo`, and installs the page into your account's Cockpit folder (`~/.local/share/cockpit/cockpit-security`) and the helper into `/usr/local/sbin`. Add `-s -- --remove` after `sh` to remove it again; removing it changes nothing on the server.

## Tests

`python3 tests/runner.test.py` checks each check against sample settings (SSH, firewall, accounts, kernel in a container and on a machine, listening ports and fail2ban's log) without reading or changing anything on the machine. `python3 tests/logs.test.py` checks log retention. `python3 tests/ui/ui.test.py` opens every page in headless Chrome against sample data and checks that the pages only read (needs `pip install playwright` and Google Chrome; `UI_SHOTS=folder` saves screenshots). The release workflow runs all three.

## Releases

Pushing a tag such as `v0.1.0` runs `.github/workflows/release.yml`: it checks syntax and that `VERSION`, `sec.js`, the helper and the tag agree, runs the tests, and publishes `cockpit-security-vX.Y.Z.tar.gz`, `install.sh` and `SHA256SUMS`, signed with a GitHub artifact attestation (`gh attestation verify FILE --repo rzv1dk/cockpit-security`).

## License

Apache License 2.0. fail2ban, AppArmor, auditd and unattended-upgrades are their authors' projects, installed from Ubuntu's packages.
