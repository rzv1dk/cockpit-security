# Security for Cockpit

A [Cockpit](https://cockpit-project.org/) page that checks how well an Ubuntu server is locked down (SSH, the firewall, automatic updates, sign-in protection, accounts, kernel protections and what's open to the network) applies the controls that fix what it finds, and manages the firewall (ufw). Every control shows exactly what it will change before it changes anything, is recorded with who applied it, and can be undone (except locking accounts). It uses the same layout as the other plugins in the collection (Updates, Network, Scheduled Tasks, Webhooks, Storage Console, Cloud Sync and Media Manager), and appears under **System** in Cockpit's menu as **Security**.

## Shared with the other plugins

- **Version and one-click update in the title bar.** Next to the version number, the title bar shows whether it is the newest on GitHub (the latest release, or the main branch when that is newer). When it isn't, **Update to vX.Y.Z** installs it, with the progress in a dialog, then **Reload to finish update**. The check is kept for an hour. One-click updates need [Updates](https://github.com/rzv1dk/cockpit-updates), which installs the collection's installer.
- **Keep logs.** Every change is recorded, with who made it, in `/var/log/cockpit-security`. On the Logs page, choose how long records are kept (7 days to a year, or forever; 90 days unless changed): older ones are deleted automatically. **Clear logs** deletes them all now and keeps one record saying who cleared them.

## Pages

### Overview

A score (the share of checks that pass), a tile for each of SSH, Firewall, Updates and Sign-in protection, and every check grouped by area with its result: **Pass**, **Warning**, **Fail**, **Info** (worth knowing, not scored) or **Host** (see below). Click a tile, or use **Show**, to see one area or only what needs attention. **Check again** reads everything afresh; checking changes nothing.

Under each check that needs attention, **Fix** opens the control that fixes it, or, for the firewall, the Firewall page. **Lock down** lists every control that is off and can be applied here, each with what it changes and any warning; **Recommended** chooses the safe ones and **Strict** adds SSH keys only and system auditing. **Apply** makes the chosen changes together.

| Area | What is checked |
| --- | --- |
| SSH | Password sign-in, root sign-in, empty passwords, keyboard-interactive sign-in and attempts per connection, from the SSH server's effective settings (`sshd -T`). No SSH server installed counts as a pass. |
| Firewall | Whether ufw is installed and on, and whether new incoming connections are refused unless a rule allows them. The firewall itself is managed on the **Firewall** page. |
| Updates | Whether automatic security updates (unattended-upgrades) are on, and whether a restart is waiting to finish installing updates. |
| Sign-in protection | Whether fail2ban is running to block addresses that keep failing to sign in, over SSH and to Cockpit, and whether Cockpit signs out an idle session. |
| Accounts | Accounts other than root with user ID 0, accounts with no password, sudo rules that give every command without a password (rules for named commands pass), and whether new passwords are checked for length. |
| Kernel | Memory protections (address layout randomisation, hidden kernel addresses, kernel log limited to administrators), network protections (SYN flood protection, ICMP redirects, spoofed source addresses), AppArmor and system auditing (auditd). |
| Services | The ports that accept connections from other machines, and which program owns each. |

**Containers.** In an LXC (or other) container, the kernel belongs to the machine the container runs on, such as a Proxmox host, so the kernel, AppArmor and auditing checks show as **Host** and don't count towards the score. Set those on the host.

### Controls

| Control | What it changes | Undo |
| --- | --- | --- |
| SSH: safe defaults | root signs in with a key only, accounts with no password can't sign in, 4 attempts per connection (`/etc/ssh/sshd_config.d/00-cockpit-security.conf`) | Yes |
| SSH: keys only (Strict) | SSH accepts keys only, never passwords; refused while no account has an SSH key. Cockpit's own sign-in isn't affected | Yes |
| Block repeated failed sign-ins | installs fail2ban with the sshd jail reading the journal (`/etc/fail2ban/jail.d/cockpit-security.local`) | Yes: stopped, jail removed |
| Kernel protections | the memory and network settings the Overview checks (`/etc/sysctl.d/60-cockpit-security.conf`), applied at once | Yes: the old values come back |
| System auditing (Strict) | installs and starts auditd | Yes: stopped |
| Lock accounts with no password | `passwd -l` for each account with an empty password | No: set a password to use one again |
| Emergency lockdown (Strict) | closes the server to everything except Tailscale and Cockpit: every inbound Allow rule is turned off, inbound rules made outside Security are removed, two rules let your tailnet and Cockpit's port in, and the default for incoming connections becomes deny. It is a firewall change, so it opens the Firewall page to be kept within 60 seconds. Applied only by itself, never from Lock down | Yes: the rules and the default come back exactly as they were |
| SSH: administrators only (Strict) | `AllowGroups` with the administrator groups that exist (sudo, wheel, admin) and root's own group, in the same drop-in file and with the same keep countdown as the other SSH controls | Yes |
| Block repeated failed sign-ins to Cockpit | fail2ban's own PAM sign-in filter, reading the journal (`/etc/fail2ban/jail.d/cockpit-security-cockpit.local`): five failures block the address for ten minutes | Yes |
| Sign out of Cockpit when idle | `IdleTimeout = 15` under `[Session]` in `/etc/cockpit/cockpit.conf`, leaving the rest of the file as it is. Takes effect the next time Cockpit's web service starts | Yes: the earlier value comes back |
| Ask for a password on every sudo | in `/etc/sudoers` and `/etc/sudoers.d`, `NOPASSWD` becomes `PASSWD` for rules that give every command. Each file is checked with `visudo` first. Rules for named commands are left alone. Refused when an affected account has no password to type, or a rule can't be matched to accounts | Yes: the files are put back |
| Strong passwords | installs libpam-pwquality and sets `minlen = 12` (`/etc/security/pwquality.conf.d/60-cockpit-security.conf`). Applies when a password is next set | Yes |
| Block unused kernel modules | `/etc/modprobe.d/60-cockpit-security.conf` stops dccp, sctp, rds, tipc, cramfs, freevxfs, jffs2, hfs and hfsplus from loading. One that is in use is left alone | Yes |
| Block USB storage (Strict) | `/etc/modprobe.d/60-cockpit-security-usb.conf` stops usb-storage and uas from loading. Refused while a USB drive is in use. Applied only by itself | Yes |
| Check program files weekly (Strict) | a weekly timer compares installed program files with their packages (`dpkg --verify`, settings files left out); the Overview lists any that differ, and a new difference is sent as an alert | Yes |
| Alert on root sign-ins and new SSH keys (Strict) | a timer every 5 minutes sends an alert, through Updates' notifications under Security, when root signs in over SSH or Cockpit, an account's `authorized_keys` is added or changed, or a new account gets user ID 0 | Yes |

**SSH changes can't lock you out.** The settings are checked with `sshd -t` and read back with `sshd -T` (if another setting takes priority, the change is undone at once and says which). Then a banner counts down two minutes: open a new SSH session, check you can still sign in, and click **Keep changes**. If you don't, a systemd timer puts the old settings back. Undoing a control (loosening) needs no countdown.

**Containers.** Kernel protections and auditing can't be applied in a container; set them on the machine it runs on.

**Other plugins' settings.** Automatic security updates in Updates > Automatic Updates (version 0.16.5 or later), and restarts in Cockpit's Overview; the checks' Fix buttons open those pages. Extra root accounts, sudo rules and AppArmor are left to change by hand.

### Firewall

**Firewall** manages ufw (Ubuntu's Uncomplicated Firewall) the way an Azure network security group works. It offers to install ufw if it's missing, and warns if firewalld is also running.

- **Matches**: each security rule shows how many new connections it has decided, from the kernel's own counters (packets of a connection that's already allowed pass before the rules, so they aren't counted again). Counting starts again when the server restarts, when the firewall changes (ufw reloads its rules), or with **Reset counts**. ufw's built-in default rules aren't counted.

- **Inbound and outbound security rules**, each with a priority (100 to 4096; lower is checked first, and the first matching rule decides), a name, source (Any, IP addresses or CIDR ranges, or a service tag: Tailscale, private networks, or the server's local network), source ports, destination, destination ports (such as 443, 80,443 or 8000-8100), protocol (Any, TCP or UDP), action (Allow or Deny), an optional interface and a description. **Service** fills in common ports (SSH, HTTPS, Cockpit, Plex, Emby and more). Actions are Allow, Deny, Reject (refuse at once) and Limit (allow, but block an address after 6 connections in 30 seconds), and a rule can log new connections or all packets. Rules can be edited, deleted, and **enabled or disabled**: a disabled rule is kept but not applied. **Delete selected** deletes several at once: tick their boxes (or the one in the heading for every rule shown), and they go in one change with one 60-second undo. Other ufw rules have their own boxes and **Delete selected** too.
- **Default rules** are shown below them, as in Azure: loopback, replies to allowed connections, ICMP, and rule 65500, the default for everything else (DenyAllInBound and AllowAllOutBound unless changed under Settings).
- Each security rule becomes one or more ufw rules labelled `nsg:NAME`, applied in priority order. ufw rules made elsewhere are kept and checked after them, and **Import as security rules** turns them into security rules keeping their action, logging and order (application profiles become their ports); routed (forwarding) rules stay as ufw rules, where they can be **edited** as their ufw command (checked with `ufw --dry-run`, then the old rule is replaced in the same place, or put back if ufw refuses) or deleted; the routed rules Network's Port forwarding adds (labelled `cockpit-network:NAME`) are managed there and not listed. A change only redoes the ufw rules from the first one that differs, so edits are quick even with many rules, and if ufw refuses a rule, the previous rules are put back. The rules are kept in `/etc/cockpit-security/firewall.json`.
- **Lockout protection**: turning the firewall on offers to add rules that keep Cockpit's port and SSH reachable, and any change that would leave no inbound rule allowing Cockpit's port asks for confirmation first.
- **Export** downloads the rules and default settings as JSON. **Import** reads such a file from any server, or Azure NSG rules (`az network nsg rule list -o json`, an NSG's JSON or an ARM template), shows a preview, and adds to or replaces the rules. Azure's `Internet` and `*` become Any, `VirtualNetwork` becomes the local network tag, and rules ufw can't express (ICMP, Azure-only service tags, application security groups) are listed and left out.
- **Open ports on this server** lists the programs accepting connections and whether the firewall lets them in, with **Add inbound rule** for each. Each port shows its process (with its PID, the account it runs as and its systemd unit, or that systemd starts it on demand) and a plain description of what it is for: from a built-in list of common programs, the container for a port Docker publishes, the unit's own description, or, failing those, what usually uses that port number. **Refresh** reads the ports again without reloading the rest of the page. **Recently blocked** shows the last blocked connections from the kernel log. **Settings** sets the default inbound, outbound and routed policies and the logging level. Docker publishes container ports around ufw, so its rules don't cover them.
- Every change is recorded in Security's **Logs**, and blocked connections appear in the Overview's activity. Removing Security leaves ufw and its rules as they are.
- **Moved from Network.** The firewall used to be managed in Network. The first time Security 0.3.0 runs, it copies Network's rules and settings (`/etc/cockpit-network/firewall.json` and `firewall-options.json`, or Settings' older copy) into `/etc/cockpit-security/`, renames Network's copies to `*.moved-to-security`, and records the move in Logs. The ufw rules themselves are not touched. It never overwrites rules Security already has. Network 1.8.0 and later show the firewall read-only, with **Manage in Security**.

### Logs

Every change made in Security with who made it, failed sign-ins over SSH and to Cockpit (from the journal), and addresses fail2ban blocked and unblocked (from `/var/log/fail2ban.log`), filtered by type, time and search.

### Settings

Where Security keeps its records and firewall rules, and a link to Updates' Automatic Updates page.

## How it works

Security opens only with Cockpit's administrative access: in limited access it shows a lock screen and reads nothing. It is installed into your own account, so other accounts don't see it. The checks and controls run a small root helper, `/usr/local/sbin/cockpit-security-runner`, through Cockpit's administrative access. It accepts only the names of its own controls and checked firewall rules, never runs a shell, writes only the files listed above and ufw's rules, and records every change with who made it in `/var/log/cockpit-security`. Removing Security leaves the controls you applied in place: undo them first on the Controls page if you want them gone.

## Planned

- An **Audit** report against a published benchmark such as the CIS Ubuntu Benchmark, exportable.

## Install

The easiest way is **Updates → Plugins → Install** if you use [Updates](https://github.com/rzv1dk/cockpit-updates), which also updates and removes it. From the command line, for the account you sign in to Cockpit with:

```sh
curl -fsSL https://github.com/rzv1dk/cockpit-security/releases/latest/download/install.sh | sh
```

It uses the installer shared by all the plugins, asks for `sudo`, and installs the page into your account's Cockpit folder (`~/.local/share/cockpit/cockpit-security`) and the helper into `/usr/local/sbin`. Add `-s -- --remove` after `sh` to remove it again; controls you applied stay in place.

## Tests

`python3 tests/runner.test.py` checks each check against sample settings (SSH, firewall, accounts, kernel in a container and on a machine, listening ports and fail2ban's log), and the controls in a temporary folder: SSH keep, undo and refusal when another setting wins, the key check, kernel and fail2ban apply and undo, and refused requests. `python3 tests/logs.test.py` checks log retention. `python3 tests/firewall.test.py` checks the firewall: rule parsing and expansion into ufw commands, the lockout check, editing other ufw rules, apply with a 60-second undo, match counts, Delete selected, and moving the rules from Network. `python3 tests/ui/ui.test.py` opens every page in headless Chrome against sample data: nothing changes until asked, Fix and Lock down send exactly the chosen controls, the SSH countdown runs and Keep sends keep, and Undo asks first, and the Firewall page edits, deletes several rules at once and offers Keep or Undo (needs `pip install playwright` and Google Chrome; `UI_SHOTS=folder` saves screenshots). The release workflow runs all four.

## Releases

Merging a change to `main` that raises `VERSION` publishes that version: once the tests pass, the workflow creates the `vX.Y.Z` tag and the release by itself. A push to `main` whose version already has a tag publishes nothing. Pushing a `vX.Y.Z` tag by hand still works.

Pushing a tag such as `v0.1.0` runs `.github/workflows/release.yml`: it checks syntax and that `VERSION`, `sec.js`, the helper and the tag agree, runs the tests, and publishes `cockpit-security-vX.Y.Z.tar.gz`, `install.sh` and `SHA256SUMS`, signed with a GitHub artifact attestation (`gh attestation verify FILE --repo rzv1dk/cockpit-security`).

## License

Apache License 2.0. fail2ban, AppArmor, auditd and unattended-upgrades are their authors' projects, installed from Ubuntu's packages.
