# Nftables-Script

[Русская версия](../../README.md)

A simple nftables firewall for a VPN server with a menu in Russian. It drops scanners, bots and "departmental" networks, and lets only visitors from Russia reach the chosen ports (usually `443`). Installs with a single command and updates its lists by itself.

<img src="img/menu.png" width="604" alt="The fw-menu main menu">

> The program itself speaks Russian. The screenshots in this README are translated into English by hand (real captures with the text replaced), so on your server you will see the Russian original. In the text below the Russian wording is given where you have to type or find it, e.g. `да` (yes).

**Contents:** [Thanks](#thanks) · [Why](#why) · [What it does](#what-it-does) · [How it works](#how-it-works) · [Requirements](#requirements) · [Installation](#installation) · [Menu](#the-fw-menu-menu) · [SSH](#ssh) · [Commands](#commands) · [Settings](#settings) · [Updating and removing](#updating-disabling-removing) · [Lost access](#lost-access-or-your-ip-changed) · [Limitations](#limitations) · [Monitoring](#monitoring)

## Thanks

Many thanks to **[jameszeroX](https://github.com/jameszeroX)** for the **[zkeen-ip](https://github.com/jameszeroX/zkeen-ip)** project: a ready-made database of Russian addresses (`zkeenip.dat`). The whole geo filter is built on it. Thank you for this work and for keeping the list up to date.

## Why

Any server on the internet is constantly probed: attackers look for open ports and brute-force SSH passwords. The script cuts off the known "guests" right at the entrance and shows who was knocking.

## What it does

| Feature | What it does |
| --- | --- |
| **Geo filter** | On the chosen ports, lets in only Russian and trusted addresses |
| **Block lists** | Drops known scanners and networks of some government bodies on all ports |
| **blocklist.de** | Drops, on the SSH ports, addresses seen brute-forcing passwords |
| **Safety net** | Applies rules with a confirmation and rolls them back by itself without it |
| **Watchdog and early load** | Restores removed rules and brings them up before the network after a reboot |
| **SSH help** | Creates a key, helps to disable the password, limits the connection rate |
| **"Who is knocking"** | Shows the dropped addresses, ports and owners |

<img src="img/kto-stuchitsya.png" width="900" alt="The «Who is knocking» screen: ports, owners and the most active addresses">

## How it works

Every new incoming connection is checked from top to bottom:

```text
local connection or a reply to yours .......... allow
management port (if configured) ............... only the allowed IPs
trusted address or LAN_ALLOW .................. allow
address from the scanner / government lists ... drop (any port)
blocklist.de on the SSH port .................. drop
SSH rate limit exceeded (if enabled) .......... drop
not from Russia on a geo-filter port .......... drop
everything else ............................... ufw and the service itself decide
```

- The rules live in a separate table, `inet fw`. The script does not touch the rules of ufw, Docker, WARP and the like.
- The rule snapshot is kept in `/opt/fw/fw.nft`. A manual apply moves it there only after confirmation; a timer update writes it right away.

## Requirements

- a server (VPS) with root;
- a working VPN or proxy: 3x-ui, RemnaWave, wg, mihomo, etc.;
- tested on Ubuntu 24.04. `nftables`, `python3` and `curl` are installed by the installer itself.

## Installation

In the examples, `ip` means your address and `port` means the port.

**1. Download and run the installer:**

```bash
curl -fsSL https://raw.githubusercontent.com/J0ll1er/Nftables-Script/main/fw-install.sh -o fw-install.sh
sudo bash fw-install.sh
```

**2. Answer the questions.** Some of them do not appear on every server.

| Question | What to answer |
| --- | --- |
| Ports for the geo filter | The ports your clients connect to. The detected ones are right: Enter |
| Panel IP | The node management port will open only to it |
| Allow a private subnet | `да` (yes) if the server talks to your other servers over it |
| blocklist.de | Usually `да` (yes) |

The address you logged in from over SSH is added to the trusted ones. **The rules are not enabled yet.**

**3. See what will happen:** `fw-menu` → 4 → 1. Nothing changes.

**4. Apply:** `fw-menu` → **4** → **2** → `да` (yes).

**5. Check access within 60 seconds** (open the panel, connect with a client, log in over SSH in a new window) and enter `да` (yes).

<img src="img/apply-ok.gif" width="900" alt="Applying the rules with confirmation: the result is «all OK»">

You are done if you see `ИТОГ: ВСЁ В ПОРЯДКЕ` ("RESULT: ALL OK"). After that, the lists update by themselves once a day. If you did not confirm, or the server rebooted: the rules **roll back by themselves**.

<img src="img/apply-cancel.gif" width="900" alt="Applying without confirmation: the previous rules come back">

| Result | What it means |
| --- | --- |
| 🟢 `ВСЁ В ПОРЯДКЕ` (all OK) | Everything went through |
| 🟡 `ЕСТЬ ЗАМЕЧАНИЯ` (there are remarks) | It works, but the reason is worth reading |
| 🟡 `ОТМЕНЕНО` (cancelled) | There was no confirmation, the previous rules were restored |
| 🔴 `ОШИБКА` (error) | It failed, the reason is above and in the error log |

The phrase **"apply the rules"** below means `fw-menu` → 4 → 2, then `да` (yes). After changes the menu offers it by itself.

## The `fw-menu` menu

The frame at the top shows: whether the rules are loaded, how the last update ended, how many trusted addresses there are, and when the next update is.

| Item | What is inside |
| --- | --- |
| **1. Status and monitoring** | Status (detailed: 1 → 5), "Who is knocking", the error log, what else is on the server |
| **2. Configure access** | Trusted IPs, management port, SSH limit, SSH key and password, blocklist.de |
| **3. Configure blocking** | ASNs, your own IPs and subnets, lists by a GitHub link, presets |
| **4. Check and apply** | Trial check, applying with rollback, update schedule |
| **5. Versions and update** | What is new, update, rollback |
| **6. Disable or remove** | Remove the rules, uninstall the script |

<img src="img/status.png" width="893" alt="The «Firewall status» screen">

### Trusted addresses (2 → 1)

A trusted address bypasses the geo filter and the block lists. The exception: the management port lets in only its own list. Enter them separated by spaces: `ip`, `ip/24`, a DDNS name or `ssh` (the address of the current connection). Addresses added by the installer are marked with a date. You can also write your own into `/opt/fw/trusted.local.txt`, one per line.

<img src="img/access.png" width="604" alt="The «Configure access» menu">

> ⚠️ Entries **are not removed by themselves**. Your provider changes your IP and the old one goes to someone else, and a "grey" address or a proxy exit is used by many people at once. Such an outsider gets your rights. Do not keep dynamic and shared addresses longer than needed.

**Does your address change?** Create a DDNS name (DuckDNS, No-IP, Dynu), add it to the trusted ones, apply the rules and set the update to every 3 hours (4 → 3 → `3`). After your IP changes, access returns at the next update. If DDNS is unavailable, the last known addresses work for up to 72 hours.

### Which ports to close

Usually `443`. To change it later: the line `GEO_PORTS="443 port"` in `/opt/fw/local.conf`, then apply the rules.

- Ports outside the list are open to all countries: if clients connect to 8443 and only 443 is in the list, 8443 is not protected by the geo filter.
- Do not add port `80`: Let's Encrypt certificates will stop renewing.
- Do not add the SSH port: login will remain only from Russia and from trusted addresses. The script will warn you but will not stop you.
- Whether a port is open at all is decided by ufw or another firewall: it must be allowed there too.

### Who is knocking (1 → 2)

Shows dropped packets: from scanners and government bodies, from other countries, and over the SSH limit. For addresses you can see the port, owner, country and AS. Entries live for up to 7 days, there is no global reset. These are packets, not connections: a lot of knocking is no reason to worry, they are already dropped.

## SSH

Everything except blocklist.de is turned on only by you.

**SSH key (2 → 6 → 1).** The server creates an ed25519 key, adds the public part to `authorized_keys` and shows the private one with a ready `scp` command: address, port and user are already filled in. Copy the key to your computer or to Termius. The private part is deleted from the server after the first login with this key, or after a day without a login. Until then it can be shown again. The same place has the list of keys (where logins came from, whether online now, successful logins in the last day) and deletion.

<img src="img/ssh-keys.png" width="740" alt="The list of SSH keys and successful logins in the last day">

**Password login (2 → 6 → 5 and 6).** It is disabled only if you are logged in by key right now. Then log in by key in a second window and confirm: without confirmation within 2 minutes the password comes back by itself. The hoster console keeps working. To bring the password back: item 6.

**Rate limit (2 → 5).** No more than N **new** connections per minute from one address (20 is recommended), after a minute access returns. Open sessions, trusted addresses and `LAN_ALLOW` are not affected, and for IPv6 the limit is shared per /64 network. When enabling, the menu checks that your address is trusted. If you locked yourself out: wait 5 minutes, log in from a trusted address or through the console.

**The blocklist.de list (2 → 7).** Enabled by default. Addresses seen brute-forcing SSH in the last 48 hours cannot connect to the SSH ports. It updates every 6 hours (while auto-update is on); if it fails, the previous list stays, but no longer than three days. On my node, over a day the list contained 58 of the 64 addresses that were brute-forcing SSH. The downside: many people can sit behind one address (mobile internet, shared NAT), so add your own to the trusted ones. Without a dialog: `FW_BLOCKLIST_SSH=да|нет` (yes|no).

**Who is brute-forcing passwords.** If password login is disabled, "Who is knocking" shows a "Brute force on SSH" block: addresses, number of connections, owners and the logins that were tried.

## Commands

| Command (as root) | What it does |
| --- | --- |
| `fw-menu` | The menu |
| `fw-menu --check` | One line about the state, for monitoring |
| `fw-menu --version` | Version |
| `/opt/fw/update-fw.sh --dry` | Check without changes |
| `/opt/fw/update-fw.sh` | Update the lists and apply **immediately, without rollback** |
| `nft list chain inet fw input` | Show the active rules and counters |
| `systemctl stop fw-watchdog.timer` | Stop the watchdog until reboot |

## Settings

The main ones are in `/opt/fw/fw.conf`. Write your own values into `/opt/fw/local.conf`: it takes priority and survives updates. Most people have nothing to change.

| Variable | Default | What it means |
| --- | --- | --- |
| `GEO_PORTS` | set at installation | Geo-filter ports |
| `HOOK` | detected at installation | `input` or `prerouting` (Docker ports) |
| `LAN_ALLOW` | empty | Networks that pass without checks |
| `CONFIRM_TIMEOUT` | `60` | Seconds for confirmation |
| `SSH_RATE_LIMIT` / `SSH_PORTS` | `0` / auto | Connections per minute limit (from 5, `0` is off) and the SSH ports |
| `BLOCKLIST_SSH` | `1` | `0` turns blocklist.de off |
| `MAX_GROWTH` / `MIN_KEEP` | `3` / `0.2` | Reject a list that grew more than 3 times or shrank below 20% |
| `MAX_CACHE_DAYS` / `DDNS_CACHE_HOURS` | `14` / `72` | How long to live on the cache |
| `MIN_PREFIX4` / `MIN_PREFIX6` | `8` / `16` | The "network too big" threshold in the block lists |
| `MAX_GEO_BYTES` / `MAX_LIST_BYTES` | `50000000` / `20000000` | Maximum size of a downloaded file in bytes |

## Updating, disabling, removing

- **Update:** `fw-menu` → 5 → 2. The checksum from the release is verified first. The rules do not change at this point; they are applied through 4 → 2.
- **Roll back a version:** 5 → 3 (a copy from `/root/fw-rollbacks` or a version from GitHub).
- **A notice about a new version** appears at SSH login and everyone who logs in to the server sees it. It always works, the check runs in the background once a day.

  <img src="img/update-notice.gif" width="820" alt="SSH login: a notice about a new firewall version">

- **Disable temporarily:** `fw-menu` → 6 → 1. Simply deleting the table is not enough: the rules will come back.
- **Remove completely:** item 6, removing the script and the settings.

Versions look like `1.2.3`: the first number grows with incompatible changes, the second with new features, the third with fixes. Every version has a tag, and the changes are in [CHANGELOG.md](../../CHANGELOG.md).

<img src="img/versions.png" width="900" alt="The «Versions» screen">

## Lost access or your IP changed

If the SSH port is not in the geo filter and your address is not in the block lists, you can still get onto the server. Add the new address:

```bash
echo "ip" >> /opt/fw/trusted.local.txt
/opt/fw/update-fw.sh
```

The second command applies **immediately**, without rollback. With rollback: `fw-menu` → 2 → 1 → `ip`, then 4 → 2. A Russian address does not need this for the geo filter.

**SSH is unavailable:** open the hoster's web console (VNC) and run the same commands. If pasting does not work: `nano /opt/fw/trusted.local.txt`, add the address, Ctrl+O, Enter, Ctrl+X, then `/opt/fw/update-fw.sh`.

## Limitations

- The filter sees IPs and ports, **not domains**.
- It is not a replacement for ufw: close unneeded ports there.
- Fresh lists from the timer are applied **without confirmation**.
- The watchdog restores only its own rules. If Docker's rules disappeared: restart Docker.

## Monitoring

`fw-menu --check` prints a line and exits with a code: `0` everything works, `1` there are remarks or the timer is not working, `2` the table is not loaded or the update failed. An example for Uptime Kuma (Push) via cron:

```bash
*/5 * * * * root out=$(/usr/local/sbin/fw-menu --check); c=$?; s=up; [ $c -eq 2 ] && s=down; curl -fsS -m 10 --get "https://KUMA/api/push/TOKEN" --data-urlencode "status=$s" --data-urlencode "msg=$out" >/dev/null
```
