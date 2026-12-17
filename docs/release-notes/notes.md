# AntiHunter v1.0.5

This one is big: 434 commits on the Stable branch since v1.0.4 on 2026-10-04. Sentinel, the attack detector, comes to Stable. Scans stop throwing devices away at fixed limits. Nodes pass your commands on to nodes you can't reach. Every flasher now shows you the node's erase key when it finishes.

| Channel | Version | Board | Previous |
|---|---|---|---|
| Stable | v1.0.5 | ESP32-S3 | v1.0.4 (2026-10-04) |
| Beta | v1.0.5-beta2 | ESP32-S3 | v1.0.5-beta1 (2026-12-12) |
| Stable C5 | v1.0.5 | XIAO ESP32-C5 | none |
| Beta C5 | v1.0.5-beta2 | XIAO ESP32-C5 | v1.0.5-beta1 (2026-12-12) |

## Since v1.0.5-beta1

- Manual node position (`CG <lat> <lon>`)
- Baseline scans can triangulate each new device (`BLT on`)
- `MESH_ON` / `MESH_OFF` on USB
- Arduino core 4.0, NimBLE 2.6.0 and library updates
- Race fixes for values shared between tasks
- `CALIBRATE` collects Bluetooth readings again

## What's new

- [Sentinel](https://github.com/lukeswitz/AntiHunter/wiki/Sentinel) is in the Stable build. It stays off until you start it.
- The [XIAO ESP32-C5](https://github.com/lukeswitz/AntiHunter/blob/main/docs/ESP32-C5.md) has a Stable build, made from the same code as the Stable S3 build.
- Scans keep every device they hear. The old limits, such as 200 Wi-Fi and 200 Bluetooth devices per scan, are gone, and devices that don't fit in memory go to the SD card.
- Nodes pass commands on to nodes the sender can't reach, and the answer comes back. See [Fleet management](https://github.com/lukeswitz/AntiHunter/wiki/Fleet-management).
- You can type commands in plain words, such as `@ALL DS both 5m probes`. See the [Command reference](https://github.com/lukeswitz/AntiHunter/wiki/Command-reference).
- Headless nodes can run scheduled scans and send commands to other nodes from their USB port.
- The Full web UI can ask for a login. It's off by default.

## Before you upgrade

**If you set auto-erase timings with a flasher, set them again under Danger zone.** Both flashers sent them 1,000 times too short, so auto-erase could wipe within a second of a trigger.

**Write down your erase key.** The erase key is the password every wipe needs. Your node already has one from v1.0.4, and upgrading keeps it. To read it, flash v1.0.5 with **Erase device** unchecked and keep the node plugged in:

- **Web flasher:** in step 2, press **Show my erase key** and pick the same port.
- **Flasher script** or **PlatformIO:** the key prints within 90 seconds of flashing.

To set your own key, use System tab → **Settings** → **Danger zone**, or `CONFIG_ERASE_PSK <new key> <current key>`. A key is now 8 to 64 characters with no `:`. If you lose it, reflash with **Erase device** checked (`-e` for the flasher script) and read the new key. Your settings come back from the SD card, but the access point and web passwords return to their defaults.

A mesh wipe never sends your key. Send `@<NODE> ERASE_REQUEST`, paste the token it returns and your key into **Erase Answer** on the [web flasher page](https://lukeswitz.github.io/AntiHunter/), and send the answer within 300 seconds, such as `@<NODE> ERASE_FORCE <answer>`. Each token works once, and five wrong answers lock erase commands for 10 minutes. See [Secure wipe](https://github.com/lukeswitz/AntiHunter/wiki/Secure-wipe).

## New

### Commands and the mesh

- You can type a command's settings as plain words: `@AH01 SA drone at 06:00 daily for 10h` or `@AH01 TS AA:BB:CC:DD:EE:FF 2m indoor`. Most commands have short aliases, such as `SS` for `SCAN_START` and `X` for `STOP`. Command names and node IDs are no longer case-sensitive, and the older forms with `:` still work. The [mesh command reference](https://github.com/lukeswitz/AntiHunter/blob/main/docs/mesh-commands.md) lists every command.
- If a node doesn't answer within 8 to 16 seconds, a node that heard the command sends it again, up to 3 hops. Each node runs a command once, however many copies arrive.
- Type `FLEET_SEND AH02 DS both 5m` on a node's USB port to command another node, or `ALL`. `FLEET` prints every node and radio the node has heard. A laptop with a Headless node on USB can run the whole fleet. See [How to run several nodes](https://github.com/lukeswitz/AntiHunter/wiki/How-to-run-several-nodes).
- When you start a device scan on another node, its devices come back to yours. `FLEET_DEVICES` and the Results tab's **Fleet devices** list each device once, with every node that saw it.
- `SUMMARY` replies with the scan state, counts, campaign and uptime.
- You can place a node yourself, for one indoors or with a poor GPS signal: **Manual position** under System tab → Settings → **Node & mesh**, or `CONFIG_GPS <lat> <lon>` (`CG`). While set, it replaces the GPS position in alerts, status and triangulation, and it survives a restart. GPS time still sets the clock. `CG off` clears it, and `CG` alone reports which position is in use.
- A baseline scan can triangulate each new device it finds. Devices on the allow list are ignored. Turn on **Triangulate new devices** in the Baseline Anomaly Sniffer settings, or send `@AH01 BLT on`. The node sends `ANOMALY-TRILAT: <mac>`, runs the triangulation with the other nodes, then goes back to monitoring with the same baseline.
- Beta, on S3 and C5, can use a MeshCore radio instead of Meshtastic. Switch with `MESHCORE_ON` or `MESHCORE_OFF`, or the **MeshCore radio** switch in the Full web UI. Put every node on the same radio type. See [MeshCore radio setup](https://github.com/lukeswitz/AntiHunter/wiki/MeshCore-radio-setup).

### Headless, Fleet plan and campaigns

- Headless can schedule scans (`SCHED_ADD`, `SCHED_LIST`, `SCHED_DEL`), and its results show the same detail as Full.
- **Fleet plan** on Full's Scan tab sets what each node scans and when, and puts each row on that node's schedule.
- A campaign tags a node's logs with a name, so you can pull one survey out later. Use `CAMPAIGN_START <name>`, `CAMPAIGN_STOP`, or the Data tab. See [Campaigns](https://github.com/lukeswitz/AntiHunter/wiki/Campaigns).

### Detection

- Sentinel can spot nearby Meshtastic and MeshCore radios. Turn it on with `GROUP devices on`, and mark your own with `RADIO_KNOWN_ADD <mac> <type>`.
- Sentinel alerts when a Wi-Fi channel's noise floor jumps, which can mean interference.
- `PCAP_AUTO <budget MB> <keep free MB>` limits the captures that Attack response starts. **Past the budget, the node deletes its oldest automatic captures.** It never deletes a capture you started. The defaults are 512 MB and 256 MB.
- `CALIBRATE <mac> <meters>` calibrates distance over the mesh. The calibration is saved on the SD card.
- `BLE_LONGRANGE on` adds Bluetooth 5 long range, which some drones use for Remote ID. It's off by default, and it takes listening time from ordinary Bluetooth.

### Web UI

- The Full web UI can ask for a login. The user name is `admin`, and the password is the access point password until you set a web password under System tab → **Settings** → **Access point** → **Web login**. Neither can be changed over the mesh.
- **Joinable during scans** (on by default) lets phones join the access point while a scan runs. Scans hear less while it's on.
- **Paper dark** is the new default theme. The Results tab has an **Events** card, and **Set RTC from this browser's clock** sets the node's clock from your phone or computer.

## Changed

- The System tab's settings sit under one menu in seven sections, each setting with a one-line explanation. On a phone, the five tabs fit in one row.
- The header shows each status as a dot and a label. The eye icon above a list turns privacy mode on and off, and the trash icon clears the results.
- The scan options are a list of checkboxes that fits a phone screen. **Movement** and Sentinel's **Verbose log** are switches.
- Results, fleet, incident and capture lists update in place, so open menus and selections no longer reset on each refresh.
- The Devices list reads only the page it shows from the SD card. With 108,000 devices on a C5, a page loads in about 0.1 s.
- The node reads its SD card at 25 MHz instead of 16 MHz, and the lists on the Data tab open faster.
- Wi-Fi results show each network's security, and target hits are listed first.
- **Getting closer** and **Moving away** appear only after the signal has changed steadily for 15 seconds.
- The status heartbeat defaults to every 30 minutes instead of 10. Battery Saver's heartbeat is 30 minutes instead of 5, and it lowers the CPU to 80 MHz.
- `VIBSCAN_SET` takes a scan name, such as `pcap`, instead of a number. `CONFIG_TARGETS` takes targets separated by spaces, and `|` still works.
- Built on Arduino core 4.0 (ESP-IDF 6.1), NimBLE 2.6.0, ArduinoJson 7.4.3, ESPAsyncWebServer 3.12.1 and AsyncTCP 3.6.1.
- The firmware license changed from AGPL-3.0 to the PolyForm Shield License 1.0.0. You can still read, fork, change and use the code for any purpose, including at work, but you can't sell it or use it in a product that competes with AntiHunter. Every source file now carries a copyright and license header. The hardware files in `hw/` are all rights reserved: see `hw/LICENSE`.

## Fixed

### Security and privacy

- The node sets random Wi-Fi and Bluetooth addresses at boot, before any radio starts. Before, only the access point address was random.
- The web UI refuses requests from other websites and no longer sends the access point password to your browser.
- A network or device name heard over the air can no longer inject a mesh command, or HTML into the web UI.
- A command runs only when it starts with `@<NODE>` or `@ALL` and its full name matches. Before, any line on the channel ran, including other people's messages.

### Scans and storage

- These fixed limits are gone: 200 Wi-Fi and 200 Bluetooth devices per scan, 1,000 target hits, 500 probe database entries, 2,000 deauth attacks, 128 tracer sessions and 2,000 device database entries. When memory fills, the oldest devices move to the SD card.
- The databases are now `/devicedb.bin` and `/probedb.bin`, converted from the older files on first start. An 8 GB card holds about 40 million devices.
- Saves go to a temporary file first, so a power cut can't corrupt them. Records the node can't save are counted and shown as a warning.
- Setting changes save to the SD card at once. This fixes Sentinel starting at boot after you turned it off.
- A running deauth scan shows the time since the scan started. Before, it showed the time since boot.

### Mesh and commands

- Fixed lost lines when a node sent a burst of replies through a Meshtastic radio.
- A scan ordered by another node now sends device frames even when the radio delivers the command together with other lines.
- USB, mesh and scheduled commands run one at a time, in order, and USB commands are no longer lost or merged.
- Invalid commands reply `INVALID` or refuse the value instead of staying silent or changing it.

### Stability and detectors

- With Sentinel on, a node could reboot at the end of a Bluetooth scan. It passed 40 scans in a row after the fix.
- Battery Saver no longer freezes the node mid-scan, and starting Bluetooth no longer leaks memory.
- Your own nodes' access points and radios no longer raise evil twin reports or radio alerts.
- Detectors track as many senders as memory holds instead of fixed limits, and 16 detector cards that had stopped showing are back.
- Values that two tasks use at once are now locked, so one task can no longer read another's half-written value. This covers the node ID, GPS text and position, erase status and erase key, time zone, target list, clock text, campaign name, distance estimates, the own-access-point filter and the alert rate list.

### Access point and triangulation

- Phones can join and stay on the access point during device scans, Sentinel's **Scan all channels** mode and packet captures.
- A triangulation no longer overwrites a calibration, and the coordinator finishes as soon as every node has reported.
- On the C5, triangulation and calibration hear Wi-Fi devices again.

### Flashers

- Custom scan timings now apply, and comma-separated targets become separate targets.
- The web flasher sends Sentinel settings to Stable nodes and can set the web login. The shell flasher keeps spaces in names and passwords and can configure a node without flashing it (`-n`).
- The web flasher's **Version** menu flashes the **Latest** release or the **Previous** one.

## Removed

- Channel Partition, `/api/channel_partition` and `CHAN_ASSIGN`. **Fleet plan** replaces them.
- Unused HTTP routes. Use `/scan`, `/stop` and `/results`.
- The **Cache** button beside **Start** and **Reset**. The `/sniffer-cache` page is still there.

## Upgrade

Flashing keeps your settings, erase key and SD files unless you check **Erase device**. Each build is on the release page with a `SHA256SUMS` file.

| | Stable | Beta | Stable C5 | Beta C5 |
|---|---|---|---|---|
| Web flasher channel, board | Stable, ESP32-S3 | Beta, ESP32-S3 | Stable, XIAO ESP32-C5 (single-core) | Beta, XIAO ESP32-C5 (single-core) |
| Flasher script channel, board | 1, 1 | 2, 1 | 1, 2 | 2, 2 |
| Branch | `main` | `beta` | `main` | `beta` |
| PlatformIO, Full | `AntiHunter-full` | `AntiHunter-full` | `AntiHunter-c5-full` | `AntiHunter-c5-full` |
| PlatformIO, Headless | `AntiHunter-headless` | `AntiHunter-headless` | `AntiHunter-c5-headless` | `AntiHunter-c5-headless` |

Web flasher: open [lukeswitz.github.io/AntiHunter](https://lukeswitz.github.io/AntiHunter/) in Chrome or Edge.

Flasher script (needs Python 3, esptool and pyserial):

```bash
curl -fsSL -o flashAntihunter.sh https://raw.githubusercontent.com/lukeswitz/AntiHunter/main/Dist/flashAntihunter.sh
chmod +x flashAntihunter.sh
./flashAntihunter.sh
```

PlatformIO (`-t upload` keeps your settings and the SD card):

```bash
git clone -b main https://github.com/lukeswitz/AntiHunter.git   # or -b beta
cd AntiHunter
pio run -e AntiHunter-full -t upload        # Full, with the web UI
pio run -e AntiHunter-headless -t upload    # Headless, mesh and USB only
```
