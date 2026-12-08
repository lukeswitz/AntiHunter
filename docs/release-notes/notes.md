# AntiHunter v1.0.5

This one is big: 430 commits on the Stable branch since v1.0.4 on 2026-10-04. Sentinel, the attack detector, comes to Stable. Scans stop throwing devices away at fixed limits. Nodes pass your commands on to nodes you can't reach. Every flasher now shows you the node's erase key when it finishes.

| Channel | Version | Board | Previous |
|---|---|---|---|
| Stable | v1.0.5 | ESP32-S3 | v1.0.4 (2026-10-04) |
| Beta | v1.0.5-beta1 | ESP32-S3 | v1.0.4-beta1 (2026-10-04) |
| Stable C5 | v1.0.5 | XIAO ESP32-C5 | none |
| Beta C5 | v1.0.5-beta1 | XIAO ESP32-C5 | v1.0.4-c5exp1 (2026-10-04) |

## What changed the most

- [Sentinel](https://github.com/lukeswitz/AntiHunter/wiki/Sentinel) is in the Stable build. It stays off until you start it.
- The [XIAO ESP32-C5](https://github.com/lukeswitz/AntiHunter/blob/main/docs/ESP32-C5.md) has a Stable build, made from the same code as the Stable S3 build.
- Scans keep every device they hear. The old limits, such as 200 Wi-Fi and 200 Bluetooth devices per scan, are gone, and devices that don't fit in memory go to the SD card.
- Nodes pass commands on to nodes the sender can't reach, and the answer comes back. See [Fleet management](https://github.com/lukeswitz/AntiHunter/wiki/Fleet-management).
- You can type commands in plain words, such as `@ALL DS both 5m probes`. See the [Command reference](https://github.com/lukeswitz/AntiHunter/wiki/Command-reference).
- Headless nodes can run scheduled scans and send commands to other nodes from their USB port.
- Every flash method shows the node's erase key when it finishes.
- The Full web UI can ask for a login. It's off by default.

**If you set auto-erase timings with a flasher, set them again under Danger zone.** Both flashers sent them 1,000 times too short, so auto-erase could wipe within a second of a trigger.

## Before you upgrade: write down your erase key

The erase key is the password every wipe needs, from the web UI or over the mesh. Your node already has one: v1.0.4 made it on first start and printed it on USB serial at every boot. Upgrading keeps it.

1. Flash v1.0.5. Leave **Erase device** unchecked to keep your settings, SD files and current key.
2. Keep the node plugged in and read the key:
   - **Web flasher:** in step 2, press **Show my erase key** and pick the same port. The key appears within a minute.
   - **Flasher script** (`flashAntihunter.sh`) or **PlatformIO** (`pio run -t upload`): it waits up to 90 seconds after flashing and prints the key.
3. Write the key down.
4. Optional: set your own key under System tab → **Settings** → **Danger zone**, or with `CONFIG_ERASE_PSK <new key> <current key>`. A key you set is now 8 to 64 characters with no `:`. Before, one character was enough.

Until you set your own key, the node prints the one it made on USB serial (115200 baud) at every boot, and a Full node shows it under **Danger zone**. Once you set your own, the node stops showing it.

If you lose the key, reflash with **Erase device** checked (`-e` for the flasher script) and read the new key. Your settings come back from the SD card, but the access point and web passwords return to their defaults.

### Wipe a node over the mesh

A mesh wipe never sends your key. It works the same way as in v1.0.4, with three changes: a token now works only once, the flasher page works out the answer for you, and wrong answers lock you out.

1. Send `@<NODE> ERASE_REQUEST`. The node replies with a one-time token.
2. On the [web flasher page](https://lukeswitz.github.io/AntiHunter/), open **Erase Answer**, paste the token and your key, and press **Get answer**. Your browser works out the answer and sends the key nowhere.
3. Within 300 seconds, send the command with the answer, such as `@<NODE> ERASE_FORCE <answer>`.

The answer works for `ERASE_FORCE`, `ERASE_CANCEL`, `AUTOERASE_ENABLE`, `AUTOERASE_DISABLE` and `FACTORY_RESET`. The node answers one request every 20 seconds. Five wrong answers, or five wrong keys in the web UI, lock erase commands for 10 minutes. Logs show the key and the answers as `***`. Full walkthrough: [Secure wipe](https://github.com/lukeswitz/AntiHunter/wiki/Secure-wipe).

## New

### Commands and the mesh

You can type a command's settings as plain words: `@ALL DS both 5m probes`, `@AH01 SA drone at 06:00 daily for 10h`, or `@AH01 TS AA:BB:CC:DD:EE:FF 2m indoor`. A radio is `wifi`, `ble` or `both`. A time is a number with `s`, `m`, `h` or `d`, and `forever` runs until `X`. Channels are `ch 1-11` or `ch 1,6,11`, and switches are `on` and `off`. Most commands have short aliases, such as `SS` for `SCAN_START` and `X` for `STOP`. Command names and node IDs are no longer case-sensitive. The older forms with `:` still work, and the [mesh command reference](https://github.com/lukeswitz/AntiHunter/blob/main/docs/mesh-commands.md) lists every command.

Nodes pass fleet commands on to nodes the sender can't reach. If the target doesn't answer within 8 to 16 seconds, a node that heard the command sends it again, up to 3 hops. For example, you send a command from AH01 to AH05. AH02, AH03 and AH04 each send it again, AH05 runs it, and the answer comes back the same way. A node runs each command once, however many copies arrive. A node that hears two others answer a command it missed asks for it. An `@ALL` command tracks answers from up to 48 nodes. This works on Meshtastic radios, and on MeshCore radios with Beta.

- Type `FLEET_SEND AH02 DS both 5m` on a node's USB port to send a command to another node, or to `ALL`. `FLEET` prints every node and radio the node has heard, as JSON. A laptop with a Headless node on USB can run the whole fleet. See [How to run several nodes](https://github.com/lukeswitz/AntiHunter/wiki/How-to-run-several-nodes).
- When you start a device scan on another node, its devices come back to yours. Your node lists each device once, with every node that saw it and that node's signal and distance. `FLEET_DEVICES` on USB prints the list, and the Results tab shows it under **Fleet devices**. Your node asks again for any message it missed.
- `SUMMARY` replies with the scan state, device, target and hit counts, incidents, campaign and uptime. Full's `STATUS` ends with the reason for the last reset.
- `DEVICE_SCAN_START` takes a channel list for that scan only, such as `ch 1,6,11`.
- `SCHED_LIST` sends each entry over the mesh as a `SCHED_ITEM` line, and `FLEET_SEND` accepts `SCHED_LIST` and `SCHED_DEL`.
- `PROBE_DB_CLEAR`, `BASELINE_RESET`, `RANDOMIZATION_RESET` and `DETECT_CLEAR` work over the mesh.
- Full nodes announce their access point address (`FLEET_AP`), and every node announces its radio's name (`FLEET_RADIO`), at boot and every 3 hours. Sentinel uses them to skip your own nodes' access points and radios. Each send waits a random 2 to 5 seconds, so nodes that start together don't collide.
- Beta, on S3 and C5, can use a MeshCore radio instead of Meshtastic. Switch with `MESHCORE_ON` or `MESHCORE_OFF` on USB, or with the **MeshCore radio** switch in the Full web UI. If MeshCore is on but the radio runs Meshtastic, the node switches back as soon as the radio passes on a message from another AntiHunter node. Meshtastic and MeshCore radios can't hear each other, so put every node on the same type. With MeshCore on, `meshcore-cli` on the node's USB port reaches the radio. A long reply goes out in parts, and every part but the last ends with ` +`. See [MeshCore radio setup](https://github.com/lukeswitz/AntiHunter/wiki/MeshCore-radio-setup).

### Headless, Fleet plan and campaigns

- Headless can now schedule scans (`SCHED_ADD`, `SCHED_LIST`, `SCHED_DEL`) and mark a baseline moment with `BASELINE_WATCH`. Its results show the same detail as Full: Wi-Fi security, target hits, distance, signal trend and probed networks. Full now sends a baseline summary over the mesh, as Headless does.
- When a baseline run ends, the node sends a `DEVICE:` row for every device it saw during the run, then `BASELINE_DONE`. `DEV=` on `BASELINE_DONE` counts the rows sent.
- **Fleet plan** on Full's Scan tab sets what each node scans and when, one row per node, and puts each row on that node's schedule. Each row shows when the node answers. **Schedules on another node** lists and deletes another node's entries, and **Type a node ID** plans a node not heard yet. Fleet cards have **Status**, **Stop** and **Schedules** buttons.
- A campaign tags a node's logs with a name, so you can pull one survey out later. Use `CAMPAIGN_START <name>`, `CAMPAIGN_STOP` and `CAMPAIGN_STATUS`, or the Data tab for several nodes at once. A campaign survives a reboot. `scripts/campaign_report.py` summarizes a copied Headless SD card by campaign or date. See [Campaigns](https://github.com/lukeswitz/AntiHunter/wiki/Campaigns).

### Detection

- Sentinel can spot nearby Meshtastic and MeshCore radios. It's off by default: turn it on with `GROUP devices on`. `RADIO_KNOWN_ADD <mac> <type>` marks one of yours so it never alerts.
- Sentinel alerts when a Wi-Fi channel's noise floor jumps, which can mean interference. Before, this detector only ran with the interference baseline on. `DETECT_CFG {"jam_baseline":true}` also alerts when a busy channel goes silent.
- Each Sentinel incident records what triggered it: the frames, sources and counts. Malformed Bluetooth alerts include the raw bytes, and vibration alerts the pulse count.
- `DETECT_COUNTS` replies with how many devices each detector is tracking.
- `PCAP_AUTO <budget MB> <keep free MB>` limits the captures that Attack response starts. **Past the budget, or below the free space, the node deletes its oldest automatic captures.** It never deletes a capture you started. The defaults are 512 MB and 256 MB, also set on the Sentinel tab under **Attack response**.
- `CALIBRATE <mac> <meters>` calibrates distance over the mesh from a device at a measured distance. **Distance calibration** under System tab → **Settings** → **Scanning** now calibrates this node or any mesh node.
- Target lists, and Full's single-node `TRIANGULATE_START`, accept tracer IDs such as `T-00A3`.
- `BLE_LONGRANGE on` adds Bluetooth 5 long range, which some drones use for Remote ID. It's off by default, and it takes listening time from ordinary Bluetooth. On the bench, an S3 heard 25 devices per scan window with it on and 31 with it off.
- `BLE_CLASSIFY off` turns off the Bluetooth classifier to save processing time.
- Packet captures record the 802.11n data rate (MCS) of each frame.

### Web UI

- The Full web UI can ask for a login, off by default. The user name is `admin`. The password is the access point password until you set a web password (8 to 63 characters, no `:`) under System tab → **Settings** → **Access point** → **Web login**. **Require login** turns it on. Changing either needs the current web password, and neither can be changed over the mesh.
- **Paper dark** is a new theme and the default. Blue dark and Light are under **Settings** → **Appearance**.
- **Set RTC from this browser's clock** under System tab → **Diagnostics** → **Hardware** sets the node's clock from your phone or computer.
- The Results tab has an **Events** card. It lists every logged event by day, filtered by time range and type, 50 at a time.
- **Joinable during scans** (System tab → **Settings** → **Access point**, on by default) lets phones join the access point while a scan runs. Scans hear less while it's on.
- The Sentinel tab has a **Privacy** button and a **Mesh Radios Nearby** card.
- The Data tab has a campaign picker, date filters and summary tiles. **Clear all data** clears every dataset except **Baseline stats**.
- The web flasher has switches for the new **LoRa Mesh Radios** and **Interference Baseline** detectors.

## Changed

- The System tab's settings now sit under one menu, beside **Diagnostics** and **Fleet**, in seven sections: **Scanning**, **Node & mesh**, **Access point**, **Sensors & power**, **Storage**, **Appearance** and **Danger zone**. Each setting has a one-line explanation next to it.
- On a phone, the five tabs fit in one row instead of scrolling sideways, and the Settings, Sentinel and Data menus become one dropdown.
- Wi-Fi results show each network's security. Target hits are listed first, and every scan shares one sort menu. Tracer and drone results show when each was last seen.
- **Getting closer** and **Moving away** now appear only after the signal has changed steadily for 15 seconds or more, and nothing shows while a device is steady. The **Movement** switch hides them.
- The Data tab and the probe list load 50 rows at a time from the SD card, so big lists open without waiting for the whole file.
- The Bluetooth classifier reads every manufacturer, service-data and service-ID block in an advertisement.
- A distance calibration is saved on the SD card and kept across reboots.
- The status heartbeat defaults to every 30 minutes instead of 10, and Battery Saver's heartbeat to 30 minutes instead of 5. Battery Saver now lowers the CPU to 80 MHz.
- `VIBSCAN_SET` takes a scan name, such as `pcap`, instead of a number. `DETECT_CFG` takes `attack_resp` with action names, and `attack_resp_mask` still works.
- `CONFIG_TARGETS` takes targets separated by spaces. The `|` separator still works.
- Pwnagotchi sightings show on the **Recon / Harvest** card and count toward **Deauth Flood** and **PMKID**.
- **Compare from now** replaces the old baseline button name, and Baseline Sharing replaces Bloom Gossip. Help text is shorter, and confirm prompts open in the page instead of a browser pop-up.
- Full shows the terms of use once and saves your answer on the SD card.
- Vendor names are short brand names.

## Fixed

### Security and privacy

- The node now sets random Wi-Fi station, access point and Bluetooth addresses at boot, before any radio starts. Before, only the access point address was random. Each Karma bait probe also uses a new random address and network name.
- The web UI refuses requests from other websites. It no longer sends the access point password to your browser or saves it to the SD card.
- A network or device name heard over the air can no longer inject a mesh command, or HTML into the web UI.
- A command runs only when it starts with `@<NODE>` or `@ALL` and its full name matches. Before, any line ran, including other people's messages on the channel.
- Privacy mode also hides names and addresses on the Data tab.

### Mesh commands

- Fixed lost lines when a node sent a burst of replies through a Meshtastic radio.
- USB, mesh and scheduled commands run one at a time, in order. USB commands are no longer lost or merged. A command typed during boot no longer locks USB input, and a USB line can be 4,096 bytes instead of 256.
- Invalid scan commands reply `INVALID` instead of staying silent or starting anyway. Headless replies `FAILED` instead of `STARTED` when a scan can't start.
- `SENTINEL_MODE`, `ATTACKER_TRILAT`, `CAMPAIGN_START` and `VIBSCAN_SET` refuse invalid values instead of changing or shortening them.
- `SENTINEL_STATUS` shows Sentinel as on while a scan pauses it. `LIST_SCAN_DONE` and `BASELINE_DONE` report the real alert count.
- `ERASE_FORCE` replies when the wipe finishes, fails or is already running, and `FACTORY_RESET` reports its result before the reboot.
- `STOP` cancels a waiting Attack response.
- A channel range with a huge end, such as `1..2147483647`, no longer hangs the node.
- An interrupted scheduled scan on Headless now resumes.
- The `dos` group no longer switches evil twin detection, which belongs to `rogue`.

### Scans and storage

These fixed limits are gone: 200 Wi-Fi and 200 Bluetooth devices per scan, 1,000 target hits (each target now has one row), 100 probe scan devices, 500 probe database entries, 2,000 deauth attacks, 128 tracer sessions, and 2,000 device database entries.

- During a scan, devices go into a memory block set aside at boot, and the scan saves them all to the SD card when it ends. When the block fills, the oldest devices move to the SD card early. USB serial prints a `[CACHE]` line every 30 seconds.
- The databases are now `/devicedb.bin` and `/probedb.bin`, converted from the older files on first start. A known device keeps its counts across scans. An 8 GB card holds about 40 million devices. Totals on very large sites are close, not exact.
- The baseline stores every device on the SD card, so the **SD Device Storage** setting is gone. A device that returns during a baseline is no longer counted as new.
- Records the node can't write to the SD card are counted: on the System tab, as `NotSaved:` in `SUMMARY` and `NS=` in `SCAN_DONE`, with a warning in the web UI.
- Saves go to a temporary file first, so a power cut can't corrupt them.
- Setting changes save to the SD card at once. This fixes Sentinel starting at boot after you turned it off.
- A `FACTORY_RESET` of `CONFIG` also removes the SD settings file. Before, the node reloaded every setting from it at the next boot.
- Event logs no longer drop records when memory runs low.
- Device scans add to the device database with the mesh off.
- Without a working SD card, scans no longer run far past their set time.
- The system log rolls over to `/antihunter_old.log` at 1 MB.

### Sentinel and detectors

- Your own nodes' access points and radios, nodes on the default network name, and rebooting access points no longer raise evil twin reports or radio alerts.
- `EAPOL_BAIT` needs two disconnects, so one ordinary disconnect no longer alerts.
- Detectors track as many senders as memory holds, instead of a fixed number such as 64 for deauth floods.
- A flood of fake PMKID sources can't use up memory, and a beacon flood leaves room for handshake frames.
- Drone detection no longer cuts its list to 10 when memory runs low.
- 16 detector cards that had stopped showing are back, the `/detect` page updates again, and the Karma and handshake cards show real counts.
- Every incident type is logged once, including other nodes' alerts, and age columns no longer show hundreds of thousands of hours.
- The tracer links addresses only on the device's own evidence, and it no longer hangs the node when a scan stops early.
- The tracer no longer drops Bluetooth adverts in a busy area. It read at most 100 per pass.

### Stability

- With Sentinel on, a node could reboot at the end of a Bluetooth scan (2 in 28 bench runs). It now stops Bluetooth first, and it passed 40 scans in a row.
- Battery Saver no longer freezes the node mid-scan or sends false GPS alerts.
- Starting Bluetooth no longer leaks memory.
- A wrong-key lockout no longer restarts itself after 24.8 days of uptime.
- Stable and Beta no longer reset with a stack error at boot.
- Headless with Sentinel on no longer fails every Wi-Fi scan, and a failed triangulation setup no longer leaves it stuck.

### Access point

- Phones can join and stay on the access point during device scans, Sentinel's **Scan all channels** mode and packet captures. The access point keeps its channel while **Joinable during scans** is on or a phone is connected, and scans wait 4 seconds on it when a phone starts to join.
- The access point no longer goes quiet for about 2 seconds at a time during Wi-Fi and Bluetooth scans.
- On Beta, S3 and C5, stopping CSI restores the access point's channel and bandwidth.

### Triangulation

- A calibration is no longer overwritten when a triangulation starts.
- Stopping a triangulation that is still waiting for the other nodes cancels it.
- The coordinator waits for every known node before it starts.
- Each helper node starts every hunt from zero hits.
- `TRIANGULATE_RESULTS` resends the last position and answers during a run, on helpers too.
- **Peer link** replaces the misleading "Clock Sync" line.
- Fake node names can't fill the timing table.
- On the C5, triangulation and calibration hear Wi-Fi devices again. A 5 second limit cut short every 9.5 second scan of both bands.
- The coordinator finishes as soon as every node has sent its final report and its stop reply, instead of waiting out its timers.

### Web UI and data

- Times show in the node's local time zone, set from GPS, with the zone on system log lines. They no longer jump back a day at midnight UTC.
- The Data tab's baseline view no longer shows 0 devices, and paging no longer hangs during a scan.
- The results list scrolls in its own pane, and this node no longer appears twice in node lists.
- **Deauth attacks** shows the **Dst** address instead of "Yes".
- Target scans are labeled **Target Scan** everywhere.

### C5 (Beta)

- With **Band** set to 2.4 GHz, scans no longer sweep 5 GHz and time out.
- Scans start when the air is busy with Wi-Fi traffic.
- Headless keeps its 5 GHz channels after the first scan.
- The node resets its Wi-Fi hardware at every boot, so state left over from a USB reset can't corrupt memory.

### Stable only

- With the mesh off, the node sends no mesh messages.
- The drone scan no longer frees its queue while the radio uses it, and frame counters no longer lose counts.
- A slow mesh send no longer holds up the GPS clock sync.
- Headless updates drone results every second, as Full does.
- The boot log shows the build ID and free SD space.

### Flashers

- Auto-erase timings were sent 1,000 times too short. **Set them again under Danger zone.**
- Custom scan timings (**RF Preset** → **Custom**) now apply, and comma-separated targets become separate targets.
- The web flasher sends Sentinel settings to Stable nodes, checks your settings before it resets the node, and can set the web login, the web password, **Joinable during scans** and **Interrupt scheduled scans**.
- The shell flasher asks you to type `yes` to the disclaimer, keeps spaces in names, passwords and targets, and can configure a node without flashing it (`-n`).
- Both flashers use the node's own defaults and limits. The XIAO ESP32-C5 has its own Stable and Beta channels, and RadarNode is the only experimental build.

## Removed

- Channel Partition, `/api/channel_partition` and `CHAN_ASSIGN`. **Fleet plan** replaces them.
- Unused HTTP routes. Use `/scan`, `/stop` and `/results`.
- The vendor list reload route, the LittleFS library, and a Bluetooth attack detector that no build included.

## For developers

- Full builds are 183 to 305 KB smaller because the web page is gzip-compressed. Headless builds are 133 to 154 KB larger. The largest, Beta full, uses 74.3% of its app partition.
- C5 builds use Arduino core 3.3.12, which fixes a memory overwrite when Bluetooth starts, and they need PlatformIO Core 6.2.0 or later.
- CI runs host tests for the device table, classifier, fleet relay and plain-word commands, and for CSI and MeshCore on Beta.
- The mesh receive task has twice its old stack, and the `[HEAP]` line shows how much is free.

## Upgrade

Flashing keeps your settings, erase key and SD files unless you check **Erase device**. Then read your erase key as described in [Before you upgrade](#before-you-upgrade-write-down-your-erase-key). Each build is on the release page with a `SHA256SUMS` file.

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
