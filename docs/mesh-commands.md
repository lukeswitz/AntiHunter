# Mesh Commands

[Back](../README.md)

This page lists every command a node accepts over the mesh (Meshtastic LoRa radio, or MeshCore on Beta) and on its USB serial port. It covers the Full and Headless firmware on the beta branch. A command that works on only one build says so.

## How to send a command

Send a text message that starts with the target, then the command's short name: `@AH01 ST` for one node, `@ALL ST` for every node. Add any settings after it as words, with spaces between them: `@ALL DS both 5m probes` runs a 5-minute device scan on both radios and also collects probe requests.

- A node ID is 2 to 5 letters or digits. Commands and node IDs are not case sensitive. Erase keys and the USB-only commands are.
- Each command has a short name, in the Alias column, and a long name. Both work.
- A line is at most 230 characters. Over a MeshCore radio (Beta), the limit is 160 minus the radio name's length and 2, which is 150 for the default name. A longer reply goes out in parts, and a part cut in the middle of a line ends with ` +`.
- The node ignores a line that does not start with `@<NODE>` or `@ALL`, or that has a misspelled command, and sends no reply.
- Every node that receives the command answers with `<NODE>: <reply>`. This page shows only the reply text.
- Only one scan runs at a time. A start command replies `BUSY` while another scan runs. Send `STOP` first.
- The same line typed on the node's USB serial port runs the same way.

Words used by many commands:

| Word | Meaning | Examples |
|---|---|---|
| Radio | `wifi`, `ble` (Bluetooth LE), or `both`. Left out, the node uses both | `wifi` |
| Time | A number followed by `s`, `m`, `h`, or `d`. A number on its own is seconds. `forever` runs until `STOP`. The longest run is 1 day | `30s`, `5m`, `2h`, `forever` |
| Channels | `ch`, then a list or a range of Wi-Fi channels from 1 to 14. A C5 also takes 36, 40, 44, 48, 149, 153, 157, 161 and 165 | `ch 1,6,11`, `ch 1-11` |
| Switch | `on` or `off` | `on` |

## Commands

### Core

| Command | Alias | What it does | Reply | Example |
|---|---|---|---|---|
| `STATUS` | `ST` | Reports radio mode, scan state, hit count, temperature, uptime, last reset reason, campaign, and GPS position | `STATUS: Mode:WiFi+BLE Scan:IDLE Hits:0 Temp:41.5C Up:00:12:03 Rst:<reason> [Camp:<name>] [GPS:<lat>,<lon> HDOP=<n>]` | `@ALL ST` |
| `SUMMARY` | `SUM` | Reports the same state with device and target counts | `SUMMARY: Mode:.. Scan:.. Dev:<devices in the device database> Tgt:<targets> Hits:<n> [Inc:<incidents>] [Camp:<name>] [NotSaved:<records the SD card could not take>] Up:..` | `@ALL SUM` |
| `STOP` | `X` | Stops every running scan and cancels pending Sentinel follow-up scans | `STOP_ACK:OK` | `@ALL X` |
| `MESH_TX_CANCEL` | `MTC` | Drops the messages waiting to be sent, except triangulation messages. A running scan continues | `MESH_TX_CANCEL_ACK:EMPTY` if nothing is queued. Otherwise no reply | `@ALL MTC` |

### Config

These commands change settings and save them.

| Command | Alias | What it does | Reply | Example |
|---|---|---|---|---|
| `CONFIG_TARGETS` | `CT` | Replaces the target list that target scans look for | `CONFIG_ACK:TARGETS:OK` or `:FAILED` | `@ALL CT AA:BB:CC:DD:EE:FF 11:22:33` |
| `CONFIG_NODEID` | `CN` | Changes the node's ID | `CONFIG_ACK:NODE_ID:OK`, `:INVALID_CHARS`, or `:INVALID_LENGTH` | `@AH01 CN AH02` |
| `CONFIG_RSSI` | `CR` | Sets the weakest signal the node reports | `CONFIG_ACK:RSSI:OK` or `:INVALID_RANGE` | `@ALL CR -80` |
| `CONFIG_GPS` | `CG` | Sets a fixed position that replaces the GPS position, clears it, or reports it | `CONFIG_ACK:GPS:OK:<lat>,<lon>`, `:CLEARED`, `:INVALID`, or `:STATUS Manual:<lat>,<lon>\|NONE Using:LIVE\|MANUAL\|NONE` | `@AH01 CG 12.34 -56.78` |
| `CONFIG_CHANNELS` | `CC` | Sets the Wi-Fi channels that scans hop through | `CONFIG_ACK:CHANNELS:<list>` | `@ALL CC 1-11` |
| `CONFIG_DEDUP_TTL` | `CDT` | Sets how long the node suppresses repeat reports of the same device | `CONFIG_ACK:DEDUP_TTL:<seconds>` or `:INVALID` | `@ALL CDT 5m` |
| `CONFIG_SESSION_DEDUP` | `CSD` | Turns session deduplication on or off | `CONFIG_ACK:SESSION_DEDUP:<0\|1>` | `@ALL CSD on` |
| `MESH_DEDUP_CLEAR` | `MDC` | Empties the deduplication memory, so the node reports known devices again | `DEDUP_CLEAR_ACK:OK` | `@ALL MDC` |
| `BLE_CLASSIFY` | `BC` | Turns BLE device classification on or off | `CONFIG_ACK:BLE_CLASSIFY:<0\|1>` | `@ALL BC off` |
| `BLE_LONGRANGE` | `BL5` | Turns Bluetooth 5 long range scanning on or off | `CONFIG_ACK:BLE_LONGRANGE:<0\|1>` | `@ALL BL5 on` |
| `CAMPAIGN_START` | `CS` | Starts a named campaign. Logged events carry the name, and the start and stop are recorded in the campaign log | `CAMPAIGN_ACK:START:<name>` or `:INVALID` | `@ALL CS site-a` |
| `CAMPAIGN_STOP` | `CX` | Ends the running campaign | `CAMPAIGN_ACK:STOP:<name>` or `:NONE` | `@ALL CX` |
| `CAMPAIGN_STATUS` | `CQ` | Reports the running campaign | `CAMPAIGN_STATUS:<name>` or `:NONE` | `@AH01 CQ` |
| `DEVICE_DB_CLEAR` | `DBX` | Deletes the device database and its SD archive | `DEVICE_DB_CLEAR_ACK:OK` or `:FAILED` | `@AH01 DBX` |
| `PROBE_DB_CLEAR` | `PDX` | Deletes the probe database and its SD archive | `PROBE_DB_CLEAR_ACK:OK` or `:FAILED` | `@AH01 PDX` |

| Command | What you type after it | Meaning | Range | Default |
|---|---|---|---|---|
| `CONFIG_TARGETS` | entries | Entries separated by spaces. Each entry is a full MAC (`AA:BB:CC:DD:EE:FF`), a vendor prefix of the first three bytes (`AA:BB:CC`), a network name (SSID), or a tracer ID (`T-` and four characters). For a network name that has a space in it, put `\|` between the entries instead of spaces. While a scan runs, the node stores the list but does not load it into that scan | 230 characters per line | |
| `CONFIG_NODEID` | ID | New ID, saved in upper case | 2-5 letters or digits | |
| `CONFIG_RSSI` | dBm | The node ignores devices with a weaker signal than this. `-80` ignores everything below -80 dBm | -128 to -10 | -95 |
| `CONFIG_GPS` | position, `off`, or nothing | Latitude and longitude in decimal degrees, separated by a space or a comma. While set, the node reports this position, with HDOP 1.0, instead of the GPS position, even with a GPS fix; GPS time still sets the clock. It is saved and survives a restart. `off` clears it and the node goes back to GPS. Nothing reports the saved position and which one is in use | latitude -90 to 90, longitude -180 to 180 | none |
| `CONFIG_CHANNELS` | channels | A list (`1,6,11`) or a range (`1-11`). The node drops invalid entries, falls back to 1-11 on an S3, or 1, 6, 11 and the 5 GHz channels on a C5, if none remain, and on Full builds adds its access point channel. During a scan the list is saved and applied afterward | 1-14, and the C5 5 GHz channels above | 1-11 on an S3. 1-11, 36, 40, 44, 48, 149, 153, 157, 161, 165 on a C5 |
| `CONFIG_DEDUP_TTL` | time | Time before the node may report the same device again. `0` turns deduplication off | up to 1h | 5m |
| `CONFIG_SESSION_DEDUP` | switch | `on`: a repeated scan sends only devices not reported earlier in the session | | |
| `BLE_CLASSIFY` | switch | `on`: BLE devices get a class label that appears as `C=<class>` in alerts | | on |
| `BLE_LONGRANGE` | switch | `on`: BLE scans also listen for Bluetooth 5 long range (Coded PHY) adverts. Ordinary BLE then gets less listening time | | off |
| `CAMPAIGN_START` | name | Letters, digits, `-` and `_`. Starting a campaign ends the running one | 1-23 characters | |

### Scan

Each command starts one scan. Radio, time, and channel words are explained in the table at the top. You can leave any of them out.

| Command | Alias | What it does | Reply | Example |
|---|---|---|---|---|
| `SCAN_START` | `SS` | Target scan. Watches the channels for devices on the target list and reports each hit | `SCAN_ACK:STARTED`, `:BUSY`, `:FAILED`, or `:INVALID` | `@ALL SS both 5m ch 1-11` |
| `DEVICE_SCAN_START` | `DS` | Device discovery. Lists every Wi-Fi network and BLE device it hears and adds each to the device database | `DEVICE_SCAN_ACK:STARTED`, `:BUSY`, `:FAILED`, or `:INVALID` | `@ALL DS both 5m probes` |
| `BASELINE_START` | `BLS` | Learns the devices around the node, then reports new, returning, and changed ones | `BASELINE_ACK:STARTED`, `:BUSY`, or `:FAILED` | `@ALL BLS 5m` |
| `BASELINE_STATUS` | `BLQ` | Reports baseline progress | `BASELINE_STATUS: Scanning:<YES\|NO> Established:<YES\|NO> Devices:<n> Anomalies:<n> Phase1:<INACTIVE\|ACTIVE\|COMPLETE>` | `@ALL BLQ` |
| `BASELINE_WATCH` | `BLW` | Marks the current moment in a running baseline. When the baseline ends, the node sends `BASELINE_WATCH: New=<n> Gone=<n> Moved=<n> Both=<n>` for the devices before and after the mark | `BASELINE_ACK:WATCHING` or `:NOT_RUNNING` | `@ALL BLW` |
| `BASELINE_RESET` | `BLR` | Deletes the learned baseline from memory and SD | `BASELINE_RESET_ACK:OK`, or `:BUSY` while a scan runs | `@AH01 BLR` |
| `BASELINE_TRILAT` | `BLT` | Turns on or off triangulating each new device a baseline finds. The time after `on` sets how long each triangulation runs, 10 seconds to 1 hour (default 60s). Saved | `BASELINE_TRILAT_ACK:ON:<secs>`, `:OFF`, or `:INVALID` | `@AH01 BLT on 90s` |
| `BASELINE_TRILAT_STATUS` | `BLTQ` | Reports that setting. `BLT` alone does the same | `BASELINE_TRILAT_STATUS: <ON\|OFF> <secs>s` | `@AH01 BLTQ` |
| `DRONE_START` | `DR` | Listens for drone Remote ID broadcasts on both radios | `DRONE_ACK:STARTED`, `:BUSY`, or `:FAILED` | `@ALL DR 5m` |
| `FPV_START` | `FPV` | **Beta C5 only.** Analog FPV scan. Listens for analog 5.8 GHz video transmitters, the kind some FPV drones carry. Not for digital video such as DJI. An S3 or a Stable node does not answer it | `FPV_ACK:STARTED`, `:BUSY`, `:FAILED`, or `:INVALID` | `@AH01 FPV 5m` |
| `DEAUTH_START` | `DA` | Counts and reports deauthentication and disassociation frames (Wi-Fi frames that force a device off a network) | `DEAUTH_ACK:STARTED`, `:BUSY`, or `:FAILED` | `@ALL DA 5m` |
| `RANDOMIZATION_START` | `RS` | Links devices that change their MAC address to one identity | `RANDOMIZATION_ACK:STARTED`, `:BUSY`, `:FAILED`, or `:INVALID` | `@ALL RS both 5m` |
| `RANDOMIZATION_RESET` | `RRX` | Deletes the saved identities from memory and SD | `RANDOMIZATION_RESET_ACK:OK`, or `:BUSY` while a scan runs | `@AH01 RRX` |
| `PROBE_START` | `PS` | Collects probe requests (frames in which a device asks for a known network by name) and reports hits | `PROBE_ACK:STARTED`, `:BUSY`, `:FAILED`, or `:INVALID` | `@ALL PS both 5m all` |
| `PROBE_STOP` | `PX` | Stops the running scan. Leaves the mesh queue alone | `PROBE_ACK:STOPPED` | `@ALL PX` |
| `PCAP_START` | `PCS` | Records raw packets to a `.pcap` file on the SD card | `PCAP_ACK:STARTED`, `:BUSY`, `:NOSD`, or `:FAILED` | `@ALL PCS wifi 5m ch 1,6,11` |
| `PCAP_STOP` | `PCX` | Stops the capture and any other running scan | `PCAP_STOP_ACK:OK` | `@ALL PCX` |
| `PCAP_LIMITS` | `PCL` | Sets, or on its own reports, the largest size of one capture file | `PCAP_LIMITS_ACK:MAXFILE=<n>MB` or `:INVALID` | `@ALL PCL 150` |
| `PCAP_AUTO` | `PCA` | Sets, or on its own reports, the SD space for captures that Sentinel starts after an attack | `PCAP_AUTO_ACK:BUDGET=<n>MB FLOOR=<n>MB` or `:INVALID` | `@AH01 PCA 512 64` |
| `SD_REPAIR` | `SDR` | Controls whether the node rebuilds an SD card it cannot mount. On its own it reports the setting | `SD_REPAIR_ACK:ON`, `:OFF`, `:REPAIRED`, or `:FAILED` | `@ALL SDR on` |
| `SCHED_ADD` | `SA` | Adds a scheduled scan | `SCHED_ACK:OK`, `SCHED_ACK:ERR <reason>`, or `SCHED_ACK:INVALID` | `@ALL SA drone at 02:00 daily for 10m` |
| `SCHED_LIST` | `SL` | Sends each scheduled scan, then the count. Also prints them on USB serial | `SCHED_ITEM:<n>:<next start>\|<repeat seconds>\|<scan>\|<settings>` per entry, then `SCHED_LIST:<count>` | `@AH01 SL` |
| `SCHED_DEL` | `SD` | Deletes one scheduled scan | `SCHED_ACK:DELETED` or `:NOT_FOUND` | `@AH01 SD 1` |

| Command | What you type after it | Meaning | Range | Default |
|---|---|---|---|---|
| `SCAN_START` | radio, time, channels | Channels left out: 1-11 | | both, 5m |
| `DEVICE_SCAN_START` | radio, time, channels | Channels apply to this scan only. Left out, the node uses its channel list | | both, 60s |
| `DEVICE_SCAN_START` | `probes` | Also collects probe requests | | off |
| `BASELINE_START` | time | Monitoring time after the learning phase. Less than 60s becomes 60s, and `forever` monitors until `STOP`. The learning phase lasts as long as the baseline duration setting in the web UI (default 5 minutes) | | 5m |
| `DRONE_START` | time | Run time | | 5m |
| `FPV_START` | time | Run time | | 5m |
| `DEAUTH_START` | time | Run time | | 5m |
| `RANDOMIZATION_START` | radio, time | | | both, 60s |
| `PROBE_START` | radio, time | | | both, 60s |
| `PROBE_START` | `all` | Sends every probe request to the mesh, not only watchlist hits | | off |
| `PCAP_START` | radio, time, channels | Radio is `wifi` or `ble`. A capture needs a length, so `forever` returns `PCAP_ACK:FAILED` | channels 1-177 | wifi, 5m |
| `PCAP_START` | `band` and `2.4`, `5`, or `both` | Wi-Fi band to capture. Only the C5 board has 5 GHz. Other boards always use 2.4 | | 2.4 |
| `PCAP_LIMITS` | MB | Size at which a capture file closes | 8-300 | |
| `PCAP_AUTO` | budget, floor | Two sizes in MB. The budget is the total space automatic captures may use. The floor is the free space kept on the card. The node deletes automatic captures until both hold | budget 16-262144, floor 0-262144 | 512, 256 |
| `SD_REPAIR` | `on`, `off`, or `now` | `on` rebuilds a card that will not mount. `off` never does. `now` remounts the card now and rebuilds it only if every mount attempt fails. A rebuild erases the card | | off |
| `SCHED_ADD` | scan | `targets`, `devices`, `probes`, `random`, `drone`, `deauth`, `baseline`, or `pcap`. A Beta C5 also takes `fpv` (analog FPV) | | |
| `SCHED_ADD` | `at` and a time of day | The first run, in the node's local time, such as `at 02:00` or `at 9pm`. It is the next time that hour comes round. Add `tomorrow`, or a date such as `2027-01-05`, to pick the day | | |
| `SCHED_ADD` | repeat | `once`, `hourly`, `daily`, `weekly`, or `every` and a time, such as `every 6h`. Runs must be at least 10 minutes apart | | once |
| `SCHED_ADD` | `for` and a time | Scan length, or `for forever` to run until `STOP` | | 5m |
| `SCHED_ADD` | radio | Which radio the scan uses. Not used by `deauth` and `baseline`. For `pcap`, `wifi` or `ble` | | both |
| `SCHED_ADD` | `ch` and channels | Wi-Fi channels for the scan, such as `ch 1-11` | | |
| `SCHED_ADD` | `all` | With `probes`, sends every probe request to the mesh | | off |
| `SCHED_DEL` | number | Position in the `SCHED_LIST` output, counting from 1 | | |

Notes:

- A scheduled scan runs only after the node knows the time, from GPS or its real-time clock. The node holds 8 scheduled scans.
- `PCAP_STOP` and `PROBE_STOP` both stop whatever scan is running.
- A target scan started over the mesh does not check that the target list has entries. The web UI does.

### Triangulation

Several nodes measure the signal strength of one target and estimate its position. See [Triangulation](https://github.com/lukeswitz/AntiHunter/wiki/Triangulation) for the method. Send `TRIANGULATE_START` to one node by its ID, not to `@ALL`. That node becomes the coordinator and starts every other node on the mesh.

| Command | Alias | What it does | Reply | Example |
|---|---|---|---|---|
| `TRIANGULATE_START` | `TS` | Starts a triangulation run | Each other node sends `TRI_START_ACK` within about 2 seconds. A node that cannot free its radio sends `TRI_ACK:BUSY`. A malformed command gets no reply | `@AH01 TS AA:BB:CC:DD:EE:FF 2m indoor` |
| `TRIANGULATE_STOP` | `TX` | Ends the run. Each node sends its last readings as `T_D` lines | `TRIANGULATE_STOP_ACK` | `@ALL TX` |
| `TRIANGULATE_RESULTS` | `TR` | Sends the coordinator's last result again. A helper node keeps the coordinator's result for its last hunt and sends that | `TRIANGULATE_RESULTS_START`, the `T_F` line if a position was found, the `T_C` line, `TRIANGULATE_RESULTS_END`; or `TRIANGULATE_RESULTS:NO_DATA` during a run or before any result | `@AH01 TR` |

After `TS`, type the target first, then any of the others:

| What you type | Meaning | Range | Default |
|---|---|---|---|
| target | The device to locate: a MAC address, or a tracer ID that starts with `T-` | | |
| time | Run time. Values outside the range are moved to the nearest limit | 10s-1h | 60s |
| surroundings | Used to turn signal strength into distance: `open`, `suburban`, `indoor`, `dense` (indoor dense), or `industrial`. The wiki has the [calibration table](https://github.com/lukeswitz/AntiHunter/wiki/Triangulation) | | suburban, or indoor when you give a `wifi` or `ble` number |
| `wifi` and a number | Multiplier for Wi-Fi distance estimates, such as `wifi 1.5`. Raise it if estimates come out too short | 0.1-5.0 | 1.0 |
| `ble` and a number | Same for BLE. Out-of-range values become `1.0` | 0.1-5.0 | 1.0 |

Nodes also trade `TRI_CYCLE_START:<ms>:<node,...>` (alias `TCS`) to schedule their reports. The firmware sends it. You do not.

#### Distance calibration

Calibration replaces the RF environment's assumed signal strength at 1 m with a measurement from one node. Place a Wi-Fi access point or BLE device at a measured distance from the node, then send `CALIBRATE` to that node. The node listens for 30 seconds and saves the result to its built-in memory and the SD card. The result survives a reboot and RF environment changes. Calibrate each node separately, and reset it when you move it.

| Command | Alias | What it does | Reply | Example |
|---|---|---|---|---|
| `CALIBRATE` | `CAL` | Calibrates this node against a reference device | `CALIBRATE_ACK:STARTED`, `CALIBRATE_ACK:BUSY` while a scan runs, or `CALIBRATE_ACK:INVALID`. When it finishes: `CALIBRATE_DONE:WIFI=<dBm>:BLE=<dBm>` (`NONE` for a radio that heard fewer than 10 readings), `CALIBRATE_DONE:FAILED`, or `CALIBRATE_DONE:STOPPED` after `STOP` | `@AH01 CAL AA:BB:CC:DD:EE:FF 5m` |
| `CALIBRATE_RESET` | `CALX` | Clears the calibration. Distances go back to the RF environment values | `CALIBRATE_ACK:RESET` | `@AH01 CALX` |

After `CAL`, type the reference device, then its distance:

| What you type | Meaning | Range |
|---|---|---|
| MAC address | The reference device | |
| distance | Measured distance from the node to the device, in meters, such as `5m` or `2.5m` | 0.5-100 |

The `<dBm>` values in `CALIBRATE_DONE` are the calibrated signal strength at 1 m for the current RF environment.

### Erase

A wipe cannot be undone, so the node only wipes when you prove you know its **erase key**. The node makes the key on first start, and every flasher shows it. See [Secure wipe](https://github.com/lukeswitz/AntiHunter/wiki/Secure-wipe). You never send that key over the radio. Instead:

- The node gives you a **token**, a one-time random challenge, good for 5 minutes.
- You turn the token and your key into a short **answer** code.
- You send the answer. The node checks it and wipes.

A token works once, so an answer copied off the air is useless. The one exception is `CONFIG_ERASE_PSK`, which carries a key in clear text.

To send an erase command:

1. Ask for a token: `@AH01 ER`. The node replies `ERASE_TOKEN:AH_<hex>_<hex>_<hex> Expires:300s`.
2. Turn the token (from `AH_` to the space) and your key into the answer. Use **Erase Answer** on the [Web Flasher page](https://lukeswitz.github.io/AntiHunter/), which computes it in your browser and sends nothing, or a terminal:
   ```
   printf %s 'AH_<hex>_<hex>_<hex>' | openssl dgst -sha256 -hmac '<your key>' | awk '{print $NF}' | cut -c1-8
   ```
3. Within 5 minutes, send the command with the answer: `@AH01 EF <answer>`.

The answer is the first 8 hex characters of that HMAC-SHA256, in upper or lower case. The full 64 also work. A token allows one try, right or wrong, so request a new one for each command. The node keeps only the newest token. A new `ERASE_REQUEST` or a tamper alert replaces it. You can request a token every 20 seconds.

| Command | Alias | What it does | Reply | Example |
|---|---|---|---|---|
| `ERASE_REQUEST` | `ER` | Issues a token | `ERASE_TOKEN:<token> Expires:300s` or `ERASE_TOKEN:RATE_LIMITED` | `@AH01 ER` |
| `ERASE_FORCE` | `EF` | Wipes the node's settings and every SD file, then writes a decoy file, `/weather-air-feed.txt`. Needs an SD card. The node keeps running | `ERASE_EXECUTING: Force command`, then `ERASE_COMPLETE` and `ERASE_ACK:COMPLETE`. Or `ERASE_ACK:FAILED`, `:BUSY`, or `:DENIED` | `@AH01 EF <answer>` |
| `ERASE_CANCEL` | `EC` | Stops a tamper countdown | `TAMPER_CANCELLED` and `ERASE_ACK:CANCELED`, or `ERASE_ACK:DENIED` | `@AH01 EC <answer>` |
| `FACTORY_RESET` | `FR` | Wipes by tier, then reboots | `FACTORY_RESET_ACK:<tier> - rebooting`, or `:DENIED`, `:DENIED_NO_PSK`, `:BAD_TIER`, `:BAD_FORMAT`, `:BUSY` | `@AH01 FR config <answer>` |
| `AUTOERASE_ENABLE` | `AE1` | Turns on auto-erase: the node wipes itself after it is moved | `AUTOERASE_ACK:ENABLED Setup:<s>s Erase:<s>s Vibs:<n> Window:<s>s Cooldown:<s>s`, then `SETUP_MODE: Auto-erase activates in <s>s`. Or `AUTOERASE_ACK:DENIED` | `@AH01 AE1 setup 1m erase 30s moves 3 window 30s cooldown 5m <answer>` |
| `AUTOERASE_DISABLE` | `AE0` | Turns off auto-erase | `AUTOERASE_ACK:DISABLED` or `:DENIED` | `@AH01 AE0 <answer>` |
| `AUTOERASE_STATUS` | `AEQ` | Reports auto-erase state and settings | `AUTOERASE_STATUS: Enabled:<YES\|NO>`, and when enabled: `SetupMode:`, `Activates:`, `TamperActive:`, `EraseIn:`, `Setup:`, `Erase:`, `Vibs:`, `Window:`, `Cooldown:` | `@AH01 AEQ` |
| `CONFIG_ERASE_PSK` | `CEP` | Changes the erase key | `CONFIG_ACK:ERASE_PSK:SET`, `:DENIED`, or `:INVALID` | `@AH01 CEP <new key> <current key>` |

| Command | What you type after it | Meaning |
|---|---|---|
| `FACTORY_RESET` | tier, answer | `full` wipes settings and SD files. `config` wipes settings and keeps the SD files. `data` wipes SD files and keeps settings |
| `CONFIG_ERASE_PSK` | new key, current key | The new key, then the current key itself or a fresh answer |
| `AUTOERASE_ENABLE` | timings, answer | The answer goes last. With only the answer, the node keeps its stored timings |

**Erase key.** A key you set is 8 to 64 characters with no `:`. Leave out spaces too if you will change it over the mesh. `CONFIG_ERASE_PSK` carries keys in clear text, so send it only on your own encrypted channel. The node logs keys and answers as `***`.

**`AUTOERASE_ENABLE` timings.** Give all five, each as its name and a value, before the answer. Give none to keep the stored values. Values outside the range move to the nearest limit.

| Timing | Meaning | Range | Default |
|---|---|---|---|
| `setup` | Time before auto-erase arms, so you can place the node and leave | 30s-10m | 2m |
| `erase` | Time from the tamper alert to the wipe. Cancel inside this time | 10s-5m | 30s |
| `moves` | Vibrations that start the countdown, as a count | 2-5 | 3 |
| `window` | Time in which those vibrations must happen | 10s-60s | 20s |
| `cooldown` | Time before another tamper can start a countdown | 5m-1h | 5m |

The web endpoint `/config/autoerase` uses milliseconds and wider ranges. See the [API reference](api-reference.md).

When a tamper starts the countdown, the node sends `TAMPER_DETECTED: Auto-erase in <s>s`. To cancel, send `ER`, then `EC <answer>`.

**Problems**

- `ERASE_ACK:SET_KEY_FIRST` or `FACTORY_RESET_ACK:DENIED_NO_PSK`: the node has no key. Restart it. It makes one at boot and prints it on USB serial.
- Lost the key: reflash with **Erase device** checked. The node makes and shows a new key.
- `ERASE_TOKEN:RATE_LIMITED`: wait 20 seconds and ask again.
- `DENIED`: the answer is wrong, the token is older than 300 seconds, already used, or replaced by a newer one. Request a new token.
- `ERASE_ACK:FAILED`: no SD card, or the wipe failed.
- 5 wrong keys or answers lock every erase command for 10 minutes, on the web and over the mesh. Attempts during the lock get `DENIED`.

### Tamper and vibration

The vibration sensor detects when someone moves the node.

| Command | Alias | What it does | Reply | Example |
|---|---|---|---|---|
| `VIBRATION_ON` / `VIBRATION_OFF` | `V1` / `V0` | Turns the mesh movement alert on or off | `VIBRATION_ON_ACK:OK` / `VIBRATION_OFF_ACK:OK` | `@AH01 V1` |
| `VIBRATION_STATUS` | `VQ` | Reports whether the alert is on and when the last movement happened | `VIBRATION_STATUS: <ENABLED\|DISABLED> Last:<s>s` or `Last:never` | `@AH01 VQ` |
| `VIBSCAN_SET` | `VSS` | Starts a scan automatically when the node is moved | `VIBSCAN_ACK:OK En:.. Mode:.. Dur:..s Cd:..s Pre:..`, `:INVALID`, or `:INVALID_MODE` | `@AH01 VSS devices 1m cooldown 5m` |
| `VIBSCAN_STATUS` | `VSQ` | Reports the movement-scan settings | `VIBSCAN_STATUS: En:.. Mode:.. Dur:..s Cd:..s Pre:..` | `@AH01 VSQ` |

After `VSS`, type the scan to start, then any of the others. `@AH01 VSS off` turns the movement scan off.

| What you type | Meaning | Range | Default |
|---|---|---|---|
| scan | Which scan to start, always on both radios: `devices`, `probes`, `random` (randomized MAC tracer), `targets` (target scan on channels 1-11), `drone`, `deauth`, `baseline`, or `pcap` (packet capture on Wi-Fi 2.4 GHz) | | |
| time | Scan length. `forever` runs until `STOP`, except `pcap`, which needs a length | up to 18h | 5m |
| `cooldown` and a time | Time before the next movement can start a scan. Left out, it keeps the current value | 5s-1d | |
| `interrupt` and a switch | `on` stops a running scheduled scan to make room. It resumes if it had 10 seconds or more left. Needs `cooldown` in the same line. Left out, it keeps the current value | | |

The `Pre:` value in the reply is the interrupt setting.

### Power

| Command | Alias | What it does | Reply | Example |
|---|---|---|---|---|
| `BATTERY_SAVER_START` | `BSS` | Stops all scans, switches off the scanning radios, lowers the CPU speed, and sends a short heartbeat at a fixed interval. Sentinel pauses and starts again when battery saver ends | `BATTERY_SAVER_ACK:STARTED Interval:<n>min` | `@AH01 BSS 10m` |
| `BATTERY_SAVER_STOP` | `BSX` | Returns to normal operation | `BATTERY_SAVER_ACK:STOPPED` | `@AH01 BSX` |
| `BATTERY_SAVER_STATUS` | `BSQ` | Reports the state | `BATTERY_SAVER_STATUS: Enabled:<YES\|NO> [Interval:<n>min NextHB:<s>s] Temp:<n>C [GPS:<lat>,<lon>]` | `@AH01 BSQ` |
| `HB_ON` / `HB_OFF` | `HB1` / `HB0` | Turns the normal status heartbeat on or off | `HB_ACK:ENABLED` / `HB_ACK:DISABLED` | `@AH01 HB1` |
| `HB_INTERVAL` | `HBI` | Sets the time between normal heartbeats | `HB_ACK:INTERVAL <n>min` | `@AH01 HBI 10m` |

| Command | What you type after it | Meaning | Range | Default |
|---|---|---|---|---|
| `BATTERY_SAVER_START` | time | Time between battery-saver heartbeats, in whole minutes. A number on its own is minutes. Out-of-range values move to the nearest limit | 1m-30m | 30m |
| `HB_INTERVAL` | time | Time between normal heartbeats, in whole minutes. A number on its own is minutes. Out-of-range values move to the nearest limit | 1m-60m | 30m |

### Sentinel

Sentinel is the node's threat detection, in both builds. It watches for Wi-Fi attacks, interference, attack devices, and Meshtastic and MeshCore radios. The [Sentinel wiki page](https://github.com/lukeswitz/AntiHunter/wiki/Sentinel) describes what it detects.

| Command | Alias | What it does | Reply | Example |
|---|---|---|---|---|
| `SENTINEL_ON` / `SENTINEL_OFF` | `SE1` / `SE0` | Starts or stops Sentinel | `SENTINEL_ACK:ON run=<0\|1>` / `SENTINEL_ACK:OFF` | `@ALL SE1` |
| `SENTINEL_STATUS` | `SEQ` | Reports whether you switched it on (`en`) and whether the detectors run now (`run`) | `SENTINEL_STATUS: en=<0\|1> run=<0\|1>` | `@AH01 SEQ` |
| `SENTINEL_MODE` | `SEM` | Chooses how the node listens | `SENTINEL_MODE_ACK:defend`, `:scan`, or `:FAIL` | `@ALL SEM scan` |
| `SENTINEL_BOOT` | `SEB` | Chooses whether Sentinel starts at power-on | `SENTINEL_BOOT_ACK:on` or `:off` | `@ALL SEB on` |
| `GROUP` | `GR` | Turns a set of detectors on or off | `GROUP_ACK:OK:<name>:<on\|off>`, or `GROUP_ACK:FAIL:syntax`, `:onoff`, `:unknown_group` | `@ALL GR dos on` |
| `DETECT_CFG` | `DC` | Sets individual detectors and thresholds from a JSON object | `DETECT_CFG_ACK:OK` | `@AH01 DC {"pmkid":true}` |
| `DETECT_CFG_GET` | `DCG` | Prints every setting on USB serial | `DETECT_CFG_LEN:<n> (see serial)` | `@AH01 DCG` |
| `INCIDENTS` | `IN` | Prints the most recent incidents on USB serial | `INCIDENTS_LEN:<n> (see serial)` | `@AH01 IN 50` |
| `INCIDENTS_CLEAR` | `INX` | Deletes the incident log | `INCIDENTS_CLEAR_ACK:OK` | `@ALL INX` |
| `DETECT_CLEAR` | `DCX` | Clears all detector state and deletes the detector logs on SD | `DETECT_CLEAR_ACK:OK` | `@AH01 DCX` |
| `RADIO_KNOWN_ADD` | `RKA` | Marks a Meshtastic or MeshCore radio as known. The node stops alerting on it | `RADIO_KNOWN_ACK:OK:<count>`, `:INVALID`, or `:FAILED:FULL` when the node's settings storage is full | `@ALL RKA AA:BB:CC:DD:EE:FF meshtastic` |
| `RADIO_KNOWN_DEL` | `RKD` | Removes a radio from the known list | `RADIO_KNOWN_ACK:OK:<count>` or `:INVALID` | `@ALL RKD AA:BB:CC:DD:EE:FF` |
| `RADIO_KNOWN_CLEAR` | `RKX` | Empties the known list | `RADIO_KNOWN_ACK:OK:0` | `@AH01 RKX` |
| `SELF_RADIO_SET` | `SRS` | Sets the Bluetooth name prefix of the node's own radio. The node stops alerting on a radio whose name starts with that prefix. Use it when no other node is nearby to identify the radio | `SELF_RADIO_ACK:OK` or `:INVALID` | `@AH01 SRS Meshtastic` |
| `SELF_RADIO_CLEAR` | `SRC` | Forgets the prefix set by `SELF_RADIO_SET` | `SELF_RADIO_ACK:CLEARED` | `@AH01 SRC` |
| `SELF_RADIO_GET` | `SRG` | Reports the current self radio prefix | `SELF_RADIO_ACK:<prefix>` or `:NONE` | `@AH01 SRG` |
| `ATTACKER_TRILAT` | `AT` | Turns on locating the source of a confirmed attack by triangulation | `ATTACKER_TRILAT_ACK:ON`, `:OFF`, or `:INVALID` | `@ALL AT on` |
| `ATTACKER_TRILAT_STATUS` | `ATQ` | Reports that setting | `ATTACKER_TRILAT_STATUS: ON` or `OFF` | `@AH01 ATQ` |
| `DETECT_COUNTS` | `DCN` | Reports internal detector counters | `DETECT_COUNTS: karmaCand=<n> karmaConf=<n> pwna=<n> meshradio=<n> tsf=<n> pg=<n> tof=<n> hunts=<n> hshk=<n> peers=<n> arPending=<n>` | `@AH01 DCN` |

| Command | What you type after it | Meaning | Range | Default |
|---|---|---|---|---|
| `SENTINEL_MODE` | `scan` or `defend` | `scan` hops across channels to watch them all. `defend` stays on the access point channel. A Full node always starts in `defend` after a reboot. A Headless node keeps the mode you set | | `defend` on Full, `scan` on Headless |
| `SENTINEL_BOOT` | switch | `on` starts Sentinel at power-on | | |
| `GROUP` | group, switch | The group name from the table below, then `on` or `off` | | |
| `INCIDENTS` | number | Number of incidents to print. Other values give 20 | 1-200 | 20 |
| `ATTACKER_TRILAT` | switch | Turns locating on or off. Any other value leaves the setting unchanged | | |
| `RADIO_KNOWN_ADD` | MAC, type, name | The type is `meshtastic` or `meshcore`. The name is the radio's Bluetooth name. If you leave it out, the node uses the name it last saw for that MAC | Name up to 31 characters | |
| `SELF_RADIO_SET` | prefix | The first characters of the node's own radio's Bluetooth name | 1 to 12 characters | |

A known radio matches by MAC. A radio that changes its Bluetooth address also matches by type and name. A radio with a fixed address and a known name still raises an alert. The list survives a reboot. For a radio that changes its address, the node waits up to 30 seconds for its name before alerting.

A node that has another node nearby learns the name of its own radio from that node and stops alerting on it. A node on its own takes that name prefix from `SELF_RADIO_SET`. The prefix survives a reboot.

A `GROUP` name selects these detectors:

| Group | Detectors |
|---|---|
| `dos` | SAE flood, association sleep |
| `rogue` (or `rogue_ap`) | Evil twin, OWE downgrade, Karma bait |
| `recon` | PMKID harvest, probe flood, forced handshake, Pwnagotchi |
| `physical` (or `phys`) | FragAttacks, two-channel twin (one access point beaconing on two channels), Wi-Fi interference, interference baseline |
| `mesh` | Mesh disruption |
| `devices` | LoRa mesh radios (Meshtastic and MeshCore) |
| `all` | All of the above |

`DETECT_CFG` takes one JSON object with any of these keys, in a line of at most 230 characters. The reply is always `OK`, and the node skips unknown keys. A switch is on for `true` or `1`, off for anything else. A number must be above 0. The node skips a `0`, except for `attack_resp_mask`.

| Keys | Value | Sets |
|---|---|---|
| `pmkid` `eviltwin` `ssid_confusion` `sae` `owe` `frag` `jam` `jam_baseline` `mesh_guard` `hshk` `pwna` `meshradio` `tsf` `csa_quiet` `rid_spoof` `karma` `probe_flood` `assoc_sleep` `ble_malformed` | switch | Turns that detector on or off. `jam_baseline` adds the interference baseline to `jam`. `meshradio` and `jam_baseline` are off by default |
| `mesh_deauth` `mesh_beacon` `mesh_auth` `mesh_assoc_sleep` `mesh_sae` `mesh_eviltwin` `mesh_owe` `mesh_karma` `mesh_pmkid` `mesh_probe_flood` `mesh_hshk` `mesh_frag` `mesh_tsf` `mesh_jam` `mesh_meshradio` | switch | Sends that detector's alerts over the mesh. `mesh_jam` covers both interference alerts |
| `bloom_gossip` | switch | Sends this node's baseline fingerprints over the mesh every 5 minutes. Received fingerprints only show as a count on `/api/bloom`. No detector uses them |
| `sentinel_scan` | switch | Same as `SENTINEL_MODE`: `true` is `scan` |
| `attacker_trilat` | switch | Same as `ATTACKER_TRILAT` |

| Key | Meaning | Unit | Default |
|---|---|---|---|
| `pmkid_window` | Time in which a device's unfinished handshakes are counted | ms | 10000 |
| `pmkid_min_bssids` | Access points with unfinished handshakes that raise a PMKID alert | count | 3 |
| `sae_window` | Time in which SAE commit frames are counted | ms | 5000 |
| `sae_unmatched_thresh` | Commit frames without a confirm that raise an SAE flood alert | count | 10 |
| `probe_single_thresh` | Probe requests from one device in 5 seconds that raise a probe flood alert | count | 60 |
| `probe_rand_total` | Probe requests from randomized MACs in 5 seconds that raise a flood alert | count | 80 |
| `probe_rand_distinct` | Distinct randomized MACs in 5 seconds that raise the same alert | count | 60 |
| `deauth_targeted_thresh` | Deauth frames at one client that raise a targeted-deauth alert | count | 10 |
| `jam_nf_db` | How far a channel's noise floor must rise above its learned level to raise a Wi-Fi interference alert, from 3 to 30 | dB | 8 |
| `hunt_cooldown_ms` | Time before the same attacker can start another location hunt | ms | 60000 |
| `attack_resp_mask` | Follow-up actions after a confirmed attack. Add the values: `2` packet capture, `4` device discovery, `8` probe scan, `16` drone Remote ID scan, `32` stop the running scan to make room. `0` turns every follow-up off | sum | 0 |
| `attack_resp` | The same follow-ups by name, in one quoted list: `pcap`, `device-scan`, `probe-scan`, `drone-detection`, `interrupt`. `none` turns every follow-up off | names | |
| `ar_secs_pcap` | Length of the follow-up capture | s | 120 |
| `ar_secs_device` `ar_secs_probe` `ar_secs_drone` `ar_secs_trilat` | Length of each other follow-up | s | 60 |

Example: `@AH01 DETECT_CFG:{"attack_resp":"pcap,device-scan","ar_secs_pcap":300}` runs a 300-second capture and a device discovery after each confirmed attack.

### CSI Motion (Beta)

These commands exist in the Beta firmware, on the S3 and the C5. The main (Stable) firmware does not have them. CSI (channel state information) motion detection reports movement from changes in nearby Wi-Fi signals. See [CSI motion](https://github.com/lukeswitz/AntiHunter/wiki/CSI-motion) for how it works. A start command replies `BUSY` while another scan runs.

| Command | Alias | What it does | Reply | Example |
|---|---|---|---|---|
| `CSI_MOTION_START` | `CIM` | Starts motion detection | `CSI_ACK:STARTED`, `:BUSY`, or `:FAILED` | `@ALL CIM forever` |
| `CSI_CFG` | `CIC` | Changes the detection settings and saves them | `CSI_CFG_ACK:SENSITIVITY=<n> MIN_MOTION=<s>s CLEAR_AFTER=<s>s SPOTS=<n> CH=<n> BROADCAST=<ON\|OFF> [REQUIRE_CE=<ON\|OFF>] ALLOW_RANDOM=<ON\|OFF>`, or `CSI_CFG_ACK:INVALID` | `@AH01 CIC sensitivity high` |
| `CSI_EXCLUDE` | `CIE` | Ignores one transmitter, such as the node's own access point | `CSI_EXCLUDE_ACK:NONE`, `:<mac> (matches the first five bytes)`, or `:INVALID` | `@AH01 CIE AA:BB:CC:DD:EE:FF` |
| `CSI_STATUS` | `CIQ` | Prints the status text on USB serial | `CSI_STATUS_LEN:<n>` | `@AH01 CIQ` |
| `CSI_JSON` | `CIJ` | Prints the same data as JSON on USB serial | `CSI_JSON_LEN:<n>` | `@AH01 CIJ` |
| `CSI_RECAL` | `CIR` | Clears the sensitivity you set, so the node uses the built-in value again | `CSI_RECAL_ACK:OK` | `@ALL CIR` |

After `CIM`, type any of these, in any order:

| What you type | Meaning | Range | Default |
|---|---|---|---|
| time | Run time. `forever` runs until `STOP` | | forever |
| `ch` and a number | Wi-Fi channel to watch, such as `ch 6`. `0`, or a value above 14, lets the node pick a channel | 0-14 | 0 |
| `telem` | Prints a score for every packet on USB serial | | off |
| `raw` | Dumps the raw channel data on USB serial | | off |
| `solicit` and milliseconds | Sends a probe request that often, such as `solicit 50ms`. A C5 also sends a null-data frame to each station on its access point, or to each tracked link when no station is joined, and sends a target its next one only after the last one finishes, or after 5 seconds. Needs transmitting to be on. Values below 10 become 10, and values above 1000 become 1000 | 10-1000 | off |
| `gap` and a time | Smallest time between two `CSI_MOTION` alerts. `0` sends every alert | up to 1h | 0 |
| `mgmt` or `data` | `mgmt` listens to management frames only. `data` listens to management and data frames | | `data` |
| `listen` or `transmit` | `listen` never transmits. `transmit` lets the node send probe requests when it hears too little traffic. The choice is saved | | `listen` |

After `CIC`, type each setting's name and then its value, in any order, such as `@AH01 CIC sensitivity low spots 2 clear 5s`:

| Setting | Meaning | Range | Default |
|---|---|---|---|
| `sensitivity low` | Fewest false alarms. Sets the trigger level, `motion`, and `spots` to the values in the preset table below | | |
| `sensitivity medium` | Sets the preset values below | | |
| `sensitivity high` | Lower trigger and shorter wait. Expect false alarms | | |
| `sensitivity` and a number | Trigger level. A higher number needs a stronger change in the signal. `0` returns to the built-in level | 0, or 0.005-20 | S3 0.140, C5 0.070 |
| `motion` and a time | Time the signal must keep changing before the node reports movement | 2s-60s | 8s |
| `spots` and a number | Number of transmitters that must show the movement | 1-12 | 2 |
| `clear` and a time | Time without movement before the node reports `CSI_CLEAR` | 1s-120s | 5s |
| `ch` and a number | Channel to watch. `0` lets the node pick | 0-14 | 0 |
| `broadcast` and a switch | `on` lets the node transmit probe requests when it hears too little traffic. `off` is listen only | | off |
| `random` and a switch | Includes devices with randomized MAC addresses, such as phones | | on |
| `require_ce` and a switch | **C5 only.** Drops packets that carry no valid channel estimate | | off |

The `sensitivity` presets differ between firmware:

| Preset | Trigger level (Beta) | Trigger level (C5) | `motion` | `spots` | Extra gate (S3 and C5) |
|---|---|---|---|---|---|
| `low` | 0.140 | 0.070 | 8s | 2 | An extra per-transmitter gate, set to 0.500, is switched on |
| `medium` | 0.140 | 0.070 | 6s | 1 | The extra gate is switched on |
| `high` | 0.115 | 0.056 | 4s | 1 | The extra gate is switched on |

With `spots 1`, the node needs two moving devices, or one device whose signal keeps changing. One sudden jump in the signal of one device does not count.

Rules for `CSI_CFG`:

- The node replies `CSI_CFG_ACK:INVALID` if any value is out of range. `broadcast`, `random` and `require_ce` in the same command still take effect.
- After a reboot the node resets a saved trigger level outside 0.005-0.600 to the built-in level, even though `CSI_CFG` accepts values up to 20.
- `CSI_STATUS` and `CSI_JSON` print to USB serial and send only the text length over the mesh. The web UI reads the same data from `/csi-json`. See the [API reference](api-reference.md).
- `CSI_EXCLUDE` takes a MAC address, or `none` to clear the exclusion. The exclusion is not saved across a reboot.

While a CSI scan runs, the node sends `CSI_MOTION` and `CSI_CLEAR` alerts. [Alerts](#alerts) lists both.

### USB serial only

These commands work only when typed on the node's USB serial port, on Full and Headless.

| Command | What it does | Reply | Example |
|---|---|---|---|
| `FLEET` | Prints the other nodes this node has heard, as JSON | JSON on USB | `FLEET` |
| `FLEET_CMDS` | Prints the fleet commands this node holds, with the nodes that answered each, as JSON | JSON on USB | `FLEET_CMDS` |
| `FLEET_DEVICES` | Prints the devices other nodes reported, one line per device, with each node that saw it, its signal strength and the estimated distance in meters | `FLEET WiFi\|BLE <mac> CH=<n> SEEN=<node>:<rssi>:<m>;... [N:<name>]` lines, then `FLEET_DEVICES:END` | `FLEET_DEVICES` |
| `FLEET_SEND` | Sends one command over the mesh to another node: the node ID, then the command as you would type it after `@<node>`. It accepts the same commands as `/api/fleet/send` in the [API reference](api-reference.md) | `FLEET_SEND:<code> <message>`: `200` sent, `400` bad node or command, `409` mesh off, `413` too long, `503` mesh busy | `FLEET_SEND AH02 DS both 5m` |
| `SETTIME` | Sets the clock from a Unix time in seconds, after a colon. Times before 2021 are ignored | `OK: RTC set` on USB when the clock is set | `SETTIME:1767225600` |
| `MESH_ON` / `MESH_OFF` | Turns mesh sending on or off and saves it, the same as the web UI mesh switch. With mesh off, each message the node would send prints on USB as `[MESH OFF] <message>` instead | `[MESH] Enabled` / `[MESH] Disabled` on USB | `MESH_OFF` |

### Board and Beta only

| Command | Alias | Where | What it does | Reply | Example |
|---|---|---|---|---|---|
| `CONFIG_BAND` | `CB` | C5 only | Chooses the Wi-Fi band the scans use, and saves it | `CONFIG_ACK:BAND:<n>` or `:INVALID` | `@AH01 CB both` |
| `MESHCORE_ON` / `MESHCORE_OFF` | | Beta, USB serial | Sets the radio link by hand and saves it. You don't need it: the node finds the radio type by itself and changes a wrong setting. It does not work over the mesh | `MESHCORE_ACK:ON` / `MESHCORE_ACK:OFF` on USB | `MESHCORE_ON` |
| MeshCore radio passthrough | | Beta, USB serial | With MeshCore on, a MeshCore app frame on USB (it starts with `<`) goes to the radio and its replies come back. The node pauses its own mesh traffic until USB has been idle for 10 seconds | `[MC] Radio bridge closed` on USB | `meshcore-cli -s PORT:dtr=1,rts=1 infos` |

| Argument | Meaning | Range | Default |
|---|---|---|---|
| band | `2.4`, `5`, or `both`. The reply gives `0` for 2.4 GHz, `1` for 5 GHz, and `2` for both | | |

## Alerts

Nodes send these lines on their own. `NODE` is the sender's ID.

| Alert | Format |
|---|---|
| Target hit | `NODE: Target: <mac> RSSI:<n> Type:WiFi\|BLE [Name:<x>] [GPS=<lat>,<lon>] [V=<vendor>] [C=<class>]`. The node repeats a hit on one device at most every 30 seconds, unless the signal changes by 5 dB or more or the node moves |
| Device | `NODE: DEVICE:<mac> W\|B <rssi> [C<channel>] [N:<name>]`, with more devices on the next lines of the same message as `<mac without colons> W\|B <rssi> [C<channel>] [N:<name>]`. A device scan that another node started with `FLEET_SEND` sends `NODE: DV<n>\|<row>\|<row>...` to that node instead. `<n>` numbers the device messages of one scan, starting at 1. Each `<row>` is one device in 11 characters: its MAC, signal strength, whether it is Wi-Fi or BLE, and its Wi-Fi channel. A device with a name adds `~<name>` after those 11 characters. Names are cut at 30 characters, and `: ` inside a name is sent as `; ` in a `DEVICE:` row. Nodes still read the older `DEVICE:` rows from older firmware |
| Baseline anomaly | `NODE: ANOMALY-TRILAT: <mac> <secs>s` when the node starts triangulating a new device (`BASELINE_TRILAT` on), `NODE: ANOMALY-NEW: <WiFi\|BLE> <mac> RSSI:<n> [Name:<x>]`, `ANOMALY-RETURN: ... RSSI:<n>dBm`, `ANOMALY-RSSI: ... Old:<n>dBm New:<n>dBm Delta:<n>dBm`, or `ANOMALY: <WiFi\|BLE> <mac> RSSI:<n> <reason> [N:<x>] [C=<class>]` |
| Identity | `NODE: IDENTITY:<tag> W\|B MACs:<n> Conf:<0-1> Sess:<n> Anchor:<mac>` for each device `RANDOMIZATION_START` finds. It is sent again when the device's addresses change, at most once a minute during the scan and once more at the end. `NODE: IDENTITY_MERGED:<tag> INTO:<tag>` when two identities turn out to be one device. The first tag is no longer used |
| Deauth | `NODE: ATTACK: DEAUTH\|DISASSOC [BROADCAST]\|[TARGETED] SRC:<mac> DST:<mac> RSSI:<n>dBm CH:<n> R:<reason> [GPS:<lat>,<lon>]`. At the end of a scan the summary form is `NODE: ATTACK: DEAUTH\|DISASSOC <src>-><dst> R<rssi> C<channel>` |
| Drone | `NODE: DRONE: <mac> ID:<uavId> R<rssi> [GPS:<lat>,<lon>] [ALT:<m>] [SPD:<m/s>] [OP:<lat>,<lon>]`. The first 10 new drones in a minute are sent right away. Any more wait until the node's other alerts are sent. A waiting drone is not sent if it has been gone for 2 minutes or the scan is stopped |
| Drone lost | `NODE: DRONE_LOST: <mac> [ID:<uavId>] AGE:<s>` |
| Analog FPV (Beta C5) | `NODE: FPV_FOUND: analog <channel> <n>MHz <signal>%`, with more transmitters after a comma. Sent when a transmitter is found, at most once every 30 seconds, and again if one comes back after `FPV_LOST` |
| Analog FPV gone (Beta C5) | `NODE: FPV_LOST: <channel> <n>MHz`, with more transmitters after a comma, sent after 2 minutes without a signal. After one of these lines, the node waits at least 1 minute before it sends another or reports a transmitter that came back. The wait doubles each time, up to 10 minutes |
| Triangulation reading | `NODE: T_D: <mac> RSSI:<n> Hits=<n> Type:WiFi\|BLE [GPS=<lat>,<lon> HDOP=<x>]` |
| Triangulation result | `NODE: T_F: ... GPS=<lat>,<lon> CONF=<pct> UNC=<m>`, then `NODE: T_C: MAC=<mac> Nodes=<n> [GPS=<lat>,<lon> CONF=<pct> URL=<link>]` |
| Probe hit | `NODE: PROBE_HIT <mac> [Randomized\|<vendor>] RSSI=<n> CH=<n> [SSID="<x>" [GHOST]] [DST]` |
| Packet capture | `NODE: PCAP_START: WIFI\|BLE D=<secs>`, then `PCAP_DONE: F=<frames> B=<bytes> D=<dropped> [R=WRITEFAIL\|SIZECAP]` |
| Scan complete | Device discovery `SCAN_DONE: W=<wifi networks> B=<BLE devices> U=<unique> H=<hits> TX=<sent> DUP=<skipped repeats> [NS=<records not saved to SD>] [F=<DV messages sent>]`. `F=` appears only for a scan started with `FLEET_SEND`. Target scan `LIST_SCAN_DONE: Hits=<n> Unique=<n> Targets=<n> TX=<sent> PEND=<unsent>`. Baseline `BASELINE_DONE: Devices=<n> Anomalies=<n> WiFi=<n> BLE=<n> TX=<anomaly alerts sent> PEND=<anomaly alerts unsent> DEV=<device rows sent>`, sent after the `DEVICE:` rows for every device seen during that run. Drone `DRONE_DONE: Detected=<n> Unique=<n> TX=<sent>`. Analog FPV (Beta C5) `FPV_DONE: Found=<n> analog[: <channel> <n>MHz, ...] [+<n> more]`. Deauth `DEAUTH_DONE: Total=<n> Deauth=<n> Disassoc=<n> TX=<sent>`. Randomization `RANDOMIZATION_DONE: Identities=<n> Sessions=<n> TX=<sent>`. A probe scan sends no completion line |
| CSI motion (Beta) | `NODE: CSI_MOTION: CH=<n> N=<transmitters> S=<score>` when movement starts, and `NODE: CSI_CLEAR: CH=<n> D=<s>s` when it ends, with the movement time in seconds. If the scan ends or you clear the results during a movement, the node sends `CSI_CLEAR` then. `GAP` limits how often `CSI_MOTION` is sent |
| Movement | `NODE: VIBRATION: Movement detected at <time>`. During setup mode: `VIBRATION: Movement in setup mode (active in <s>s)` |
| Tamper | `NODE: TAMPER_DETECTED: Auto-erase in <s>s [GPS:<lat>,<lon>]`, then `TAMPER_CANCELLED` if you cancel |
| Heartbeat | `NODE: Time:YYYY-MM-DD_HH:MM:SS Temp:<n>C [GPS:<lat>,<lon>]`. In battery saver: `NODE: HEARTBEAT: Temp:<n>C GPS:<lat>,<lon>\|N/A Battery:SAVER` |

<details>
<summary>Sentinel labels</summary>

| Prefix | Values |
|---|---|
| `DEAUTH_FORGE:<src>:<tool>:<rssi>` | `MARAUDER` `MICHAEL_TKIP` `MDK4` `ESP_DEAUTHER` `AIREPLAY` `BETTERCAP` |
| `DEAUTH_FLOOD:<src>:<count>:<rssi>` | |
| `DEAUTH_AP_TARGETED:<client>:<reason>:<count>` | |
| `BEACON_FORGE:<bssid>:<reason>:<rssi>` | `FORGE_TSF_STATIC` `FORGE_BI_1000` `FORGE_SRC_MCAST` `FORGE_CSA_FF` `FORGE_QUIET_ELEM` `FORGE_SSID_ROTATE` `FORGE_EVIL_PORTAL` `FORGE_EVIL_PORTAL_ESP` `FORGE_KARMA_BRUCE` |
| `BEACON_FLOOD:<rssi>` | |
| `EVILTWIN:<bssid>:<reason>:<rssi>:<ssid>` | `SELF_CLONE` `SELF_CLONE_OPEN` `SSID_COLLISION` `TWIN_MULTICH` |
| `PROBE_FLOOD:<kind>:<what>:<rssi>` | `RANDOMIZED` `SINGLE_MAC` `MARAUDER` |
| `PROBE_FLOOD_BEHAVE:<ssid>:src=<n>:<rssi>` and `PROBE_FLOOD_AP:...` | |
| `FRAG:<src>:<reason>` | `PN_GAP` `MIXED_PLAIN` |
| `HSHK:<bssid>:<sta>:<msg>:<replay>:<rssi>` | `<msg>` is 1 to 4 |
| `PMKID_HARVEST:<src>:<bssid>:<rssi>` | |
| `PMKID_FORGE:<src>:<sta>:<rssi>` and `PMKID_FORGE:<src>:FAKE_M1:<rssi>` | `FORGE_PMKID` `FAKE_M1` |
| `EAPOL_BAIT:<src>:<sta>:<count>:<rssi>:<conf>` | `high` `medium` |
| `CSA_SPOOF:<bssid>:<count>:<rssi>` | count >= 50 |
| `QUIET_ABUSE:<bssid>:<tu>:<rssi>` | tu >= 1000 |
| `KARMA_CAND:<bssid>:<ssids>` and `KARMA_CONFIRMED:<bssid>:<rssi>` | |
| `AUTH_FLOOD:<bssid>:<srcs>:<rssi>` | |
| `SAE_DOS:<bssid>:<commits>` | |
| `JAMMING:<ch>:noise_rise:<db>` | `db`: how far the noise floor rose above its learned level |
| `JAMMING_BASELINE:<ch>:silence:<fps>` | `fps`: the channel's usual frames per second |
| `RADIO_DETECTED:<radio>:<mac>:<rssi>:<name>` | `Meshtastic` `MeshCore`. `name` is empty if the radio has not sent one yet |
| `FLEET_AP:<mac>` | A Full node sends its own access point MAC 12 to 15 seconds after boot, then every 3 hours. It also sends it 2 to 5 seconds after hearing a new node's `FLEET_AP` or a known node's changed MAC, at least 30 seconds after its last send. The random wait keeps nodes that start together from sending at the same moment. It skips that answer if the new node was already up when this node last sent its own. Receivers do not report that access point as `SELF_CLONE` or `SELF_CLONE_OPEN` |
| `FLEET_RADIO:<node>:<name>` | Tells `<node>` the short name its Meshtastic radio puts in front of each line, such as `ah07`. A node sends it 2 to 5 seconds after it first sees a peer's short name, and again at most every 3 hours per peer. Nodes do not report a Bluetooth radio whose name starts with `<name>_` as `RADIO_DETECTED` |
| `FLEET_CMD:<origin>-<id>:<hops>:@<node> <command>` | A node passes on a fleet command when `<node>` did not answer within 8 to 16 seconds. `<hops>` is how many times the command has been sent again. A node that gets it with `<hops>` at 3 runs it and does not send it again. Example: AH01 sends to AH05, AH02, AH03 and AH04 each send it again, and AH05 runs it. It also answers `FLEET_WHAT` with it, with a scan's seconds set to the time left. Each node runs a command once, however many copies arrive. A node that was off does not get commands it missed while off. Only the `FLEET_SEND` commands are passed on |
| `@<node> FLEET_WHAT:<reply>` | A node that hears two others answer with `<reply>`, such as `DEVICE_SCAN_ACK`, to a command it never got, asks one of them. That node answers with `FLEET_CMD` for its latest matching `@ALL` command |
| `<relay>: <node>: <reply>` | A node that passed on a command sends `<node>`'s answer back in this form. After it passes on a device scan, it also sends back that node's device messages (`DV`) and `SCAN_DONE` |
| `@<node> DEVICE_RESEND:<n>:<frames>` | The node that started a device scan with `FLEET_SEND` checks the device messages it got against the `F=` count in `SCAN_DONE`, then asks for the missing ones, such as `DEVICE_RESEND:12:4,9`. `<n>` is a request number. With no message numbers listed, it asks for `SCAN_DONE` again. A node keeps its last 256 device messages |
| `CSI_PEER:<mac>` | Beta and C5. At its first CSI motion start after boot, a node sends its access point MAC and its probe source MAC. Other nodes stop using those MACs as CSI links and answer with their own |
| `ASSOC_SLEEP` `SSID_CONFUSION` `OWE_ABUSE` `PWNAGOTCHI` `RECON` `ATTACKER_HUNT` | |

A Headless node has no access point and sends no `SELF_CLONE` or `SELF_CLONE_OPEN`. A node on the default network name sends no `SELF_CLONE` for an encrypted access point with that name. It logs that access point once every 30 minutes. `EAPOL_BAIT` needs one to three deauthentications with a known attack-tool signature, or two to three without one.

`R:` reason codes (802.11-2020 Table 9-49): `1` unspecified, `2` prev auth invalid, `3` STA leaving, `4` inactivity, `5` AP full, `6` class 2 from unauth STA, `7` class 3 from unassoc STA, `8` leaving BSS, `14` MIC failure.

</details>
