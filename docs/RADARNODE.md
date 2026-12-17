# RadarNode

> [!WARNING]
> **Alpha, v0.1.0.** Detection, RF enrichment, the web UI and the mesh all work, but this is the first release. The source is on the [`feat/c5-radar`](https://github.com/lukeswitz/AntiHunter/tree/feat/c5-radar) branch, and the [web flasher](https://lukeswitz.github.io/AntiHunter/) installs it as **RADAR NODE C5 (alpha)**.

A 24GHz radar node that detects a moving target, then sweeps WiFi and BLE to record which devices were present at that moment. It joins the same LoRa mesh as DIGI nodes and appears in their node lists.

It is an AntiHunter node, like the DIGI node, with a different sensor and app on the same PCB and the same mesh.

- [How it works](#how-it-works)
- [Hardware](#hardware)
- [Build & Flash](#build--flash)
- [Web UI](#web-ui)
- [Configuration](#configuration)
- [Mesh Commands](#mesh-commands)
- [Mesh Output](#mesh-output)
- [API Reference](#api-reference)

---

## How it works

The radar is the primary sensor and runs continuously. WiFi/BLE scanning is not a separate mode you launch — it is enrichment triggered by the radar.

```
HLK-LD2451 frame  ──►  radarTask
                         │  IDLE ──► TRIGGERED ──► LINGER ──► IDLE
                         │                │
                         │                ├─► detection logged to SD + mesh
                         │                └─► RF sweep (if enabled, past cooldown)
                         ▼                        │
                    traffic baseline              ├─ BLE scan
                                                  └─ WiFi scan (2.4 + 5GHz)
                                                        │
                                                        ▼
                                              candidates scored, top 3 meshed
```

A detection record holds both halves: distance, speed, angle, direction and target class from the radar, plus the WiFi/BLE candidates seen at that instant.

**State machine**

| State | Meaning |
|---|---|
| `IDLE` | No target |
| `TRIGGERED` | Target confirmed, detection recorded |
| `LINGER` | Target lost, holding before returning to idle (default 3 s) |

**Target classes** — `UNKNOWN`, `PERSON`, `VEHICLE`, voted over a 12-frame rolling history rather than per-frame, so one noisy frame cannot flip the class. `PERSON` scores on speeds up to 8 km/h and is weighted up by speed and angle variance (gait); `VEHICLE` scores from 15 km/h up and is weighted up by track stability. Both are scaled by SNR confidence, and `VEHICLE` is suppressed inside 5 m.

**Alarm** — fires only when every gate passes: the target is approaching, within Alarm Distance, at or above Alarm Speed, within `±ANG` of boresight, and of the class selected by `CLS`. Angle and class default to open (90°, any class), so out of the box only distance, speed and direction decide. Both are set over mesh with `RADAR_CONFIG` and persist across reboot.

**Traffic baseline** — learns ambient detection rate and device count over a chosen window, then reports how current activity compares. Radar events feed the detection rate; each RF sweep feeds the device count.

---

## Hardware

XIAO ESP32-C5 on the standard AntiHunter PCB. The HLK-LD2451 takes the RTC's footprint — the RTC is removed on a RadarNode.

| Function | Pin | GPIO | Notes |
|---|---|---|---|
| Mesh UART TX→ | D3 | 7 | to Meshtastic radio RX |
| Mesh UART RX← | D4 | 23 | from Meshtastic radio TX |
| Radar RX← | D2 | 25 | from HLK **TX** — old RTC **Data**/SDA pad |
| Radar TX→ | D5 | 24 | to HLK **RX** — old RTC **Clock**/SCL pad |
| GPS RX← | D7 | 12 | from GPS TX (SoftwareSerial) |
| GPS TX→ | D6 | 11 | to GPS RX |
| SD CS | D0 | 1 | |
| SD SCK | D8 | 8 | |
| SD MISO | D9 | 9 | |
| SD MOSI | D10 | 10 | |

The C5 has two hardware UARTs. Mesh takes UART0 and radar takes UART1, so GPS runs on SoftwareSerial at 9600 — the C5's LP_UART pins are fixed to back pads the XIAO does not break out.

### Wiring the HLK-LD2451

Two wires into the RTC header. Power comes from the fan rail, not from this header:

| RTC header pin | Connect to |
|---|---|
| **Data** (SDA) | HLK **TX** |
| **Clock** (SCL) | HLK **RX** |
| **GND** | leave empty |
| Vcc | leave empty |
| NC | leave empty |

> [!IMPORTANT]
> The HLK-LD2451 needs **5 V at 300 mA or more** — more than the XIAO's 3V3 pin can supply. Its IO is 3.3 V, so the two data lines connect directly with no level shifting.
>
> **Do not take the radar's ground from the RTC header.** A bench supply grounded there does not work. Take both 5 V and ground from the board's fan rail (+/-), jumping the thermal switch to reach it.

Serial at boot confirms the link:

```
[RADAR] Starting sensor RX=GPIO25 TX=GPIO24 @ 115200
[RADAR] recovery: resetToFactory=1 (waiting for sensor reboot)
[RADAR] sensor firmware V1.01.24051510
[RADAR] restore saved config OK -> maxDist=80m dir=2 minSpd=1km/h delay=1s trig=1 snr=4
```

`restore saved config FAILED`, an empty firmware string, or a readback of all zeros means the sensor is not answering — check TX/RX orientation first, then that power and ground come from the fan rail rather than the RTC header, then whether the 5 V rail holds under load.

The sensor is factory-reset at every boot to clear a wedged config session, then the values saved in NVS are written back. Without that write-back the sensor would run factory defaults while the UI showed the saved settings.

---

## Build & Flash

```bash
pio run -e RadarNode-c5 -t upload
```

Or via the Makefile:

```bash
make build-radar     # build
make lint-radar      # cppcheck
```

All environments build on one platform (pioarduino). Mixing in `espressif32@6.x` breaks the build — both platforms claim the `framework-arduinoespressif32` package directory at different versions and overwrite each other.

---

## Web UI

The node hosts its own access point. Connect and browse to `http://192.168.4.1/`.

The default AP name is `RN-` plus the last MAC bytes; SSID and password are changeable in Config. The node ID is `RN` plus four hex digits.

| Panel | Shows |
|---|---|
| Scope | Live PPI sweep — range rings to 100 m, 20° field of view, target track and callout |
| Distance / Speed / Heatmap | Rolling detection history |
| RF Enrichment | Candidates from the last sweep — score, band, MAC, name, manufacturer, signal bars, dBm |
| Traffic Baseline | Learning state and how current activity compares to the learned ambient |
| DiGI Mesh | Nodes seen on the mesh, typed `RADAR` or `DIGI` |
| Detection Log | Per-detection records, expandable to the candidates captured with each |

**Header controls** — theme toggle (light/dark), redaction toggle, Config panel.

**Redaction** replaces MACs with `XX:XX` and device names with `REDACTED` for screenshots. Manufacturer and class labels stay visible, so `Handoff`, `Nearby-Action` and similar remain readable. The setting persists in the browser.

**Column width** — drag the divider between the scope and the results. Double-click resets it.

---

## Configuration

Config panel, or `POST /api/radar/config`. Values persist to NVS and are written back to the sensor on every boot.

Sensor programming blocks on ACK round-trips, so `POST /api/radar/config` queues the write and returns `202` with `{"queued":true}` rather than holding the HTTP task. The Config panel re-reads `GET /api/radar/config` shortly after and shows the outcome under Save Config: `applying...`, `applied`, or `sensor rejected or did not answer`. The Sensor Readback block below it shows the parameters read back from the sensor, which is what to compare against when a setting appears not to take.

### Detection

| Setting | Range | Default | Meaning |
|---|---|---|---|
| Max Distance | 10–100 m | 80 | Ignore targets beyond this range |
| Direction | away / towards / both | both | Which way a target must travel to count |
| Min Speed | 0–120 km/h | 1 | Slower targets are ignored |
| Report Delay | 0–255 | 1 | Sensor-side hold before reporting |
| Distance Scale | 0.1–5.0 | 1.0 | Multiplier applied to the reported range |

### Sensitivity

| Setting | Range | Default | Meaning |
|---|---|---|---|
| Trigger Count | 1–10 | 1 | Consecutive hits before a target is reported |
| SNR Threshold | 0–8 | 4 | Lower triggers more easily |

### Alarm

| Setting | Range | Default |
|---|---|---|
| Alarm Distance | 1–200 m | 50 |
| Alarm Speed | 0–80 m/s | 5 |
| Alarm Angle | 1–90° | 90 |
| Alarm Class | any / person / vehicle | any |

Alarm Angle and Alarm Class are the same two gates the mesh `RADAR_CONFIG` command sets as `ANG` and `CLS`.

The alarm follows the Direction setting: with `towards` only approaching targets alarm, with `away` only receding ones, with `both` either. Direction also controls what the sensor reports at all, so an away-only sensor never produces an approach alarm regardless of the other gates.

### Mapping

| Setting | Range | Default |
|---|---|---|
| Boresight Heading | 0–359° true, blank = unset | unset |

The LD2451 reports a target's angle relative to its own boresight and nothing about which way that boresight points — the module has no compass, accelerometer or tilt sensor, and no orientation field in its protocol. Heading is therefore an operator input, measured once at install.

**Measuring it from the map — preferred.** [OsmAnd](https://osmand.net) (GPL-3.0, on both the App Store and Google Play, and on F-Droid) plans a route in a straight line and lists the distance and azimuth of each leg. Drop the first point on the node and the second on any landmark the sensor points straight at, and read the azimuth. This is map geometry, so there is no magnetometer error and no declination to correct, and it beats any phone compass.

**Measuring it with a compass.** OsmAnd's Bearing widget reads out on both platforms but reports relative or magnetic bearing, so magnetic declination has to be added by hand. On iOS the stock Compass app shows degrees directly and reads true north once Settings → Apps → Compass → Use True North is on. Android has no equivalent stock app across vendors. Apple Maps and Google Maps do not display a numeric bearing at all and cannot be used for this.

With a heading set and GPS locked, every detection also carries the target's true bearing and its latitude and longitude, computed from the node fix, the heading and the sensor's range and angle. With either missing, detections keep their existing shape and carry no coordinates.

Accuracy is bounded by the sensor, not by the heading: angle arrives as whole degrees and range as whole metres, so about 1 m of cross-range error per degree at 60 m. A heading entered to the nearest degree is already at that floor.

The same value is set over mesh as `RADAR_CONFIG:HDG=<deg>`, and `HDG=-1` clears it.

### Triangulation

| Setting | Range | Default |
|---|---|---|
| Enabled | on/off | on |
| Correlation window | 500–30000 ms | 3000 |

Nodes that see the same target within the correlation window are fused into one fix. Each node reports its own range, its averaged position, and the target position it derived, so nothing has to exchange raw geometry.

Three tiers, picked automatically by how many nodes reported:

| Nodes | Method | Uses |
|---|---|---|
| 1 | `single` | that node's bearing and range |
| 2 | `mean` | the mean of both nodes' own fixes, spread reported as uncertainty |
| 3+ | `trilat` | weighted least-squares on ranges alone |

The three-node solver never reads bearing. Range is measured to the metre while boresight heading is an operator estimate, so once three nodes see a target the heading stops affecting the answer — set it for single-node work and for the plan view, not for triangulation accuracy.

Node position is a running mean of every GPS fix, not the latest one. A fix is rejected when its HDOP exceeds three times the best HDOP seen, or when it jumps more than 40 m from the current mean; twelve consecutive rejections re-seed the average, so a node that is physically moved recovers instead of averaging two locations together. On a static install the mean keeps tightening for as long as the node runs, which matters because trilateration error is bounded by how well each node knows where it is. `POST /api/radar/config` with `{"resetPos":true}` clears the average after a node is relocated.

### RF Enrichment

| Setting | Range | Default | Meaning |
|---|---|---|---|
| Enabled | on/off | on | Sweep BLE + WiFi on a radar trigger |
| Sweep Cooldown | 0–600 s | 15 | Minimum gap between sweeps |
| Linger | 1–60 s | 3 | Hold TRIGGERED after the last frame |
| RSSI Floor | −100…−30 dBm | −95 | Drop weaker devices — about 100 m line of sight, matching radar range |
| BLE Dwell | 500–10000 ms | 2000 | Listen window per sweep |

**Sweep now** forces a sweep regardless of radar state or cooldown, including when enrichment is off. The serial console does the same on `s`; `d` prints peripheral diagnostics.

---

## Mesh Commands

Addressed as `@ALL <CMD>` or `@<NODEID> <CMD>`.

| Command | Effect | Reply |
|---|---|---|
| `STATUS` | Report state | `STATUS: TYPE:RADAR …` |
| `SCAN_START:<n>` | Force an RF sweep | `SCAN_ACK:STARTED` |
| `STOP` | Stop the running sweep | `STOP_ACK:OK` |
| `BASELINE:START[:secs]` | Start learning (default 300 s, floor 60 s) | `BASELINE:ACK:START:<secs>` |
| `BASELINE:STOP` | Stop learning | `BASELINE:ACK:STOP` |
| `BASELINE:STATUS` | Baseline state as JSON | `BASELINE:STATUS:{…}` |
| `RADAR_CONFIG:DIST=<m> SPD=<m/s> ANG=<deg> HDG=<deg> CLS=<0-2>` | Set alarm thresholds and boresight heading | `RADAR_CONFIG_ACK:OK …` or `:ERR` |
| `TIME_SYNC_REQ:` | Clock sync | `TIME_SYNC_RESP:<epoch>:0:<micros>:0` |

`RADAR_CONFIG` bounds: `DIST` 0–200 m, `SPD` 0–50 m/s, `ANG` 0–90°, `HDG` 0–359° or `-1`, `CLS` 0–2. Out of range returns `RADAR_CONFIG_ACK:ERR Invalid params` and changes nothing.

Every key is optional; a key that is absent keeps its stored value. `HDG` sets the boresight heading described under [Mapping](#mapping), and `HDG=-1` clears it back to unset.

`ANG` narrows the alarm to targets within `±ANG` of boresight. `CLS` restricts it to one class — `0` any, `1` person, `2` vehicle. Because the class is voted over a rolling history, the first frames of a new track read `UNKNOWN` and will not alarm while `CLS` is non-zero.

---

## Mesh Output

```
<NODEID>: STARTUP: System initialized GPS:<state> TEMP: <c>C / <f>F
<NODEID>: STATUS: TYPE:RADAR RADAR:<state> SCAN:<Y|N> GPS:<state>[ LAT:<lat> LON:<lon>] HDG:<deg|UNSET> Temp:<c>C Up:<s> DETS:<n> ALMS:<n>
<NODEID> DET <dist>m <speed>km/h <angle>° <twd|awy> <CLASS>[ ALM][ <lat>,<lon>]
<NODEID> SCAN done: <n> WiFi <n> BLE <n> moving +<ms>ms
<NODEID> CAND<1-3> <MAC> <rssi>dBm <WiFi|BLE> [label][ mov]
```

`LAT:`/`LON:` on `STATUS` carry the node's averaged install position and are present only once GPS has locked. Peers read them to place each other for triangulation. `HDG:` reports the stored boresight heading, or `UNSET`. The trailing `<lat>,<lon>` on `DET` is the target's position, appended only when the node has a GPS fix and a heading is set; without both the line ends at the class or `ALM` as before. Parsers must treat it as optional.

`TYPE:RADAR` is how the RadarNode's own mesh list and the Command Center tell a RadarNode from a DIGI node. A peer reporting no `TYPE` field is treated as DIGI. DIGI firmware does not read the field.

At most **three** candidates are sent per detection, ranked by score, to bound mesh traffic.

`+<ms>ms` on `SCAN done` is the delay from the radar trigger that started the sweep to the sweep finishing. `+0ms` means the scan ran without a radar trigger.

---

## API Reference

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Web UI |
| GET | `/api/info` | Node ID, IP, timestamp, GPS state |
| GET | `/api/diag` | Peripheral diagnostics |
| GET | `/api/radar/stats` | Detection and alarm counters |
| GET | `/api/radar/config` | Current configuration |
| POST | `/api/radar/config` | Set configuration |
| POST | `/api/scan` | Force a sweep |
| GET | `/api/events` | Recent detection events, with position when available |
| GET | `/api/detlog.jsonl` | Detection log, JSON lines |
| DELETE | `/api/detlog` | Clear the detection log |
| GET | `/api/log.csv` | Radar samples as CSV |
| GET | `/api/baseline` | Baseline state |
| POST | `/api/baseline/start` | Start learning — `{"duration":<min>}` |
| POST | `/api/baseline/stop` | Stop learning |
| GET | `/api/tri` | Fused target fix, contributing nodes, node position average |
| GET | `/api/mesh` | Known mesh peers |
| POST | `/api/mesh/status-all` | Broadcast `@ALL STATUS` |
| POST | `/api/config` | AP SSID and password |
| POST | `/api/restart` | Reboot |

WebSockets: `/ws` radar samples, `/scanws` sweep results, `/log` console.

### Position fields

`/api/events`, `/api/detlog.jsonl`, `/ws` and `/scanws` carry the same optional keys. `nlat`/`nlon` are the node's own fix and appear whenever GPS is locked. `tlat`/`tlon`/`brg` are the target's position and true bearing and appear only when a boresight heading is also set. `/ws` additionally reports `hdg`, the stored heading, or `-1` when unset. A consumer must treat every one of these keys as absent by default.
