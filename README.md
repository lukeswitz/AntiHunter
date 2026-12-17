<div align="center">

[![Code Quality](https://github.com/lukeswitz/AntiHunter/actions/workflows/lint.yml/badge.svg)](https://github.com/lukeswitz/AntiHunter/actions/workflows/lint.yml)
[![PlatformIO CI](https://github.com/lukeswitz/AntiHunter/actions/workflows/platformio.yml/badge.svg)](https://github.com/lukeswitz/AntiHunter/actions/workflows/platformio.yml)
[![CodeQL](https://github.com/lukeswitz/AntiHunter/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/lukeswitz/AntiHunter/actions/workflows/github-code-scanning/codeql)
</div>

<p align="center">
  <img src="https://github.com/TheRealSirHaXalot/AntiHunter-Command-Control-PRO/blob/main/TopREADMElogo.png?raw=true" alt="AntiHunter Command Center Logo" width="320" />

  <h3 align="center">RadarNode Firmware &mdash; ESP32-C5</h3>

</p>

> [!WARNING]
> **Alpha, v0.1.0.** Radar detection, RF enrichment, the web UI and the mesh all work, but this is the first release. Breadboard the C5 and the HLK-LD2451 and test them before you solder anything.

---

RadarNode is the AntiHunter radar node, a tripwire that also notes what the intruder carries. A 24 GHz radar runs all the time. When it confirms a moving target, the node sweeps Wi-Fi and Bluetooth and records which devices were there at that moment. Each detection record has both: how the target moved and what it carried.

It uses the same PCB, LoRa mesh and Command Center as the [DIGI node](https://github.com/lukeswitz/AntiHunter), with a different sensor and its own firmware.

## What it does

| | |
|---|---|
| **Radar detection** | HLK-LD2451 at 24GHz. Per target: distance, speed, angle, approach direction and SNR, out to 100 m. |
| **Target classification** | `PERSON` / `VEHICLE` / `UNKNOWN`, voted over a 12-frame history so a single noisy frame cannot flip the class. Person scores on gait-like speed and angle variance, vehicle on steady high-speed tracks. |
| **Alarm gating** | An alarm needs an approaching target inside the distance and speed thresholds, within `±ANG` of boresight, matching the selected class. Every threshold is settable live over mesh or HTTP and persists across reboot. |
| **RF enrichment** | A confirmed target triggers a BLE + WiFi sweep, 2.4 and 5 GHz. Candidates are scored — moving devices and phones rank above static ones — and the top three go out over mesh with the detection. |
| **Traffic baseline** | Learns the ambient detection rate and device count over a chosen window, then reports how current activity compares. |
| **Live scope UI** | Its own WiFi AP and web UI: PPI sweep with range rings and target track, distance/speed/heatmap history, the last sweep's candidates, baseline state, mesh peers, and an expandable detection log. |
| **Redaction** | One toggle replaces MACs and device names for screenshots, keeping manufacturer and class labels readable. |
| **Mesh** | Joins the Meshtastic LoRa mesh as a peer. Answers `@ALL STATUS`, accepts remote sweep, baseline and threshold commands, and broadcasts each detection with its candidates. |
| **Logging** | Detection records to SD as JSON lines, radar samples as CSV, both downloadable from the UI. GPS optional. |

A RadarNode tags its `STATUS` reply with `TYPE:RADAR`, so its own mesh list and the Command Center can tell radar peers from DIGI peers.

**[Full documentation: docs/RADARNODE.md](docs/RADARNODE.md)** covers wiring, the web UI, every setting, the mesh commands and output formats, and the API.

## Hardware

A XIAO ESP32-C5 on the standard AntiHunter PCB. The HLK-LD2451 takes the RTC's footprint, so the RTC comes off. The radar needs three wires into the RTC header and its own 5 V supply. See [the wiring section](docs/RADARNODE.md#wiring-the-hlk-ld2451).

## Build

```bash
pio run -e RadarNode-c5 -t upload
```

Or `make build-radar` / `make lint-radar`. The sources are in `Radarnode/src/`.

Connect to the node's access point and open `http://192.168.4.1/`. The DIGI firmware for this board is on the `feat/c5` branch.

The version is `RADARNODE_VERSION` in `platformio.ini`, and the node prints it at boot. To release, push a tag `radar-<version>`, such as `radar-v0.1.0-alpha`. The build fails if the tag and `RADARNODE_VERSION` differ.

## Related

- [AntiHunter DIGI node](https://github.com/lukeswitz/AntiHunter) — WiFi/BLE detection firmware
- [AntiHunter Command Center](https://github.com/TheRealSirHaXalot/AntiHunter-Command-Control-PRO) — multi-node aggregation and mapping
- [Store](https://lectronz.com/stores/antihunter) · [Website](https://rootdowndigital.com/antihunter) · [Discord](https://discord.gg/AYFzUurfmh)

## Radar driver

The HLK-LD2451 driver in `lib/AH_LD2451` is written for RadarNode from Hi-Link's HLK-LD2451 serial communication protocol. `make test-ld2451` runs it against the protocol's example frames.

## Legal Disclaimer

For authorized security research, defensive monitoring, and educational use. Users are responsible for compliance with all applicable laws governing radio reception, radar emission, and privacy in their jurisdiction.

Licensed under the PolyForm Shield License 1.0.0; see [LICENSE.md](LICENSE.md). The hardware files in `hw/` are all rights reserved; see [hw/LICENSE](hw/LICENSE).
