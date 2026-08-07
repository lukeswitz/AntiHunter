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
> **Experimental build.** Radar detection, RF enrichment, web UI and mesh all run, but this firmware is early. Breadboard the C5 and test it before you solder anything — a C5 soldered into a PCB can only be put back on stable firmware by desoldering it and fitting an ESP32-S3 in its place.

---

A physical-plus-wireless tripwire. 24GHz radar is the primary sensor and runs continuously; when it confirms a moving target, the node sweeps WiFi and BLE and records which devices were present at that moment. The detection record holds both halves — how the target moved, and what it was carrying.

Same PCB, same LoRa mesh and same Command Center as the [DIGI node](https://github.com/lukeswitz/AntiHunter). Different sensor, different firmware.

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

**[Full documentation: docs/RADARNODE.md](docs/RADARNODE.md)** — wiring, web UI, every setting, mesh command and output format, API reference.

## Hardware

XIAO ESP32-C5 on the standard AntiHunter PCB. The HLK-LD2451 takes the RTC's footprint, so the RTC comes off. Three wires into the RTC header plus a separate 5 V supply for the radar — see [the wiring section](docs/RADARNODE.md#wiring-the-hlk-ld2451).

## Build

```bash
pio run -e RadarNode-c5 -t upload
```

Or `make build-radar` / `make lint-radar`. Sources in `Radarnode/src/`.

Connect to the node's AP and open `http://192.168.4.1/`. The DIGI firmware for this board is on the `feat/c5` branch.

## Related

- [AntiHunter DIGI node](https://github.com/lukeswitz/AntiHunter) — WiFi/BLE detection firmware
- [AntiHunter Command Center](https://github.com/TheRealSirHaXalot/AntiHunter-Command-Control-PRO) — multi-node aggregation and mapping
- [Store](https://lectronz.com/stores/antihunter) · [Website](https://rootdowndigital.com/antihunter) · [Discord](https://discord.gg/AYFzUurfmh)

## Legal Disclaimer

For authorized security research, defensive monitoring, and educational use. Users are responsible for compliance with all applicable laws governing radio reception, radar emission, and privacy in their jurisdiction.

Licensed under the terms in [LICENSE](LICENSE).
