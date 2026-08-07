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
> **Experimental.** Radar detection, RF enrichment, web UI and mesh all run, but this is a development branch: unreleased, no web-flasher entry, no release binaries. For stable DIGI firmware use [main](https://github.com/lukeswitz/AntiHunter/tree/main).

---

A 24GHz radar node. It detects a moving target, then sweeps WiFi and BLE to record which devices were present at that moment. It joins the same LoRa mesh as DIGI nodes, answers `@ALL STATUS`, and reports `TYPE:RADAR` so peers can tell it apart.

Same PCB as the DIGI node, same mesh, different sensor and different application. The HLK-LD2451 radar takes the RTC's footprint; the RTC is removed on a RadarNode.

**[Full documentation: docs/RADARNODE.md](docs/RADARNODE.md)** — how it works, wiring, web UI, configuration, mesh commands and formats, API reference.

## Build

```bash
pio run -e RadarNode-c5 -t upload
```

Or `make build-radar` / `make lint-radar`. Board `seeed_xiao_esp32c5`, sources in `Radarnode/src/`.

The DIGI firmware for this board lives on the `feat/c5` branch.

## Related

- [AntiHunter DIGI node](https://github.com/lukeswitz/AntiHunter) — WiFi/BLE detection firmware
- [AntiHunter Command Center](https://github.com/TheRealSirHaXalot/AntiHunter-Command-Control-PRO) — multi-node aggregation and mapping
- [Store](https://lectronz.com/stores/antihunter) · [Website](https://rootdowndigital.com/antihunter) · [Discord](https://discord.gg/AYFzUurfmh)

## Legal Disclaimer

For authorized security research, defensive monitoring, and educational use. Users are responsible for compliance with all applicable laws governing radio reception, radar emission, and privacy in their jurisdiction.

Licensed under the terms in [LICENSE](LICENSE).
