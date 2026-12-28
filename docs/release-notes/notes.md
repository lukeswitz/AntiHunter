# AntiHunter v1.0.5.2 Stable & Beta

This release is hardening and small fixes across all builds. There are no new scans or commands on the S3 builds, and no security issue is known or fixed here. The Beta C5 build adds an analog FPV scan, still in testing.

## Hardening and fixes

- Scanned device and network names go onto the mesh as one line, with line breaks and control characters removed.
- Drone IDs, operator IDs and Wi-Fi names show as plain text on the web results page and in copied text.
- The triangulation status line shows its message as plain text.
- The first 10 new drones a minute go out as alerts; the rest wait behind the node's other alerts.
- The first-boot erase key uses random bytes read while the hardware random source is on.
- The oldest drone is still found after the 49.7 day clock wrap.
- A node position that is not a number is left out of triangulation.
- Scans and detectors cap their memory use under heavy radio traffic.
- Dropped target hits keep their saved history instead of starting over.

## Security review

A finding review scored these changes against the trust model in `SECURITY.md`: the encrypted mesh channel is the authentication boundary, the web UI needs local access to the node, and denial-of-service and physical access are out of scope. The result is no in-scope vulnerability. Every item above is hardening or correctness, not a fix for an exploitable flaw.

- Scanned name on the mesh: out of scope. Only keyed nodes place or receive mesh traffic, so there is no path for an outside party. This is defense in depth.
- Drone ID in the web results: out of scope. Reading it needs local access to the node's web UI; there is no remote impact.
- Vendor field in the web results: not an issue. That field is a built-in lookup, never set from a scanned frame. An earlier draft that called it a web scripting flaw was wrong.
- Drone-flood pacing and detector memory caps: out of scope. These are denial-of-service and resource-use concerns.
- Erase-key randomness, the 49.7 day clock wrap and the non-number position: correctness, with no attacker path.

## ESP32-C5

The web flasher has a Stable and a Beta channel for the XIAO ESP32-C5 (single-core). The C5 scans Wi-Fi on 2.4 GHz and 5 GHz; the S3 scans 2.4 GHz only. The C5 has one core and the S3 has two, so the S3 has more room to scan, detect and run the mesh at the same time.

- The Stable C5 build has the same features as the Stable S3 build.
- The Beta C5 build adds analog FPV detection: it listens for analog 5.8 GHz video transmitters and reports each one's channel, frequency and signal. It is in testing, and the range has not been measured. It does not find digital video such as DJI. See [Analog FPV detection](https://github.com/lukeswitz/AntiHunter/blob/main/docs/ESP32-C5.md#analog-fpv-detection).
- The Beta C5 build also has CSI motion detection. On a C5 it separates movement from background less cleanly than on an S3, and its trigger levels differ from the S3's.
- The scan band (2.4 GHz, 5 GHz or both) is a C5-only setting, under System → Settings → Scanning → Band, or `@<NODE> CONFIG_BAND:<0|1|2>` over the mesh.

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

---

# AntiHunter v1.0.5.1 Stable & Beta

## Fixed

- Remove TIME_SYNC clock check and its mesh traffic
- Drop duplicate GPS discipline call and drift math
- Parse the Meshtastic radio prefix so peer T_D and ACK lines are kept
- Seed the reporting ring with known peers, not only ACKs in the window
- Remove the Peer link line from results and the web UI
- WebUI fixes for FULL firmware on mobile
