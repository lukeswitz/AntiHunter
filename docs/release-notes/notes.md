# AntiHunter v1.0.5.2 Stable & Beta

## Fixed

- Keep a scanned device or network name from opening a second mesh line, so a name cannot be sent as a mesh command
- Show drone IDs, operator IDs and Wi-Fi names as plain text on the results page and in copied text
- Show the triangulation status line as plain text
- Drop control characters from drone IDs, operator IDs, descriptions and Wi-Fi names
- Send the first 10 new drones a minute as alerts and hold the rest behind the node's other alerts, so a drone flood no longer blocks them
- Build the first-boot erase key from random bytes read while the hardware random source is on
- Find the oldest drone after the 49.7 day clock wrap
- Leave a node position that is not a number out of triangulation
- Cap scan and detector memory use under heavy radio traffic
- Keep the saved history of dropped target hits instead of starting over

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
