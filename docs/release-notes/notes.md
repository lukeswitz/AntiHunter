# AntiHunter v1.0.5.2 Stable & Beta

In this release the MAC tracer follows more devices, scans hear more Bluetooth, and a node without a working SD card stays running. It also has hardening and small fixes across all builds. The Beta C5 build adds an analog FPV scan, which is still in testing.

## Changes

- The MAC tracer (`RANDOMIZATION_START`) now follows AirTags and lost iPhones.
- The MAC tracer has a new way of linking a device's changing addresses. It sends an identity again when its addresses change, and `IDENTITY_MERGED` when two identities turn out to be one device.
- The MAC tracer listens for Bluetooth about 30% of the time in every build. The Full build used to listen 3% of the time with **Joinable during scans** on.
- Scans hear more Bluetooth with **Joinable during scans** on. In a 45-second device scan, a node used to hear 1 of 10 test tags and now hears all 10. When a scan uses both radios, a Wi-Fi sweep comes every 8 seconds instead of every 6.
- You can type `SS`, `DS`, `PS`, `RS`, `DR`, `DA`, `BLS` or `PCS` on its own to start that scan with its default settings. The node used to ignore them without a reply.
- Help in the web UI now opens in a popup beside its info icon.

## Hardening and fixes

- A node without a working SD card no longer restarts when it tries the card again.
- A node no longer stays muted after a triangulation whose scan was stopped or never started.
- Mesh messages wait during a triangulation instead of being lost.
- A `STOP` sent while a scan is starting now stops it.
- Scanned device and network names go onto the mesh as one line, with line breaks and control characters removed.
- Drone IDs, operator IDs and Wi-Fi names show as plain text on the web results page and in copied text.
- The triangulation status line shows its message as plain text.
- The first 10 new drones a minute go out as alerts; the rest wait behind the node's other alerts.
- The first-boot erase key uses random bytes read while the hardware random source is on.
- The oldest drone is still found after the 49.7 day clock wrap.
- A node position that is not a number is left out of triangulation.
- Scans and detectors cap their memory use under heavy radio traffic.
- When a device or target scan fills the node's memory, the devices it drops keep their saved counts and first-seen time instead of starting over.
- The buttons in the **Mesh Radio** settings stay on one line on phones.

## Beta

- The node finds out by itself whether its radio runs Meshtastic or MeshCore, and the **MeshCore radio** switch in Settings is gone. We have not run this with a real MeshCore radio yet.
- CSI motion now corrects for a transmitter that flips the signal of one of its antennas. A flip used to look like movement. In 16 [published S3 recordings](https://github.com/composedly13/ESP32-CSI-RippleSign) with nobody there, 159 minutes in all, Medium used to raise 39 false alarms and High 44. Both now raise none.
- On **Medium** and **High**, one transmitter whose signal keeps changing is now enough for an alert. One sudden jump no longer is. It used to alert on any change of 4 times the trigger level, so a transmitter that changed once and then stayed still could set it off. We checked this on 3 published recordings of a person walking, each heard by 4 nodes with one access point in range. At about 20 packets a second, both levels used to alert on 2 of the 12. Medium now alerts on 10 and High on 11.
- **Medium** now needs 6 seconds of movement before it alerts. It was 8.
- An S3 no longer restarts when a Wi-Fi packet arrives cut off during CSI motion detection.
- CSI motion on a C5 no longer repeats old readings after a device joins the node's access point.
- On a C5, **High** now starts from the web page. The browser used to refuse its trigger level and send nothing.
- The default CSI trigger level on a C5 is now 0.070, the same as **Low**. It was 0.020. The update keeps a level you set yourself. A scan started from the web page uses the level shown under **Advanced**.
- **Low**, **Medium** and **High** now set the same values from the web page as `CSI_CFG` does over the mesh.
- A CSI trigger level above **Low** now also makes a transmitter with a very steady signal harder to trigger. It used to have no effect there. Such a transmitter can still alert below the level you set.
- When a CSI scan ends, or you clear the results, during a movement, the node now sends `CSI_CLEAR`. The movement log no longer shows that movement as ongoing after the scan ends.
- `N=` and `S=` in `CSI_MOTION` now describe the movement being reported. They used to include short spikes before it.
- The newest block of the CSI activity strip now has the right brightness, and clearing the results no longer shows "255 events".
- A CSI link now counts as armed only when it can raise an alert, so **Low** takes longer to show it.
- A C5 with `solicit` on no longer stops polling a device after one lost send report, and a scan started from the web page no longer keeps `solicit` or `mgmt` from an earlier mesh start.

## Security review

We reviewed the security-related changes in this release against `SECURITY.md`. One is a low-severity security fix. The others are hardening and correctness. We do not plan a security advisory.

- Names on the mesh: hardening. Only nodes and radios on your own encrypted channel receive mesh messages.
- Names on the web results page: low-severity security fix. In a browser test, the old page could run code placed in a name. The new page shows names as plain text. We have not shown it with a real radio and node.
- Vendor on the web results page: not affected. The firmware fills it from its own built-in list.
- Drone alert pacing and memory limits: hardening. `SECURITY.md` puts overload issues out of scope.
- Erase key randomness, the 49.7 day clock wrap and a position that is not a number: correctness.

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
