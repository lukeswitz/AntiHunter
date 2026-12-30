# ESP32-C5 DIGI Node

> [!WARNING]
> Builders who want to swap between the S3 and C5 can mount the XIAO on pin headers. The [socketed housings](../hw/Prototype_STL_Files/README.md) have the taller USB opening for that, and the [parts list](../hw/Prototype_STL_Files/BOM-Links.md) names the sockets. To swap a C5 that is soldered straight into the PCB for an S3, you have to desolder it. In the web flasher, **DIGI NODE C5** has a **Stable** channel built from `main` and a **Beta** channel.

The XIAO ESP32-C5 replaces the XIAO ESP32-S3 on the same AntiHunter PCB, with the same footprint, peripherals and mesh. Its radio is 802.11ax on 2.4 GHz **and** 5 GHz, plus BLE. The S3 radio is 2.4 GHz only.

The S3 is the board we sell and support. It has two cores, and the C5 has one, so the S3 has more room to scan, detect, and run the mesh at the same time. The C5's extra band matters less than it sounds: Bluetooth runs only on 2.4 GHz, and most Wi-Fi devices a node sees use 2.4 GHz too.

The Stable C5 build has the Stable S3 build's features: target scan, device scanner, probe scanner, baseline, deauth detection, Sentinel, drone RID, packet capture, triangulation, mesh, SD, GPS and vibration wipe. The Beta C5 build adds CSI motion and [analog FPV detection](#analog-fpv-detection). This page covers only what differs.

- [Bands and channels](#bands-and-channels)
- [Pinout](#pinout)
- [Build & Flash](#build--flash)
- [Analog FPV detection](#analog-fpv-detection)
- [Known limits](#known-limits)

---

## Bands and channels

The node has one radio, so it works on one band at a time. The band setting decides which channels from your channel list the node scans.

| Band | Setting | Scans |
|---|---|---|
| 2.4 GHz | `0` | Channels 1-14 |
| 5 GHz | `1` | Channels above 14 |
| Both | `2` | Every channel on your list |

The default is `2`. The flash script's configure step defaults to `0`. The node edits your channel list when the list lacks a channel in the selected band:

- Band `1` or `2`: if the list has no 5 GHz channel, the node adds 36, 40, 44, 48, 149, 153, 157, 161 and 165.
- Band `2`: if the list has no 2.4 GHz channel, the node adds 1, 6 and 11.
- Band `0`: the node adds nothing. If the list has no 2.4 GHz channel, it scans the whole list.

Edit the list under System → Settings → Scanning.

Change the band in either place:

- **Web UI:** System → Settings → **Scanning** → **Band**, then **Save**. The Band row appears only on C5 hardware. Stop any running scan first, or the node refuses the change.
- **Mesh:** `@<NODE> CONFIG_BAND:<0|1|2>`. The node replies `CONFIG_ACK:BAND:<n>`, or `CONFIG_ACK:BAND:INVALID` for any other value. If a scan is running, the node saves the band and uses it from the next scan.

The node keeps the setting across reboots.

---

## Pinout

The pads are the same as on the S3 node. Only the GPIO numbers differ, so an assembled PCB needs no wiring change.

| Function | Pad | C5 GPIO | S3 GPIO |
|---|---|---|---|
| Mesh UART RX | D3 | 7 | 4 |
| Mesh UART TX | D4 | 23 | 5 |
| Vibration sensor | D1 | 0 | 2 |
| RTC SDA | D2 | 25 | 3 |
| RTC SCL | D5 | 24 | 6 |
| GPS TX | D6 | 11 | 43 |
| GPS RX | D7 | 12 | 44 |
| SD CS | D0 | 1 | 1 |
| SD SCK | D8 | 8 | 7 |
| SD MISO | D9 | 9 | 8 |
| SD MOSI | D10 | 10 | 9 |

---

## Build & Flash

**Web flasher.** [Open it](https://lukeswitz.github.io/AntiHunter/), then:

1. Choose **DIGI NODE C5**, then the **Stable** or **Beta** channel.
2. Pick Full or Headless.
3. Select **Connect & Flash**.

**From source** (for the Beta C5 build, clone with `-b beta`):

```bash
git clone https://github.com/lukeswitz/AntiHunter.git
cd AntiHunter
pio run -e AntiHunter-c5-full -t upload        # web UI build
pio run -e AntiHunter-c5-headless -t upload    # serial + mesh only
```

The build uses board `seeed_xiao_esp32c5`, partition table `Dist/partitions_c5.csv` and the pioarduino platform. Setup after flashing is the same as for the S3 node.

---

## Analog FPV detection

**Beta C5 build only, in testing. The range has not been measured.** FPV (first-person view) drones send live video to the pilot's goggles. Some send it as analog video on the 5.8 GHz band. The node listens for those transmitters and reports the channel, frequency and signal of each one. It does not show the picture. The [wiki page](https://github.com/lukeswitz/AntiHunter/wiki/Analog-FPV-detection) explains the results and has the channel table.

- **Digital video:** the scan is not made for digital systems such as DJI, Walksnail and HDZero. Do not count on it to find them. A scan that finds nothing does not mean there is no drone.
- **Not only drones:** a find is a strong, steady signal on a video channel. A wireless camera on the same band can show up too.
- **Web UI:** Scan → **Analog FPV Detection** → **Start Scan**. **Results** lists each transmitter and shows all 48 channels in a table.
- **Mesh:** `@AH01 FPV 5m`. `@AH01 X` stops it. The replies are in [Mesh Commands](mesh-commands.md).
- **Channels:** 44 of the 48 standard channels, on bands A, B, E, F, R and L. E6, E7, E8 and R8 are above the radio's 5885 MHz limit. Band L is experimental.
- **Wiring:** leave the MTMS, MTDI and MTDO pads on the back of the XIAO unconnected. The scan drives these pins while it runs.

One sweep of all 44 channels takes about 2.5 seconds on Full and 0.7 seconds on Headless. The node lists a transmitter when its signal reads 12% or more and its clarity 40% or more in two sweeps in a row. Clarity is how steady the signal is. The node marks a transmitter gone after 2 minutes without a signal.

---

## Known limits

- 5 GHz is for scanning only. The node's own Wi-Fi access point stays on channel 6 (2.4 GHz). On Beta, a CSI run moves it to the CSI channel until the run ends.
- Changing the band applies a new Wi-Fi country setting, which can drop clients connected to the access point. Reconnect the browser if that happens.
- **All devices** opens newest first. Any other sort, or a search, indexes the whole saved list in memory, at about 60 bytes per device. The C5 has room for about 100,000 devices. With 76,000 saved devices, building that index took about 13 seconds.
- On an SD card without `/devicedb.bin.o`, the first time you open **All devices** with no scan running, the node removes repeat records from the card before it shows the list. With 76,000 saved devices this takes 50 to 76 seconds on a C5.

### Motion detection on a C5

**Beta C5 build only, in testing.** In the same room, a C5 separates movement from background less cleanly than an S3. Use an S3 where detection matters.

The C5 default trigger level is 0.070. The S3 Beta build's is 0.140. Do not copy a value between them. C5 scores run lower than S3 scores, so an S3 value silences a C5 and a C5 value floods an S3.

To set the trigger for a room:

1. Watch the score with the room empty, then with someone walking.
2. Set the trigger between the two scores: `@AH01 CIC sensitivity <value>`.
3. If the empty room still alerts, keep raising it. For a transmitter with a very steady signal, only levels above 0.070 make a difference.
4. If the two scores overlap, move the node.

`sensitivity` takes a number from 0.005 to 20, or `low`, `medium` or `high`. The three words also set the trigger to 0.070, 0.070 and 0.056, and they set how long motion must last and how many links must agree. `@AH01 CIR` clears the value you set and returns to the default.

Chip-level detail and open Espressif issues: [C5 firmware notes](ESP32-C5-firmware-notes.md).
