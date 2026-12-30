# Start Here

- **[README](../README.md)**: what it does, quick start, hardware, build.
- **[Operator's Guide](https://lukeswitz.github.io/AntiHunter/operators-guide/operators-guide.html)** ([PDF](AntiHunter-Operators-Guide.pdf)): the node from the box to the field.
- **[Assembly Manual](../hw/Prototype_STL_Files/Antihunter-DIGINODE-AssemblyManual.pdf)**: soldering, SD card preparation, connectors, printed enclosure.
- **Tier notes**, the sheet in the box:
  - [Tier 1 Assembled](note-tier1-assembled.pdf)
  - [Tier 2 Parts Kit](note-tier2-parts-kit.pdf)
  - [Tier 3 Populated PCB](note-tier3-populated-pcb.pdf)
  - [Tier 4 Bare PCB](note-tier4-bare-pcb.pdf)

---

## Before you power anything

1. **Use regulated 5 V only.** Power the board from USB, a bench supply, a DC-DC regulator, or the UPS board. Unregulated input permanently damages the modules. Below 4.5 V the board is unstable.
2. **Never power the LoRa radio without its antenna.** Transmitting into an open port can destroy the radio's power amplifier. Fit the antenna, or the U.FL pigtail, first.
3. **Plug in one USB cable at a time.** The ESP32 and the radio share the board's power rails. With both cables plugged in, one board feeds current back into the other.

Flashing needs a **data** USB-C cable and Chrome or Edge on a desktop. Charge-only cables cannot flash, and other browsers cannot open serial ports.

---

## Pick your path

No tier comes with AntiHunter installed. You flash it yourself.

### Assembled or Soldered Core PCB

The Meshtastic radio is already flashed and configured. The ESP32 is not.

1. Fit the antennas ([Operator's Guide §3](https://lukeswitz.github.io/AntiHunter/operators-guide/operators-guide.html#s3)).
2. Flash AntiHunter with the [web flasher](https://lukeswitz.github.io/AntiHunter/). Choose **Full** first.
3. Change the access point name and password.
4. Set the LoRa region, a pairing pin, and an encrypted channel ([Radio Setup](https://github.com/lukeswitz/AntiHunter/wiki/Meshtastic-radio-setup)).
5. Continue at [Setup order](#setup-order-for-a-new-node).

### Parts Kit or Bare PCB

Nothing is soldered and nothing is flashed.

1. Check the box against [what each tier includes](https://github.com/lukeswitz/AntiHunter/wiki/Choose-your-hardware).
2. Bare PCB only: buy the parts from the [BOM](../hw/Prototype_STL_Files/BOM-Links.md).
3. Solder the board with the [assembly manual](../hw/Prototype_STL_Files/Antihunter-DIGINODE-AssemblyManual.pdf).
4. Bare PCB only: print an [enclosure](../hw/Prototype_STL_Files/README.md) if you want one. The Parts Kit includes a printed case.
5. Flash Meshtastic onto the radio at [flasher.meshtastic.org](https://flasher.meshtastic.org). Then turn the Serial module on, set mode **TEXTMSG**, baud **115200**, and pins `19 RX / 20 TX` (Heltec V3) or `10 RX / 9 TX` (T114). [`meshtastic_config.py`](../scripts/meshtastic_config.py) sets all of this.
6. Continue at [Setup order](#setup-order-for-a-new-node).

### Bare XIAO ESP32-S3, no PCB

The firmware expects the full module set: LoRa radio, GPS, clock, SD reader, and vibration sensor. Wire them to the same pins as the PCB. The pinout is in [Operator's Guide Appendix A](https://lukeswitz.github.io/AntiHunter/operators-guide/operators-guide.html#appendix-a) and [Hardware and BOM](https://github.com/lukeswitz/AntiHunter/wiki/Hardware-and-BOM).

### Build from source

The PlatformIO environments are under [Build from source](https://github.com/lukeswitz/AntiHunter/wiki/Build-from-source). Read [CONTRIBUTING](../CONTRIBUTING.md) and the [CLA](../CLA.md) before you open a pull request.

### Several nodes

Give each node its own ID and put all of them on the same encrypted channel. Each node lists up to 48 nodes and radios it has heard. Your Meshtastic radios repeat each message, 3 hops by default ([reaching a node you cannot hear](https://github.com/lukeswitz/AntiHunter/wiki/Meshtastic-radio-setup#reaching-a-node-you-cannot-hear)). If a node still doesn't answer a fleet command, other nodes send it again, up to 3 times. For example, AH01 sends to AH05, AH02, AH03 and AH04 each send it again, and AH05 runs it ([`FLEET_CMD`](mesh-commands.md)). The [Command Center](https://github.com/TheRealSirHaXalot/AntiHunter-Command-Control-PRO) collects all nodes in one view. Its install steps are in [Operator's Guide §11.3](https://lukeswitz.github.io/AntiHunter/operators-guide/operators-guide.html#s11-3).

---

## Setup order for a new node

| # | Step | Where |
|---|------|-------|
| 1 | Fit the antennas: 2.4 GHz on the XIAO, LoRa on the radio, GPS on the GPS module. | [§3](https://lukeswitz.github.io/AntiHunter/operators-guide/operators-guide.html#s3) |
| 2 | Flash AntiHunter. Choose Full first. | [Web flasher](https://lukeswitz.github.io/AntiHunter/), [flasher script](https://github.com/lukeswitz/AntiHunter/wiki/Flash-a-node) |
| 3 | Change the access point name and password. The defaults are published in this repository. | Web UI: System tab → **Settings** → **Access point** |
| 4 | Set the radio's LoRa region. Until you do, the radio receives but never transmits. | [Radio Setup](https://github.com/lukeswitz/AntiHunter/wiki/Meshtastic-radio-setup) |
| 5 | Create your own encrypted channel, make it primary, and turn off the public channel. | [Radio Setup](https://github.com/lukeswitz/AntiHunter/wiki/Meshtastic-radio-setup) |
| 6 | Set the node ID. The node starts every message it sends with this ID. | Web UI, or `@AH01 CN GATE1` ([§9.1](https://lukeswitz.github.io/AntiHunter/operators-guide/operators-guide.html#s9-1)) |
| 7 | Set the clock. The CLI flasher and the web flasher's **Connect & Configure** button set it. GPS keeps it in sync afterward. | None needed |
| 8 | Confirm the SD card mounts and the GPS gets a fix outdoors. | [§6](https://lukeswitz.github.io/AntiHunter/operators-guide/operators-guide.html#s6) |
| 9 | Tune the vibration trimpot in place, on the real mount. | [§12.3](https://lukeswitz.github.io/AntiHunter/operators-guide/operators-guide.html#s12-3) |
| 10 | Send `@ALL ST` over the mesh and confirm the node answers. | [Mesh Commands](mesh-commands.md) |
| 11 | Seal the node and deploy it. | [§12](https://lukeswitz.github.io/AntiHunter/operators-guide/operators-guide.html#s12) |

---

## Decisions

| Question | Answer |
|---|---|
| **Full or Headless?** | Both builds run the same detectors, scan engine, and mesh commands. Full adds a Wi-Fi access point with the web UI and API. The access point is visible unless **Hidden network** is on. Headless has no access point and is controlled by serial and mesh only. With several nodes, flash Full on one and Headless on the rest. The Full node controls the others from its web UI. With a Command Center, every node can be Headless. [Details](https://github.com/lukeswitz/AntiHunter/wiki/Full-or-Headless) |
| **Stable or Beta?** | Use Stable (`main`) in the field. Beta (`beta`) gets new features first. See the [release notes](release-notes/notes.md). |
| **S3 or C5?** | The ESP32-S3 is the stable board. The [ESP32-C5](ESP32-C5.md) fits the same pads and adds 5 GHz and, on Beta, [analog FPV detection](ESP32-C5.md#analog-fpv-detection). It has its own Stable and Beta channels in the flasher. [RadarNode](RADARNODE.md) adds a 24 GHz radar to the same mesh. |
| **Do I need the Meshtastic radio?** | Not to scan. Without it, you control a node from its own access point or over USB serial, standing next to it. With it, you send commands to every node in mesh range and receive detections from them. |
| **Which SD card?** | The card must be FAT32. Every tier except Bare PCB includes an 8 or 16 GB card. A larger card may work, but some users report issues. |
| **How do I update?** | Run the flasher again on the same channel and leave **Erase device** unchecked. Settings stay on the node and on the SD card. The access point password, web password, and erase key stay on the node only. Read the release notes first. |

---

## Common commands

Send these as text messages from any Meshtastic client on your channel. Each line starts with `@` and either a node ID or `@ALL`, then a short command name, then any settings as words:

| Part | Meaning |
|---|---|
| `@ALL` | Every node on the channel runs the command. |
| `@AH01` | Only the node with ID `AH01` runs it. |
| `wifi`, `ble`, `both` | Which radio a scan uses. Left out, the node uses both. |
| `30s`, `10m`, `2h`, `forever` | How long a scan runs. `forever` runs until `X`. |
| `ch 1-11`, `ch 1,6,11` | Which Wi-Fi channels a scan uses. |

Every node that runs a command replies with its node ID and a result such as `SCAN_ACK:STARTED`. `BUSY` means the radio is already in use. `INVALID` means the node rejected the values.

| Command | What it does | Settings |
|---|---|---|
| `@ALL ST` | Each node reports its state. Use it to see which nodes answer. | None |
| `@ALL X` | Stops every running scan. | None |
| `@AH01 CN GATE1` | Renames a node. | `GATE1` is the new ID: 2 to 5 letters or digits. |
| `@ALL CT AA:BB:CC MyNetwork` | Replaces the watchlist that the target scan looks for. | Separate entries with spaces. An entry is a full MAC address, the first three bytes of one (a vendor prefix, like `AA:BB:CC`), or a Wi-Fi network name. |
| `@ALL SS both 10m ch 1-11` | Starts a target scan. The node alerts when it hears a watchlist entry. | Radio, time, and channels. Left out: both radios, 5 minutes, channels 1 to 11. |
| `@ALL DS both 5m` | Lists every access point and Bluetooth LE device the node hears. | Radio and time. Add `probes` to also collect probe requests. |
| `@ALL BLS 15m` | Learns which devices are normally present, then reports new, missing, returning, and moved devices. | Monitoring time after learning, at least 1 minute. Learning time is a separate setting, 5 minutes by default, set in the web UI or the web flasher. |
| `@ALL SE1` | Starts Sentinel, which detects Wi-Fi attacks, interference, attack devices, and LoRa mesh radios. | None. `SE0` turns it off. |
| `@ALL DR forever` | Starts the drone Remote ID scan. | Time. `forever` runs until `X`. |
| `@AH01 FPV 5m` | Starts the analog FPV scan, which finds analog 5.8 GHz video transmitters. Beta C5 nodes only. | Time. Left out: 5 minutes. |
| `@ALL SA drone at 06:00 daily for 10h` | Schedules a scan. | The scan, `at` a time of day, how often, and `for` how long. |
| `@AH01 BSS 10m` | Stops scanning and lowers the CPU clock. The mesh stays on. | Time between heartbeat messages (1 to 30 minutes, default 30). `BSX` ends it. |

Each command has a short name, as above, and a long name such as `SCAN_START`. Both work. [Mesh Commands](mesh-commands.md) lists every command, setting, reply, and short name. To control a node over HTTP instead, see the [API Reference](api-reference.md).

---

## Something is wrong

| Symptom | Usual cause | Fix |
|---|---|---|
| The `Antihunter` Wi-Fi network does not appear. | Headless is flashed, you changed the network name, or **Hidden network** is on. | Check over serial which build is running. Flash Full if you need the web UI. |
| The web UI does not load. | Your device is not on the node's access point, or the browser forced https. | Join the access point and open `http://192.168.4.1` exactly. Log in as `admin`. |
| Flashing fails, or no serial port appears. | You used a charge-only cable, another program holds the port, both USB ports are plugged in, or the browser is not Chrome or Edge. | Use a data cable, close other serial tools, unplug the radio, and use Chrome or Edge. |
| The SD card is not detected. | It is not FAT32, it is larger than 16 GB, or it is not seated. | Reformat it as FAT32, or use an 8 or 16 GB card. |
| There is no GPS fix. | The antenna is disconnected, or the node has no view of the sky. | Check the U.FL or SMA connector and go outdoors. |
| Nothing arrives over the mesh. | The radio has no region and is receive-only, the Serial module is off, the pins are wrong, or the nodes use different channels or keys. | Run [`meshtastic_config.py`](../scripts/meshtastic_config.py) and print the settings. Every node needs the same channel and key. |
| A node receives commands but never answers. | Its radio has no region, so it cannot transmit. | Set the region. |
| A node scans until you stop it. | The scan started with `forever`. | Send `@ALL X`, or select Stop in the web UI. |
| Settings are gone after flashing. | **Erase device** was checked, and the SD card had no saved config. | Configure the node again. It also has a new erase key: use **Show my erase key** and write it down. |
| Lost the erase key. | | Reflash with **Erase device** checked, then **Show my erase key**. Settings come back from the SD card; the AP password and web password go back to their defaults. |
| Vibration alerts never stop. | The trimpot is too sensitive, or the mount resonates. | Retune in place ([§12.3](https://lukeswitz.github.io/AntiHunter/operators-guide/operators-guide.html#s12-3)) and pad the mount. |
| Detections have no coordinates. | The GPS had no valid fix at that moment, and the node has no fixed position. | Wait for a fix, or set a fixed position with `@AH01 CG <lat> <lon>`. |

The full symptom table and what to include in a bug report are in [§13](https://lukeswitz.github.io/AntiHunter/operators-guide/operators-guide.html#s13). The factory reset is under [Secure wipe](https://github.com/lukeswitz/AntiHunter/wiki/Secure-wipe). For help, use [Discussions](https://github.com/lukeswitz/AntiHunter/discussions) or [Discord](https://discord.gg/AYFzUurfmh). Remove coordinates and MAC addresses from anything you paste.

---

## Everything else

### Hardware

- [Assembly manual](../hw/Prototype_STL_Files/Antihunter-DIGINODE-AssemblyManual.pdf) (PDF)
- [BOM links](../hw/Prototype_STL_Files/BOM-Links.md): every part with a buy link
- [Enclosures and STLs](../hw/Prototype_STL_Files/README.md)
- [Welcome letter](../hw/Prototype_STL_Files/ahwelcome.txt)
- [What each tier includes](https://github.com/lukeswitz/AntiHunter/wiki/Choose-your-hardware)
- Tier notes (PDF):
  - [Tier 1 Assembled](note-tier1-assembled.pdf)
  - [Tier 2 Parts Kit](note-tier2-parts-kit.pdf)
  - [Tier 3 Populated PCB](note-tier3-populated-pcb.pdf)
  - [Tier 4 Bare PCB](note-tier4-bare-pcb.pdf)

### Firmware

- [Web flasher](https://lukeswitz.github.io/AntiHunter/): flash from Chrome or Edge on a desktop
- [CLI flasher](../Dist/flashAntihunter.sh): flash from a terminal
- [Build from source](https://github.com/lukeswitz/AntiHunter/wiki/Build-from-source)
- [Releases](https://github.com/lukeswitz/AntiHunter/releases) and [release notes](release-notes/notes.md)

### Operating

- [What it does](https://github.com/lukeswitz/AntiHunter#what-it-does): the main features, with links to their wiki pages
- [Scan presets](https://github.com/lukeswitz/AntiHunter/wiki/Settings)
- [Web UI](https://github.com/lukeswitz/AntiHunter/wiki/Web-UI-tour)
- [Secure wipe](https://github.com/lukeswitz/AntiHunter/wiki/Secure-wipe)
- [Mesh radio](https://github.com/lukeswitz/AntiHunter/wiki/Meshtastic-radio-setup)
- [Command Center](https://github.com/TheRealSirHaXalot/AntiHunter-Command-Control-PRO)

### Scripts

- [`meshtastic_config.py`](../scripts/meshtastic_config.py) sets the radio's screen, LED, pairing pin, serial module, and region.

### Project

- Help: [Discord](https://discord.gg/AYFzUurfmh) and [Discussions](https://github.com/lukeswitz/AntiHunter/discussions)
- Buy: [store](https://lectronz.com/stores/antihunter) and [website](https://rootdowndigital.com/antihunter)
- Contribute: [contributing](../CONTRIBUTING.md), [CLA](../CLA.md), and the [security policy](../SECURITY.md)
- Legal: [license](../LICENSE.md) and the [legal disclaimer](../README.md#legal-disclaimer)
