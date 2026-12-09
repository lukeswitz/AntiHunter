# Enclosure Prototypes

This folder holds 3D-printable enclosures for AntiHunter nodes. The parts list is [BOM-Links.md](BOM-Links.md) and the build steps are in the [assembly manual](Antihunter-DIGINODE-AssemblyManual.pdf).

| Enclosure | Folder | Power | Credit |
|---|---|---|---|
| [AH Case v2](#ah-case-v2) | `AH-DIGINODE-v2/` | UPS board or DIY 2S 18650 | @TheRealSirHaXalot |
| [Puck Case](#puck-case) | Not in this repo | USB-C | Nitekry D Paul ([@nitekry](https://github.com/nitekry)) |

## AH Case v2

A field case with an external GPS antenna.

<img width="45%" alt="Enclosure top" src="../../docs/img/hw-enclosure-top.jpg"/> <img width="45%" alt="Enclosure side" src="../../docs/img/hw-enclosure-side.jpg"/>

### Features

- Holds a UPS board, with a fast-charge or side-charge battery housing.
- Runs without the rear power housing as a compact dev build.
- TPU seals cover the housing, GPS antenna, USB-C port and GPS SMA connector.
- The front cover comes with an open or a hidden fan.
- The base takes 1/4"-20 UNC heat-set inserts.
- Assembly uses 14 M3×3 mm short heat-set inserts, two 15 mm standoffs, 14 M3×6 mm screws and 4 M3×10 mm fan screws.
- The socketed ESP32 housings have a taller USB opening for an ESP32 on socket headers.

### Discontinued design

Cases printed before 21 November 2026 use the discontinued design. To identify one, check the four fan marks on the front cover. They are shallow 2 mm dimples on the discontinued design and through holes on the current one.

- The discontinued design takes different inserts and screws. See note 10 in [BOM-Links.md](BOM-Links.md).
- A USB-C cable with a thick plug does not fit the discontinued design. Use a cable with a thin plug.

### Files

| Part | File |
|---|---|
| Back cover | `BackCover.stl` |
| Front cover, open fan | `FrontCover-Open-Fan.stl` |
| Front cover, hidden fan | `FrontCover-Hidden-Fan.stl` |
| Front cover, hidden fan, no text | `FrontCover-Hidden-Fan-NoText.stl` |
| Front cover, hidden 10 mm fan | `FrontCover-Hidden-Fan-10mm.stl` |
| Battery enclosure bracket | `universalbracket-for-battery-enclousure.stl` |
| Fast-charge main housing | `FastCharge enlosure/Main-Housing-USBFast-Version.stl` |
| Fast-charge battery housing | `FastCharge enlosure/Battery-Housing-USBFast-with-side-hole.stl`, `…-no-side-hole.stl` |
| Side-charge main housing | `SideCharge enclosure/Main-Housing-SideCharge-Version.stl` |
| Side-charge battery housing | `SideCharge enclosure/Battery-Housing-SideCharge.stl` |
| Side-charge full housing | `SideCharge enclosure/FullSideChargeHousing.stl` |
| Socketed ESP32 main housings | `FastCharge enlosure/Main-Housing-USBFast-Version-SocketedESP.stl`, `SideCharge enclosure/Main-Housing-SideCharge-Version-SocketedESP.stl`, `SideCharge enclosure/FullSideChargeHousing-SocketedESP.stl` |
| Housings for 11 mm hex waterproof SMA connectors | The same file name with `-SMA11` added, for every housing above |

### Extensions

| Folder | Parts |
|---|---|
| `Extentions/MOUNTS` | Universal bracket, with or without battery |
| `Extentions/RadarMOD` | Radar housing (fat, slim) and radar front |
| `Extentions/SEALS` | TPU seals: battery housing, front housing, ESP USB plug (standard and socketed ESP32), GPS, radar |
| `Extentions/SOLAR` | 115x85 mm solar panel frame and leg |

## Puck Case

A slim case with a snap-fit, vented lid. Nitekry D Paul ([@nitekry](https://github.com/nitekry)) made it. Its files are not hosted here; get them from the designer.

<img width="25%" alt="Build front" src="../../docs/img/hw-build-front.jpg"/> <img width="40%" alt="Build side" src="../../docs/img/hw-build-side.jpg"/>

- The case has an opening for the USB-C port.
- The SMA bulkheads sit recessed in the lid.
- The base takes 1/4"-20 UNC heat-set inserts.

## Disclaimer

```
These 3D printable enclosure files are provided "AS IS" without warranty of any kind. AntiHunter maintainers and contributors assume no liability for any damages, injuries, losses, or legal consequences arising from the use of these files. Users are solely responsible for regulatory compliance, material selection, print quality, hardware compatibility, and all outcomes of use.
```
