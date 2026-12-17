// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "ble_enrich.h"
#include "ble_sig_companies.h"
#include <pgmspace.h>

namespace ble_enrich {

void capture(const NimBLEAdvertisedDevice *dev, Hit &h) {
    if (!dev) return;
    if (dev->haveName()) h.localName = String(dev->getName().c_str());
    if (dev->haveAppearance()) { h.appearance = dev->getAppearance(); h.haveAppearance = true; }
    if (dev->haveManufacturerData()) {
        std::string md = dev->getManufacturerData();
        if (md.size() >= 2) h.company = (uint8_t)md[0] | ((uint8_t)md[1] << 8);
        h.manufData.assign(md.begin(), md.end());
    }
    if (dev->haveServiceUUID() && dev->getServiceUUIDCount() > 0) {
        NimBLEUUID u = dev->getServiceUUID(0);
        if (u.bitSize() == 16) {
            const uint8_t *raw = u.getValue();
            if (raw) {
                h.svcUUID16 = (uint16_t)raw[0] | ((uint16_t)raw[1] << 8);
                h.haveSvcUUID16 = true;
            }
        }
    }
    if (dev->haveServiceData() && dev->getServiceDataCount() > 0) {
        NimBLEUUID u = dev->getServiceDataUUID(0);
        if (u.bitSize() == 16) {
            const uint8_t *raw = u.getValue();
            if (raw) {
                h.svcDataUUID16 = (uint16_t)raw[0] | ((uint16_t)raw[1] << 8);
                std::string sd = dev->getServiceData(0);
                h.svcData.assign(sd.begin(), sd.end());
                h.haveSvcData = true;
            }
        }
    }
}

static String appearanceCategory(uint16_t a) {
    uint16_t cat = a >> 6;
    switch (cat) {
        case 0x001: return F("Phone");
        case 0x002: return F("Computer");
        case 0x003: return F("Watch");
        case 0x004: return F("Clock");
        case 0x005: return F("Display");
        case 0x006: return F("Remote");
        case 0x007: return F("EyeGlasses");
        case 0x008: return F("Tag");
        case 0x009: return F("Keyring");
        case 0x00A: return F("MediaPlayer");
        case 0x00B: return F("Barcode");
        case 0x00F: return F("HID");
        case 0x011: return F("Sensor");
        case 0x015: return F("HeartRate");
        case 0x016: return F("BP");
        case 0x019: return F("Cycling");
        case 0x024: return F("Audio");
        case 0x025: return F("Wearable");
        case 0x026: return F("Toy");
        case 0x027: return F("Robotic");
        case 0x031: return F("Auto");
        default:    return String();
    }
}

static String appleContinuity(const std::vector<uint8_t> &m) {
    if (m.size() < 4) return F("Apple");
    uint8_t sub = m[2];
    uint8_t len = m[3];
    (void)len;
    switch (sub) {
        case 0x02: return F("iBeacon");
        case 0x03: return F("AirPrint");
        case 0x05: return F("AirDrop");
        case 0x06: return F("HomeKit");
        case 0x07: return F("AirPods");
        case 0x08: return F("Hey-Siri");
        case 0x09: return F("Nearby-Action");
        case 0x0A: return F("Apple-TV");
        case 0x0B: return F("Watch-C");
        case 0x0C: return F("Handoff");
        case 0x0D: return F("WiFi-Settings");
        case 0x0E: return F("Tethering-T");
        case 0x0F: return F("Tethering-S");
        case 0x10: {
            // Apple Continuity Nearby-Info — byte 4 = ActionCode(high nibble) | StatusFlags(low nibble);
            // byte 5 = DataFlags (WiFi/Auth). Action codes from DEFCON26/Hexway research.
            if (m.size() >= 6) {
                uint8_t status = m[4];
                uint8_t act = (status >> 4) & 0x0F;
                uint8_t flg = status & 0x0F;
                uint8_t data = m[5];
                const bool wifi = (data & 0x10) != 0;
                switch (act) {
                    case 0x00: return wifi ? F("iPhone-Inactive-WiFi") : F("iPhone-Inactive");
                    case 0x01: return F("iPhone-Idle");
                    case 0x03: return F("iPhone-Audio");
                    case 0x05: return F("iPhone-AirDrop-RX");
                    case 0x07: return F("iPhone-HomeScreen");
                    case 0x09: return F("iPhone-LockScreen");
                    case 0x0A: return F("iPhone-Locked");
                    case 0x0B: return F("iPhone-Call-Ringing");
                    case 0x0D: return F("iPhone-Recently-Used");
                    case 0x0E: return F("iPhone-Call-Active");
                    default: {
                        char b[20]; snprintf(b, sizeof(b), "iPhone-Act%X-%X", act, flg); return String(b);
                    }
                }
            }
            return F("iPhone-Nearby");
        }
        case 0x12: return F("FindMy");
        case 0x16: return F("AirTag-pair");
        default: {
            char b[16]; snprintf(b, sizeof(b), "Apple-%02X", sub); return String(b);
        }
    }
}

static String microsoftSubtype(const std::vector<uint8_t> &m) {
    if (m.size() < 3) return F("Microsoft");
    uint8_t sub = m[2] & 0x3F;
    switch (sub) {
        case 0x01: return F("MS-XboxOne");
        case 0x03: return F("SwiftPair-T1");
        case 0x05: return F("SwiftPair-T2");
        case 0x06: return F("SwiftPair-T3");
        case 0x07: return F("SwiftPair-T4");
        case 0x08: return F("Beacon");
        case 0x09: return F("CDP");
        case 0x0A: return F("Continuum");
        case 0x0C: return F("MS-Account");
        default: {
            char b[20]; snprintf(b, sizeof(b), "Microsoft-%02X", sub); return String(b);
        }
    }
}

static String googleSubtype(const std::vector<uint8_t> &m) {
    if (m.size() >= 4 && m[2] == 0x00 && m[3] == 0xBA) return F("FastPair");
    return F("Google");
}

static String samsungSubtype(const std::vector<uint8_t> &m) {
    if (m.size() >= 4) {
        if (m[2] == 0x01 && m[3] == 0x00) return F("Samsung-Buds");
        if (m[2] == 0x42 && m[3] == 0x09) return F("SmartTag");
    }
    return F("Samsung");
}

static String eddystoneLabel(const std::vector<uint8_t> &s) {
    if (s.empty()) return F("Eddystone");
    switch (s[0]) {
        case 0x00: return F("Eddystone-UID");
        case 0x10: return F("Eddystone-URL");
        case 0x20: return F("Eddystone-TLM");
        case 0x30: return F("Eddystone-EID");
        default:   return F("Eddystone");
    }
}

static String svcDataLabel(uint16_t uuid, const std::vector<uint8_t> &s) {
    switch (uuid) {
        case 0xFEAA: return eddystoneLabel(s);
        case 0xFEED: return F("Tile");
        case 0xFE9F: return F("Google-Nearby");
        case 0xFE03: return F("MS-SwiftPair");
        case 0xFD6F: return F("ExposureNotif");
        case 0xFD3D: return F("Solo-LP-Loop");
        case 0xFD5A: return F("Tile-CMD");
        case 0xFCF1: return F("Google-Stadia");
        case 0xFE2C: return F("Google");
        case 0xFE25: return F("AppleMHC");
        case 0xFD6A: return F("Eve-Energy");
        case 0xFD44: return F("AppleAuth");
        case 0xFD5B: return F("FB-Pixel");
        case 0xFE61: return F("Logitech");
        case 0xFEE0: return F("ANCS");
        case 0x1812: return F("HID");
        case 0x180D: return F("HeartRate");
        case 0x180F: return F("Battery");
        case 0x181A: return F("Environment");
        case 0xFE2D: return F("Roku");
        default:     return String();
    }
}

static String svcUuidLabel(uint16_t uuid) {
    switch (uuid) {
        case 0xFE03: return F("MS-SwiftPair");
        case 0xFEAA: return F("Eddystone");
        case 0xFEED: return F("Tile");
        case 0xFE9F: return F("Google-Nearby");
        case 0xFD6F: return F("ExposureNotif");
        case 0x1812: return F("HID");
        case 0x180D: return F("HeartRate");
        case 0x180F: return F("Battery");
        case 0x181A: return F("Environment");
        case 0xFE61: return F("Logitech");
        default:     return String();
    }
}

String label(const Hit &h) {
    if (h.localName.length()) return h.localName;

    if (h.haveSvcData) {
        String s = svcDataLabel(h.svcDataUUID16, h.svcData);
        if (s.length()) return s;
    }

    if (h.company == 0x004C) return appleContinuity(h.manufData);
    if (h.company == 0x0006) return microsoftSubtype(h.manufData);
    if (h.company == 0x00E0) return googleSubtype(h.manufData);
    if (h.company == 0x0075) return samsungSubtype(h.manufData);

    if (h.haveSvcUUID16) {
        String s = svcUuidLabel(h.svcUUID16);
        if (s.length()) return s;
    }

    if (h.haveAppearance) {
        String s = appearanceCategory(h.appearance);
        if (s.length()) return s;
    }

    if (h.company >= 0 && h.company <= 0xFFFF) {
        char buf[40];
        if (ble_sig::lookup((uint16_t)h.company, buf, sizeof(buf)) && buf[0]) {
            return String(buf);
        }
        char hex[8]; snprintf(hex, sizeof(hex), "0x%04X", h.company);
        return String(hex);
    }

    return String();
}

} // namespace ble_enrich
