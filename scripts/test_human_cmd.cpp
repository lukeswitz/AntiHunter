// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include <stdio.h>

#include <string>

#include "human_cmd.h"

static int g_fail = 0;

static void expect(const char *verb, const char *args, const char *want, const struct tm *now = nullptr) {
    std::string out;
    const bool ok = humancmd::translate(verb, args, now, out);
    const bool pass = want ? (ok && out == want) : !ok;
    if (!pass) {
        printf("FAIL %s %s -> %s (want %s)\n", verb, args, ok ? out.c_str() : "<none>", want ? want : "<none>");
        g_fail++;
    }
}

int main() {
    struct tm now = {};
    now.tm_year = 2026 - 1900;
    now.tm_mon = 10;
    now.tm_mday = 30;
    now.tm_hour = 10;
    now.tm_min = 30;

    expect("SCAN_START", "both 5m", "SCAN_START:2:300:");
    expect("SCAN_START", "wifi 10m ch 1-11", "SCAN_START:0:600:1..11");
    expect("SCAN_START", "ble forever", "SCAN_START:1:0:FOREVER");
    expect("SCAN_START", "wifi forever ch 1,6,11", "SCAN_START:0:0:1,6,11:FOREVER");
    expect("SCAN_START", "both 5m banana", nullptr);

    expect("DEVICE_SCAN_START", "both 5m probes", "DEVICE_SCAN_START:2:300:+PROBE");
    expect("DEVICE_SCAN_START", "wifi forever ch 1,6,11", "DEVICE_SCAN_START:0:0:FOREVER:CH1,6,11");
    expect("DEVICE_SCAN_START", "2m", "DEVICE_SCAN_START:2:120");

    expect("PROBE_START", "both 5m all", "PROBE_START:2:300:+ALL");
    expect("PROBE_START", "wifi forever", "PROBE_START:0:0:FOREVER");
    expect("RANDOMIZATION_START", "ble 10m", "RANDOMIZATION_START:1:600");

    expect("DRONE_START", "5m", "DRONE_START:300");
    expect("DRONE_START", "forever", "DRONE_START:0");
    expect("DEAUTH_START", "1h", "DEAUTH_START:3600");
    expect("BASELINE_START", "forever", "BASELINE_START:0");
    expect("DRONE_START", "wifi 5m", nullptr);
#ifdef ARDUINO_XIAO_ESP32C5
    expect("FPV_START", "", "FPV_START:300");
    expect("FPV_START", "5m", "FPV_START:300");
    expect("FPV_START", "for 1h", "FPV_START:3600");
    expect("FPV_START", "forever", "FPV_START:0");
    expect("FPV_START", "wifi 5m", nullptr);
    expect("FPV_START", "5m banana", nullptr);
    expect("SCHED_ADD", "fpv at 02:00 daily for 10m",
           "SCHED_ADD:2026-12-01T02:00|86400|/sniffer|detection=fpv-video&secs=600", &now);
#else
    expect("FPV_START", "5m", nullptr);
    expect("SCHED_ADD", "fpv at 02:00 daily for 10m", nullptr, &now);
#endif

    expect("PCAP_START", "wifi 5m ch 1,6,11", "PCAP_START:0:300:0:CH1,6,11");
    expect("PCAP_START", "ble 2m", "PCAP_START:1:120:0");
    expect("PCAP_START", "wifi 5m band 5 ch 36,40", "PCAP_START:0:300:1:CH36,40");

    expect("TRIANGULATE_START", "aa:bb:cc:dd:ee:ff 2m indoor", "TRIANGULATE_START:AA:BB:CC:DD:EE:FF:120:2");
    expect("TRIANGULATE_START", "T-0001 60s", "TRIANGULATE_START:T-0001:60");
    expect("TRIANGULATE_START", "aa:bb:cc:dd:ee:ff 2m wifi 1.5", "TRIANGULATE_START:AA:BB:CC:DD:EE:FF:120:2:1.5");
    expect("TRIANGULATE_START", "aa:bb:cc:dd:ee:ff 1m open ble 1.2", "TRIANGULATE_START:AA:BB:CC:DD:EE:FF:60:0:1.0:1.2");
    expect("CALIBRATE", "aa:bb:cc:dd:ee:ff 5m", "CALIBRATE:AA:BB:CC:DD:EE:FF:5");
    expect("CALIBRATE", "aa:bb:cc:dd:ee:ff 2.5 m", "CALIBRATE:AA:BB:CC:DD:EE:FF:2.5");

    expect("VIBSCAN_SET", "off", "VIBSCAN_SET:0:0:0");
    expect("VIBSCAN_SET", "devices 1m", "VIBSCAN_SET:1:device-scan:60");
    expect("VIBSCAN_SET", "drone 5m cooldown 10m interrupt on", "VIBSCAN_SET:1:drone-detection:300:600:1");
    expect("VIBSCAN_SET", "drone 5m interrupt on", nullptr);

    expect("CSI_MOTION_START", "forever", "CSI_MOTION_START:0:FOREVER");
    expect("CSI_MOTION_START", "10m ch 6 telem", "CSI_MOTION_START:600:CH6:TELEM");
    expect("CSI_MOTION_START", "forever transmit solicit 50ms gap 30s mgmt", "CSI_MOTION_START:0:FOREVER:ALLOW_TRANSMIT:MGMTONLY:SOLICIT50:GAP30");

    expect("SCHED_ADD", "drone at 02:00 daily for 10m", "SCHED_ADD:2026-12-01T02:00|86400|/drone|droneScanMode=2&secs=600", &now);
    expect("SCHED_ADD", "devices wifi at 14:00 for 5m", "SCHED_ADD:2026-11-30T14:00|0|/sniffer|detection=device-scan&deviceScanMode=0&secs=300", &now);
    expect("SCHED_ADD", "targets at 9pm every 6h forever", "SCHED_ADD:2026-11-30T21:00|21600|/scan|mode=2&forever=1", &now);
    expect("SCHED_ADD", "probes all at 2027-01-05 08:15", "SCHED_ADD:2027-01-05T08:15|0|/sniffer|detection=probe-scan&probeScanMode=2&broadcastAll=1&secs=300", &now);
    expect("SCHED_ADD", "deauth at 23:59 tomorrow", "SCHED_ADD:2026-12-01T23:59|0|/sniffer|detection=deauth&secs=300", &now);
    expect("SCHED_ADD", "targets at 08:00 daily for 10h ch 1-11", "SCHED_ADD:2026-12-01T08:00|86400|/scan|mode=2&secs=36000&ch=1..11", &now);
    expect("SCHED_ADD", "pcap wifi at 01:00 for 5m ch 1,6,11", "SCHED_ADD:2026-12-01T01:00|0|/sniffer|detection=pcap&pcapRadio=0&secs=300&pcapChannels=1,6,11", &now);
    expect("SCHED_ADD", "drone at 02:00", nullptr);
    expect("SCHED_ADD", "drone at 2027-13-40 02:00", nullptr, &now);

    expect("HB_INTERVAL", "10m", "HB_INTERVAL:10");
    expect("HB_INTERVAL", "15", "HB_INTERVAL:15");
    expect("BATTERY_SAVER_START", "1h", "BATTERY_SAVER_START:60");

    expect("AUTOERASE_ENABLE", "ab12cd34", "AUTOERASE_ENABLE:ab12cd34");
    expect("AUTOERASE_ENABLE", "setup 1m erase 30s moves 3 window 30s cooldown 5m ab12cd34",
           "AUTOERASE_ENABLE:60:30:3:30:300:ab12cd34");
    expect("AUTOERASE_ENABLE", "setup 1m ab12cd34", nullptr);

    expect("BLE_CLASSIFY", "off", "BLE_CLASSIFY:0");
    expect("SENTINEL_BOOT", "on", "SENTINEL_BOOT:1");
    expect("GROUP", "dos on", "GROUP:dos:on");
    expect("CSI_CFG", "sensitivity high spots 2 motion 8s", "CSI_CFG:SENSITIVITY=HIGH:SPOTS=2:MIN_MOTION=8");
    expect("FACTORY_RESET", "config ab12cd34", "FACTORY_RESET:CONFIG:ab12cd34");
    expect("CONFIG_CHANNELS", "1-11", "CONFIG_CHANNELS:1..11");
    expect("CONFIG_DEDUP_TTL", "5m", "CONFIG_DEDUP_TTL:300");
    expect("PCAP_AUTO", "512mb 64mb", "PCAP_AUTO:512,64");
    expect("PCAP_LIMITS", "150", "PCAP_LIMITS:150");
    expect("SD_REPAIR", "on", "SD_REPAIR:ON");
    expect("CONFIG_TARGETS", "AA:BB:CC:DD:EE:FF 11:22:33", "CONFIG_TARGETS:AA:BB:CC:DD:EE:FF|11:22:33");
    expect("CONFIG_TARGETS", "My Net|AA:BB:CC", "CONFIG_TARGETS:My Net|AA:BB:CC");
    expect("RADIO_KNOWN_ADD", "aa:bb:cc:dd:ee:ff meshtastic", "RADIO_KNOWN_ADD:AA:BB:CC:DD:EE:FF:Meshtastic");
    expect("SELF_RADIO_SET", "meshcore", "SELF_RADIO_SET:MeshCore");
    expect("SENTINEL_MODE", "Scan", "SENTINEL_MODE:scan");
    expect("ERASE_FORCE", "ab12cd34", "ERASE_FORCE:ab12cd34");
    expect("SCHED_DEL", "1", "SCHED_DEL:1");
    expect("CONFIG_BAND", "both", "CONFIG_BAND:2");
    expect("CONFIG_BAND", "5", "CONFIG_BAND:1");
    expect("CONFIG_BAND", "2.4", "CONFIG_BAND:0");
    expect("CONFIG_GPS", "1.5 -2.25", "CONFIG_GPS:1.5,-2.25");
    expect("CONFIG_GPS", "off", "CONFIG_GPS:OFF");
    expect("CONFIG_GPS", "Clear", "CONFIG_GPS:OFF");
    expect("CONFIG_GPS", "1.5,-2.25", "CONFIG_GPS:1.5,-2.25");
    expect("CONFIG_GPS", "1.5,", nullptr);
    expect("CONFIG_GPS", ",5", nullptr);
    expect("CONFIG_GPS", "1.5", nullptr);
    expect("CONFIG_GPS", "north 2", nullptr);
    expect("BASELINE_TRILAT", "on", "BASELINE_TRILAT:1");
    expect("BASELINE_TRILAT", "OFF", "BASELINE_TRILAT:0");
    expect("BASELINE_TRILAT", "on 90s", "BASELINE_TRILAT:1:90");
    expect("BASELINE_TRILAT", "on 2m", "BASELINE_TRILAT:1:120");
    expect("BASELINE_TRILAT", "on 5s", nullptr);
    expect("BASELINE_TRILAT", "on 2h", nullptr);
    expect("BASELINE_TRILAT", "on forever", nullptr);
    expect("BASELINE_TRILAT", "off 60s", nullptr);
    expect("BASELINE_TRILAT", "maybe", nullptr);
    expect("BASELINE_TRILAT", "on 60s extra", nullptr);
    expect("CAMPAIGN_START", "site a", "CAMPAIGN_START:site a");

    expect("STATUS", "please", nullptr);
    expect("SCAN_START", "", "SCAN_START:2:300:");
    expect("DEVICE_SCAN_START", "", "DEVICE_SCAN_START:2:60");
    expect("PROBE_START", "", "PROBE_START:2:60");
    expect("RANDOMIZATION_START", "", "RANDOMIZATION_START:2:60");
    expect("DRONE_START", "", "DRONE_START:300");
    expect("DEAUTH_START", "", "DEAUTH_START:300");
    expect("BASELINE_START", "", "BASELINE_START:300");
    expect("PCAP_START", "", "PCAP_START:0:300:0");
    expect("CSI_MOTION_START", "", "CSI_MOTION_START:0:FOREVER");
    expect("STATUS", "", nullptr);
    expect("TRIANGULATE_START", "", nullptr);
    expect("CALIBRATE", "", nullptr);
    expect("FACTORY_RESET", "", nullptr);
    expect("ERASE_FORCE", "", nullptr);

    if (g_fail) {
        printf("test_human_cmd: %d failed\n", g_fail);
        return 1;
    }
    printf("test_human_cmd: all passed\n");
    return 0;
}
