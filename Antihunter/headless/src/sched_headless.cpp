// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "ah_network.h"
#include "fpv.h"
#include "hardware.h"
#include "main.h"

extern bool schedParam(const String &body, const char *key, String &out);
extern String schedArg(const String &body, const char *key, const String &def);
extern bool schedScanBusy();
void processCommand(const String &command, const String &targetId);

time_t schedNow() {
  const time_t e = getRTCEpoch();
  return e >= 1609459200 ? e : 0;
}

String schedCommand(const String &path, const String &body) {
  String v;
  bool forever = schedParam(body, "forever", v);
  String secs = schedArg(body, "secs", "60");
  String tail = forever ? String(":FOREVER") : String();
  if (path == "/scan") {
    String ch;
    String chPart = schedParam(body, "ch", ch) && ch.length() ? ":" + ch : String();
    return "SCAN_START:" + schedArg(body, "mode", "0") + ":" + secs + chPart + tail;
  }
  if (path == "/drone") return "DRONE_START:" + secs + tail;
  String det = schedArg(body, "detection", "device-scan");
  if (det == "device-scan") return "DEVICE_SCAN_START:" + schedArg(body, "deviceScanMode", "2") + ":" + secs + tail;
  if (det == "probe-scan") return "PROBE_START:" + schedArg(body, "probeScanMode", "2") + ":" + secs + tail;
  if (det == "randomization-detection") return "RANDOMIZATION_START:" + schedArg(body, "randomizationMode", "2") + ":" + secs + tail;
  if (det == "deauth") return "DEAUTH_START:" + secs + tail;
  if (det == "baseline") return "BASELINE_START:" + secs + tail;
#if AH_FPV
  if (det == "fpv-video") return "FPV_START:" + secs + tail;
#endif
  if (det == "pcap") {
    String ch;
    String chPart = schedParam(body, "pcapChannels", ch) && ch.length() ? ":CH" + ch : String();
    return "PCAP_START:" + schedArg(body, "pcapRadio", "0") + ":" + secs + ":" + schedArg(body, "pcapBand", "0") + chPart + tail;
  }
  return String();
}

int schedFire(const String &path, const String &body) {
  String cmd = schedCommand(path, body);
  Serial.printf("[SCHED] Firing: %s\n", cmd.c_str());
  if (!cmd.length()) return 400;
  processCommand(cmd, "");
  return schedScanBusy() ? 200 : 500;
}
