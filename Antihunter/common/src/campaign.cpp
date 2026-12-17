// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "campaign.h"
#include "hardware.h"
#include <Preferences.h>
#include <unistd.h>
#include <mutex>

extern Preferences prefs;

static std::mutex s_campMtx;
static std::mutex s_campOpMtx;
static char g_name[24] = {0};

static void setName(const char *name) {
    std::lock_guard<std::mutex> lk(s_campMtx);
    strlcpy(g_name, name, sizeof(g_name));
}

static void appendEvent(const char *ev, const String &name) {
    if (!SafeSD::isAvailable()) return;
    std::lock_guard<std::recursive_mutex> sdLock(SafeSD::fileLock());
    File f = SafeSD::open(CAMPAIGN_FILE, FILE_APPEND);
    if (!f) {
        g_sdRecordsNotSaved++;
        return;
    }
    String line = String(ev) + "," + name + "," + String((unsigned long)getRTCEpoch()) + "," +
                  String((unsigned long)(millis() / 1000)) + "\n";
    const size_t pos = f.size();
    const size_t wrote = SafeSD::write(f, reinterpret_cast<const uint8_t *>(line.c_str()), line.length());
    f.close();
    if (wrote != line.length()) {
        if (wrote) truncate((String("/sd") + CAMPAIGN_FILE).c_str(), pos);
        g_sdRecordsNotSaved++;
    }
}

void campaignInit() {
    String n = prefsGetString("campaign", "");
    setName(n.c_str());
    const String cur = campaignName();
    if (cur.length()) appendEvent("RESUME", cur);
}

String campaignName() {
    std::lock_guard<std::mutex> lk(s_campMtx);
    return String(g_name);
}

static bool stopHeld() {
    const String cur = campaignName();
    if (!cur.length()) return false;
    logToSD(String("CAMPAIGN STOP ") + cur);
    appendEvent("STOP", cur);
    setName("");
    prefs.remove("campaign");
    return true;
}

bool campaignStart(const String &name) {
    if (name.length() == 0 || name.length() >= sizeof(g_name)) return false;
    for (size_t i = 0; i < name.length(); i++) {
        char c = name[i];
        if (!isalnum((unsigned char)c) && c != '-' && c != '_') return false;
    }
    std::lock_guard<std::mutex> op(s_campOpMtx);
    const String cur = campaignName();
    if (name == cur) return true;
    if (cur.length()) stopHeld();
    setName(name.c_str());
    prefs.putString("campaign", name);
    appendEvent("START", name);
    logToSD(String("CAMPAIGN START ") + name);
    return true;
}

bool campaignStop() {
    std::lock_guard<std::mutex> op(s_campOpMtx);
    return stopHeld();
}
