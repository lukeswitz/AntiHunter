// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "campaign.h"
#include "hardware.h"
#include <Preferences.h>
#include <unistd.h>

extern Preferences prefs;

static char g_name[24] = {0};

static void appendEvent(const char *ev) {
    if (!SafeSD::isAvailable()) return;
    std::lock_guard<std::recursive_mutex> sdLock(SafeSD::fileLock());
    File f = SafeSD::open(CAMPAIGN_FILE, FILE_APPEND);
    if (!f) {
        g_sdRecordsNotSaved++;
        return;
    }
    String line = String(ev) + "," + g_name + "," + String((unsigned long)getRTCEpoch()) + "," +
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
    strlcpy(g_name, n.c_str(), sizeof(g_name));
    if (g_name[0]) appendEvent("RESUME");
}

const char *campaignName() { return g_name; }

bool campaignStart(const String &name) {
    if (name.length() == 0 || name.length() >= sizeof(g_name)) return false;
    for (size_t i = 0; i < name.length(); i++) {
        char c = name[i];
        if (!isalnum((unsigned char)c) && c != '-' && c != '_') return false;
    }
    if (name == g_name) return true;
    if (g_name[0]) campaignStop();
    strlcpy(g_name, name.c_str(), sizeof(g_name));
    prefs.putString("campaign", g_name);
    appendEvent("START");
    logToSD(String("CAMPAIGN START ") + g_name);
    return true;
}

bool campaignStop() {
    if (!g_name[0]) return false;
    logToSD(String("CAMPAIGN STOP ") + g_name);
    appendEvent("STOP");
    g_name[0] = '\0';
    prefs.remove("campaign");
    return true;
}
