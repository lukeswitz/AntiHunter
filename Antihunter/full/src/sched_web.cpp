// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "web_api.h"
#include "ah_network.h"
#include "hardware.h"
#include <atomic>
#include <esp_timer.h>
#include <mutex>

extern std::mutex s_schedMutex;
extern String s_sched;
extern void schedLoadLocked();
extern Preferences prefs;

static std::atomic<int64_t> s_schedClockOff{0};

time_t schedNow() {
  time_t e = getRTCEpoch();
  if (e > 1609459200) return e;
  int64_t off = s_schedClockOff.load();
  return off ? (time_t)(off + esp_timer_get_time() / 1000000) : 0;
}

void schedSetClock(int64_t epoch) {
  if (epoch > 1609459200) s_schedClockOff.store(epoch - esp_timer_get_time() / 1000000);
}

int schedFire(const String &path, const String &body) {
  return schedPost(path, body);
}

bool schedDelLine(const String &del) {
  std::lock_guard<std::mutex> lk(s_schedMutex);
  schedLoadLocked();
  String out;
  bool found = false;
  int p = 0;
  while (p < (int)s_sched.length()) {
    int nl = s_sched.indexOf('\n', p);
    if (nl < 0) nl = s_sched.length();
    String ln = s_sched.substring(p, nl);
    p = nl + 1;
    if (!found && ln == del) { found = true; continue; }
    out += ln + "\n";
  }
  if (!found) return false;
  s_sched = out;
  prefs.putString("sched", s_sched);
  return true;
}
