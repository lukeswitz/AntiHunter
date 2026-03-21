#pragma once
#include <Arduino.h>

void initializeBaseline();
// Returns true if mac was seen in the pre-trigger ambient scan AND its RSSI
// hasn't shifted enough to indicate movement. Stable ambients get filtered out.
bool isKnownBaseline(const String &mac, int rssi);
void updateBaseline(const String &mac, int rssi);
