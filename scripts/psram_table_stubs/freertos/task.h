// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once

inline int g_stubTask = 0;
inline void *xTaskGetCurrentTaskHandle() { return &g_stubTask; }
