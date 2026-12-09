// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: AGPL-3.0-only
#pragma once

inline int g_stubTask = 0;
inline void *xTaskGetCurrentTaskHandle() { return &g_stubTask; }
