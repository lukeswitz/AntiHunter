// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>

#include "db_view.h"
#include "scanner.h"

// One row per device with its newest SD record, kept in the cache region and updated on every append to /devicedb.bin.
void devCatalogInit();
bool devCatalogBuild();
bool devCatalogForEach(const std::function<void(const DeviceDBEntry &, uint32_t)> &fn);
bool devCatalogKeepMask(DbKeepMask &m);
bool devCatalogIndex(DbIndex &ix, const DbView &v, uint32_t gen);
bool devCatalogTimes(const std::function<void(uint32_t rec, uint32_t first, uint32_t last)> &fn);
