// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <string>
#include <time.h>

namespace humancmd {

bool translate(const std::string &verb, const std::string &args, const struct tm *localNow, std::string &out);

}
