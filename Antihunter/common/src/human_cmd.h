#pragma once
#include <string>
#include <time.h>

namespace humancmd {

bool translate(const std::string &verb, const std::string &args, const struct tm *localNow, std::string &out);

}
