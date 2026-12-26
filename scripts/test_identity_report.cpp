// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// When the tracer tells the receivers about an identity again. The 60 s wait is RESEND_MS in identity_report.h.
// Sources:
// a tag is T- and four hex digits in a 10 byte field | common/src/randomization.cpp:217
// the first address of an identity is its anchor | common/src/randomization.cpp:1357
// a merge deletes one of the two identities | common/src/randomization.cpp:740
// a split moves addresses out and can change the first one | common/src/randomization.cpp:679
// the send queue can refuse a line | common/src/network_mesh.cpp:279
// the millisecond clock wraps at 32 bits | https://docs.arduino.cc/language-reference/en/functions/time/millis/
#include <stdio.h>
#include <string>
#include <vector>
#include "identity_report.h"

using namespace idreport;

static int failed = 0;
static void check(const char *what, bool ok) {
    printf("%-58s %s\n", what, ok ? "ok" : "FAIL");
    failed += !ok;
}

int main() {
    const uint8_t a[6] = {2, 0, 0, 0, 0, 1};
    const uint8_t b[6] = {2, 0, 0, 0, 0, 2};
    Report r;
    check("no address, nothing to send", !r.due(a, 0, 5, true));
    check("a new identity is sent at once", r.due(a, 1, 5, false));
    r.note(a, 1, 5);
    check("an unchanged one is not sent again", !r.due(a, 1, 5 + RESEND_MS, true));
    check("a changed one waits", !r.due(a, 2, 4 + RESEND_MS, false));
    check("then it is sent again", r.due(a, 2, 5 + RESEND_MS, false));
    check("the end of a scan does not wait", r.due(a, 2, 6, true));
    r.note(a, 3, 100);
    check("a split that takes addresses is sent", r.due(a, 2, 101, true));
    check("a split that takes the first address is sent", r.due(b, 3, 101, true));
    r.note(a, 1, 0xFFFFFF00u);
    check("the wait holds when the clock wraps", !r.due(a, 2, 0x100u, false));
    check("the wait ends after the clock wraps", r.due(a, 2, 0xFFFFFF00u + RESEND_MS, false));

    std::vector<Merge> p;
    noteMerge(p, "T-0002", false, "T-0001");
    check("an identity never sent needs no correction", p.empty());
    noteMerge(p, "T-0002", true, "T-0001");
    noteMerge(p, "T-0001", false, "T-FFFF");
    check("a waiting correction follows the next merge", p.size() == 1 && !strcmp(p[0].into, "T-FFFF"));
    noteMerge(p, "T-0003", true, "T-FFFF");
    check("a full queue keeps the corrections", sendMerges(p, [](const Merge &) { return false; }) == 0 && p.size() == 2);
    std::string out;
    const size_t n = sendMerges(p, [&](const Merge &m) {
        if (!strcmp(m.from, "T-0003")) return false;
        out += std::string(m.from) + ">" + m.into;
        return true;
    });
    check("only the accepted one leaves the list", n == 1 && out == "T-0002>T-FFFF" && p.size() == 1 && !strcmp(p[0].from, "T-0003"));

    puts(failed ? "FAILED" : "ALL_PASS");
    return failed != 0;
}
