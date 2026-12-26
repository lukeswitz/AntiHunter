// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// When a triangulation nothing works on is released.
// Sources:
// a participant whose scan was stopped stays marked active | common/src/scanner.cpp:4789
// the coordinator collects answers for up to 15 s before the cycle start | common/src/triangulation.cpp:655
// a participant already waits 30 s for the coordinator's stop | common/src/scanner.cpp:4782
// a new start keeps the active mark and changes the start time | common/src/network_mesh.cpp:1920
// the millisecond clock wraps at 32 bits | https://docs.arduino.cc/language-reference/en/functions/time/millis/
#include <stdio.h>
#include "tri_watch.h"

static int failed = 0;
static void check(const char *what, bool ok) {
    printf("%-58s %s\n", what, ok ? "ok" : "FAIL");
    failed += !ok;
}

int main() {
    TriWatch w;
    check("not active", !w.stale(false, false, false, 1, 1000));
    check("a running scan is left alone", !w.stale(true, true, false, 1, 900000));
    check("the scan was stopped", !w.stale(true, false, true, 1, 1000000));
    check("the coordinator's stop still has time", !w.stale(true, false, true, 1, 1029999));
    check("then the node is released", w.stale(true, false, true, 1, 1030000));

    TriWatch p;
    p.stale(true, false, false, 5, 0);
    check("a participant waits longer than the coordinator needs", !p.stale(true, false, false, 5, 20000));
    check("a lost cycle start does not hold the node", p.stale(true, false, false, 5, 60000));
    check("a new start gets its own full wait", !p.stale(true, false, false, 60001, 60001) && !p.stale(true, false, false, 60001, 120000));
    p.stale(true, true, false, 60001, 120001);
    check("work in between starts the wait again", !p.stale(true, false, false, 60001, 130000) && !p.stale(true, false, false, 60001, 189999));

    TriWatch c;
    c.stale(true, false, true, 9, 0xFFFFFF00u);
    check("the wait holds when the clock wraps", !c.stale(true, false, true, 9, 100));
    check("and ends after it", c.stale(true, false, true, 9, 0xFFFFFF00u + 30000));

    puts(failed ? "FAILED" : "ALL_PASS");
    return failed != 0;
}
