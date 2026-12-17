CPPCHECK := cppcheck
CPPCHECK_FLAGS := --enable=warning,style,performance,portability,unusedFunction --std=c++17 \
	--check-level=exhaustive \
	--suppress=useStlAlgorithm \
	--inline-suppr \
	-DPROGMEM= \
	--error-exitcode=1

RADAR_SRC := Radarnode/src
RADAR_LIB := lib/AH_LD2451/src
LD2451_TEST := test/ld2451_host

.PHONY: lint lint-radar build build-radar clean test test-ld2451

lint: lint-radar

# unusedFunction stays on for Radarnode/src; suppressed for the LD2451 driver,
# whose counters and alarm getter are for debugging and not called by the firmware.
lint-radar:
	$(CPPCHECK) $(CPPCHECK_FLAGS) -DESP32 -DRADARNODE_VERSION='"lint"' -I $(RADAR_LIB) \
		--suppress=unusedFunction:$(RADAR_LIB)/AH_LD2451.cpp \
		--suppress=unusedFunction:$(RADAR_LIB)/AH_LD2451.h \
		$(RADAR_SRC)/ $(RADAR_LIB)/

test: test-ld2451

test-ld2451:
	$(CXX) -std=c++17 -O1 -Wall -Wextra -Werror -pthread -I $(LD2451_TEST)/stubs -I $(RADAR_LIB) \
		$(LD2451_TEST)/test_ld2451.cpp $(RADAR_LIB)/AH_LD2451.cpp -o /tmp/test_ld2451
	/tmp/test_ld2451

build: build-radar

build-radar:
	pio run -e RadarNode-c5

clean:
	pio run -t clean
