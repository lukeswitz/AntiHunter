CPPCHECK := cppcheck
CPPCHECK_FLAGS := --enable=warning,style,performance,portability,unusedFunction --std=c++17 \
	--check-level=exhaustive \
	--suppress=useStlAlgorithm \
	--inline-suppr \
	-DPROGMEM= \
	--error-exitcode=1

RADAR_SRC := Radarnode/src
RADAR_LIB := lib/HLK_LD2451/src

.PHONY: lint lint-radar build build-radar clean

lint: lint-radar

# unusedFunction stays on for Radarnode/src; suppressed for the vendored HLK
# library, whose public API is intentionally wider than this firmware uses.
lint-radar:
	$(CPPCHECK) $(CPPCHECK_FLAGS) -DESP32 -I $(RADAR_LIB) \
		--suppress=unusedFunction:$(RADAR_LIB)/HLK_LD2451.cpp \
		$(RADAR_SRC)/ $(RADAR_LIB)/

build: build-radar

build-radar:
	pio run -e RadarNode-c5

clean:
	pio run -t clean
