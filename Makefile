CPPCHECK := cppcheck
CPPCHECK_FLAGS := --enable=warning,style,performance,portability,unusedFunction --std=c++17 \
	--check-level=exhaustive \
	--suppress=useStlAlgorithm \
	--inline-suppr \
	-DPROGMEM= \
	--error-exitcode=1

FULL_SRC := Antihunter/full/src
HEADLESS_SRC := Antihunter/headless/src
RADAR_SRC := Radarnode/src
EXCLUDE := -i Antihunter/full/src/wifi.c -i Antihunter/full/src/opendroneid.c \
	-i Antihunter/headless/src/wifi.c -i Antihunter/headless/src/opendroneid.c

.PHONY: lint lint-full lint-headless lint-radar build build-full build-headless build-radar clean

lint: lint-full lint-headless lint-radar

lint-full:
	$(CPPCHECK) $(CPPCHECK_FLAGS) $(EXCLUDE) $(FULL_SRC)/

lint-headless:
	$(CPPCHECK) $(CPPCHECK_FLAGS) $(EXCLUDE) $(HEADLESS_SRC)/

lint-radar:
	$(CPPCHECK) $(CPPCHECK_FLAGS) $(RADAR_SRC)/

build: build-full build-headless build-radar

build-full:
	pio run -e AntiHunter-full

build-headless:
	pio run -e AntiHunter-headless

build-radar:
	pio run -e RadarNode-c5

clean:
	pio run -t clean
