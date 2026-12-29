CPPCHECK := cppcheck
CPPCHECK_FLAGS := --enable=warning,style,performance,portability,unusedFunction --std=c++17 \
	--check-level=exhaustive \
	--suppress=useStlAlgorithm \
	--inline-suppr \
	-DPROGMEM= \
	-DAH_GIT_SHA=\"dev\" \
	-DAH_BUILD_EPOCH=0 \
	--error-exitcode=1

FULL_SRC := Antihunter/full/src
HEADLESS_SRC := Antihunter/headless/src
COMMON_SRC := Antihunter/common/src
TEST_SRC := scripts/test_fleet_sim.cpp
EXCLUDE := -i Antihunter/common/src/wifi.c -i Antihunter/common/src/opendroneid.c
TSAN = $(shell printf 'int main(){return 0;}\n' | c++ -x c++ -fsanitize=thread - -o /tmp/ah_tsan_probe >/dev/null 2>&1 && echo -fsanitize=thread)

.PHONY: lint lint-id lint-full lint-headless lint-c5-full lint-c5-headless build build-full build-headless test-csi test-ble test-meshcore test-psram-table test-cuckoo test-channels test-shared-text test-fleet test-fleet-sim test-fleet-devices test-scan-names test-human test-mac-hex test-mac-linker test-identity-report test-tri-watch test-fpv clean

test-channels:
	c++ -std=c++17 -O1 -g -Wall -Wextra $(TSAN) -DARDUINO_XIAO_ESP32C5 -I$(COMMON_SRC) scripts/test_channels.cpp $(COMMON_SRC)/channel_list.cpp -o /tmp/test_channels
	TSAN_OPTIONS=halt_on_error=1 /tmp/test_channels
	c++ -std=c++17 -O1 -g -Wall -Wextra $(TSAN) -I$(COMMON_SRC) scripts/test_channels.cpp $(COMMON_SRC)/channel_list.cpp -o /tmp/test_channels_s3
	TSAN_OPTIONS=halt_on_error=1 /tmp/test_channels_s3

test-shared-text:
	c++ -std=c++17 -O1 -g -Wall -Wextra $(TSAN) -I$(COMMON_SRC) scripts/test_shared_text.cpp -o /tmp/test_shared_text
	TSAN_OPTIONS=halt_on_error=1 /tmp/test_shared_text

test-fleet:
	c++ -std=c++17 -O1 -Wall -Wextra -I$(COMMON_SRC) scripts/test_fleet.cpp $(COMMON_SRC)/fleet_relay.cpp -o /tmp/test_fleet
	/tmp/test_fleet

test-human:
	c++ -std=c++17 -O1 -Wall -Wextra -Werror -I$(COMMON_SRC) scripts/test_human_cmd.cpp $(COMMON_SRC)/human_cmd.cpp -o /tmp/test_human_cmd
	/tmp/test_human_cmd
	c++ -std=c++17 -O1 -Wall -Wextra -Werror -DARDUINO_XIAO_ESP32C5 -I$(COMMON_SRC) scripts/test_human_cmd.cpp $(COMMON_SRC)/human_cmd.cpp -o /tmp/test_human_cmd_c5
	/tmp/test_human_cmd_c5

test-fleet-sim:
	c++ -std=c++17 -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined -I$(COMMON_SRC) scripts/test_fleet_sim.cpp $(COMMON_SRC)/fleet_relay.cpp $(COMMON_SRC)/fleet_devices.cpp -o /tmp/test_fleet_sim
	/tmp/test_fleet_sim

test-fleet-devices:
	c++ -std=c++17 -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined -I$(COMMON_SRC) scripts/test_fleet_devices.cpp $(COMMON_SRC)/fleet_devices.cpp -o /tmp/test_fleet_devices
	/tmp/test_fleet_devices

test-csi:
	c++ -std=c++17 -O1 -DAH_WEB_UI=1 -I$(COMMON_SRC) scripts/test_csi_metric.cpp -o /tmp/test_csi_metric
	/tmp/test_csi_metric
	mkdir -p /tmp/csi_run_src && cp $(COMMON_SRC)/csi.cpp $(COMMON_SRC)/csi.h $(COMMON_SRC)/csi_gate.h $(COMMON_SRC)/csi_metric.h $(COMMON_SRC)/csi_sign.h /tmp/csi_run_src/
	c++ -std=c++17 -O2 -DAH_WEB_UI=1 -Iscripts/csi_host -I/tmp/csi_run_src scripts/test_csi_run.cpp scripts/csi_host/host_env.cpp -o /tmp/test_csi_run_s3
	/tmp/test_csi_run_s3
	c++ -std=c++17 -O2 -DHOST_C5 -DAH_WEB_UI=1 -Iscripts/csi_host -I/tmp/csi_run_src scripts/test_csi_run.cpp scripts/csi_host/host_env.cpp -o /tmp/test_csi_run_c5
	/tmp/test_csi_run_c5

test-scan-names:
	c++ -std=c++17 -O1 -Wall -Wextra -I$(COMMON_SRC) scripts/test_scan_names.cpp -o /tmp/test_scan_names
	/tmp/test_scan_names

test-mac-hex:
	c++ -std=c++17 -O1 -Wall -Wextra -Werror -I$(COMMON_SRC) scripts/test_mac_hex.cpp -o /tmp/test_mac_hex
	/tmp/test_mac_hex

test-ble:
	c++ -std=c++17 -O1 -I$(COMMON_SRC) scripts/test_ble_class.cpp $(COMMON_SRC)/ble_class.cpp -o /tmp/test_ble_class
	/tmp/test_ble_class

test-meshcore:
	mkdir -p /tmp/test_meshcore
	cp scripts/meshcore_stubs/*.h $(COMMON_SRC)/meshcore_link.cpp $(COMMON_SRC)/meshcore_link.h /tmp/test_meshcore/
	c++ -std=c++17 -O1 -I/tmp/test_meshcore -I$(COMMON_SRC) scripts/test_meshcore_link.cpp /tmp/test_meshcore/meshcore_link.cpp $(COMMON_SRC)/fleet_relay.cpp -o /tmp/test_meshcore/run
	/tmp/test_meshcore/run

test-psram-table:
	c++ -std=c++17 -O1 -Iscripts/psram_table_stubs -I$(COMMON_SRC) scripts/test_psram_table.cpp $(COMMON_SRC)/cache_heap.cpp -o /tmp/test_psram_table
	/tmp/test_psram_table

test-mac-linker:
	c++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=undefined -I$(COMMON_SRC) scripts/test_mac_linker.cpp -o /tmp/test_mac_linker
	/tmp/test_mac_linker

test-identity-report:
	c++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=undefined -I$(COMMON_SRC) scripts/test_identity_report.cpp -o /tmp/test_identity_report
	/tmp/test_identity_report

test-tri-watch:
	c++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=undefined -I$(COMMON_SRC) scripts/test_tri_watch.cpp -o /tmp/test_tri_watch
	/tmp/test_tri_watch

test-fpv:
	c++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=undefined -I$(COMMON_SRC) scripts/test_fpv_logic.cpp -o /tmp/test_fpv_logic
	/tmp/test_fpv_logic

test-cuckoo:
	c++ -std=c++17 -O1 -Iscripts/psram_table_stubs -I$(COMMON_SRC) scripts/test_cuckoo.cpp $(COMMON_SRC)/cache_heap.cpp -o /tmp/test_cuckoo
	/tmp/test_cuckoo

# What the ESP-IDF macro makes: a function that runs at startup.
C5_DEFS := -DARDUINO_XIAO_ESP32C5 -DCONFIG_IDF_TARGET_ESP32C5=1 \
	'-DESP_SYSTEM_INIT_FN(name,stage,cores,priority)=__attribute__((constructor)) static esp_err_t name(void)'

lint: lint-id lint-full lint-headless lint-c5-full lint-c5-headless

lint-id:
	@python3 -c "import subprocess,hashlib;g=lambda *a: subprocess.run(['git',*a],capture_output=True,text=True).stdout.strip();s=g('rev-parse','--short=8','HEAD') or 'nogit';d=g('status','--porcelain','--','Antihunter','platformio.ini');s=s+'-dirty-'+hashlib.sha1((g('diff','HEAD','--','Antihunter','platformio.ini')+g('ls-files','--others','--exclude-standard','--','Antihunter')).encode()).hexdigest()[:6] if s!='nogit' and d else s;e=g('log','-1','--format=%ct') or '0';print('[build_id] AH_GIT_SHA=%s AH_BUILD_EPOCH=%s SOURCE_DATE_EPOCH=%s'%(s,e,e))"

lint-full:
	$(CPPCHECK) $(CPPCHECK_FLAGS) -DAH_WEB_UI=1 $(EXCLUDE) -I$(FULL_SRC) -I$(COMMON_SRC) $(FULL_SRC)/ $(COMMON_SRC)/ $(TEST_SRC)

lint-headless:
	$(CPPCHECK) $(CPPCHECK_FLAGS) -DAH_WEB_UI=0 $(EXCLUDE) -I$(HEADLESS_SRC) -I$(COMMON_SRC) $(HEADLESS_SRC)/ $(COMMON_SRC)/ $(TEST_SRC)

lint-c5-full:
	$(CPPCHECK) $(CPPCHECK_FLAGS) -DAH_WEB_UI=1 $(C5_DEFS) $(EXCLUDE) -I$(FULL_SRC) -I$(COMMON_SRC) $(FULL_SRC)/ $(COMMON_SRC)/ $(TEST_SRC)

lint-c5-headless:
	$(CPPCHECK) $(CPPCHECK_FLAGS) -DAH_WEB_UI=0 $(C5_DEFS) $(EXCLUDE) -I$(HEADLESS_SRC) -I$(COMMON_SRC) $(HEADLESS_SRC)/ $(COMMON_SRC)/ $(TEST_SRC)

build: build-full build-headless

build-full:
	pio run -e AntiHunter-full

build-headless:
	pio run -e AntiHunter-headless

clean:
	pio run -t clean
