# SPDX-License-Identifier: GPL-2.0-only
CC ?= cc
PYTHON ?= python3
GO ?= go
LUAJIT ?= luajit
NODE ?= /home/deck/.local/bin/node
NODE_INCLUDE ?= $(dir $(realpath $(NODE)))../include/node
KDIR ?= /lib/modules/$(shell uname -r)/build
CPPFLAGS += -Iinclude/uapi -Iuser
CFLAGS ?= -O2 -g
COMMON := -std=gnu11 -Wall -Wextra -fasynchronous-unwind-tables -fomit-frame-pointer
TESTFLAGS := -O2 -fno-optimize-sibling-calls
CONVERT := user/cuw_dwarf.c user/cuw_pe.c user/cuw_table.c
AGENT := $(CONVERT) user/cuw_agent.c user/cuw_agent_jit.c user/records.c
HEADERS := $(wildcard user/*.h) include/uapi/compact_unwind.h
LIB := user/cuw_agent.so
LINK := -Luser -l:cuw_agent.so -Wl,-rpath,'$$ORIGIN/../user'
TOOLS := user/cuw_convert user/cuw_prof user/cuw_inject user/cuw_bpf_prof
DEVICE_TESTS := tests/test_native_dwarf tests/test_sigaltstack tests/test_wine_switch \
	tests/test_coroutine_switch tests/test_fcontext_switch tests/test_interp_array tests/test_boundaries
TESTS := $(DEVICE_TESTS) tests/test_jit tests/test_inject_target
RUNTIME_TESTS := tests/libcuwpy.so tests/test_lua_interp tests/cuw_napi.node \
	tests/libcuwtest.so tests/.build/go_stack_test

.PHONY: all user agent bpf tests check test check-device managed hotspot ryujit kernel modules clean
.PHONY: runtime-tests check-runtimes python-interp lua-interp v8 luajit go-stack
all: user tests
ifneq ($(wildcard $(KDIR)/Makefile),)
all: kernel
endif

user: $(TOOLS) agent
agent: $(LIB)
kernel modules:
	$(MAKE) -C kernel KDIR="$(KDIR)" modules

BPFTOOL ?= bpftool
CLANG ?= clang
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux

bpf/vmlinux.h:
	$(BPFTOOL) btf dump file "$(VMLINUX_BTF)" format c > $@

bpf: bpf/vmlinux.h bpf/cuw_deferred.bpf.c
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -Ibpf -Iinclude \
		-I/usr/include/x86_64-linux-gnu -c bpf/cuw_deferred.bpf.c -o bpf/cuw_deferred.bpf.o

$(LIB): $(AGENT) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) -fPIC -ffreestanding -fno-stack-protector \
		-fno-builtin -nostdlib -shared -Wl,-z,defs,-Bsymbolic,-z,now \
		-Wl,-soname,cuw_agent.so $(AGENT) -o $@
	@test -z "$$(nm -u $@)"
	@! readelf -d $@ | grep -q NEEDED

user/cuw_convert: user/cuw_convert_cli.c $(CONVERT) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) $< $(CONVERT) $(LDFLAGS) -o $@

user/cuw_prof: user/cuw_prof.c user/symbolize.c $(LIB) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) user/cuw_prof.c user/symbolize.c $(LDFLAGS) $(LINK) -o $@

user/cuw_inject: user/cuw_inject.c $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) $< $(LDFLAGS) -o $@

user/cuw_bpf_prof: user/cuw_bpf_prof.c user/symbolize.c $(LIB) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) user/cuw_bpf_prof.c user/symbolize.c $(LDFLAGS) $(LINK) -lbpf -o $@

tests: $(TESTS) tests/fixture.exe tests/libcuwtest.so
tests/fixture.exe: tests/test_convert.py
	$(PYTHON) $< --fixture $@

tests/test_inject_target: tests/test_inject_target.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) $(TESTFLAGS) $< $(LDFLAGS) -o $@

$(DEVICE_TESTS) tests/test_jit: %: %.c $(HEADERS) tests/test_common.h $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) $(TESTFLAGS) $< $(LDFLAGS) $(LINK) -o $@

tests/libcuwtest.so: tests/managed.c tests/test_common.h $(HEADERS) $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) $(TESTFLAGS) -shared -fPIC $< $(LDFLAGS) $(LINK) -ldl -o $@

# Optional runtime dependencies. Run the full suite with
# deck-dev-exec make check-runtimes on a host with /dev/compact_unwind.
runtime-tests: $(RUNTIME_TESTS) tests/test_coroutine_switch tests/test_fcontext_switch \
	tests/test_interp_array tests/test_jit

tests/test_interp_array: tests/test_interp.h

tests/libcuwpy.so: tests/cuw_py_helper.c tests/test_interp.h tests/test_common.h $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) -shared -fPIC $< $(LDFLAGS) -o $@

tests/test_lua_interp: tests/test_lua_interp.c tests/test_interp.h tests/test_common.h $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) $< $(LDFLAGS) $$(pkg-config --cflags --libs lua5.4) -o $@

tests/cuw_napi.node: tests/cuw_napi.c tests/test_common.h $(HEADERS) $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(COMMON) $(TESTFLAGS) -I"$(NODE_INCLUDE)" \
		-shared -fPIC $< $(LDFLAGS) $(LINK) -o $@

tests/.build/go_stack_test: tests/go_stack_test/main.go tests/test_common.h $(HEADERS) $(LIB)
	mkdir -p $(@D)
	CGO_ENABLED=1 $(GO) build -buildmode=exe -o $@ $<

python-interp: tests/libcuwpy.so
	$(PYTHON) tests/test_python_interp.py

lua-interp: tests/test_lua_interp
	$<

v8: tests/cuw_napi.node
	mkdir -p tests/.build
	$(NODE) --perf-basic-prof --no-maglev --no-concurrent-recompilation \
		--no-logfile-per-isolate --logfile=tests/.build/v8.log tests/test_v8_jit.mjs

luajit: tests/libcuwtest.so
	$(LUAJIT) tests/test_luajit.lua

go-stack: tests/.build/go_stack_test
	$<

check-runtimes: runtime-tests python-interp lua-interp v8 luajit go-stack
	tests/test_jit
	tests/test_interp_array
	tests/test_coroutine_switch
	tests/test_fcontext_switch

check test: user tests
	$(PYTHON) tests/test_convert.py user/cuw_convert $(LIB) $(DEVICE_TESTS)
	tests/test_jit
	$(PYTHON) tests/test_symbols.py
	@set -e; for t in $(DEVICE_TESTS); do $$t || test $$? = 77; done

check-device: tests
	@set -e; for t in $(DEVICE_TESTS); do $$t; done

managed: hotspot ryujit
hotspot: tests/libcuwtest.so
	javac tests/TestHotSpot.java
	java -cp tests -Djava.library.path=tests -XX:-PreserveFramePointer \
		-XX:CompileThreshold=100 -Xbatch -XX:CompileCommand=dontinline,TestHotSpot::hot TestHotSpot

ryujit: tests/libcuwtest.so
	dotnet build tests/ryujit_test -c Release
	LD_LIBRARY_PATH="$(CURDIR)/tests:$$LD_LIBRARY_PATH" DOTNET_PerfMapEnabled=1 \
		DOTNET_TieredCompilation=0 dotnet tests/ryujit_test/bin/Release/net10.0/ryujit_test.dll

clean:
	$(RM) $(LIB) $(TOOLS) $(TESTS) tests/fixture.exe $(RUNTIME_TESTS) tests/.build/v8.log tests/TestHotSpot.class
	$(RM) -r tests/ryujit_test/bin tests/ryujit_test/obj
