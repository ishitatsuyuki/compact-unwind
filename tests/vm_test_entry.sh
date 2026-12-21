#!/bin/sh
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/home/deck/.dotnet
export HOME=/tmp
cd /work

FAIL=0
run_step() {
    name="$1"
    shift
    echo "================ [TEST: $name] ================"
    if "$@"; then
        echo ">>> PASS: $name"
    else
        rc=$?
        echo ">>> FAIL: $name (rc=$rc)"
        FAIL=$((FAIL + 1))
    fi
}

echo "=== Booted kernel: $(uname -r) ==="
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true
mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true

run_step "insmod compact_unwind.ko" insmod /work/kernel/compact_unwind.ko
ls -la /dev/compact_unwind
dmesg | tail -n 10

run_step "test_native_dwarf" /work/tests/test_native_dwarf
run_step "test_sigaltstack" /work/tests/test_sigaltstack
run_step "test_wine_switch" /work/tests/test_wine_switch

run_step "HotSpot JVM non-FP JIT (NibbleMap)" \
    java -cp /work/tests -Djava.library.path=/work/tests \
         -XX:-PreserveFramePointer -XX:CompileThreshold=100 -Xbatch \
         -XX:CompileCommand=dontinline,TestHotSpot::hot TestHotSpot

if [ -x /home/deck/.dotnet/dotnet ] && [ -f /work/tests/ryujit_test/bin/Release/net10.0/ryujit_test.dll ]; then
    run_step ".NET 10 RyuJIT non-FP JIT (NibbleMap)" \
        env LD_LIBRARY_PATH="/work/tests" DOTNET_PerfMapEnabled=1 DOTNET_TieredCompilation=0 \
        DOTNET_EnableWriteXorExecute=0 \
        /home/deck/.dotnet/dotnet /work/tests/ryujit_test/bin/Release/net10.0/ryujit_test.dll
else
    echo ">>> SKIP: ryujit_test (.dotnet or dll missing)"
fi

echo "================ [TEST: Unmodified ptrace inject + BPF deferred unwind kfunc] ================"
/work/tests/test_inject_target --spin &
TPID=$!
sleep 0.2
if /work/user/cuw_inject "$TPID" /work/user/cuw_agent.so; then
    sleep 0.3
    if /work/user/cuw_bpf_prof --pid "$TPID" --duration 3 --max-samples 3 --obj /work/bpf/cuw_deferred.bpf.o; then
        echo ">>> PASS: ptrace inject + BPF deferred unwind kfunc"
    else
        echo ">>> FAIL: BPF deferred unwind kfunc"
        FAIL=$((FAIL + 1))
    fi
else
    echo ">>> FAIL: cuw_inject"
    FAIL=$((FAIL + 1))
fi
kill "$TPID" 2>/dev/null || true
wait "$TPID" 2>/dev/null || true

if [ -x /usr/lib/wine/wine64 ] && [ -f /work/tests/wine_real_test.exe ]; then
    echo "================ [TEST: Real Wine 9.0 PE<->Unix + loader hook + BPF deferred unwind] ================"
    mkdir -p /tmp/wineprefix
    WINEPREFIX=/tmp/wineprefix WINEDEBUG=-all /usr/lib/wine/wine64 /work/tests/wine_real_test.exe >/tmp/wine_vm.log 2>&1 &
    WPID=$!
    for i in $(seq 1 30); do
        grep -q "wine_real_test: loaded" /tmp/wine_vm.log 2>/dev/null && break
        sleep 1
    done
    cat /tmp/wine_vm.log
    if /work/user/cuw_inject "$WPID" /work/user/cuw_agent.so; then
        sleep 1
        if /work/user/cuw_bpf_prof --pid "$WPID" --duration 5 --max-samples 5 --obj /work/bpf/cuw_deferred.bpf.o; then
            echo ">>> PASS: Real Wine 9.0 PE<->Unix + loader hook + BPF deferred unwind"
        else
            echo ">>> FAIL: Real Wine 9.0 BPF deferred unwind"
            FAIL=$((FAIL + 1))
        fi
    else
        echo ">>> FAIL: cuw_inject on real Wine 9.0"
        FAIL=$((FAIL + 1))
    fi
    kill -9 "$WPID" 2>/dev/null || true
    wait "$WPID" 2>/dev/null || true
    killall -9 wineserver 2>/dev/null || true
fi

# Allow BPF RCU deferred teardown to release module BTF reference
sleep 0.5
run_step "rmmod compact_unwind" rmmod compact_unwind
dmesg | tail -n 10

echo "================================================"
if [ "$FAIL" -eq 0 ]; then
    echo "ALL_KVM_TESTS_PASSED"
else
    echo "KVM_TESTS_FAILED count=$FAIL"
fi
poweroff -f
