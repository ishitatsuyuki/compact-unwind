// SPDX-License-Identifier: GPL-2.0-only
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../../include/uapi -I${SRCDIR}/../../user -I${SRCDIR}/..
#cgo LDFLAGS: -L${SRCDIR}/../../user -l:cuw_agent.so -Wl,-rpath,${SRCDIR}/../../user
#include <fcntl.h>
#include <limits.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "test_common.h"

struct layout {
	uintptr_t start, end;
	int m, curg, sched, sp, pc, bp;
};

__attribute__((noinline))
static int go_capture(struct layout *l, struct cuw_unwind_self_req *q)
{
	uintptr_t g0, m, curg, sched, sp;
	intptr_t delta;
	int fd, rc = prepare();
	struct cuw_stack_switch_desc d = {
		.kind = CUW_SWITCH_GO_STACK, .ip_start = l->start, .ip_end = l->end,
		.base_src = CUW_BASE_TLS_FS, .base_off = -8,
		.flags = CUW_SWITCH_F_DEREF1 | CUW_SWITCH_F_DEREF2 | CUW_SWITCH_F_HAS_FP,
		.deref2_off = l->sched, .sp_off = l->sp, .ip_off = l->pc, .fp_off = l->bp,
	};

	if (rc)
		return rc;
	__asm__("movq %%fs:-8,%0" : "=r"(g0));
	m = *(uintptr_t *)(g0 + l->m);
	curg = *(uintptr_t *)(m + l->curg);
	sched = curg + l->sched;
	sp = *(uintptr_t *)(sched + l->sp);

	// The UAPI has two loads, but FS -> g0 -> m -> curg needs three.
	// Fold the stable g0->m link into a displacement on this locked M.
	delta = (intptr_t)(m + l->curg) - (intptr_t)g0;
	if (delta < INT_MIN || delta > INT_MAX || curg == g0 ||
	    *(uintptr_t *)m != g0 || *(uintptr_t *)(curg + l->m) != m) {
		fprintf(stderr, "invalid g0/m/curg relationship or displacement\n");
		return 1;
	}
	// In Go 1.22 g starts with stack{lo,hi}. Check both live stacks.
	if ((uintptr_t)&d < ((uintptr_t *)g0)[0] || (uintptr_t)&d >= ((uintptr_t *)g0)[1] ||
	    sp < ((uintptr_t *)curg)[0] || sp >= ((uintptr_t *)curg)[1]) {
		fprintf(stderr, "unexpected g0 or goroutine stack bounds\n");
		return 1;
	}
	d.deref1_off = delta;
	fd = open(CUW_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	if (fd < 0 || ioctl(fd, CUW_IOC_REG_SWITCH, &d) < 0) {
		perror("CUW_SWITCH_GO_STACK");
		return 1;
	}
	q->max_entries = CUW_MAX_TRACE_ENTRIES;
	rc = cuw_capture(q);
	struct cuw_unreg_req u = { .id = d.id };
	if (ioctl(fd, CUW_IOC_UNREG_SWITCH, &u) < 0)
		rc = 1;
	close(fd);
	if (rc)
		return 1;
	uintptr_t pc = *(uintptr_t *)(sched + l->pc);
	for (unsigned i = 1; i < q->nr_entries; i++)
		if (q->entries[i - 1] >= d.ip_start && q->entries[i - 1] < d.ip_end &&
		    q->entries[i] == pc && (q->status & CUW_USED_STACK_SWITCH))
			return 0;
	fprintf(stderr, "missing asmcgocall -> sched.pc (%#lx)\n", pc);
	return 1;
}
*/
import "C"

import (
	"debug/dwarf"
	"debug/elf"
	"fmt"
	"os"
	"runtime"
	"strings"
)

func layout() C.struct_layout {
	f, err := elf.Open("/proc/self/exe")
	if err != nil {
		panic(err)
	}
	defer f.Close()
	syms, err := f.Symbols()
	if err != nil {
		panic(err)
	}
	var l C.struct_layout
	for _, s := range syms {
		if s.Name == "runtime.asmcgocall.abi0" {
			l.start = C.uintptr_t(s.Value)
			l.end = C.uintptr_t(s.Value + s.Size)
		}
	}
	if l.start == 0 || l.end <= l.start {
		panic("missing asmcgocall.abi0")
	}
	d, err := f.DWARF()
	if err != nil {
		panic(err)
	}
	fields := map[string]*C.int{
		"runtime.g.m": &l.m, "runtime.g.sched": &l.sched, "runtime.m.curg": &l.curg,
		"runtime.gobuf.sp": &l.sp, "runtime.gobuf.pc": &l.pc, "runtime.gobuf.bp": &l.bp,
	}
	for r := d.Reader(); len(fields) != 0; {
		e, err := r.Next()
		if err != nil {
			panic(err)
		}
		if e == nil {
			panic(fmt.Sprintf("missing DWARF fields %v", fields))
		}
		if e.Tag != dwarf.TagStructType {
			continue
		}
		name, _ := e.Val(dwarf.AttrName).(string)
		if name != "runtime.g" && name != "runtime.m" && name != "runtime.gobuf" {
			continue
		}
		t, err := d.Type(e.Offset)
		if err != nil {
			panic(err)
		}
		for _, field := range t.(*dwarf.StructType).Field {
			key := name + "." + field.Name
			if p := fields[key]; p != nil {
				*p = C.int(field.ByteOffset)
				delete(fields, key)
			}
		}
	}
	fmt.Printf("Go offsets g.m=%d m.curg=%d g.sched=%d gobuf.sp/pc/bp=%d/%d/%d\n", l.m, l.curg, l.sched, l.sp, l.pc, l.bp)
	return l
}

var l C.struct_layout
var trace C.struct_cuw_unwind_self_req

//go:noinline
func goLevel3() int { return int(C.go_capture(&l, &trace)) }

//go:noinline
func goLevel2() int { return goLevel3() }

//go:noinline
func goLevel1() int { return goLevel2() }

func main() {
	if !strings.HasPrefix(runtime.Version(), "go1.22.") || runtime.GOARCH != "amd64" {
		panic("requires Go 1.22 amd64")
	}
	l = layout()
	done := make(chan int)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		done <- goLevel1()
	}()
	rc := <-done
	if rc == 77 {
		os.Exit(rc)
	}
	want := []string{"runtime.asmcgocall", "runtime.systemstack_switch", "runtime.cgocall",
		"main.goLevel3", "main.goLevel2", "main.goLevel1"}
	for _, pc := range trace.entries[:trace.nr_entries] {
		name := "C"
		if fn := runtime.FuncForPC(uintptr(pc) - 1); fn != nil {
			name = fn.Name()
		}
		fmt.Printf("%#x %s\n", pc, name)
		if len(want) > 0 && name == want[0] {
			want = want[1:]
		}
	}
	if rc != 0 || len(want) != 0 {
		os.Exit(1)
	}
	fmt.Printf("PASS Go g0 -> goroutine status=%#x\n", trace.status)
}
