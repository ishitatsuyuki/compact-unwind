-- SPDX-License-Identifier: GPL-2.0-only
local ffi = require("ffi")
local util = require("jit.util")
ffi.cdef[[
int getpid(void);
int luajit_capture(int remaining, uintptr_t start, uintptr_t end);
]]
local lib = ffi.load("tests/libcuwtest.so")
local capture = lib.luajit_capture

local function hot(n, start, finish)
    local rc
    for i = 1, n do
        rc = capture(n - i, start, finish)
    end
    return rc
end

assert(jit.status(), "JIT disabled")
jit.flush()
hot(10000, 0, 0)
-- The stock LuaJIT build does not write a perf map. Publish the real
-- machine-code range for this loop via its jit.util interface.
local code, start = util.tracemc(1)
assert(code and util.traceinfo(1).linktype == "loop", "missing root trace")
local path = string.format("/tmp/perf-%d.map", ffi.C.getpid())
local file = assert(io.open(path, "wx"))
assert(file:write(string.format("%x %x LuaJIT:hot\n", start, #code)))
assert(file:close())
local rc = hot(10000, start, start + #code)
assert(os.remove(path))
os.exit(rc)
