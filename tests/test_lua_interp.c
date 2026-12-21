// SPDX-License-Identifier: GPL-2.0-only
#include <lua.h>
#include <lauxlib.h>
#include "test_interp.h"

/* Lua 5.4, LP64: lua_State.ci, CallInfo.{func,previous},
 * TValue.tt_ and LClosure.p. LUA_VLCL has the collectable bit set. */
enum { CI = 32, FUNC = 0, PREV = 16, TT = 8, LCL = LUA_TFUNCTION | 0x40, PROTO = 24 };

static int capture(lua_State *L)
{
	static const struct cuw_bc_insn program[] = {
		BC(LOAD_U64, 0, 5, CI),
		BC(MOV_IMM, 1, 0, LCL),
		BC(JZ, 0, 0, 11),           /* 2: loop */
		BC(LOAD_U64, 2, 0, FUNC),
		BC(LOAD_U8, 3, 2, TT),
		BC(JNE_REG, 3, 1, 9),       /* skip C functions and base_ci */
		BC(LOAD_U64, 2, 2, 0),
		BC(LOAD_U64, 2, 2, PROTO),
		EMIT(2, LUA),
		BC(LOAD_U64, 0, 0, PREV),
		BC(JMP, 0, 0, 2),
		BC(STOP, 0, 0, 0),
	};
	lua_Debug ar;
	uintptr_t expected[6]; /* five functions plus the chunk */
	unsigned int n = 0;

	for (int level = 0; lua_getstack(L, level, &ar); level++) {
		if (!lua_getinfo(L, "Sf", &ar))
			return luaL_error(L, "lua_getinfo failed");
		if (strcmp(ar.what, "C")) {
			const void *closure = lua_topointer(L, -1);
			const unsigned char *proto;

			if (n == ARRAY_SIZE(expected) || !closure)
				return luaL_error(L, "unexpected Lua closure");
			proto = (void *)pointer_at(closure, PROTO);
			/* GCObject.tt is directly after next. LUA_TPROTO follows LUA_TUPVAL. */
			if (!proto || proto[sizeof(void *)] != LUA_NUMTYPES + 1)
				return luaL_error(L, "invalid Proto tag");
			expected[n++] = (uintptr_t)proto;
		}
		lua_pop(L, 1);
	}
	if (n != ARRAY_SIZE(expected))
		return luaL_error(L, "missing Lua calls");
	lua_pushinteger(L, run_interp(L, program, ARRAY_SIZE(program), CUW_FRAME_TAG_LUA, expected, n));
	return 1;
}

int main(void)
{
	lua_State *L = luaL_newstate();
	int rc = 1;

	if (!L)
		return 1;
	lua_register(L, "capture", capture);
	/* Local assignments prevent Lua tail-call elimination. */
	if (luaL_dostring(L,
		"local function f5() local r=capture() return r end\n"
		"local function f4() local r=f5() return r end\n"
		"local function f3() local r=f4() return r end\n"
		"local function f2() local r=f3() return r end\n"
		"local function f1() local r=f2() return r end\n"
		"local r=f1() return r"))
		fprintf(stderr, "%s\n", lua_tostring(L, -1));
	else if (lua_isinteger(L, -1))
		rc = lua_tointeger(L, -1);
	lua_close(L);
	if (!rc)
		puts("PASS Lua 5.4 six Proto pointers");
	return rc;
}
