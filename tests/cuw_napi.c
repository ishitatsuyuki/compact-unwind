// SPDX-License-Identifier: GPL-2.0-only
#include <node_api.h>
#include "test_common.h"

/* Pass a capture flag on every call so V8 warms up the same call site. */
static napi_value capture(napi_env env, napi_callback_info info)
{
	napi_value arg, result;
	size_t argc = 1;
	bool enabled;
	struct cuw_unwind_self_req q = { .max_entries = CUW_MAX_TRACE_ENTRIES, .flags = 1 };

	if (napi_get_cb_info(env, info, &argc, &arg, NULL, NULL) != napi_ok ||
	    argc != 1 || napi_get_value_bool(env, arg, &enabled) != napi_ok)
		return NULL;
	if (!enabled)
		return arg;
	int rc = prepare();
	if (rc == 77) {
		napi_create_int32(env, rc, &result);
		return result;
	}
	if (rc || cuw_capture(&q) || check_trace(&q, CUW_USED_JIT_NIBBLEMAP, NULL, 0)) {
		napi_throw_error(env, NULL, "V8 NibbleMap capture failed");
		return NULL;
	}
	if (napi_create_array_with_length(env, q.nr_entries, &result) != napi_ok)
		return NULL;
	for (unsigned i = 0; i < q.nr_entries; i++) {
		napi_value ip;
		if (napi_create_bigint_uint64(env, q.entries[i], &ip) != napi_ok ||
		    napi_set_element(env, result, i, ip) != napi_ok)
			return NULL;
	}
	return result;
}

NAPI_MODULE_INIT()
{
	napi_value fn;

	(void)exports;
	if (napi_create_function(env, "capture", NAPI_AUTO_LENGTH, capture, NULL, &fn) != napi_ok)
		return NULL;
	return fn;
}
