// SPDX-License-Identifier: GPL-2.0-only
import assert from 'node:assert/strict';
import { readFileSync, unlinkSync } from 'node:fs';
import { createRequire } from 'node:module';

const capture = createRequire(import.meta.url)('./cuw_napi.node');
const path = `/tmp/perf-${process.pid}.map`;

function cuwHotRecursive(n, enabled) {
    if (n === 0) return capture(enabled);
    return cuwHotRecursive(n - 1, enabled);
}

function checkFrames(trace, label, matches) {
    const ranges = [];
    for (const line of readFileSync(path, 'utf8').split('\n')) {
        const [addr, size, name] = line.split(' ');
        if (!name || !matches(name)) continue;
        const start = BigInt('0x' + addr);
        ranges.push([start, start + BigInt('0x' + size)]);
    }
    const hits = trace.filter(pc => ranges.some(([lo, hi]) => lo < pc && pc <= hi));
    assert.ok(hits.length >= 5,
        `only ${hits.length} ${label} frames in ${trace.map(x => x.toString(16))}`);
    console.log(`PASS V8 NibbleMap recovered ${hits.length} ${label} frames`);
}

try {
    const cold = cuwHotRecursive(12, true);
    if (cold === 77) {
        process.exitCode = 77;
    } else {
        checkFrames(cold, 'Ignition', name => name.startsWith('Builtin:InterpreterEntryTrampoline'));
        for (let i = 0; i < 30000; ++i) cuwHotRecursive(12, false);
        checkFrames(cuwHotRecursive(12, true), 'TurboFan',
            name => name.startsWith('JS:*') && name.includes('cuwHotRecursive'));
    }
} finally {
    unlinkSync(path);
}
