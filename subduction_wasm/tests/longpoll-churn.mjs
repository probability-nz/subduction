// Run with node --expose-gc longpoll-churn.mjs <wasm-bindgen --target web output directory>.
// This is an opt-in stress test. Collection timing is host-dependent.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { setImmediate as tick } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

assert(global.gc, 'run Node with --expose-gc');
const dir = resolve(process.argv[2]);
const { default: init, openLongPollTransport } = await import(pathToFileURL(resolve(dir, 'subduction_wasm.js')));
const { memory } = await init({ module_or_path: await readFile(resolve(dir, 'subduction_wasm_bg.wasm')) });

const original = globalThis.fetch;
let active = 0, handshakes = 0, closed = 0;
globalThis.fetch = async request => {
    const path = new URL(request.url).pathname;
    if (path === '/lp/disconnect') {
        closed++;
        return new Response(null, { status: 204 });
    }
    if (path === '/lp/handshake') {
        handshakes++;
        if (!request.url.includes('cancel.test'))
            return new Response('reply', { headers: { 'x-session-id': '11'.repeat(16) } });
    } else assert.equal(path, '/lp/recv');
    active++;
    return new Promise((_, reject) => request.signal.addEventListener('abort', () => {
        active--;
        reject(request.signal.reason);
    }, { once: true }));
};

function ignoreClosedRead() {}
async function cycle(mode) {
    const wire = await openLongPollTransport('https://' + mode + '.test');
    if (mode === 'unused') return;
    // An observer referencing its own transport must not keep the poll alive.
    wire.onDisconnect(() => { void wire.disconnect(); });
    await wire.sendBytes(Uint8Array.of(1));
    if (mode === 'cancel') {
        await tick();
    } else {
        await wire.recvBytes();
        if (mode === 'abandon') {
            void wire.recvBytes().catch(ignoreClosedRead);
            return;
        }
    }
    await wire.disconnect();
}

try {
    for (const mode of ['normal', 'cancel', 'unused', 'abandon']) {
        handshakes = closed = 0;
        for (let n = 1; n <= 1000; n++) {
            await cycle(mode);
            if (n % 100 !== 0) continue;
            for (let i = 0; i < 20; i++) {
                global.gc();
                await tick();
                if (i >= 2 && !active) break;
            }
            assert.equal(active, 0, mode);
            assert.equal(handshakes, mode === 'unused' ? 0 : n, mode);
            assert.equal(closed, mode === 'normal' || mode === 'abandon' ? n : 0, mode);
            console.log({ mode, n, heapUsed: process.memoryUsage().heapUsed, wasm: memory.buffer.byteLength });
        }
    }
} finally {
    globalThis.fetch = original;
}
