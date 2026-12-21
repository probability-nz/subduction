import { test, expect } from './network-fixture';

test('a managed dial re-authenticates and registers a replacement WebSocket', async ({ page, serverAddress }) => {
  const result = await page.evaluate(async serverAddress => {
    const api = window.subduction;
    const node = new api.Subduction({ signer: api.createMemorySigner(), storage: api.createMemoryStorage() });
    let opens = 0;
    let socket: WebSocket;
    const dial = node.dial({
      async connect(signal) {
        opens++;
        const ws = socket = new WebSocket(`ws://${serverAddress}`);
        ws.binaryType = 'arraybuffer';
        const frames: Uint8Array[] = [];
        const readers: { resolve(bytes: Uint8Array): void; reject(error: Error): void }[] = [];
        const listeners = new Set<() => void>();
        const opened = Promise.withResolvers<void>();
        const disconnected = new Error('test socket closed');
        let closed = false;
        function finish() {
          if (closed) return;
          closed = true;
          ws.close();
          frames.length = 0;
          opened.reject(disconnected);
          for (const reader of readers.splice(0)) reader.reject(disconnected);
          for (const listener of listeners) listener();
          listeners.clear();
        }
        ws.onopen = () => opened.resolve();
        ws.onerror = ws.onclose = finish;
        ws.onmessage = ({ data }) => {
          if (closed) return;
          const frame = new Uint8Array(data);
          const reader = readers.shift();
          if (reader) reader.resolve(frame);
          else frames.push(frame);
        };
        signal.addEventListener('abort', finish, { once: true });
        try { await opened.promise; } finally { signal.removeEventListener('abort', finish); }
        return {
          async sendBytes(bytes) { ws.send(new Uint8Array(bytes)); },
          async recvBytes() {
            if (closed) throw disconnected;
            return frames.shift() ?? await new Promise<Uint8Array>((resolve, reject) => readers.push({ resolve, reject }));
          },
          async disconnect() { finish(); },
          onDisconnect(callback) { if (closed) callback(); else listeners.add(callback); },
        };
      },
    }, { retry: { initialDelayMilliseconds: 30_000, maxDelayMilliseconds: 30_000 }, audience: { serviceName: serverAddress }, settleAfterMilliseconds: 5_000 });
    async function when(state: string) {
      let unsubscribe!: () => void;
      try {
        return await new Promise<typeof dial.status>(resolve => {
          unsubscribe = dial.subscribe(status => { if (status.state === state) resolve(status); });
        });
      } finally { unsubscribe(); }
    }
    try {
      const first = await when('connected');
      socket!.close();
      const backoff = await when('backoff');
      dial.retryNow();
      const replacement = await when('connected');
      return { first: first.peerId, replacement: replacement.peerId, pendingRecovery: backoff.blocksLookupSettlement, opens };
    } finally {
      await dial.close();
      try { await node.close(); } finally { node.free(); }
    }
  }, serverAddress);
  expect(result.first).toMatch(/^[0-9a-f]{64}$/);
  expect(result.replacement).toEqual(result.first);
  expect(result.pendingRecovery).toBe(true);
  expect(result.opens).toBe(2);
});

test('managed long poll authenticates once and syncs through the same session', async ({ page, serverAddress }) => {
  const handshakes: string[] = [];
  page.on('request', request => {
    if (request.method() === 'POST' && request.url().endsWith('/lp/handshake')) handshakes.push(request.url());
  });
  const peer = await page.evaluate(async serverAddress => {
    const api = window.subduction;
    const node = new api.Subduction({ signer: api.createMemorySigner(), storage: api.createMemoryStorage() });
    const dial = node.dial({
      connect: () => api.openLongPollTransport(`http://${serverAddress}/`),
    }, { audience: { serviceName: serverAddress } });
    try {
      const peer = await new Promise<string>((resolve, reject) => {
        dial.subscribe(status => {
          if (status.state === 'connected' && status.peerId) resolve(status.peerId);
          if (status.state === 'backoff' || status.state === 'closed') reject(new Error(JSON.stringify(status)));
        });
      });
      const tree = '11'.repeat(32);
      await node.add(tree, { commits: [{ head: '22'.repeat(32), parents: [], blob: Uint8Array.of(1) }] });
      await node.syncWithPeer(peer, tree, { timeoutMilliseconds: 5000 });
      return peer;
    } finally {
      await dial.close();
      try { await node.close(); } finally { node.free(); }
    }
  }, serverAddress);
  expect(peer).toMatch(/^[0-9a-f]{64}$/);
  expect(handshakes).toHaveLength(1);
});

test('disconnect aborts a pending long-poll handshake and releases the reader', async ({ page }) => {
  await page.route('**/lp/handshake', () => {});
  const started = page.waitForRequest('**/lp/handshake');
  const aborted = page.waitForEvent('requestfailed', request => request.url().endsWith('/lp/handshake'));
  const wire = await page.evaluateHandle(() => window.subduction.openLongPollTransport(location.origin));
  await wire.evaluate(transport => transport.sendBytes(Uint8Array.of(1)));
  await started;
  const closed = await wire.evaluate(async transport => {
    const read = transport.recvBytes().then(() => false, () => true);
    await transport.disconnect();
    return read;
  });
  expect(closed).toBe(true);
  await aborted;
});

test('a rejected handshake delivers the relay response', async ({ page }) => {
  await page.route('**/lp/handshake', route => route.fulfill({ status: 401, body: 'rejected' }));
  const reason = await page.evaluate(async () => {
    const wire = await window.subduction.openLongPollTransport(location.origin);
    try {
      await wire.sendBytes(Uint8Array.of(1));
      return new TextDecoder().decode(await wire.recvBytes());
    } finally {
      await wire.disconnect();
    }
  });
  expect(reason).toBe('rejected');
});

test('disconnect discards queued replies, waits for cleanup and notifies observers once', async ({ page }) => {
  const result = await page.evaluate(async () => {
    const polling = Promise.withResolvers<void>();
    const requests: string[] = [];
    const listeners: string[] = [];
    const started = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    let closed = false;
    window.fetch = async input => {
      const request = input as Request;
      const path = new URL(request.url).pathname;
      requests.push(path);
      if (path === '/relay/lp/handshake')
        return new Response('ok', { headers: { 'x-session-id': '11'.repeat(16) } });
      if (path === '/relay/lp/recv') {
        polling.resolve();
        return new Promise((_, reject) => request.signal.addEventListener('abort', () => reject(request.signal.reason)));
      }
      if (path !== '/relay/lp/disconnect') throw new Error(path);
      started.resolve();
      await release.promise;
      return new Response(null, { status: 204 });
    };
    const wire = await window.subduction.openLongPollTransport(location.origin + '/relay/');
    wire.onDisconnect(() => listeners.push('first'));
    wire.onDisconnect(() => listeners.push('second'));
    await wire.sendBytes(Uint8Array.of(1));
    await polling.promise; // Leave the handshake reply queued.
    const closing = Promise.all([wire.disconnect(), wire.disconnect()]).then(() => { closed = true; });
    await started.promise;
    await new Promise(resolve => setTimeout(resolve, 0));
    const early = closed;
    release.resolve();
    await closing;
    wire.onDisconnect(() => listeners.push('late'));
    const discarded = await wire.recvBytes().then(() => false, () => true);
    return { early, discarded, listeners, requests };
  });
  expect(result.discarded).toBe(true);
  expect(result.early).toBe(false);
  expect(result.requests).toEqual(['/relay/lp/handshake', '/relay/lp/recv', '/relay/lp/disconnect']);
  expect(result.listeners).toEqual(['first', 'second', 'late']);
});

test('long-poll setup rejects when WeakRef is unavailable', async ({ page }) => {
  const rejected = await page.evaluate(async () => {
    Reflect.deleteProperty(globalThis, 'WeakRef');
    return window.subduction.openLongPollTransport(location.origin).then(() => false, () => true);
  });
  expect(rejected).toBe(true);
});

test('long-poll rejects invalid base URLs before opening a wire', async ({ page }) => {
  const invalid = await page.evaluate(async () => {
    const addresses = ['ws://example.test', 'https://user@example.test', 'https://example.test/?q', 'https://example.test/#x'];
    const results = await Promise.allSettled(addresses.map(url => window.subduction.openLongPollTransport(url)));
    for (const r of results) if (r.status === 'fulfilled') await r.value.disconnect();
    return results.filter(r => r.status === 'fulfilled').length;
  });
  expect(invalid).toBe(0);
});

for (const failure of ['503', 'timeout'] as const) {
  test(`an upload ${failure} closes the long poll without replay`, async ({ page }) => {
    if (failure === 'timeout') await page.clock.install();
    const check = await page.evaluateHandle(async failure => {
      const started = Promise.withResolvers<void>();
      const redirects = new Set<string>();
      const aborted: string[] = [];
      const requests: string[] = [];
      window.fetch = async input => {
        const { url, signal, redirect } = input as Request;
        const path = new URL(url).pathname;
        requests.push(path);
        redirects.add(redirect);
        if (path === '/lp/handshake')
          return new Response('reply', { headers: { 'x-session-id': '11'.repeat(16) } });
        if (path === '/lp/disconnect') return new Response(null, { status: 204 });
        if (path === '/lp/send') {
          started.resolve();
          if (failure === '503') return new Response(null, { status: 503 });
        }
        return new Promise<Response>((_, reject) => signal.addEventListener('abort', () => {
          aborted.push(path);
          reject(signal.reason);
        }));
      };
      const wire = await window.subduction.openLongPollTransport(location.origin);
      const closed = new Promise<void>(resolve => wire.onDisconnect(resolve));
      await wire.sendBytes(Uint8Array.of(1));
      await wire.recvBytes();
      await wire.sendBytes(Uint8Array.of(2));
      await started.promise;
      return async () => {
        await closed;
        await wire.disconnect();
        return { requests, aborted: aborted.sort(), redirects: [...redirects] };
      };
    }, failure);
    if (failure === 'timeout') await page.clock.fastForward(61_000);
    const result = await check.evaluate(read => read());
    expect(result.requests).toEqual(['/lp/handshake', '/lp/recv', '/lp/send', '/lp/disconnect']);
    expect(result.redirects).toEqual(['error']);
    expect(result.aborted).toEqual(failure === '503' ? ['/lp/recv'] : ['/lp/recv', '/lp/send']);
  });
}

test('long-poll batches queued uploads only when advertised and unpacks poll responses', async ({ page }) => {
  const result = await page.evaluate(async () => {
    const batch = 'application/vnd.subduction.batch.v1';
    const uploads: [string | null, number[]][] = [];
    const received: number[] = [];
    for (const advertised of [false, true]) {
      const ready = Promise.withResolvers<void>();
      const sent = Promise.withResolvers<void>();
      let polls = 0;
      window.fetch = async input => {
        const req = input as Request;
        switch (new URL(req.url).pathname) {
          case '/lp/handshake': {
            await ready.promise;
            const headers = new Headers({ 'x-session-id': '11'.repeat(16) });
            if (advertised) headers.set('x-subduction-send', batch);
            return new Response(Uint8Array.of(1), { headers });
          }
          case '/lp/send':
            uploads.push([req.headers.get('content-type'), [...new Uint8Array(await req.arrayBuffer())]]);
            if (uploads.length === (advertised ? 3 : 2)) sent.resolve();
            return new Response(null, { status: 204 });
          case '/lp/recv':
            if (polls++ === 0 && req.headers.get('accept')?.includes(batch))
              return new Response(Uint8Array.of(0,0,0,1,4, 0,0,0,1,5), { headers: { 'content-type': batch } });
            return new Promise<Response>((_, reject) => req.signal.addEventListener('abort', () => reject(req.signal.reason)));
          default:
            return new Response(null, { status: 204 });
        }
      };
      const wire = await window.subduction.openLongPollTransport(location.origin);
      for (const n of [1, 2, 3]) await wire.sendBytes(Uint8Array.of(n));
      ready.resolve();
      await sent.promise;
      for (let i = 0; i < 3; i++) received.push(...await wire.recvBytes());
      await wire.disconnect();
    }
    return { uploads, received };
  });
  expect(result.uploads).toEqual([
    ['application/octet-stream', [2]],
    ['application/octet-stream', [3]],
    ['application/vnd.subduction.batch.v1', [0,0,0,1,2, 0,0,0,1,3]],
  ]);
  expect(result.received).toEqual([1, 4, 5, 1, 4, 5]);
});
