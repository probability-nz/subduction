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

test('long-poll disconnect waits for cleanup and notifies each observer once', async ({ page }) => {
  const result = await page.evaluate(async () => {
    const original = window.fetch;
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
      if (path === '/relay/lp/recv')
        return new Promise((_, reject) => request.signal.addEventListener('abort', () => reject(request.signal.reason)));
      if (path !== '/relay/lp/disconnect') throw new Error(path);
      started.resolve();
      await release.promise;
      return new Response(null, { status: 204 });
    };
    try {
      const wire = await window.subduction.openLongPollTransport(location.origin + '/relay/');
      wire.onDisconnect(() => listeners.push('first'));
      wire.onDisconnect(() => listeners.push('second'));
      await wire.sendBytes(Uint8Array.of(1));
      await wire.recvBytes();
      const closing = Promise.all([wire.disconnect(), wire.disconnect()]).then(() => { closed = true; });
      await started.promise;
      await new Promise(resolve => setTimeout(resolve, 0));
      const early = closed;
      release.resolve();
      await closing;
      wire.onDisconnect(() => listeners.push('late'));
      await Promise.resolve();
      return { early, listeners, requests };
    } finally {
      release.resolve();
      window.fetch = original;
    }
  });
  expect(result.early).toBe(false);
  expect(result.requests).toEqual(['/relay/lp/handshake', '/relay/lp/recv', '/relay/lp/disconnect']);
  expect(result.listeners).toEqual(['first', 'second', 'late']);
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

test('a failed upload ends the managed long poll without replaying frames', async ({ page }) => {
  const result = await page.evaluate(async () => {
    const original = window.fetch;
    let uploads = 0, disconnects = 0, pollAborted = false;
    const redirects = new Set<string>();
    window.fetch = async input => {
      const request = input as Request;
      redirects.add(request.redirect);
      switch (new URL(request.url).pathname) {
        case '/lp/handshake':
          return new Response('reply', { headers: { 'x-session-id': '11'.repeat(16) } });
        case '/lp/recv':
          return new Promise<Response>((_, reject) => request.signal.addEventListener('abort', () => {
            pollAborted = true;
            reject(request.signal.reason);
          }));
        case '/lp/send':
          uploads++;
          return new Response(null, { status: 503 });
        case '/lp/disconnect':
          disconnects++;
          return new Response(null, { status: 204 });
        default:
          throw new Error(request.url);
      }
    };
    const wire = await window.subduction.openLongPollTransport(location.origin);
    try {
      const closed = new Promise<void>(resolve => wire.onDisconnect(resolve));
      await wire.sendBytes(Uint8Array.of(1));
      await wire.recvBytes();
      await wire.sendBytes(Uint8Array.of(2));
      await closed;
      return { uploads, disconnects, pollAborted, redirects: [...redirects] };
    } finally {
      await wire.disconnect();
      window.fetch = original;
    }
  });
  expect(result).toEqual({ uploads: 1, disconnects: 1, pollAborted: true, redirects: ['error'] });
});

test('a stalled upload times out, cancels the fetch and closes without replay', async ({ page }) => {
  await page.clock.install();
  const check = await page.evaluateHandle(async () => {
    let uploads = 0;
    const started = Promise.withResolvers<void>();
    const aborted = Promise.withResolvers<void>();
    window.fetch = async input => {
      const request = input as Request;
      switch (new URL(request.url).pathname) {
        case '/lp/handshake':
          return new Response('reply', { headers: { 'x-session-id': '11'.repeat(16) } });
        case '/lp/send':
          uploads++;
          started.resolve();
          request.signal.addEventListener('abort', () => aborted.resolve());
          break;
        case '/lp/disconnect':
          return new Response(null, { status: 204 });
      }
      return new Promise<Response>((_, reject) => {
        request.signal.addEventListener('abort', () => reject(request.signal.reason));
      });
    };
    const wire = await window.subduction.openLongPollTransport(location.origin);
    const closed = new Promise<void>(resolve => wire.onDisconnect(resolve));
    await wire.sendBytes(Uint8Array.of(1));
    await wire.recvBytes();
    await wire.sendBytes(Uint8Array.of(2));
    await started.promise;
    return async () => {
      await Promise.all([closed, aborted.promise]);
      return uploads;
    };
  });
  await page.clock.fastForward(61_000);
  expect(await check.evaluate(result => result())).toBe(1);
});
