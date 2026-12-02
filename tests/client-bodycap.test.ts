import { createRelayClient } from '../src/client/index.ts';
import type { FetchInit, RelayClientOptions, ResponseLike } from '../src/client/index.ts';
import { sha256 } from './helpers.ts';
import { KEY_1, TEST_AUDIENCE, TRUST } from './client-harness.ts';

// Audit finding (low): the size of a relay answer was checked only after `text()` had buffered all of it.
// The body is now read as a stream with a byte cap; a faulty relay cannot make the client buffer without limit.

const hash = sha256('bodycap');
const CHUNK = 64 * 1024;

/** A response with a stream body that never ends; `delivered()` counts the bytes the client pulled. */
function endless(status: number, headers: Record<string, string> = {}) {
  let delivered = 0;
  let cancelled = false;
  const h = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  const chunk = new Uint8Array(CHUNK).fill(0x20);
  const res = {
    status,
    headers: { get: (n: string) => h.get(n.toLowerCase()) ?? null },
    // `text()` of an endless body would never end (or exhaust memory): the client must not call it
    text: () => new Promise<string>(() => {}),
    body: {
      getReader: () => ({
        read: async () => {
          if (cancelled || delivered > 200 * 1024 * 1024) return { done: true, value: undefined };
          delivered += CHUNK;
          return { done: false, value: chunk };
        },
        cancel: async () => {
          cancelled = true;
        },
        releaseLock: () => {},
      }),
      cancel: async () => {
        cancelled = true;
      },
    },
  } as unknown as ResponseLike;
  return { res, delivered: () => delivered, cancelled: () => cancelled };
}

function make(fetch: (url: string, init: FetchInit) => Promise<ResponseLike>) {
  const r = createRelayClient({
    relayUrl: 'http://localhost:9',
    audience: TEST_AUDIENCE,
    keyId: KEY_1.id,
    privateKey: KEY_1.privateKey,
    trust: TRUST,
    services: ['freetsa'],
    fetch,
    maxAttempts: 1,
  } satisfies RelayClientOptions);
  if (!r.ok) throw new Error(`client: ${r.reason}`);
  return r.value;
}

describe('answer size is capped while reading', () => {
  it('an endless 200 body ends as bad-response after a bounded read', async () => {
    const e = endless(200);
    const r = await make(async () => e.res).stamp(hash);
    expect(r).toMatchObject({ ok: false, reason: 'bad-response' });
    expect(e.delivered()).toBeLessThanOrEqual(8 * 1024 * 1024);
    expect(e.cancelled()).toBe(true);
  });

  it('an endless error body is cut at a small bound and the relay error stays', async () => {
    const e = endless(500);
    const r = await make(async () => e.res).stamp(hash);
    expect(r).toMatchObject({ ok: false, reason: 'relay-error' });
    expect(e.delivered()).toBeLessThanOrEqual(64 * 1024);
    expect(e.cancelled()).toBe(true);
  });

  it('a Content-Length above the cap ends without reading a byte', async () => {
    const e = endless(200, { 'Content-Length': '999999999' });
    const r = await make(async () => e.res).stamp(hash);
    expect(r).toMatchObject({ ok: false, reason: 'bad-response' });
    expect(e.delivered()).toBe(0);
  });
});
