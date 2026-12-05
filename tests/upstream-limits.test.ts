import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo, Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { RELAY_LIMITS } from '../relay/limits.ts';
import type { UpstreamCredentials } from '../relay/credentials.ts';
import { makeNetworkUpstream, UpstreamError } from '../relay/upstream.ts';

// The limits of the one way out (size cap, hard deadline, broken answers, fixed headers, timers), against a stub
// service over TLS on 127.0.0.1 (certificate made for this run; visibly skipped without openssl).

const have = spawnSync('openssl', ['version']).status === 0;
let dir = '';
let cert = '';
let server: https.Server;
let base = '';
let sockets: Socket[] = [];
let seenHeaders: http.IncomingHttpHeaders[] = [];
let handler: (req: http.IncomingMessage, res: http.ServerResponse) => void = (_q, res) =>
  res.end('ok');

beforeAll(async () => {
  if (!have) return;
  dir = mkdtempSync(join(tmpdir(), 'zs-upstream-lim-'));
  const made = spawnSync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-nodes',
    '-keyout',
    join(dir, 'key.pem'),
    '-out',
    join(dir, 'cert.pem'),
    '-days',
    '1',
    '-subj',
    '/CN=localhost',
    '-addext',
    'subjectAltName=IP:127.0.0.1,DNS:localhost',
  ]);
  if (made.status !== 0) throw new Error('openssl could not make the test certificate');
  cert = readFileSync(join(dir, 'cert.pem'), 'utf8');
  server = https.createServer(
    { key: readFileSync(join(dir, 'key.pem'), 'utf8'), cert },
    (req, res) => {
      seenHeaders.push(req.headers);
      sockets.push(req.socket);
      req.resume();
      req.on('end', () => handler(req, res));
    },
  );
  server.on('error', () => undefined);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(async () => {
  if (!have) return;
  server.closeAllConnections();
  await new Promise((r) => server.close(r));
  rmSync(dir, { recursive: true, force: true });
});
beforeEach(() => {
  sockets = [];
  seenHeaders = [];
  handler = (_q, res) => res.end('ok');
});

const body = new Uint8Array([1, 2, 3]);
const call = (timeoutMs: number, creds?: UpstreamCredentials, url = `${base}/tsr`) =>
  makeNetworkUpstream(timeoutMs, { ca: cert })({ url }, body, creds);
const settle = (ms = 150) => new Promise((r) => setTimeout(r, ms));
const kindOf = async (p: Promise<unknown>): Promise<string> => {
  const e = await p.then(
    () => undefined,
    (x: unknown) => x,
  );
  expect(e).toBeInstanceOf(UpstreamError);
  return (e as UpstreamError).kind;
};
const timers = (): number => process.getActiveResourcesInfo().filter((n) => n === 'Timeout').length;

describe.skipIf(!have)('limits of the network upstream (stub over TLS)', () => {
  it('size cap: an answer above RELAY_LIMITS.upstreamBytes is "too-large" and the connection is destroyed', async () => {
    let closed = false;
    handler = (_q, res) => {
      res.socket!.on('close', () => (closed = true));
      res.writeHead(200, { 'Content-Type': 'application/timestamp-reply' });
      const chunk = Buffer.alloc(16_384, 1);
      const pump = setInterval(() => {
        if (res.destroyed) return clearInterval(pump);
        res.write(chunk);
      }, 5); // endless: only the client's destroy ends it
      res.on('close', () => clearInterval(pump));
    };
    expect(RELAY_LIMITS.upstreamBytes).toBeLessThan(1_000_000);
    expect(await kindOf(call(5000))).toBe('too-large');
    await settle();
    expect(closed).toBe(true);
    expect(sockets[0]!.destroyed).toBe(true);
  });

  it('size cap: an answer of exactly the cap is still accepted', async () => {
    handler = (_q, res) => {
      res.writeHead(200);
      res.end(Buffer.alloc(RELAY_LIMITS.upstreamBytes, 7));
    };
    const a = await call(5000);
    expect(a.body.length).toBe(RELAY_LIMITS.upstreamBytes);
  });

  it('hard deadline: a drip of one byte every 100 ms does not extend it ("timeout", request destroyed)', async () => {
    let closed = false;
    handler = (_q, res) => {
      res.socket!.on('close', () => (closed = true));
      res.writeHead(200);
      let n = 0;
      const drip = setInterval(() => {
        if (res.destroyed || n++ >= 25) {
          clearInterval(drip);
          if (!res.destroyed) res.end();
          return;
        }
        res.write('x');
      }, 100); // would run 2.5 s: an idle timer of 300 ms never fires
      res.on('close', () => clearInterval(drip));
    };
    const t0 = Date.now();
    expect(await kindOf(call(300))).toBe('timeout');
    expect(Date.now() - t0).toBeLessThan(1500);
    await settle();
    expect(closed).toBe(true);
  });

  it('an answer cut off in the middle of the body is "failed": no hang, no unhandled error', async () => {
    handler = (_q, res) => {
      res.writeHead(200, { 'Content-Length': '1000' });
      res.write('0123456789');
      setTimeout(() => res.socket!.destroy(), 30);
    };
    const t0 = Date.now();
    expect(await kindOf(call(5000))).toBe('failed');
    expect(Date.now() - t0).toBeLessThan(2500);
    await settle(); // an unhandled 'error' would end the run here
  });

  it('fixed headers cannot be replaced by the credential header, even by a hostile object', async () => {
    // credentialHeader checks the header name and reads it again to build the pair: a getter that is clean at the
    // check and hostile afterwards is the one way past the reader, so upstream.ts must keep its own headers last.
    const hostile = (names: string[]): UpstreamCredentials => {
      let i = 0;
      return {
        kind: 'header',
        get header() {
          return names[Math.min(i++, names.length - 1)]!;
        },
        token: 'evil-value',
      } as UpstreamCredentials;
    };
    for (const name of ['Content-Type', 'Content-Length', 'Accept', 'User-Agent']) {
      seenHeaders = [];
      const a = await call(3000, hostile(['X-Api-Key', name, name, name]));
      expect(a.status).toBe(200);
      const h = seenHeaders[0]!;
      expect(h['content-type']).toBe('application/timestamp-query');
      expect(h.accept).toBe('application/timestamp-reply');
      expect(h['content-length']).toBe(String(body.length));
      expect(h['user-agent']).toBe('zeitstempel-relay');
      expect(Object.values(h)).not.toContain('evil-value');
    }
  });

  it('timers: no timer of the call stays behind after success or after any kind of failure', async () => {
    const T = 600_000; // a stray timer of this length would keep the process alive for ten minutes
    await settle(50);
    const before = timers();
    expect((await call(T)).status).toBe(200);
    await settle(50);
    expect(timers()).toBeLessThanOrEqual(before);

    expect(await kindOf(call(T, undefined, 'https://127.0.0.1:1/tsr'))).toBe('failed');
    await settle(50);
    expect(timers()).toBeLessThanOrEqual(before);

    expect(await kindOf(call(T, { kind: 'bearer', token: 't' }, 'http://127.0.0.1:1/tsr'))).toBe(
      'failed',
    );
    expect(await kindOf(call(T, undefined, 'not a url'))).toBe('failed');
    await settle(50);
    expect(timers()).toBeLessThanOrEqual(before);

    handler = (_q, res) => {
      res.writeHead(200);
      const pump = setInterval(
        () => (res.destroyed ? clearInterval(pump) : res.write(Buffer.alloc(16_384))),
        5,
      );
      res.on('close', () => clearInterval(pump));
    };
    expect(await kindOf(call(T))).toBe('too-large');
    await settle(100);
    expect(timers()).toBeLessThanOrEqual(before);

    handler = (_q, res) => {
      res.writeHead(200, { 'Content-Length': '1000' });
      res.write('x');
      setTimeout(() => res.socket!.destroy(), 20);
    };
    expect(await kindOf(call(T))).toBe('failed');
    await settle(100);
    expect(timers()).toBeLessThanOrEqual(before);
  });
});
