// test/run-tests.mjs — offline test suite (no network, no credentials).
//
//  1. lib/fxa.js crypto cross-checked against node:crypto (HKDF, PBKDF2,
//     authPW derivation, HAWK credentials/header).
//  2. api/generate-config.js handler: mock-auth mode, validation, response shape.
//  3. api/proxy.js handler against a local dummy backend: path/query/header/
//     body forwarding, streaming, error handling.
//
// Run with: npm test   (or: node test/run-tests.mjs)

import { strict as assert } from 'node:assert';
import nodeCrypto from 'node:crypto';
import { createServer } from 'node:http';
import { hkdf, deriveAuthPW, deriveHawkCredentials, hawkHeader } from '../lib/fxa.js';
import proxyHandler from '../api/proxy.js';
import configHandler from '../api/generate-config.js';

let passed = 0;
let failed = 0;
const failures = [];

function test(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => {
      passed++;
      console.log(`  ✓ ${name}`);
    })
    .catch((err) => {
      failed++;
      failures.push({ name, err });
      console.error(`  ✗ ${name}`);
      console.error(`      ${err && err.message}`);
    });
}

const u8 = (buf) => new Uint8Array(buf);

// ---------------------------------------------------------------------------
console.log('\n[1] lib/fxa.js crypto — cross-check with node:crypto');

await test('HKDF-SHA256 matches node:crypto.hkdfSync (FxA salts & lengths)', async () => {
  const cases = [
    { ikm: Buffer.from('some input key material'), salt: Buffer.from([0x00]), info: 'identity.mozilla.com/picl/v1/authPW', len: 32 },
    { ikm: Buffer.alloc(32, 7), salt: Buffer.alloc(32), info: 'identity.mozilla.com/picl/v1/sessionToken', len: 96 },
    { ikm: Buffer.alloc(0), salt: Buffer.from([0x00]), info: 'short', len: 33 },
    { ikm: Buffer.alloc(64, 42), salt: Buffer.alloc(1, 0xab), info: 'identity.mozilla.com/picl/v1/keyFetchToken', len: 64 },
    { ikm: Buffer.from('another ikm'), salt: Buffer.alloc(48, 3), info: 'multi-block-info', len: 135 },
  ];
  for (const { ikm, salt, info, len } of cases) {
    const mine = await hkdf(u8(ikm), u8(salt), info, len);
    const ref = Buffer.from(nodeCrypto.hkdfSync('sha256', ikm, salt, Buffer.from(info), len));
    assert.deepStrictEqual(Buffer.from(mine), ref, `HKDF mismatch for info=${info}`);
  }
});

await test('authPW derivation matches the onepw spec (PBKDF2 + HKDF reference chain)', async () => {
  const email = 'Someone@Example.COM';
  const password = 'pässwörd 123!';
  // Reference: fxa-auth-server "onepw" derivation, done with node:crypto.
  const salt = Buffer.concat([
    Buffer.from('identity.mozilla.com/picl/v1/quickStretch:', 'utf8'),
    Buffer.from(email, 'utf8'),
  ]);
  const quick = nodeCrypto.pbkdf2Sync(password.normalize('NFKD'), salt, 1000, 32, 'sha256');
  const authPWRef = Buffer.from(
    nodeCrypto.hkdfSync('sha256', quick, Buffer.from([0x00]), Buffer.from('identity.mozilla.com/picl/v1/authPW'), 32)
  );
  const authPW = await deriveAuthPW(email, password);
  assert.match(authPW, /^[0-9a-f]{64}$/);
  assert.strictEqual(authPW, authPWRef.toString('hex'));
});

await test('HAWK credentials: id/key split (32-byte zero salt HKDF)', async () => {
  const tokenHex = 'a'.repeat(64);
  const token = Buffer.from(tokenHex, 'hex');
  const ref = Buffer.from(
    nodeCrypto.hkdfSync('sha256', token, Buffer.alloc(32), Buffer.from('identity.mozilla.com/picl/v1/sessionToken'), 96)
  );
  const creds = await deriveHawkCredentials(tokenHex);
  assert.match(creds.id, /^[0-9a-f]{64}$/);
  assert.strictEqual(creds.id, ref.subarray(0, 32).toString('hex'));
  assert.strictEqual(Buffer.from(creds.key).toString('hex'), ref.subarray(32, 64).toString('hex'));
});

await test('HAWK header: structure + MAC recomputable from the signed artifact', async () => {
  const creds = await deriveHawkCredentials('ab'.repeat(32));
  const url = 'https://api.accounts.firefox.com/v1/account/profile';
  const header = await hawkHeader('GET', url, creds.id, creds.key, '');
  const parts = Object.fromEntries(
    header.replace(/^Hawk\s+/i, '').split(', ').map((kv) => kv.split('=').map((s) => s.replace(/^"|"$/g, '')))
  );
  assert.match(parts.id, /^[0-9a-f]{64}$/);
  assert.match(parts.ts, /^\d{10}$/);
  assert.match(parts.nonce, /^[0-9a-f]{12}$/);
  assert.match(parts.mac, /^[0-9a-f]{64}$/);
  // Recompute the MAC exactly as the server would, from the parsed artifact.
  const normalized = ['hawk.1.header', parts.ts, parts.nonce, 'GET', '/v1/account/profile',
    'api.accounts.firefox.com', '443', '', '', ''].join('\n');
  const macRef = nodeCrypto.createHmac('sha256', Buffer.from(creds.key)).update(normalized).digest('hex');
  assert.strictEqual(parts.mac, macRef);
});

await test('HAWK header with payload hash (POST /oauth/token shape)', async () => {
  const creds = await deriveHawkCredentials('cd'.repeat(32));
  const url = 'https://api.accounts.firefox.com/v1/oauth/token';
  const body = JSON.stringify({ client_id: '5882386c6d801776', grant_type: 'fxa-credentials', scope: 'profile', access_type: 'offline' });
  const header = await hawkHeader('POST', url, creds.id, creds.key, body);
  const parts = Object.fromEntries(
    header.replace(/^Hawk\s+/i, '').split(', ').map((kv) => kv.split('=').map((s) => s.replace(/^"|"$/g, '')))
  );
  const hashRef = nodeCrypto
    .createHash('sha256')
    .update(`hawk.1.payload\napplication/json\n${body}\n`)
    .digest('hex');
  assert.strictEqual(parts.hash, hashRef);
  const normalized = ['hawk.1.header', parts.ts, parts.nonce, 'POST', '/v1/oauth/token',
    'api.accounts.firefox.com', '443', hashRef, '', ''].join('\n');
  const macRef = nodeCrypto.createHmac('sha256', Buffer.from(creds.key)).update(normalized).digest('hex');
  assert.strictEqual(parts.mac, macRef);
});

// ---------------------------------------------------------------------------
console.log('\n[2] api/generate-config.js handler (mock auth mode)');

const savedEnv = {};
for (const key of [
  'FXA_AUTH_MODE', 'FIREFOX_EMAIL', 'FIREFOX_PASSWORD', 'XRAY_UUID', 'XHTTP_SECRET_PATH',
  'RELAY_PUBLIC_HOST', 'RELAY_FRONT_DOMAIN', 'CONFIG_API_SECRET', 'FXA_AUTH_SERVER_URL',
]) {
  savedEnv[key] = process.env[key];
  delete process.env[key];
}

const GEN_URL = 'https://my-project.vercel.app/api/generate-config';
const post = (body, headers = {}) =>
  new Request(GEN_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });

await test('happy path: mock auth, generated UUID, full config + share link', async () => {
  process.env.FXA_AUTH_MODE = 'mock';
  const res = await configHandler(post({ email: 'user@example.com', password: 'whatever' }));
  assert.strictEqual(res.status, 200);
  const out = await res.json();
  assert.strictEqual(out.authMode, 'mock');
  assert.match(out.uuid, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  assert.ok(out.vlessLink.startsWith(`vless://${out.uuid}@vercel.com:443?`));
  for (const param of ['encryption=none', 'security=tls', 'sni=vercel.com', 'alpn=h2', 'fp=chrome', 'type=xhttp', 'path=%2Fyour-secret-path', 'host=my-project.vercel.app', 'mode=auto']) {
    assert.ok(out.vlessLink.includes(param), `link missing ${param}`);
  }
  assert.ok(out.vlessLink.endsWith('#MyVercelRelay'));
  // config shape
  const proxy = out.v2rayConfig.outbounds.find((o) => o.protocol === 'vless');
  assert.ok(proxy, 'vless outbound present');
  assert.strictEqual(proxy.settings.vnext[0].address, 'vercel.com');
  assert.strictEqual(proxy.settings.vnext[0].port, 443);
  assert.strictEqual(proxy.settings.vnext[0].users[0].id, out.uuid);
  assert.strictEqual(proxy.settings.vnext[0].users[0].encryption, 'none');
  const ss = proxy.streamSettings;
  assert.strictEqual(ss.network, 'xhttp');
  assert.strictEqual(ss.security, 'tls');
  assert.strictEqual(ss.tlsSettings.serverName, 'vercel.com');
  assert.strictEqual(ss.tlsSettings.fingerprint, 'chrome');
  assert.deepStrictEqual(ss.tlsSettings.alpn, ['h2']);
  assert.strictEqual(ss.xhttpSettings.path, '/your-secret-path');
  assert.strictEqual(ss.xhttpSettings.host, 'my-project.vercel.app');
  assert.strictEqual(ss.xhttpSettings.mode, 'auto');
});

await test('custom path/uuid/hosts via env vars and body uuid', async () => {
  process.env.FXA_AUTH_MODE = 'mock';
  process.env.XHTTP_SECRET_PATH = '/my-path';
  process.env.RELAY_PUBLIC_HOST = 'custom.example.com';
  process.env.RELAY_FRONT_DOMAIN = 'front.example.com';
  const uuid = '3b8f2c9e-1a2b-4c3d-9e8f-a1b2c3d4e5f6';
  const res = await configHandler(post({ email: 'user@example.com', password: 'x', uuid }));
  const out = await res.json();
  assert.strictEqual(out.uuid, uuid);
  assert.ok(out.vlessLink.includes('path=%2Fmy-path'));
  assert.ok(out.vlessLink.includes('host=custom.example.com'));
  assert.ok(out.vlessLink.includes('sni=front.example.com'));
  assert.strictEqual(out.v2rayConfig.outbounds[0].streamSettings.xhttpSettings.path, '/my-path');
  assert.strictEqual(out.v2rayConfig.outbounds[0].settings.vnext[0].address, 'front.example.com');
  // don't leak these settings into the following tests
  delete process.env.XHTTP_SECRET_PATH;
  delete process.env.RELAY_PUBLIC_HOST;
  delete process.env.RELAY_FRONT_DOMAIN;
});

await test('mock auth with env credential pair: wrong pair → 401', async () => {
  process.env.FXA_AUTH_MODE = 'mock';
  process.env.FIREFOX_EMAIL = 'right@example.com';
  process.env.FIREFOX_PASSWORD = 'right-pass';
  const bad = await configHandler(post({ email: 'wrong@example.com', password: 'nope' }));
  assert.strictEqual(bad.status, 401);
  const good = await configHandler(post({ email: 'right@example.com', password: 'right-pass' }));
  assert.strictEqual(good.status, 200);
  delete process.env.FIREFOX_EMAIL;
  delete process.env.FIREFOX_PASSWORD;
});

await test('validation: bad JSON, missing creds, bad uuid, wrong method, API secret', async () => {
  process.env.FXA_AUTH_MODE = 'mock';
  let res = await configHandler(new Request(GEN_URL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: 'not json' }));
  assert.strictEqual(res.status, 400);

  res = await configHandler(post({}));
  assert.strictEqual(res.status, 400);

  res = await configHandler(post({ email: 'user@example.com', password: 'x', uuid: 'not-a-uuid' }));
  assert.strictEqual(res.status, 400);
  assert.strictEqual((await res.json()).error, 'invalid_uuid_format');

  res = await configHandler(new Request(GEN_URL, { method: 'GET' }));
  assert.strictEqual(res.status, 405);

  res = await configHandler(new Request(GEN_URL, { method: 'OPTIONS' }));
  assert.strictEqual(res.status, 204);

  process.env.CONFIG_API_SECRET = 's3cret';
  res = await configHandler(post({ email: 'user@example.com', password: 'x' }));
  assert.strictEqual(res.status, 401);
  res = await configHandler(post({ email: 'user@example.com', password: 'x' }, { 'x-api-secret': 's3cret' }));
  assert.strictEqual(res.status, 200);
  delete process.env.CONFIG_API_SECRET;
});

await test('real auth mode with unreachable/mock server: 401 with structured error (no crash)', async () => {
  process.env.FXA_AUTH_MODE = 'real';
  process.env.FXA_AUTH_SERVER_URL = 'https://127.0.0.1:1/v1'; // nothing listens there
  const res = await configHandler(post({ email: 'user@example.com', password: 'x' }));
  assert.strictEqual(res.status, 401);
  const out = await res.json();
  assert.strictEqual(out.error, 'authentication_failed');
});

// ---------------------------------------------------------------------------
console.log('\n[3] api/proxy.js handler — relay against a local dummy backend');

let backendPort;
const backendHits = [];

const dummyBackend = createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks).toString('utf8');
    backendHits.push({ method: req.method, url: req.url, headers: req.headers, body });
    if (req.url.startsWith('/stream')) {
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'x-test-header': 'kept' });
      let i = 0;
      const timer = setInterval(() => {
        res.write(`chunk-${i}\n`);
        if (++i >= 3) {
          clearInterval(timer);
          res.end('done\n');
        }
      }, 30);
    } else {
      res.writeHead(201, { 'content-type': 'application/json', 'x-test-header': 'kept' });
      res.end(JSON.stringify({ method: req.method, url: req.url, body, seen: true }));
    }
  });
});

await new Promise((resolve) => dummyBackend.listen(0, '127.0.0.1', resolve));
backendPort = dummyBackend.address().port;

const CLIENT_URL = (p) => `https://my-project.vercel.app${p}`;
const relay = (pathAndQuery, init = {}) =>
  proxyHandler(new Request(CLIENT_URL(pathAndQuery), init));

await test('missing XRAY_BACKEND_URL → 500 with a clear error', async () => {
  delete process.env.XRAY_BACKEND_URL;
  const res = await relay('/anything');
  assert.strictEqual(res.status, 500);
  assert.strictEqual((await res.json()).error.includes('XRAY_BACKEND_URL'), true);
});

await test('backend URL with path: XHTTP session sub-paths preserved, headers forwarded', async () => {
  // XHTTP request shape: GET/POST {client-path}/{session} and POST {client-path}/{session}/{seq}
  process.env.XRAY_BACKEND_URL = `http://127.0.0.1:${backendPort}/secret-path`;
  backendHits.length = 0;
  const res = await relay('/your-secret-path/24794bae-63ea-4f45-be30-0fdbf4794a86/0?session=abc123&padding=16', {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream', 'x-custom': 'yes', 'x-vercel-ip-country': 'IR', 'x-real-ip': '203.0.113.9' },
    body: 'relay-me',
  });
  assert.strictEqual(res.status, 201); // status preserved
  assert.strictEqual(res.headers.get('x-test-header'), 'kept'); // headers preserved
  assert.strictEqual(backendHits.length, 1);
  const hit = backendHits[0];
  assert.strictEqual(hit.method, 'POST');
  // client path /your-secret-path → backend path /secret-path, session sub-path kept
  assert.strictEqual(hit.url, '/secret-path/24794bae-63ea-4f45-be30-0fdbf4794a86/0?session=abc123&padding=16');
  assert.strictEqual(hit.body, 'relay-me');
  assert.strictEqual(hit.headers['x-custom'], 'yes');
  assert.strictEqual(hit.headers['x-forwarded-for'], '203.0.113.9'); // collapsed from x-real-ip
  assert.strictEqual(hit.headers['x-vercel-ip-country'], undefined); // x-vercel-* stripped
  assert.strictEqual(hit.headers['x-forwarded-host'], undefined);
  assert.strictEqual(hit.headers['host'], `127.0.0.1:${backendPort}`); // not the Vercel host
});

await test('backend path == client path (the standard setup): paths pass through unchanged', async () => {
  process.env.XRAY_BACKEND_URL = `http://127.0.0.1:${backendPort}/your-secret-path`;
  backendHits.length = 0;
  await relay('/your-secret-path?session=probe');
  await relay('/your-secret-path/24794bae-63ea-4f45-be30-0fdbf4794a86', { method: 'POST', body: 'x' });
  await relay('/your-secret-path/24794bae-63ea-4f45-be30-0fdbf4794a86/7', { method: 'POST', body: 'y' });
  assert.deepStrictEqual(
    backendHits.map((h) => h.url),
    [
      '/your-secret-path?session=probe',
      '/your-secret-path/24794bae-63ea-4f45-be30-0fdbf4794a86',
      '/your-secret-path/24794bae-63ea-4f45-be30-0fdbf4794a86/7',
    ]
  );
});

await test('custom client path (XHTTP_SECRET_PATH) is remapped onto the backend path', async () => {
  process.env.XRAY_BACKEND_URL = `http://127.0.0.1:${backendPort}/secret-path`;
  process.env.XHTTP_SECRET_PATH = '/relay';
  backendHits.length = 0;
  await relay('/relay/aaa-bbbb?session=1');
  assert.strictEqual(backendHits[0].url, '/secret-path/aaa-bbbb?session=1');
  delete process.env.XHTTP_SECRET_PATH;
});

await test('unknown path keeps the backend path prefix (404 on the backend)', async () => {
  process.env.XRAY_BACKEND_URL = `http://127.0.0.1:${backendPort}/secret-path`;
  backendHits.length = 0;
  await relay('/other-path?session=abc123&padding=16', { method: 'POST', body: 'relay-me' });
  assert.strictEqual(backendHits[0].url, '/secret-path/other-path?session=abc123&padding=16');
});

await test('origin-only backend URL: incoming path passes through', async () => {
  process.env.XRAY_BACKEND_URL = `http://127.0.0.1:${backendPort}`;
  backendHits.length = 0;
  const res = await relay('/some/path?session=z9', { method: 'POST', body: 'abc' });
  assert.strictEqual(res.status, 201);
  assert.strictEqual(backendHits[0].url, '/some/path?session=z9');
});

await test('streamed response passes through unbuffered (multiple chunks arrive)', async () => {
  // origin-only backend, so the incoming /stream path reaches the dummy server
  process.env.XRAY_BACKEND_URL = `http://127.0.0.1:${backendPort}`;
  const res = await relay('/stream?session=1');
  assert.strictEqual(res.status, 200);
  const text = await res.text();
  assert.strictEqual(text, 'chunk-0\nchunk-1\nchunk-2\ndone\n');
});

await test('streamed request body passes through (duplex half)', async () => {
  process.env.XRAY_BACKEND_URL = `http://127.0.0.1:${backendPort}/secret-path`;
  backendHits.length = 0;
  const bodyStream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('part-1-'));
      controller.enqueue(new TextEncoder().encode('part-2'));
      controller.close();
    },
  });
  const res = await relay('/upload?session=u1', {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream' },
    body: bodyStream,
    duplex: 'half',
  });
  assert.strictEqual(res.status, 201);
  assert.strictEqual(backendHits[0].body, 'part-1-part-2');
});

await test('backend unreachable → 502 Bad Gateway', async () => {
  process.env.XRAY_BACKEND_URL = 'http://127.0.0.1:1/secret-path';
  const res = await relay('/whatever');
  assert.strictEqual(res.status, 502);
});

await test('root with Accept: text/html → info page, not relayed', async () => {
  delete process.env.XRAY_BACKEND_URL; // the page must work without a backend configured
  backendHits.length = 0;
  const res = await relay('/', { headers: { accept: 'text/html,application/xhtml+xml' } });
  assert.strictEqual(res.status, 200);
  assert.ok((await res.text()).includes('Vercel XHTTP Relay'));
  assert.strictEqual(backendHits.length, 0);
  process.env.XRAY_BACKEND_URL = `http://127.0.0.1:${backendPort}/secret-path`;
});

dummyBackend.close();

// restore environment
for (const [key, value] of Object.entries(savedEnv)) {
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
}

console.log(`\n${passed} passed, ${failed} failed${failed ? '' : ' — all good 🎉'}`);
if (failed) {
  for (const f of failures) console.error(`\nFAILED: ${f.name}\n${f.err && f.err.stack}`);
  process.exit(1);
}
