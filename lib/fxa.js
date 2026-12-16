// lib/fxa.js — Firefox Accounts (Mozilla Accounts) password login + HAWK session
// calls, with the Fastly anti-bot client challenge that guards the account API.
//
// A simplified JavaScript port of the Go `fxa` package of arman-vpn-client:
// https://github.com/armanlife/arman-vpn-client/tree/main/core/internal/fxa
// (fxa.go, hawk.go, challenge.go)
//
// Flow (mirrors arman-vpn-client's core/internal/fxa):
//   1. login(email, password)      → POST /v1/account/login with the stretched password
//   2. oauthToken(sessionToken)   → POST /v1/oauth/token, HAWK-authenticated ("fxa-credentials" grant)
//   3. verifySession(sessionToken) → HAWK GET /v1/account/profile
//
// Key derivation ("onepw" protocol, see the FxA auth-server payloads docs):
//   quickStretchedPW = PBKDF2-SHA256(password, "identity.mozilla.com/picl/v1/quickStretch:"+email, 1000, 32)
//   authPW          = HKDF-SHA256(quickStretchedPW, salt=0x00,   info="identity.mozilla.com/picl/v1/authPW", 32)
//   sessionHawkKeys = HKDF-SHA256(sessionToken,   salt=32×0x00, info="identity.mozilla.com/picl/v1/sessionToken", 96)
//                     id = hex(out[0:32]), key = out[32:64]
//
// Fastly challenge (challenge.go): datacenter IPs are answered with HTTP 406
// by a client-challenge page on accounts.firefox.com. The solver performs the
// handshake (page → script.js → PoW/PAT/clientmetrics answers → fst-post-back
// → probe) without evaluating JavaScript, and caches the issued anti-bot
// cookie for the following API calls in this isolate.
//
// Uses only Web APIs (crypto.subtle, fetch, TextEncoder) so the same code runs
// on the Vercel Edge runtime and on Node.js >= 18. Credentials are used for
// this request only: nothing is stored, logged, or returned.

export const DEFAULT_AUTH_SERVER = 'https://api.accounts.firefox.com/v1';

// Firefox's public OAuth client id, the same one arman-vpn-client uses.
export const DEFAULT_OAUTH_CLIENT_ID = '5882386c6d801776';

const PROTOCOL = 'identity.mozilla.com/picl/v1/';
const PBKDF2_ROUNDS = 1000;

const enc = new TextEncoder();

// ---------------------------------------------------------------------------
// errors

export class FxaError extends Error {
  constructor(status, errno, message) {
    super(message || `Firefox Accounts error (HTTP ${status}${errno ? `, errno ${errno}` : ''})`);
    this.name = 'FxaError';
    this.status = status;
    this.errno = errno || 0;
  }
}

// ---------------------------------------------------------------------------
// byte helpers

export function bytesToHex(bytes) {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

function hexToBytes(hex) {
  const clean = String(hex || '').trim();
  if (clean.length === 0 || clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) {
    throw new Error('invalid hex token');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

// ---------------------------------------------------------------------------
// crypto primitives

async function hmac(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey(
    'raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, dataBytes));
}

// Hand-rolled RFC 5869 HKDF-SHA256 (extract + expand). Identical results on the
// Edge runtime and Node, and easy to cross-check against node:crypto in tests.
// Exported for the unit tests.
export async function hkdf(ikm, salt, info, length) {
  const prk = await hmac(salt, ikm); // extract: PRK = HMAC(salt, IKM)
  const infoBytes = enc.encode(info);
  const out = new Uint8Array(length);
  let t = new Uint8Array(0);
  let pos = 0;
  let counter = 1;
  while (pos < length) {
    const block = new Uint8Array(t.length + infoBytes.length + 1);
    block.set(t);
    block.set(infoBytes, t.length);
    block[t.length + infoBytes.length] = counter++;
    t = await hmac(prk, block);
    const n = Math.min(t.length, length - pos);
    out.set(t.subarray(0, n), pos);
    pos += n;
  }
  return out;
}

// quickStretchedPW → authPW (hex), exactly like arman-vpn-client's deriveAuthPW.
// Exported for the unit tests (cross-checked against node:crypto there).
export async function deriveAuthPW(email, password) {
  const salt = enc.encode(PROTOCOL + 'quickStretch:' + email);
  const baseKey = await crypto.subtle.importKey(
    'raw', enc.encode(password.normalize('NFKD')), 'PBKDF2', false, ['deriveBits']
  );
  const quickStretchedPW = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ROUNDS }, baseKey, 256
  ));
  const authPW = await hkdf(quickStretchedPW, new Uint8Array([0x00]), PROTOCOL + 'authPW', 32);
  return bytesToHex(authPW);
}

// sessionToken (hex) → HAWK credentials, exactly like arman-vpn-client's
// deriveHawkCredentials(token, "sessionToken"). Exported for the unit tests.
export async function deriveHawkCredentials(sessionTokenHex) {
  const token = hexToBytes(sessionTokenHex);
  const out = await hkdf(token, new Uint8Array(32), PROTOCOL + 'sessionToken', 3 * 32);
  return { id: bytesToHex(out.subarray(0, 32)), key: out.slice(32, 64) };
}

// HAWK Authorization header in the variant Firefox Accounts uses (hex MAC,
// hex payload hash — not the base64 of the generic hawk library).
// Exported for the unit tests.
export async function hawkHeader(method, url, id, key, payload) {
  const u = new URL(url);
  const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(6)));
  const ts = Math.floor(Date.now() / 1000);
  const port = u.port || (u.protocol === 'https:' ? '443' : '80');

  let payloadHash = '';
  if (payload !== undefined && payload !== null && payload !== '') {
    const digest = await crypto.subtle.digest(
      'SHA-256', enc.encode('hawk.1.payload\napplication/json\n' + payload + '\n')
    );
    payloadHash = bytesToHex(new Uint8Array(digest));
  }

  const normalized = [
    'hawk.1.header',
    ts,
    nonce,
    method.toUpperCase(),
    u.pathname + u.search,
    u.hostname,
    port,
    payloadHash,
    '', // ext
    '', // (trailing empty line — both node-hawk and arman's Go client sign this)
  ].join('\n');

  const mac = await hmac(key, enc.encode(normalized));
  let header = `Hawk id="${id}", ts="${ts}", nonce="${nonce}", mac="${bytesToHex(mac)}"`;
  if (payloadHash) header += `, hash="${payloadHash}"`;
  return header;
}

// ---------------------------------------------------------------------------
// Fastly anti-bot client challenge (port of arman-vpn-client's challenge.go)

const FXA_SITE_HOST = 'https://accounts.firefox.com'; // serves the challenge page
const POW_ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const MAX_POSTBACK_ROUNDS = 8;
const MAX_CHALLENGE_SOLVES = 2;

// name → { value, expiresAt } — cookies earned by the solver, cached for the
// lifetime of this isolate (Vercel keeps edge isolates warm between requests).
const challengeCookies = new Map();
let solveInFlight = null;

function currentCookieHeader() {
  const now = Date.now();
  const parts = [];
  for (const [name, c] of challengeCookies) {
    if (c.expiresAt && c.expiresAt < now) {
      challengeCookies.delete(name);
      continue;
    }
    parts.push(`${name}=${c.value}`);
  }
  return parts.join('; ');
}

function takeSetCookies(headers) {
  const lines =
    typeof headers.getSetCookie === 'function'
      ? headers.getSetCookie()
      : String(headers.get('set-cookie') || '')
          .split(/,(?=[^;,\s]+=)/) // heuristic split of comma-joined set-cookie lines
          .filter(Boolean);
  for (const line of lines) {
    const pair = line.split(';')[0];
    const eq = pair.indexOf('=');
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    let expiresAt = 0;
    for (const attr of line.split(';').slice(1)) {
      const m = /^\s*(max-age|expires)\s*=\s*(.+)$/i.exec(attr);
      if (!m) continue;
      const secs = m[1].toLowerCase() === 'max-age' ? Number(m[2]) : undefined;
      if (m[1].toLowerCase() === 'max-age' && Number.isFinite(secs)) {
        expiresAt = secs <= 0 ? 1 : Date.now() + secs * 1000;
      } else if (m[1].toLowerCase() === 'expires') {
        const t = Date.parse(m[2]);
        if (Number.isFinite(t)) expiresAt = t;
      }
    }
    if (expiresAt === 1) {
      challengeCookies.delete(name); // deletion
      continue;
    }
    // Bound the cache: re-solve at the latest after an hour, keep at least a minute.
    if (!expiresAt) expiresAt = Date.now() + 300_000;
    expiresAt = Math.min(expiresAt, Date.now() + 3_600_000);
    challengeCookies.set(name, { value, expiresAt });
  }
}

async function challengeFetch(url, { method = 'GET', headers = {}, body } = {}) {
  const res = await fetch(url, {
    method,
    headers: {
      ...fxaHeaders(),
      accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      ...headers,
    },
    body,
    redirect: 'manual',
  });
  takeSetCookies(res.headers);
  return res;
}

// Reads one JSON value starting at position `start` and returns
// { value, end } — like Go's json.Decoder, without evaluating JavaScript.
function scanJson(str, start) {
  let i = start;
  const err = new Error('bad json');
  const skipWs = () => {
    while (i < str.length && /\s/.test(str[i])) i++;
  };
  const value = () => {
    skipWs();
    const c = str[i];
    if (c === '[' || c === '{') {
      const close = c === '[' ? ']' : '}';
      i++;
      skipWs();
      if (str[i] === close) {
        i++;
        return;
      }
      for (;;) {
        value();
        skipWs();
        if (str[i] === ':') {
          i++;
          value();
          skipWs();
        }
        if (str[i] === ',') {
          i++;
          continue;
        }
        if (str[i] === close) {
          i++;
          return;
        }
        throw err;
      }
    }
    if (c === '"') {
      i++;
      while (i < str.length) {
        if (str[i] === '\\') {
          i += 2;
          continue;
        }
        if (str[i] === '"') {
          i++;
          return;
        }
        i++;
      }
      throw err;
    }
    if (i >= str.length) throw err;
    while (i < str.length && !'[]{},:'.includes(str[i]) && !/\s/.test(str[i])) i++;
  };
  const valueStart = (() => {
    skipWs();
    return i;
  })();
  value();
  return { value: JSON.parse(str.slice(valueStart, i)), end: i };
}

const skipSpace = (s, i) => {
  while (i < s.length && /\s/.test(s[i])) i++;
  return i;
};

function hasInitDelimiter(s, i) {
  if (s[i] === ')') return true;
  if (s[i] === ',') return skipSpace(s, i + 1) < s.length;
  return false;
}

function skipJsComments(s, i) {
  for (;;) {
    i = skipSpace(s, i);
    if (s.startsWith('/*', i)) {
      const end = s.indexOf('*/', i + 2);
      if (end === -1) return s.length;
      i = end + 2;
      continue;
    }
    return i;
  }
}

function validChallenges(list) {
  return (
    Array.isArray(list) &&
    list.length > 0 &&
    list.every((c) => c && typeof c === 'object' && typeof c.ty === 'string' && c.ty)
  );
}

// parseChallengeInit reads the first three arguments of an init call for the
// fetched prefix, preferring the last valid JSON form over the legacy form
// (arman-vpn-client's parseChallengeInit).
function parseChallengeInit(script, prefix) {
  const starts = [];
  const re = /\binit\s*\(\s*\[/g;
  let m;
  while ((m = re.exec(script))) starts.push(m.index + m[0].length - 1); // at '['
  let legacy = null;
  for (let idx = starts.length - 1; idx >= 0; idx--) {
    try {
      const first = scanJson(script, starts[idx]);
      if (!validChallenges(first.value)) continue;
      let i = skipSpace(script, first.end);
      if (script[i] !== ',') continue;
      const second = scanJson(script, skipSpace(script, i + 1));
      if (typeof second.value !== 'string' || !second.value) continue;
      i = skipSpace(script, second.end);
      if (script[i] !== ',') continue;
      const third = scanJson(script, skipSpace(script, i + 1));
      if (typeof third.value !== 'string' || third.value !== prefix) continue;
      const rest = skipSpace(script, third.end);
      if (hasInitDelimiter(script, rest)) {
        return { challenges: first.value, token: second.value };
      }
      const legacyRest = skipJsComments(script, rest);
      if (legacy === null && hasInitDelimiter(script, legacyRest)) {
        legacy = { challenges: first.value, token: second.value };
      }
    } catch {
      /* try the previous init call */
    }
  }
  return legacy;
}

// solvePow brute-forces the two-character suffix the challenge script looks
// for: SHA256(base + suffix) must equal the target hash (62² candidates).
async function solvePow(base, targetHex) {
  const target = hexToBytes(targetHex);
  if (target.length !== 32) return null;
  const suffixes = [];
  const payloads = [];
  for (const c1 of POW_ALPHABET) {
    for (const c2 of POW_ALPHABET) {
      suffixes.push(c1 + c2);
      payloads.push(enc.encode(base + c1 + c2));
    }
  }
  const digests = await Promise.all(
    payloads.map((p) => crypto.subtle.digest('SHA-256', p))
  );
  for (let i = 0; i < suffixes.length; i++) {
    const d = new Uint8Array(digests[i]);
    if (d.length === target.length && d.every((b, k) => b === target[k])) {
      return suffixes[i];
    }
  }
  return null;
}

function baseOrigin(prefixURL) {
  const idx = prefixURL.indexOf('/_fs-ch-');
  return idx > 0 ? prefixURL.slice(0, idx) : prefixURL;
}

// answerChallenge produces the fst-post-back answer payload for one task.
async function answerChallenge(prefixURL, token, ch) {
  if (ch.ty === 'pow') {
    const d = ch.data || {};
    const answer = await solvePow(d.base || '', d.hash || '');
    if (!answer) throw new Error('no proof-of-work solution found');
    return { ty: 'pow', base: d.base, answer, hmac: d.hmac, expires: d.expires };
  }
  if (ch.ty === 'pat') {
    // A browser would mint a Private Access Token here; a plain HTTP client
    // cannot, and an empty auth makes Fastly fall back to PoW (see arman's
    // fetchPAT).
    let auth = '';
    try {
      const res = await challengeFetch(`${prefixURL}/pat?token=${encodeURIComponent(token)}`, {
        method: 'POST',
        headers: { accept: 'text/plain', 'content-type': 'application/json', origin: baseOrigin(prefixURL) },
      });
      if (res.status === 200) auth = (await res.json()).auth || '';
    } catch {
      auth = '';
    }
    return { ty: 'pat', auth };
  }
  if (ch.ty === 'clientmetrics') {
    // Benign browser-metrics payload, like arman's clientMetricsAnswer.
    return {
      ty: 'clientmetrics',
      webdriver: false,
      bot_detection_result: { bot_detected: false, bot_kind: null },
      browser_metrics: { client_data: '{}', error_trace: null },
      detector_results: {},
      v: 2,
    };
  }
  if (ch.ty === 'captcha') {
    throw new Error('Fastly requires an image CAPTCHA that cannot be solved automatically; generate the config from a residential IP or use FXA_AUTH_MODE=mock');
  }
  throw new Error(`unsupported Fastly challenge type "${ch.ty}"`);
}

async function solveChallengeOnHost(base) {
  const pageRes = await challengeFetch(base + '/');
  if (!pageRes.ok) throw new Error(`GET ${base}/ returned HTTP ${pageRes.status}`);
  const page = await pageRes.text();
  if (!(page.includes('/_fs-ch-') && page.includes('Client Challenge'))) {
    const err = new Error('host did not serve a Fastly challenge page');
    err.noChallengePage = true;
    throw err;
  }
  const prefix = (page.match(/\/_fs-ch-[A-Za-z0-9]+/) || [])[0];
  if (!prefix) throw new Error(`challenge asset prefix not found on ${base}`);

  const scriptRes = await challengeFetch(`${base}${prefix}/script.js?reload=true`);
  if (!scriptRes.ok) throw new Error(`fetching challenge script: HTTP ${scriptRes.status}`);
  const script = await scriptRes.text();

  const parsed = parseChallengeInit(script, prefix);
  if (!parsed) throw new Error('valid challenge init call not found in script');

  let { challenges } = parsed;
  let token = parsed.token;
  const prefixURL = base + prefix;

  for (let round = 0; round < MAX_POSTBACK_ROUNDS; round++) {
    const answers = [];
    for (const ch of challenges) {
      answers.push(await answerChallenge(prefixURL, token, ch));
    }
    const res = await challengeFetch(`${prefixURL}/fst-post-back`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json',
        origin: baseOrigin(prefixURL),
      },
      body: JSON.stringify({ token, data: answers }),
    });
    if (!res.ok) throw new Error(`challenge post-back returned HTTP ${res.status}`);
    const pb = await res.json();
    if (pb.status === 'success') {
      const probeRes = await challengeFetch(base + '/');
      const probe = await probeRes.text();
      if (probe.includes('/_fs-ch-') && probe.includes('Client Challenge')) {
        throw new Error('challenge cookie not accepted on this exit IP');
      }
      if (currentCookieHeader() === '') throw new Error('challenge completed but no cookies were issued');
      return true;
    }
    if (!Array.isArray(pb.ch) || pb.ch.length === 0 || !pb.tok) {
      throw new Error('challenge post-back is missing the next round');
    }
    challenges = pb.ch;
    token = pb.tok;
  }
  throw new Error(`Fastly challenge did not complete within ${MAX_POSTBACK_ROUNDS} rounds`);
}

// ensureChallengeSolved — once per solve, shared by concurrent callers; the
// earned cookies are cached for later calls in this isolate.
async function ensureChallengeSolved(authServer) {
  if (!solveInFlight) {
    solveInFlight = (async () => {
      const hosts = [new URL(authServer).origin, FXA_SITE_HOST];
      let lastErr = new Error('host did not serve a Fastly challenge page');
      lastErr.noChallengePage = true;
      for (const base of hosts) {
        try {
          await solveChallengeOnHost(base);
          return true;
        } catch (err) {
          lastErr = err;
          if (err && err.noChallengePage) continue;
          console.error('fxa: Fastly challenge solve failed:', err && err.message);
        }
      }
      console.error('fxa: all challenge hosts failed:', lastErr && lastErr.message);
      return false;
    })().finally(() => {
      solveInFlight = null;
    });
  }
  return solveInFlight;
}

// ---------------------------------------------------------------------------
// FxA API requests (with the 406 → solve → replay loop of arman's fxaDo)

// Desktop-Firefox-like headers. arman-vpn-client sends the same ones; a
// gzip-only accept-encoding was associated with HTTP 406 bot checks on the
// FxA edge, so "identity" is used explicitly.
function fxaHeaders() {
  return {
    'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0',
    accept: '*/*',
    'accept-encoding': 'identity',
  };
}

async function fxaApiFetch(url, options = {}) {
  const controller =
    typeof AbortSignal !== 'undefined' && AbortSignal.timeout
      ? AbortSignal.timeout(options.timeoutMs || 20000)
      : undefined;

  const attempt = (cookieHeader) => {
    const headers = new Headers(options.headers || {});
    if (cookieHeader) headers.set('cookie', cookieHeader);
    return fetch(url, { ...options, headers, signal: controller });
  };

  let res;
  try {
    res = await attempt(currentCookieHeader());
    for (let solves = 0; res.status === 406 && solves < MAX_CHALLENGE_SOLVES; solves++) {
      const ok = await ensureChallengeSolved(url);
      if (!ok) break;
      res = await attempt(currentCookieHeader());
    }
  } catch (err) {
    throw new FxaError(
      0,
      0,
      `Firefox Accounts is unreachable: ${err && err.name === 'TimeoutError' ? 'request timed out' : (err && err.message) || 'network error'}`
    );
  }
  return res;
}

async function requestJson(url, options = {}) {
  const res = await fxaApiFetch(url, options);
  let data = {};
  try {
    data = await res.json();
  } catch {
    /* 406/HTML bodies have no JSON */
  }
  return { res, data };
}

function friendlyError(res, data) {
  const errno = data.errno || 0;
  const map = {
    102: 'Unknown Firefox Account: the email does not belong to an account.',
    103: 'Incorrect password for this Firefox Account.',
    120: 'Incorrect email letter case (the sign-in was retried and still rejected).',
    125: 'Sign-in blocked from this network: Mozilla emailed an unblock code to the account. Retry from a residential network, or run the generator locally.',
  };
  if (res.status === 406) {
    return new FxaError(
      406,
      0,
      "Mozilla's Fastly bot check (HTTP 406) refused this sign-in. It serves its challenge page only to browser-like TLS fingerprints, which a server runtime cannot present (arman-vpn-client solves this with a Firefox TLS stack that is unavailable here). Generate the config from a residential IP (npm run dev / npm run test:fxa locally), or set FXA_AUTH_MODE=mock for testing."
    );
  }
  return new FxaError(res.status, errno, data.message || map[errno] || `Firefox Accounts returned HTTP ${res.status}`);
}

/**
 * Password login. Returns { sessionToken, uid, verified, email }.
 * The credentials are used for this call only and never stored.
 */
export async function login(email, password, opts = {}) {
  const base = (opts.authServer || DEFAULT_AUTH_SERVER).replace(/\/+$/, '');
  const authPW = await deriveAuthPW(email, password);

  let { res, data } = await requestJson(`${base}/account/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...fxaHeaders() },
    body: JSON.stringify({ email, authPW }),
    timeoutMs: opts.timeoutMs,
  });

  // errno 120: FxA insists on the account's own letter case; retry once with it.
  if (!res.ok && data.errno === 120 && data.email && data.email !== email) {
    ({ res, data } = await requestJson(`${base}/account/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...fxaHeaders() },
      body: JSON.stringify({ email: data.email, authPW: await deriveAuthPW(data.email, password) }),
      timeoutMs: opts.timeoutMs,
    }));
  }

  if (!res.ok) throw friendlyError(res, data);
  if (!data.sessionToken) throw new FxaError(res.status, 0, 'Firefox Accounts returned no session token');

  return {
    sessionToken: data.sessionToken,
    uid: data.uid,
    verified: !!data.verified,
    email: data.email || email,
  };
}

/**
 * Prove the sessionToken with a HAWK-authenticated GET /account/profile.
 * Returns { uid, email }. (arman-vpn-client uses the equivalent HAWK GET
 * /recovery_email/status for the same purpose.)
 */
export async function verifySession(sessionToken, opts = {}) {
  const base = (opts.authServer || DEFAULT_AUTH_SERVER).replace(/\/+$/, '');
  const creds = await deriveHawkCredentials(sessionToken);

  let target = `${base}/account/profile`;
  let { res, data } = await requestJson(target, {
    headers: { authorization: await hawkHeader('GET', target, creds.id, creds.key), accept: 'application/json', ...fxaHeaders() },
    timeoutMs: opts.timeoutMs,
  });

  // Very old deployments may not expose /account/profile; fall back to
  // arman-vpn-client's /recovery_email/status.
  if (res.status === 404 || res.status === 405) {
    target = `${base}/recovery_email/status`;
    ({ res, data } = await requestJson(target, {
      headers: { authorization: await hawkHeader('GET', target, creds.id, creds.key), accept: 'application/json', ...fxaHeaders() },
      timeoutMs: opts.timeoutMs,
    }));
  }

  if (!res.ok) throw friendlyError(res, data);
  return { uid: data.uid, email: data.email || '' };
}

/**
 * Exchange the session for an OAuth token (grant_type "fxa-credentials"),
 * the same grant arman-vpn-client's fxa package uses. Returns
 * { accessToken, expiresIn, scope }. The token is only proof of a valid
 * session here — callers must not store or expose it.
 */
export async function oauthToken(sessionToken, opts = {}) {
  const base = (opts.authServer || DEFAULT_AUTH_SERVER).replace(/\/+$/, '');
  const clientId = opts.clientId || DEFAULT_OAUTH_CLIENT_ID;
  const scope = opts.scope || 'profile';

  const creds = await deriveHawkCredentials(sessionToken);
  const target = `${base}/oauth/token`;
  const body = JSON.stringify({ client_id: clientId, grant_type: 'fxa-credentials', scope, access_type: 'offline' });

  const { res, data } = await requestJson(target, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: await hawkHeader('POST', target, creds.id, creds.key, body),
      accept: 'application/json',
      ...fxaHeaders(),
    },
    body,
    timeoutMs: opts.timeoutMs,
  });

  if (!res.ok) throw friendlyError(res, data);
  if (!data.access_token) throw new FxaError(res.status, 0, 'Firefox Accounts returned no OAuth token');
  return { accessToken: data.access_token, expiresIn: data.expires_in, scope: data.scope || scope };
}
