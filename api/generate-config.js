// api/generate-config.js — Firefox Accounts login gate + VLESS/XHTTP/TLS
// client config generator.
//
// POST /api/generate-config
//   body: { "email": "your@mozilla.account", "password": "…", "uuid": "optional" }
//   (email/password fall back to FIREFOX_EMAIL / FIREFOX_PASSWORD env vars)
//
// The authentication is a simplified port of arman-vpn-client's fxa package
// (core/internal/fxa, see ../lib/fxa.js): password login against
// api.accounts.firefox.com, an OAuth token ("fxa-credentials" grant) as
// additional proof, and a HAWK-authenticated /account/profile call to verify
// the session. Credentials are used only for this request — nothing is stored
// or logged, and no token is ever returned to the caller.
//
// Response:
//   { "authMode": "real"|"mock", "uuid": "…",
//     "vlessLink": "vless://…",
//     "v2rayConfig": { …full Xray-core client config… } }

import { login as fxaLogin, verifySession, oauthToken, FxaError } from '../lib/fxa.js';

export const config = { runtime: 'edge' };

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const LOCAL_HOST_RE = /^(localhost|127\.|0\.0\.0\.0|\[::1\]|.*\.local)(:|$)/i;

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'POST, OPTIONS',
  'access-control-allow-headers': 'content-type, x-api-secret',
};

function json(status, payload) {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...CORS },
  });
}

function str(v) {
  return typeof v === 'string' ? v.trim() : '';
}

function normalizePath(p) {
  const path = str(p) || '/your-secret-path';
  return path.startsWith('/') ? path : '/' + path;
}

// The host the client connects to. Domain fronting is the default (like
// hbikhish/Vercel-XHTTP): the TLS connection goes to vercel.com while the
// XHTTP `host` parameter routes the request to <your-project>.vercel.app.
function resolveHosts(request) {
  let publicHost =
    str(process.env.RELAY_PUBLIC_HOST) ||
    str(request.headers.get('x-forwarded-host') || request.headers.get('host') || '')
      .split(',')[0].replace(/:\d+$/, '');
  if (!publicHost) {
    try {
      publicHost = new URL(request.url).hostname;
    } catch {
      publicHost = '';
    }
  }
  if (!publicHost) publicHost = 'your-project.vercel.app';
  const frontDomain = str(process.env.RELAY_FRONT_DOMAIN) || 'vercel.com';
  return {
    publicHost: LOCAL_HOST_RE.test(publicHost) ? 'your-project.vercel.app' : publicHost,
    frontDomain: LOCAL_HOST_RE.test(frontDomain) ? 'vercel.com' : frontDomain,
  };
}

function buildV2RayConfig({ uuid, frontDomain, publicHost, path }) {
  return {
    log: { loglevel: 'warning' },
    inbounds: [
      {
        tag: 'socks-in',
        listen: '127.0.0.1',
        port: 10808,
        protocol: 'socks',
        settings: { auth: 'noauth', udp: true },
        sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'] },
      },
      {
        tag: 'http-in',
        listen: '127.0.0.1',
        port: 10809,
        protocol: 'http',
        settings: {},
      },
    ],
    outbounds: [
      {
        tag: 'proxy',
        protocol: 'vless',
        settings: {
          vnext: [
            {
              address: frontDomain, // vercel.com (fronted) or your domain
              port: 443,
              users: [{ id: uuid, encryption: 'none', level: 0 }],
            },
          ],
        },
        streamSettings: {
          network: 'xhttp',
          security: 'tls',
          tlsSettings: {
            serverName: frontDomain,
            alpn: ['h2'],
            fingerprint: 'chrome',
            allowInsecure: false,
          },
          xhttpSettings: {
            path: path,
            host: publicHost, // routes the request to this Vercel deployment
            mode: 'auto',
          },
        },
        mux: { enabled: false, concurrency: -2 },
      },
      { tag: 'direct', protocol: 'freedom', settings: {} },
      { tag: 'block', protocol: 'blackhole', settings: {} },
    ],
    routing: {
      domainStrategy: 'IPIfNonMatch',
      rules: [
        { type: 'field', ip: ['geoip:private'], outboundTag: 'direct' },
      ],
    },
  };
}

function buildVlessLink({ uuid, frontDomain, publicHost, path }) {
  const params = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    sni: frontDomain,
    alpn: 'h2',
    fp: 'chrome',
    type: 'xhttp',
    path: path, // URLSearchParams encodes "/" as %2F
    host: publicHost,
    mode: 'auto',
  });
  return `vless://${uuid}@${frontDomain}:443?${params.toString()}#MyVercelRelay`;
}

export default async function handler(request) {
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS });
  }
  if (request.method !== 'POST') {
    return json(405, { error: 'method_not_allowed', message: 'POST a JSON body: {"email": "…", "password": "…"}' });
  }

  // Optional shared-secret protection for the generator route.
  const apiSecret = str(process.env.CONFIG_API_SECRET);
  if (apiSecret && request.headers.get('x-api-secret') !== apiSecret) {
    return json(401, { error: 'invalid_api_secret', message: 'CONFIG_API_SECRET is set; send it in the x-api-secret header.' });
  }

  let body = {};
  try {
    body = await request.json();
  } catch {
    return json(400, { error: 'invalid_json_body', message: 'Expected a JSON body: {"email": "…", "password": "…"}' });
  }

  // Credentials from the request body, or from the environment as fallback.
  const email = str(body.email || process.env.FIREFOX_EMAIL);
  const password = typeof body.password === 'string' ? body.password : (process.env.FIREFOX_PASSWORD || '');
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return json(400, { error: 'missing_email', message: 'Provide the Firefox Account email in the JSON body or set FIREFOX_EMAIL.' });
  }
  if (!password) {
    return json(400, { error: 'missing_password', message: 'Provide the Firefox Account password in the JSON body or set FIREFOX_PASSWORD.' });
  }

  // UUID: reuse the backend's client id when provided, generate otherwise.
  const uuid = str(body.uuid || process.env.XRAY_UUID) || crypto.randomUUID();
  if (!UUID_RE.test(uuid)) {
    return json(400, { error: 'invalid_uuid_format', message: 'The uuid must be a UUID like 3b8f2c9e-…. Use `xray uuid` on the backend to mint one.' });
  }

  const path = normalizePath(process.env.XHTTP_SECRET_PATH);
  const { publicHost, frontDomain } = resolveHosts(request);

  // ---- authentication -----------------------------------------------------
  const authMode = (str(process.env.FXA_AUTH_MODE) || 'real').toLowerCase();

  if (authMode === 'mock') {
    // MOCK MODE — testing only. Accepts any non-empty credentials, or, when
    // FIREFOX_EMAIL / FIREFOX_PASSWORD are set, exactly that pair.
    //
    // TODO(swap in real FxA): set FXA_AUTH_MODE=real (the default) to
    // authenticate against api.accounts.firefox.com via ../lib/fxa.js —
    // fxaLogin() + verifySession() + oauthToken(), as in the branch below.
    if (
      (process.env.FIREFOX_EMAIL || process.env.FIREFOX_PASSWORD) &&
      (email !== process.env.FIREFOX_EMAIL || password !== process.env.FIREFOX_PASSWORD)
    ) {
      return json(401, { error: 'authentication_failed', message: 'mock mode: credentials do not match FIREFOX_EMAIL / FIREFOX_PASSWORD' });
    }
  } else {
    try {
      const session = await fxaLogin(email, password, {
        authServer: process.env.FXA_AUTH_SERVER_URL,
      });
      await verifySession(session.sessionToken, { authServer: process.env.FXA_AUTH_SERVER_URL });
      // Best-effort, like arman-vpn-client's flow: proof that the session can
      // mint OAuth tokens. The token itself is discarded — it is never stored,
      // logged, or returned.
      await oauthToken(session.sessionToken, {
        authServer: process.env.FXA_AUTH_SERVER_URL,
        clientId: process.env.FXA_OAUTH_CLIENT_ID,
        scope: process.env.FXA_OAUTH_SCOPE,
      }).catch(() => null);
    } catch (err) {
      if (err instanceof FxaError) {
        return json(401, {
          error: 'authentication_failed',
          message: err.message,
          fxa: { httpStatus: err.status, errno: err.errno },
        });
      }
      return json(401, { error: 'authentication_failed', message: 'Firefox Accounts authentication did not complete.' });
    }
  }

  const v2rayConfig = buildV2RayConfig({ uuid, frontDomain, publicHost, path });
  const vlessLink = buildVlessLink({ uuid, frontDomain, publicHost, path });

  return json(200, { authMode, uuid, vlessLink, v2rayConfig });
}
