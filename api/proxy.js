// api/proxy.js — Vercel Edge Function: XHTTP relay for Xray/V2Ray.
//
// Streams VLESS/XHTTP requests and responses between the client and your
// backend Xray server without buffering, hiding the origin IP behind
// Vercel's edge network. Architecture reference: https://github.com/hbikhish/Vercel-XHTTP
//
// Set XRAY_BACKEND_URL to either
//   the full inbound URL:  https://xray.yourdomain.com:443/your-secret-path   (recommended)
//   or the origin only:    https://xray.yourdomain.com:443
// With a full URL the backend path always wins (recommended: then the path in
// the client config and in the backend inbound may freely differ). With an
// origin-only URL the incoming path is passed through unchanged.
//
// vercel.json rewrites every non-/api path to this function, so the client
// connects to https://<your-project>.vercel.app/your-secret-path.

export const config = { runtime: 'edge' };

// Hop-by-hop and routing headers that must not be forwarded to the backend.
const STRIP_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'forwarded',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-forwarded-port',
  'x-real-ip',
]);

function json(status, payload) {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}

function infoPage() {
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
      `<title>Vercel XHTTP Relay</title></head><body style="font-family:system-ui;max-width:36rem;margin:4rem auto;padding:0 1rem;line-height:1.7">` +
      `<h1>Vercel XHTTP Relay &amp; V2Ray Config Generator</h1>` +
      `<p>This deployment is running. XHTTP traffic is relayed to the configured backend from the path in your client config.</p>` +
      `<ul>` +
      `<li><code>POST /api/generate-config</code> with <code>{"email": "...", "password": "..."}</code> generates a VLESS+XHTTP+TLS client config (Firefox Account login required).</li>` +
      `<li>Everything else is forwarded to the Xray backend set in <code>XRAY_BACKEND_URL</code>.</li>` +
      `</ul><p>See the repository README for the full setup guide.</p></body></html>`,
    { headers: { 'content-type': 'text/html; charset=utf-8' } }
  );
}

function buildForwardHeaders(source) {
  const out = new Headers();
  let clientIp = source.get('x-real-ip') || '';
  for (const [key, value] of source) {
    const k = key.toLowerCase();
    if (STRIP_REQUEST_HEADERS.has(k)) continue;
    if (k === 'x-forwarded-for') {
      if (!clientIp) clientIp = value.split(',')[0].trim();
      continue;
    }
    if (k.startsWith('x-vercel-')) continue; // Vercel-internal headers
    out.set(key, value);
  }
  if (clientIp) out.set('x-forwarded-for', clientIp);
  return out;
}

export default async function handler(request) {
  const BACKEND = process.env.XRAY_BACKEND_URL;
  if (!BACKEND) {
    return json(500, { error: 'Misconfigured: XRAY_BACKEND_URL is not set. Add it in Vercel → Settings → Environment Variables and redeploy.' });
  }

  let backend;
  try {
    backend = new URL(BACKEND.trim());
  } catch {
    return json(500, { error: 'Misconfigured: XRAY_BACKEND_URL is not a valid URL' });
  }

  const incoming = new URL(request.url);

  // A browser hitting the deployment root gets a short status page; the XHTTP
  // client never sends "Accept: text/html".
  if (incoming.pathname === '/' && (request.headers.get('accept') || '').includes('text/html')) {
    return infoPage();
  }

  // XHTTP carries the session/padding parameters in the query string, so the
  // incoming query is always preserved. If XRAY_BACKEND_URL includes a path,
  // that path wins over the incoming one (see the header comment).
  const backendHasPath = backend.pathname && backend.pathname !== '/';
  backend.search = incoming.search;
  if (!backendHasPath) {
    backend.pathname = incoming.pathname;
  }

  const hasBody = request.method !== 'GET' && request.method !== 'HEAD';

  const init = {
    method: request.method,
    headers: buildForwardHeaders(request.headers),
    redirect: 'manual',
  };
  if (hasBody) {
    // duplex: 'half' streams the upload without buffering it in memory.
    init.body = request.body;
    init.duplex = 'half';
  }

  try {
    // The fetch Response itself streams — return it as-is to keep the
    // download direction unbuffered too.
    return await fetch(backend, init);
  } catch {
    return new Response('Bad Gateway: Tunnel Failed', { status: 502 });
  }
}
