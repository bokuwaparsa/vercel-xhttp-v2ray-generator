// test/local-server.mjs — minimal local dev server for the two API routes,
// so the project can be exercised without deploying to Vercel.
//
//   XRAY_BACKEND_URL=https://xray.yourdomain.com:443/your-secret-path npm run dev
//
// Routing mirrors vercel.json: everything except /api/* goes to the relay
// (api/proxy.js), /api/generate-config goes to the generator. The original
// request URL is preserved, exactly like Vercel's rewrite behaviour.

import { createServer } from 'node:http';
import { Readable } from 'node:stream';
import proxyHandler from '../api/proxy.js';
import configHandler from '../api/generate-config.js';

const PORT = Number(process.env.PORT || 3000);

async function toWebRequest(nodeReq) {
  const host = nodeReq.headers.host || `localhost:${PORT}`;
  const url = `http://${host}${nodeReq.url}`;
  const hasBody = nodeReq.method !== 'GET' && nodeReq.method !== 'HEAD';
  const init = {
    method: nodeReq.method,
    headers: { ...nodeReq.headers },
  };
  if (hasBody) {
    init.body = Readable.toWeb(nodeReq);
    init.duplex = 'half';
  }
  return new Request(url, init);
}

async function writeWebResponse(nodeRes, webRes) {
  nodeRes.statusCode = webRes.status;
  webRes.headers.forEach((value, key) => {
    // node http rejects some hop-by-hop headers with odd cases
    if (!/^(transfer-encoding|connection|keep-alive)$/i.test(key)) nodeRes.setHeader(key, value);
  });
  if (!webRes.body) return nodeRes.end();
  Readable.fromWeb(webRes.body).pipe(nodeRes);
}

const server = createServer((nodeReq, nodeRes) => {
  const url = new URL(nodeReq.url, `http://${nodeReq.headers.host || 'localhost'}`);
  const handler = url.pathname === '/api/generate-config' ? configHandler : proxyHandler;
  toWebRequest(nodeReq)
    .then(handler)
    .then((webRes) => writeWebResponse(nodeRes, webRes))
    .catch(() => {
      if (!nodeRes.headersSent) nodeRes.writeHead(500);
      nodeRes.end('internal error');
    });
});

server.listen(PORT, () => {
  console.log(`dev server on http://localhost:${PORT}`);
  console.log(`  relay target  : XRAY_BACKEND_URL = ${process.env.XRAY_BACKEND_URL || '(not set!)'}`);
  console.log(`  generator     : POST http://localhost:${PORT}/api/generate-config  {"email":"…","password":"…"}`);
  console.log(`  auth mode     : FXA_AUTH_MODE = ${process.env.FXA_AUTH_MODE || 'real'}`);
});
