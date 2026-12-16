// test/fxa-live-test.mjs — live Firefox Accounts login test using lib/fxa.js.
//
//   FIREFOX_EMAIL=you@example.com FIREFOX_PASSWORD='secret' npm run test:fxa
//
// Exercises the exact flow of /api/generate-config's real mode: password
// login → OAuth token → HAWK session verification. Prints only masked
// identifiers — never the password, and never a token value.

import { login, verifySession, oauthToken } from '../lib/fxa.js';

const mask = (email) => {
  if (!email || !email.includes('@')) return '(none)';
  const [user, domain] = email.split('@');
  return `${user.slice(0, 2)}${'*'.repeat(Math.max(3, user.length - 2))}@${domain}`;
};

const email = process.env.FIREFOX_EMAIL;
const password = process.env.FIREFOX_PASSWORD;

if (!email || !password) {
  console.error('Set FIREFOX_EMAIL and FIREFOX_PASSWORD in the environment first.');
  process.exit(1);
}

console.log(`Firefox Accounts live test — account ${mask(email)}\n`);

try {
  const session = await login(email, password);
  console.log(`  ✓ login OK — uid ${session.uid} | verified: ${session.verified} | account email: ${mask(session.email)}`);

  const profile = await verifySession(session.sessionToken);
  console.log(`  ✓ HAWK session verified — GET /account/profile → uid ${profile.uid} | email: ${mask(profile.email)}`);

  const token = await oauthToken(session.sessionToken);
  console.log(`  ✓ OAuth token obtained — scope "${token.scope}" | expires_in: ${token.expiresIn}s (value discarded, never printed)`);
  console.log('\nAll steps passed — the real FXA_AUTH_MODE flow in /api/generate-config is working.');
} catch (err) {
  console.error(`\n  ✗ failed: ${err.name}${err.status ? ` (HTTP ${err.status}${err.errno ? `, errno ${err.errno}` : ''})` : ''}`);
  console.error(`    ${err.message}`);
  process.exit(1);
}
