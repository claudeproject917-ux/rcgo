// RCGO server (Cloudflare Worker).
// Keeps the ElevenLabs and Anthropic keys secret, and only serves doctors who signed in with Google.
// Secrets to set in Cloudflare (Settings > Variables and Secrets): ELEVENLABS_KEY, ANTHROPIC_KEY (SESSION_SECRET optional)
// Optional plain variable: ALLOWED_EMAILS (comma-separated). Empty means any Google account.

const GOOGLE_CLIENT_ID = '924668638228-s15jn53pu9onq5chsjqpfb4jpinnek49.apps.googleusercontent.com';
const ORIGINS = ['https://claudeproject917-ux.github.io', 'http://localhost:8080', 'http://localhost'];
const SESSION_HOURS = 12;

const cors = (origin) => ({
  'Access-Control-Allow-Origin': ORIGINS.includes(origin) ? origin : ORIGINS[0],
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'content-type, authorization',
  'Access-Control-Max-Age': '86400',
  'Vary': 'Origin',
});
const json = (data, status, origin) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', ...cors(origin) } });

const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function hmac(secret, text) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64u(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(text)));
}
async function makeSession(env, email) {
  const body = b64u(new TextEncoder().encode(JSON.stringify({ email, exp: Date.now() + SESSION_HOURS * 3600e3 })));
  return body + '.' + (await hmac((env.SESSION_SECRET || ((env.ELEVENLABS_KEY || '') + '|rcgo|' + (env.ANTHROPIC_KEY || ''))), body));
}
async function readSession(env, req) {
  const tok = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
  const [body, sig] = tok.split('.');
  if (!body || !sig || sig !== (await hmac((env.SESSION_SECRET || ((env.ELEVENLABS_KEY || '') + '|rcgo|' + (env.ANTHROPIC_KEY || ''))), body))) return null;
  const data = JSON.parse(atob(body.replace(/-/g, '+').replace(/_/g, '/')));
  return data.exp > Date.now() ? data : null;
}

export default {
  async fetch(req, env) {
    const origin = req.headers.get('origin') || '';
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors(origin) });
    if (!ORIGINS.includes(origin)) return json({ error: 'Not allowed' }, 403, origin);
    if (req.method !== 'POST') return json({ error: 'Not found' }, 404, origin);
    const path = new URL(req.url).pathname;

    // Exchange a Google sign-in for a 12-hour RCGO session.
    if (path === '/session') {
      const { id_token } = await req.json().catch(() => ({}));
      if (!id_token) return json({ error: 'Missing sign-in' }, 400, origin);
      const r = await fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(id_token));
      const info = await r.json();
      if (!r.ok || info.aud !== GOOGLE_CLIENT_ID || info.email_verified !== 'true') return json({ error: 'Sign-in could not be verified' }, 401, origin);
      const allow = (env.ALLOWED_EMAILS || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (allow.length && !allow.includes(info.email.toLowerCase())) return json({ error: 'This account is not approved for RCGO' }, 403, origin);
      return json({ session: await makeSession(env, info.email), hours: SESSION_HOURS }, 200, origin);
    }

    const who = await readSession(env, req).catch(() => null);
    if (!who) return json({ error: 'Please sign in again' }, 401, origin);

    // Single-use token so the browser can stream live audio straight to ElevenLabs.
    if (path === '/stt-token') {
      const r = await fetch('https://api.elevenlabs.io/v1/single-use-token/realtime_scribe', { method: 'POST', headers: { 'xi-api-key': env.ELEVENLABS_KEY } });
      return json(await r.json(), r.status, origin);
    }

    // Full-recording transcription (every word, speakers, language).
    if (path === '/stt') {
      const r = await fetch('https://api.elevenlabs.io/v1/speech-to-text', {
        method: 'POST', headers: { 'xi-api-key': env.ELEVENLABS_KEY, 'content-type': req.headers.get('content-type') }, body: req.body,
      });
      return new Response(r.body, { status: r.status, headers: { 'content-type': 'application/json', ...cors(origin) } });
    }

    // Health record, translation and coding.
    if (path === '/claude') {
      const { prompt } = await req.json().catch(() => ({}));
      if (!prompt || prompt.length > 400000) return json({ error: 'Bad request' }, 400, origin);
      const r = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-api-key': env.ANTHROPIC_KEY, 'anthropic-version': '2026-10-21', 'anthropic-beta': 'server-side-fallback-2026-07-01' },
        body: JSON.stringify({ model: 'claude-opus-5-5', max_tokens: 16000, output_config: { effort: 'high' }, fallbacks: 'default', messages: [{ role: 'user', content: prompt }] }),
      });
      return new Response(r.body, { status: r.status, headers: { 'content-type': 'application/json', ...cors(origin) } });
    }

    return json({ error: 'Not found' }, 404, origin);
  },
};
