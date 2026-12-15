// RCGO server (Cloudflare Worker).
// Keeps the ElevenLabs and Anthropic keys secret, and only serves doctors who signed in with Google.
// Secrets to set in Cloudflare (Settings > Variables and Secrets): ELEVENLABS_KEY, ANTHROPIC_KEY (SESSION_SECRET optional)
// Optional plain variable: ALLOWED_EMAILS (comma-separated). Empty means any Google account.
// Email codes for new accounts (free Brevo plan, 300 emails a day): secret BREVO_KEY, plain variable MAIL_FROM
// (an address you verified as a sender in Brevo). Or EmailJS (sends from your own Gmail, no phone check):
// plain variables EMAILJS_SERVICE, EMAILJS_TEMPLATE, EMAILJS_PUBLIC and secret EMAILJS_PRIVATE.
// Without either, the app shows the code on screen for testing.

const GOOGLE_CLIENT_ID = '924668638228-s15jn53pu9onq5chsjqpfb4jpinnek49.apps.googleusercontent.com';
const ORIGINS = ['https://claudeproject917-ux.github.io', 'http://localhost:8080', 'http://localhost'];
const SESSION_HOURS = 24 * 365;
const EMAIL_SESSION_HOURS = 24 * 365;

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
async function makeSession(env, email, hours = SESSION_HOURS) {
  const body = b64u(new TextEncoder().encode(JSON.stringify({ email, exp: Date.now() + hours * 3600e3 })));
  return body + '.' + (await hmac((env.SESSION_SECRET || ((env.ELEVENLABS_KEY || '') + '|rcgo|' + (env.ANTHROPIC_KEY || ''))), body));
}
async function readSession(env, req) {
  const tok = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
  const [body, sig] = tok.split('.');
  if (!body || !sig || sig !== (await hmac((env.SESSION_SECRET || ((env.ELEVENLABS_KEY || '') + '|rcgo|' + (env.ANTHROPIC_KEY || ''))), body))) return null;
  const data = JSON.parse(atob(body.replace(/-/g, '+').replace(/_/g, '/')));
  return data.exp > Date.now() ? data : null;
}


// Short-lived counters (per Cloudflare location) so a code cannot be guessed and an inbox cannot be flooded.
async function bump(key, ttl) {
  const c = caches.default, req = new Request('https://rcgo-limits.internal/' + encodeURIComponent(key));
  const hit = await c.match(req); const n = (hit ? +(await hit.text()) || 0 : 0) + 1;
  await c.put(req, new Response(String(n), { headers: { 'cache-control': 'max-age=' + ttl } }));
  return n;
}
async function peek(key) {
  const hit = await caches.default.match(new Request('https://rcgo-limits.internal/' + encodeURIComponent(key)));
  return hit ? +(await hit.text()) || 0 : 0;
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

    // Email a 6-digit code to confirm a new account or a password reset. Stateless: the code is checked with a signed token.
    if (path === '/email-code') {
      const { email, purpose } = await req.json().catch(() => ({}));
      if (!/^\S+@\S+\.\S+$/.test(email || '')) return json({ error: 'Enter a valid email' }, 400, origin);
      if ((await bump('send|' + String(email).toLowerCase(), 900)) > 5) return json({ error: 'Too many codes sent. Wait 15 minutes and try again.' }, 429, origin);
      const viaEmailJS = !!(env.EMAILJS_SERVICE && env.EMAILJS_TEMPLATE && env.EMAILJS_PUBLIC);
      if (!viaEmailJS && (!env.BREVO_KEY || !env.MAIL_FROM)) return json({ error: 'email_not_configured' }, 503, origin);
      const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0');
      const exp = Date.now() + 10 * 60e3;
      const secret = env.SESSION_SECRET || ((env.ELEVENLABS_KEY || '') + '|rcgo|' + (env.ANTHROPIC_KEY || ''));
      const token = exp + '.' + (await hmac(secret, email.toLowerCase() + '|' + code + '|' + exp + '|' + (purpose || 'signup')));
      const what = purpose === 'reset' ? 'reset your RCGO password' : purpose === 'signin' ? 'sign in to RCGO on this device' : 'confirm your new RCGO account';
      const html = `<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;padding:28px;border:1px solid #dbe5ee;border-radius:16px">
        <h2 style="color:#0b1b2e;margin:0 0 8px">Your RCGO code</h2><p style="color:#566a80">Use this code to ${what}. It expires in 10 minutes.</p>
        <div style="font-size:34px;letter-spacing:10px;font-weight:700;color:#0a8791;background:#ecf3f8;border-radius:12px;padding:16px;text-align:center">${code}</div>
        <p style="color:#8ea2bb;font-size:12px;margin-top:18px">If you did not ask for this, you can ignore this email.</p></div>`;
      if (viaEmailJS) {
        const r = await fetch('https://api.emailjs.com/api/v1.0/email/send', { method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ service_id: env.EMAILJS_SERVICE, template_id: env.EMAILJS_TEMPLATE, user_id: env.EMAILJS_PUBLIC, accessToken: env.EMAILJS_PRIVATE, template_params: { to_email: email, code, purpose: what } }) });
        if (!r.ok) return json({ error: 'The email could not be sent', detail: (await r.text()).slice(0, 200) }, 502, origin);
        return json({ token }, 200, origin);
      }
      const r = await fetch('https://api.brevo.com/v3/smtp/email', { method: 'POST', headers: { 'api-key': env.BREVO_KEY, 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ sender: { email: env.MAIL_FROM, name: 'RCGO' }, to: [{ email }], subject: 'Your RCGO code: ' + code, htmlContent: html }) });
      if (!r.ok) return json({ error: 'The email could not be sent' }, 502, origin);
      return json({ token }, 200, origin);
    }
    if (path === '/email-verify') {
      const { email, code, token, purpose } = await req.json().catch(() => ({}));
      const [exp, sig] = String(token || '').split('.');
      if (!exp || !sig || +exp < Date.now()) return json({ ok: false, error: 'This code has expired' }, 400, origin);
      const secret = env.SESSION_SECRET || ((env.ELEVENLABS_KEY || '') + '|rcgo|' + (env.ANTHROPIC_KEY || ''));
      if ((await peek('try|' + sig)) >= 5) return json({ ok: false, error: 'Too many tries. This code has expired, send a new one.' }, 429, origin);
      const ok = sig === (await hmac(secret, String(email || '').toLowerCase() + '|' + String(code || '') + '|' + exp + '|' + (purpose || 'signup')));
      if (!ok) { await bump('try|' + sig, 900); return json({ ok }, 400, origin); }
      // A confirmed email (new account or sign-in on a device) gets a 30-day session for transcription and the health record.
      if (purpose === 'signup' || purpose === 'signin') {
        const allow = (env.ALLOWED_EMAILS || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
        if (!allow.length || allow.includes(String(email).toLowerCase())) {
          return json({ ok, session: await makeSession(env, String(email).toLowerCase(), EMAIL_SESSION_HOURS), hours: EMAIL_SESSION_HOURS }, 200, origin);
        }
      }
      return json({ ok }, 200, origin);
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

    // Free transcription (Groq Whisper). Needs the GROQ_KEY secret.
    if (path === '/stt-free') {
      if (!env.GROQ_KEY) return json({ error: 'free_stt_not_configured' }, 503, origin);
      const r = await fetch('https://api.groq.com/openai/v1/audio/transcriptions', {
        method: 'POST',
        headers: { authorization: 'Bearer ' + env.GROQ_KEY, 'content-type': req.headers.get('content-type') },
        body: req.body,
      });
      return new Response(r.body, { status: r.status, headers: { 'content-type': 'application/json', ...cors(origin) } });
    }

    // Free AI step (dialogue, health record, coding) through Groq when there is no Anthropic key.
    if (path === '/claude' && !env.ANTHROPIC_KEY && env.GROQ_KEY) {
      const { prompt } = await req.json().catch(() => ({}));
      if (!prompt || prompt.length > 400000) return json({ error: 'Bad request' }, 400, origin);
      const est = Math.ceil(prompt.length / 3);
      let last = null;
      for (const model of ['openai/gpt-oss-120b', 'qwen/qwen3.8-27b', 'openai/gpt-oss-20b']) {
        const r = await fetch('https://api.groq.com/openai/v1/chat/completions', {
          method: 'POST',
          headers: { authorization: 'Bearer ' + env.GROQ_KEY, 'content-type': 'application/json' },
          body: JSON.stringify({ model, temperature: 0.2, max_completion_tokens: Math.max(1500, Math.min(6000, 7800 - est)), messages: [{ role: 'user', content: prompt }], ...(model.startsWith('openai/') ? { reasoning_effort: 'low' } : { reasoning_format: 'hidden' }) }),
        });
        const j = await r.json().catch(() => ({}));
        if (r.ok) return json({ content: [{ type: 'text', text: j.choices?.[0]?.message?.content || '' }], stop_reason: 'end_turn', model }, 200, origin);
        last = { status: r.status, j };
      }
      return json({ error: last?.j?.error?.message || 'AI unavailable' }, last?.status || 502, origin);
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
