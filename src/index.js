// Servidor de SumaMe (Cloudflare Worker).
// Secretos requeridos (se guardan en Cloudflare, NUNCA en este archivo):
//   MP_CLIENT_SECRET, SUPABASE_SERVICE_KEY

const MP_AUTH = 'https://auth.mercadopago.com/authorization';
const MP_TOKEN = 'https://api.mercadopago.com/oauth/token';
const SITIO = 'https://sumame.cl';

const json = (cuerpo, status = 200) =>
  new Response(JSON.stringify(cuerpo), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });

const volver = (ruta) => Response.redirect(SITIO + ruta, 302);

async function db(env, ruta, opciones = {}) {
  const r = await fetch(`${env.SUPABASE_URL}/rest/v1/${ruta}`, {
    ...opciones,
    headers: {
      apikey: env.SUPABASE_SERVICE_KEY,
      Authorization: `Bearer ${env.SUPABASE_SERVICE_KEY}`,
      'Content-Type': 'application/json',
      ...(opciones.headers || {}),
    },
  });
  if (!r.ok) throw new Error(`db ${r.status}`);
  const texto = await r.text();
  return texto ? JSON.parse(texto) : null;
}

async function usuarioDesdeToken(env, token) {
  const r = await fetch(`${env.SUPABASE_URL}/auth/v1/user`, {
    headers: { apikey: env.SUPABASE_PUBLISHABLE_KEY, Authorization: `Bearer ${token}` },
  });
  if (!r.ok) return null;
  const u = await r.json();
  return u && u.id ? u : null;
}

// El sitio llama aquí (con la sesión del usuario) para obtener el enlace de autorización.
async function iniciar(request, env) {
  const token = (request.headers.get('Authorization') || '').replace(/^Bearer /, '');
  const usuario = token ? await usuarioDesdeToken(env, token) : null;
  if (!usuario) return json({ error: 'No autorizado' }, 401);

  const hace10min = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  await db(env, `mp_oauth_estados?created_at=lt.${encodeURIComponent(hace10min)}`, { method: 'DELETE' });

  const estado = crypto.randomUUID();
  await db(env, 'mp_oauth_estados', {
    method: 'POST',
    headers: { Prefer: 'return=minimal' },
    body: JSON.stringify({ estado, perfil_id: usuario.id }),
  });

  const params = new URLSearchParams({
    client_id: env.MP_CLIENT_ID,
    response_type: 'code',
    platform_id: 'mp',
    state: estado,
    redirect_uri: env.MP_REDIRECT_URI,
  });
  return json({ url: `${MP_AUTH}?${params}` });
}

// Mercado Pago devuelve a la persona aquí después de autorizar.
async function callback(env, url) {
  try {
    const code = url.searchParams.get('code');
    const estado = url.searchParams.get('state');
    if (url.searchParams.get('error') || !code || !estado) return volver('/?mp=cancelado#mi-panel');

    const filas = await db(env, `mp_oauth_estados?estado=eq.${encodeURIComponent(estado)}&select=perfil_id,created_at`);
    await db(env, `mp_oauth_estados?estado=eq.${encodeURIComponent(estado)}`, { method: 'DELETE' });
    const fila = filas && filas[0];
    if (!fila || Date.now() - new Date(fila.created_at).getTime() > 10 * 60 * 1000) {
      return volver('/?mp=error#mi-panel');
    }

    const r = await fetch(MP_TOKEN, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        client_id: env.MP_CLIENT_ID,
        client_secret: env.MP_CLIENT_SECRET,
        grant_type: 'authorization_code',
        code,
        redirect_uri: env.MP_REDIRECT_URI,
        test_token: env.MP_TEST_TOKEN === 'true',
      }),
    });
    if (!r.ok) {
      console.error('MP token', r.status);
      return volver('/?mp=error#mi-panel');
    }
    const t = await r.json();

    const ahora = new Date();
    await db(env, 'mp_vinculaciones?on_conflict=perfil_id', {
      method: 'POST',
      headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
      body: JSON.stringify({
        perfil_id: fila.perfil_id,
        mp_user_id: t.user_id,
        access_token: t.access_token,
        refresh_token: t.refresh_token,
        public_key: t.public_key || null,
        live_mode: typeof t.live_mode === 'boolean' ? t.live_mode : null,
        token_expira_en: new Date(ahora.getTime() + (t.expires_in || 0) * 1000).toISOString(),
        updated_at: ahora.toISOString(),
      }),
    });
    await db(env, `perfiles?id=eq.${fila.perfil_id}`, {
      method: 'PATCH',
      headers: { Prefer: 'return=minimal' },
      body: JSON.stringify({ mp_vinculado: true }),
    });
    return volver('/?mp=ok#mi-panel');
  } catch (e) {
    console.error('callback', e.message);
    return volver('/?mp=error#mi-panel');
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === '/api/mp/iniciar' && request.method === 'POST') return await iniciar(request, env);
      if (url.pathname === '/api/mp/callback' && request.method === 'GET') return await callback(env, url);
    } catch (e) {
      console.error('error', e.message);
      return json({ error: 'Error interno' }, 500);
    }
    return json({ error: 'No encontrado' }, 404);
  },
};
