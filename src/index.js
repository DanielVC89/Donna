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


const COMISION_SUMAME = 0.038;
const PAGINA = (id, estado) => `${SITIO}/?donacion=${estado}#${id}`;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CORREO = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// Devuelve un access token vigente del vendedor (renovándolo si está por vencer).
async function tokenVendedor(env, perfilId) {
  const filas = await db(env, `mp_vinculaciones?perfil_id=eq.${perfilId}&select=access_token,refresh_token,token_expira_en`);
  const v = filas && filas[0];
  if (!v) return null;
  if (new Date(v.token_expira_en).getTime() - Date.now() > 2 * 24 * 3600 * 1000) return v.access_token;
  const r = await fetch(MP_TOKEN, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      client_id: env.MP_CLIENT_ID,
      client_secret: env.MP_CLIENT_SECRET,
      grant_type: 'refresh_token',
      refresh_token: v.refresh_token,
    }),
  });
  if (!r.ok) return v.access_token;
  const t = await r.json();
  await db(env, `mp_vinculaciones?perfil_id=eq.${perfilId}`, {
    method: 'PATCH',
    headers: { Prefer: 'return=minimal' },
    body: JSON.stringify({
      access_token: t.access_token,
      refresh_token: t.refresh_token || v.refresh_token,
      token_expira_en: new Date(Date.now() + (t.expires_in || 0) * 1000).toISOString(),
      updated_at: new Date().toISOString(),
    }),
  });
  return t.access_token;
}

// El donante elige monto y propina; aquí se crea el pago en la cuenta del vendedor con la comisión de SumaMe.
async function donar(request, env) {
  let b;
  try { b = await request.json(); } catch { return json({ error: 'Solicitud inválida' }, 400); }
  const monto = Number(b.monto), propina = Number(b.propina || 0);
  const nombre = String(b.nombre || '').trim().slice(0, 60);
  const apellidos = String(b.apellidos || '').trim().slice(0, 60);
  const correo = String(b.correo || '').trim().toLowerCase().slice(0, 120);
  if (!UUID.test(b.campana_id || '')) return json({ error: 'Campaña inválida' }, 400);
  if (!Number.isInteger(monto) || monto < 1000 || monto > 5000000) return json({ error: 'El monto mínimo es $1.000' }, 400);
  if (!Number.isInteger(propina) || propina < 0 || propina > monto) return json({ error: 'Revisa el monto de la propina' }, 400);
  if (!nombre || !apellidos || !CORREO.test(correo)) return json({ error: 'Revisa tus datos' }, 400);
  const vis = b.visibilidad === 'f' ? 'f' : 'n';

  const camp = (await db(env, `campanas?id=eq.${b.campana_id}&select=id,titulo,estado,creador_id,fecha_termino`))[0];
  if (!camp || camp.estado !== 'activa' || new Date(camp.fecha_termino) < new Date()) {
    return json({ error: 'Esta campaña no puede recibir donaciones' }, 409);
  }
  const token = await tokenVendedor(env, camp.creador_id);
  if (!token) return json({ error: 'Esta campaña no puede recibir donaciones' }, 409);

  let donante = (await db(env, `donantes?correo=eq.${encodeURIComponent(correo)}&select=id`))[0];
  if (!donante) {
    try {
      donante = (await db(env, 'donantes', {
        method: 'POST',
        headers: { Prefer: 'return=representation' },
        body: JSON.stringify({ nombre, apellidos, correo }),
      }))[0];
    } catch {
      donante = (await db(env, `donantes?correo=eq.${encodeURIComponent(correo)}&select=id`))[0];
    }
  }
  if (!donante) return json({ error: 'No pudimos registrar tus datos' }, 500);

  const don = (await db(env, 'donaciones', {
    method: 'POST',
    headers: { Prefer: 'return=representation' },
    body: JSON.stringify({
      campana_id: camp.id, donante_id: donante.id, monto, propina, tipo: 'unica',
      estado: 'pendiente', mostrar_nombre: vis, mostrar_monto: !!b.mostrar_monto,
    }),
  }))[0];

  // Comisión de SumaMe: 3,8% del monto + la propina (descontada la comisión que cobra Mercado Pago sobre ella).
  const comision = Math.round(COMISION_SUMAME * monto + 0.962 * propina);
  const r = await fetch('https://api.mercadopago.com/checkout/preferences', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      items: [{ id: camp.id, title: `Donación: ${camp.titulo}`.slice(0, 100), quantity: 1, currency_id: 'CLP', unit_price: monto + propina }],
      payer: { name: nombre, surname: apellidos, email: correo },
      marketplace_fee: comision,
      external_reference: don.id,
      notification_url: `${SITIO}/api/mp/webhook?d=${don.id}`,
      back_urls: { success: PAGINA(camp.id, 'ok'), pending: PAGINA(camp.id, 'pendiente'), failure: PAGINA(camp.id, 'error') },
      auto_return: 'approved',
      statement_descriptor: 'SUMAME',
    }),
  });
  if (!r.ok) {
    console.error('MP preferencia', r.status, (await r.text()).slice(0, 300));
    await db(env, `donaciones?id=eq.${don.id}`, { method: 'PATCH', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ estado: 'fallida' }) });
    return json({ error: 'No pudimos iniciar el pago. Intenta de nuevo.' }, 502);
  }
  const pref = await r.json();
  await db(env, `donaciones?id=eq.${don.id}`, { method: 'PATCH', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ mp_preference_id: pref.id }) });
  return json({ url: pref.init_point });
}

// Mercado Pago avisa aquí cuando cambia el estado de un pago. Se verifica consultando a Mercado Pago directamente.
async function webhook(request, env, url) {
  const don_id = url.searchParams.get('d') || '';
  if (!UUID.test(don_id)) return json({ ok: true });
  let cuerpo = {};
  try { cuerpo = await request.json(); } catch {}
  const tipo = cuerpo.type || url.searchParams.get('type') || url.searchParams.get('topic');
  const pagoId = (cuerpo.data && cuerpo.data.id) || url.searchParams.get('data.id') || url.searchParams.get('id');
  if (tipo !== 'payment' || !pagoId) return json({ ok: true });

  const don = (await db(env, `donaciones?id=eq.${don_id}&select=id,monto,propina,estado,campana_id`))[0];
  if (!don) return json({ ok: true });
  const camp = (await db(env, `campanas?id=eq.${don.campana_id}&select=creador_id`))[0];
  const token = camp && (await tokenVendedor(env, camp.creador_id));
  if (!token) return json({ ok: true });

  const r = await fetch(`https://api.mercadopago.com/v1/payments/${encodeURIComponent(pagoId)}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!r.ok) return json({ error: 'reintentar' }, 502);
  const pago = await r.json();
  if (pago.external_reference !== don.id || Number(pago.transaction_amount) !== don.monto + don.propina) {
    console.error('Pago no coincide con la donación', don.id);
    return json({ ok: true });
  }
  const estado = pago.status === 'approved' ? 'pagada' : ['rejected', 'cancelled', 'refunded', 'charged_back'].includes(pago.status) ? 'fallida' : null;
  if (estado && estado !== don.estado) {
    await db(env, `donaciones?id=eq.${don.id}`, {
      method: 'PATCH',
      headers: { Prefer: 'return=minimal' },
      body: JSON.stringify({ estado, mp_payment_id: String(pago.id), updated_at: new Date().toISOString() }),
    });
  }
  return json({ ok: true });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === '/api/mp/iniciar' && request.method === 'POST') return await iniciar(request, env);
      if (url.pathname === '/api/mp/callback' && request.method === 'GET') return await callback(env, url);
      if (url.pathname === '/api/donar' && request.method === 'POST') return await donar(request, env);
      if (url.pathname === '/api/mp/webhook') return await webhook(request, env, url);
    } catch (e) {
      console.error('error', e.message);
      return json({ error: 'Error interno' }, 500);
    }
    return json({ error: 'No encontrado' }, 404);
  },
};
