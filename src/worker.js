// Worker de la tienda _inna: sirve el sitio estático (carpeta public) y la API del panel.
const enc = new TextEncoder();
const dec = new TextDecoder();

const b64u = buf => {
  let s = '';
  for (const x of new Uint8Array(buf)) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const fromB64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const hmacKey = secret => crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);

async function sign(payload, secret) {
  const body = b64u(enc.encode(JSON.stringify(payload)));
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(body));
  return body + '.' + b64u(sig);
}

async function verify(token, secret) {
  if (!secret || typeof token !== 'string') return false;
  const [body, sig] = token.split('.');
  if (!body || !sig) return false;
  try {
    const ok = await crypto.subtle.verify('HMAC', await hmacKey(secret), fromB64u(sig), enc.encode(body));
    if (!ok) return false;
    const payload = JSON.parse(dec.decode(fromB64u(body)));
    return typeof payload.exp === 'number' && payload.exp > Date.now();
  } catch (e) {
    return false;
  }
}

function safeEqual(a, b) {
  const x = enc.encode(a), y = enc.encode(b);
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' }
});
const bearer = req => {
  const h = req.headers.get('authorization') || '';
  return h.startsWith('Bearer ') ? h.slice(7) : '';
};
const clean = (v, max) => String(v ?? '').trim().slice(0, max);
const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

async function login(request, env) {
  if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
    return json({ error: 'Falta configurar ADMIN_PASSWORD y SESSION_SECRET' }, 500);
  }
  const body = await request.json().catch(() => ({}));
  if (typeof body.password !== 'string' || !safeEqual(body.password, env.ADMIN_PASSWORD)) {
    return json({ error: 'Contraseña incorrecta' }, 401);
  }
  const token = await sign({ exp: Date.now() + 12 * 60 * 60 * 1000 }, env.SESSION_SECRET);
  return json({ token });
}

// Con la tienda apagada, el catálogo no sale de la API: los visitantes solo reciben lo de la pantalla de cierre
const storeIsClosed = site => site.storeOpen === false && !(site.reopenAt && Date.parse(site.reopenAt) <= Date.now());

async function getContent(request, env) {
  const raw = await env.INNA_KV.get('content');
  if (!raw) return json({ site: null, products: null });
  const data = JSON.parse(raw);
  const site = data.site || {};
  if (storeIsClosed(site) && !(await verify(bearer(request), env.SESSION_SECRET))) {
    return json({
      site: { storeOpen: false, closedMsg: site.closedMsg, reopenAt: site.reopenAt, bg: site.bg, images: site.images, footerText: site.footerText, instagram: site.instagram, whatsapp: site.whatsapp, productsReady: true },
      products: []
    });
  }
  return json(data);
}

async function putContent(request, env) {
  if (!(await verify(bearer(request), env.SESSION_SECRET))) return json({ error: 'No autorizado' }, 401);
  const body = await request.json().catch(() => null);
  if (!body || typeof body.site !== 'object' || !Array.isArray(body.products)) {
    return json({ error: 'Datos inválidos' }, 400);
  }
  // Guardas contra borrar el catálogo: nunca se pisa una lista con productos por una vacía (salvo pedido explícito),
  // y antes de cada cambio se guarda la versión anterior en 'content_prev' para poder recuperarla
  const prevRaw = await env.INNA_KV.get('content');
  const prev = prevRaw ? JSON.parse(prevRaw) : null;
  const hadProducts = Array.isArray(prev && prev.products) && prev.products.length > 0;
  if (hadProducts && body.products.length === 0 && body.allowEmpty !== true) {
    return json({ error: 'Bloqueado: el guardado dejaba la tienda sin productos' }, 409);
  }
  if (prevRaw) await env.INNA_KV.put('content_prev', prevRaw);
  await env.INNA_KV.put('content', JSON.stringify({ site: body.site, products: body.products }));
  return json({ ok: true });
}

async function upload(request, env) {
  if (!(await verify(bearer(request), env.SESSION_SECRET))) return json({ error: 'No autorizado' }, 401);
  const form = await request.formData().catch(() => null);
  const file = form && form.get('file');
  if (!file || typeof file === 'string' || !file.type.startsWith('image/')) return json({ error: 'Subí una imagen' }, 400);
  if (file.size > 8 * 1024 * 1024) return json({ error: 'La imagen supera los 8 MB' }, 400);
  const safe = (file.name || 'imagen').replace(/[^a-zA-Z0-9._-]/g, '_');
  const key = `${crypto.randomUUID()}-${safe}`;
  await env.INNA_KV.put('img:' + key, await file.arrayBuffer(), { metadata: { contentType: file.type } });
  return json({ url: `/img/${encodeURIComponent(key)}` });
}

async function image(key, env) {
  const obj = await env.INNA_KV.getWithMetadata('img:' + decodeURIComponent(key), { type: 'arrayBuffer' });
  if (!obj || !obj.value) return new Response('No encontrada', { status: 404 });
  return new Response(obj.value, {
    headers: {
      'content-type': obj.metadata?.contentType || 'application/octet-stream',
      'cache-control': 'public, max-age=31536000, immutable'
    }
  });
}

/* Contact form: anyone can send, only the admin can read */
async function contact(request, env) {
  const b = await request.json().catch(() => null);
  if (!b || typeof b !== 'object') return json({ error: 'Datos inválidos' }, 400);
  const nombre = clean(b.nombre, 80);
  const apellido = clean(b.apellido, 80);
  const email = clean(b.email, 120);
  const mensaje = clean(b.mensaje, 2000);
  if (!nombre || !apellido || !mensaje || !emailOk(email)) {
    return json({ error: 'Completá todos los campos con un mail válido' }, 400);
  }
  const list = JSON.parse((await env.INNA_KV.get('messages')) || '[]');
  list.unshift({ id: crypto.randomUUID(), fecha: new Date().toISOString(), nombre, apellido, email, mensaje, leido: false });
  await env.INNA_KV.put('messages', JSON.stringify(list.slice(0, 300)));
  return json({ ok: true });
}

/* Orders: the server recalculates prices from the saved catalog, so the browser cannot change them */
/* Descuenta (o devuelve, con delta positivo) stock de los productos que lo controlan */
async function adjustStock(env, deltas) {
  if (!deltas.size) return;
  const content = JSON.parse((await env.INNA_KV.get('content')) || 'null') || {};
  let changed = false;
  for (const p of content.products || []) {
    if (!deltas.has(p.id) || typeof p.stock !== 'number') continue;
    p.stock = Math.max(0, p.stock + deltas.get(p.id));
    changed = true;
  }
  if (changed) await env.INNA_KV.put('content', JSON.stringify(content));
}

async function createOrder(request, env) {
  const b = await request.json().catch(() => null);
  if (!b || typeof b !== 'object') return json({ error: 'Datos inválidos' }, 400);

  const content = JSON.parse((await env.INNA_KV.get('content')) || 'null') || {};
  const site = content.site || {};
  if (storeIsClosed(site)) return json({ error: 'La tienda está cerrada en este momento' }, 403);
  const products = Array.isArray(content.products) ? content.products : [];

  const bu = b.buyer || {};
  const buyer = {
    nombre: clean(bu.nombre, 80), apellido: clean(bu.apellido, 80), email: clean(bu.email, 120),
    telefono: clean(bu.telefono, 40), direccion: clean(bu.direccion, 160), cp: clean(bu.cp, 10),
    provincia: clean(bu.provincia, 60), notas: clean(bu.notas, 500)
  };
  if (!buyer.nombre || !buyer.apellido || !emailOk(buyer.email) || !buyer.telefono) {
    return json({ error: 'Completá nombre, apellido, mail y teléfono' }, 400);
  }
  if (b.terminos !== true) return json({ error: 'Tenés que aceptar los términos y condiciones de compra' }, 400);

  const envio = b.envio;
  const labels = {
    retiro: site.envioRetiroLabel || 'Retiro en CABA · gratis',
    caba: site.envioCabaLabel || 'Envío a CABA',
    coordinar: site.envioCoordinarLabel || 'Envío a coordinar'
  };
  if (!labels[envio]) return json({ error: 'Elegí una forma de envío' }, 400);
  if (envio !== 'retiro' && (!buyer.direccion || !buyer.cp || !buyer.provincia)) {
    return json({ error: 'Para envío completá dirección, código postal y provincia' }, 400);
  }

  const items = [];
  for (const it of Array.isArray(b.items) ? b.items : []) {
    const qty = Math.min(20, Math.max(1, parseInt(it && it.qty, 10) || 0));
    const p = products.find(x => x.id === (it && it.id) && x.visible !== false && !x.presencial);
    if (!p || !qty) continue;
    const st = typeof p.stock === 'number' ? p.stock : null;
    if (st !== null && qty > st) return json({ error: st > 0 ? `Solo quedan ${st} de "${p.name}"` : `"${p.name}" está agotada` }, 400);
    const list = Number(p.price) || 0;
    if (!list) return json({ error: `"${p.name}" no tiene precio: escribinos para comprarla` }, 400);
    const afterDisc = Math.round(list * (1 - (Number(p.discount) || 0) / 100));
    const unit = Math.round(afterDisc * (1 - (Number(p.transferDiscount) || 0) / 100));
    items.push({ id: p.id, name: p.name, qty, unit });
  }
  if (!items.length) return json({ error: 'Tu carrito está vacío' }, 400);

  const subtotal = items.reduce((s, i) => s + i.unit * i.qty, 0);
  let descuento = 0, cupon = '';
  const codigo = clean(b.cupon, 40).toUpperCase();
  if (codigo) {
    const c = (Array.isArray(site.cupones) ? site.cupones : []).find(x => x.activo !== false && String(x.codigo || '').toUpperCase() === codigo);
    if (!c) return json({ error: 'El cupón no es válido' }, 400);
    const v = Number(c.valor) || 0;
    descuento = Math.min(subtotal, Math.max(0, c.tipo === 'monto' ? Math.round(v) : Math.round(subtotal * v / 100)));
    cupon = codigo;
  }
  const envioCosto = envio === 'caba' ? (Number(site.envioCabaPrice) || 0) : 0;
  // Fidelización: solo si la compra va con el mail de la cuenta y no usa cupón
  let fidelidadMonto = 0, fidelidadPct = 0;
  const cliente = await customerFrom(request, env);
  if (cliente && !cupon && normEmail(buyer.email) === cliente) {
    const st = await cuentaResumen(cliente, env, site, await readList(env, 'orders'), await readList(env, 'presencial'));
    if (st.fid.activo && st.fid.disponibles > 0) {
      fidelidadPct = st.fid.porcentaje;
      fidelidadMonto = Math.round(subtotal * fidelidadPct / 100);
    }
  }
  const order = {
    id: 'IN' + Date.now().toString(36).toUpperCase() + crypto.randomUUID().slice(0, 4).toUpperCase(),
    fecha: new Date().toISOString(),
    estado: 'pendiente',
    buyer,
    terminos: 'Aceptados el ' + new Date().toISOString() + ' · términos de compra vigentes desde ' + (site.terminosCompraFecha || 'sin fecha'),
    envio,
    envioLabel: labels[envio],
    envioCosto,
    envioPendiente: envio === 'coordinar',
    items,
    subtotal,
    descuento,
    cupon,
    fidelidadMonto,
    fidelidadPct,
    total: subtotal - descuento - fidelidadMonto + envioCosto
  };
  await adjustStock(env, new Map(items.map(i => [i.id, -i.qty])));
  const list = JSON.parse((await env.INNA_KV.get('orders')) || '[]');
  list.unshift(order);
  await env.INNA_KV.put('orders', JSON.stringify(list.slice(0, 500)));
  await sendMail(env, buyer.email, 'Gracias por tu pedido ' + order.id, mailShell(new URL(request.url).origin, 'Gracias por tu pedido', pedidoBody(order, site), site.bg));
  return json({ ok: true, id: order.id, subtotal, descuento, cupon, fidelidadMonto, fidelidadPct, envioCosto, total: order.total, envioPendiente: order.envioPendiente });
}


/* ---------- Mails (EmailJS) ---------- */
const BRAND = { bg: '#1c1915', cream: '#F3E8CF', muted: 'rgba(243,232,207,.74)', line: 'rgba(243,232,207,.24)' };
const INK = '#1c1915';
const RULE = 'rgba(28,25,21,.22)';
const money = n => '$ ' + Math.round(Number(n) || 0).toLocaleString('es-AR');
const escH = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const MAIL_BG = {
  original: { file: 'mail-textura-hq.jpg', color: '#6c4e28' },
  rosa: { file: 'mail-textura-rosa.jpg', color: '#9f6b61' }
};

function mailShell(origin, title, body) {
  // Mail sin fondo: blanco liso, texto oscuro y encabezado de la marca (imagen tal cual)
  const encabezado = `${origin}/assets/mail-encabezado.png`;
  return `<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light"><title>${title}</title></head>
<body bgcolor="#ffffff" style="margin:0;padding:0;background-color:#ffffff;color:${INK};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="#ffffff" style="background-color:#ffffff;padding:36px 16px;font-family:'IBM Plex Mono',Menlo,Consolas,monospace;color:${INK};">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;">
<tr><td align="center" style="padding-bottom:28px;color:${INK};"><img src="${encabezado}" alt="ïnna · Piezas únicas hechas a mano" width="560" style="display:block;width:100%;max-width:560px;height:auto;border:0;"></td></tr>
<tr><td style="color:${INK};border-top:1px solid ${RULE};padding-top:26px;font-size:14px;line-height:1.7;">
<h1 style="color:${INK};font-weight:500;font-size:15px;letter-spacing:.14em;text-transform:uppercase;margin:0 0 18px;">${title}</h1>
<font class="mail-txt" color="${INK}" style="color:${INK}">${body}</font>
</td></tr>
<tr><td align="center" style="color:${INK};padding-top:34px;border-top:1px solid ${RULE};">
<div style="font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:${INK};">ïnna · Piezas únicas hechas a mano</div>
<div style="font-size:13px;font-style:italic;margin-top:12px;color:${INK};">Con cariño, Inés y Juana</div>
</td></tr>
</table></td></tr></table></body></html>`;
}

function summaryHtml(o) {
  const items = o.items.map(i => `<tr><td style="color:${INK};padding:6px 0;">${escH(i.qty)} × ${escH(i.name)}</td><td align="right" style="color:${INK};padding:6px 0;">${money(i.unit * i.qty)}</td></tr>`).join('');
  const desc = o.descuento ? `<tr><td style="color:${INK};padding:6px 0;">Cupón ${escH(o.cupon)}</td><td align="right" style="color:${INK};padding:6px 0;">− ${money(o.descuento)}</td></tr>` : '';
  const envio = o.envioPendiente ? 'a coordinar' : (o.envioCosto ? money(o.envioCosto) : 'gratis');
  const fid = o.fidelidadMonto ? `<tr><td style="color:${INK};padding:6px 0;">Fidelidad ${escH(o.fidelidadPct)}%</td><td align="right" style="color:${INK};padding:6px 0;">− ${money(o.fidelidadMonto)}</td></tr>` : '';
  const total = o.envioPendiente ? money(o.subtotal - (o.descuento || 0) - (o.fidelidadMonto || 0)) + ' + envío' : money(o.total);
  return `<table role="presentation" width="100%" style="font-size:13px;color:${INK};">${items}${desc}${fid}
<tr><td style="color:${INK};padding:6px 0;">Envío · ${escH(o.envioLabel)}</td><td align="right" style="color:${INK};padding:6px 0;">${envio}</td></tr>
<tr><td style="color:${INK};padding:12px 0 0;border-top:1px solid ${RULE};font-weight:700;">Total</td><td align="right" style="color:${INK};padding:12px 0 0;border-top:1px solid ${RULE};font-weight:700;">${total}</td></tr></table>`;
}

function transferHtml(t) {
  const rows = [['Titular', t.titular], ['CUIT', t.cuit], ['Banco', t.banco], ['CBU', t.cbu], ['Alias', t.alias]]
    .filter(([, v]) => v).map(([k, v]) => `<div><b>${k}:</b> ${escH(v)}</div>`).join('');
  const note = t.instrucciones ? `<div style="color:${INK};color:${INK};margin-top:10px;">${escH(t.instrucciones)}</div>` : '';
  return `<div style="color:${INK};border:1px solid ${INK};padding:16px;margin:18px 0;font-size:13px;line-height:1.9;">${rows}${note}</div>`;
}

const pedidoBody = (o, site) => `<p style="color:${INK};color:${INK};">Hola ${escH(o.buyer.nombre)}, recibimos tu pedido <b>${escH(o.id)}</b>.</p>
${summaryHtml(o)}
<p style="color:${INK};margin-top:22px;">Para confirmarlo, pagá por transferencia:</p>
${transferHtml(site.transfer || {})}
<p style="color:${INK};color:${INK};font-size:12px;">Tu pedido no está confirmado hasta que realices la transferencia y envíes el comprobante por WhatsApp.</p>`;

const pagoBody = o => `<p style="color:${INK};color:${INK};">Hola ${escH(o.buyer.nombre)}, recibimos tu pago del pedido <b>${escH(o.id)}</b>. Ya lo estamos preparando.</p>${summaryHtml(o)}`;

const enviadoBody = o => o.envio === 'retiro'
  ? `<p style="color:${INK};color:${INK};">Hola ${escH(o.buyer.nombre)}, tu pedido <b>${escH(o.id)}</b> ya fue entregado. ¡Gracias por tu compra!</p>`
  : `<p style="color:${INK};color:${INK};">Hola ${escH(o.buyer.nombre)}, tu pedido <b>${escH(o.id)}</b> ya salió. ¡Gracias por tu compra!</p>${summaryHtml(o)}`;

/* Sending through EmailJS (server side, with the private key). Errors are only logged, never block an order */
async function sendMail(env, to, subject, html) {
  if (!env.EMAILJS_SERVICE_ID || !env.EMAILJS_TEMPLATE_ID || !env.EMAILJS_PUBLIC_KEY || !env.EMAILJS_PRIVATE_KEY || !to) return;
  try {
    const r = await fetch('https://api.emailjs.com/api/v1.0/email/send', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        service_id: env.EMAILJS_SERVICE_ID,
        template_id: env.EMAILJS_TEMPLATE_ID,
        user_id: env.EMAILJS_PUBLIC_KEY,
        accessToken: env.EMAILJS_PRIVATE_KEY,
        template_params: { to_email: to, subject, html }
      })
    });
    if (!r.ok) console.log('mail error', r.status, await r.text());
  } catch (e) {
    console.log('mail exception', e.message);
  }
}

/* Admin lists (orders and messages): read and replace, behind the password token */
async function listAdmin(key, request, env) {
  if (!(await verify(bearer(request), env.SESSION_SECRET))) return json({ error: 'No autorizado' }, 401);
  return json(JSON.parse((await env.INNA_KV.get(key)) || '[]'));
}
async function saveAdmin(key, request, env) {
  if (!(await verify(bearer(request), env.SESSION_SECRET))) return json({ error: 'No autorizado' }, 401);
  const body = await request.json().catch(() => null);
  if (!Array.isArray(body)) return json({ error: 'Datos inválidos' }, 400);
  if (key === 'presencial') {
    // Cada venta cargada descuenta stock; si se borra, se devuelve
    const prevSales = JSON.parse((await env.INNA_KV.get('presencial')) || '[]');
    const d = new Map();
    const mover = (sale, signo) => (sale.items || []).forEach(i => d.set(i.id, (d.get(i.id) || 0) + signo * (i.qty || 0)));
    body.filter(s => !prevSales.some(p => p.id === s.id)).forEach(s => mover(s, -1));
    prevSales.filter(s => !body.some(n => n.id === s.id)).forEach(s => mover(s, 1));
    await adjustStock(env, d);
    const origin = new URL(request.url).origin;
    for (const s of body.filter(x => !prevSales.some(p => p.id === x.id))) {
      const to = normEmail(s.cliente && s.cliente.email);
      if (!emailOk(to)) continue;
      try {
        await sendMail(env, to, 'Tu ticket · ïnna ' + s.id, mailShell(origin, 'Tu ticket', ticketBody(s), (await siteOf(env)).bg));
      } catch (err) { /* la venta ya quedó guardada; el ticket se puede reenviar */ }
    }
  }
  if (key === 'orders') {
    const prev = JSON.parse((await env.INNA_KV.get('orders')) || '[]');
    const before = new Map(prev.map(o => [o.id, o.estado]));
    const origin = new URL(request.url).origin;
    const bgKey = (((JSON.parse((await env.INNA_KV.get('content')) || 'null') || {}).site) || {}).bg;
    await env.INNA_KV.put(key, JSON.stringify(body.slice(0, 500)));
    for (const o of body) {
      const old = before.get(o.id);
      if (old === undefined || old === o.estado || !o.buyer || !o.buyer.email) continue;
      if (o.estado === 'pagado') {
        await sendMail(env, o.buyer.email, 'Pago confirmado · ' + o.id, mailShell(origin, 'Pago confirmado', pagoBody(o), bgKey));
      }
      if (o.estado === 'enviado') {
        const retiro = o.envio === 'retiro';
        await sendMail(env, o.buyer.email, (retiro ? 'Pedido entregado · ' : 'Pedido enviado · ') + o.id,
          mailShell(origin, retiro ? 'Pedido entregado' : 'Pedido enviado', enviadoBody(o), bgKey));
      }
    }
    return json({ ok: true });
  }
  await env.INNA_KV.put(key, JSON.stringify(body.slice(0, 500)));
  return json({ ok: true });
}

/* ---------- Cuentas de clientas y fidelización ---------- */
const custSecret = env => env.SESSION_SECRET + ':cliente';
const normEmail = s => clean(s, 120).toLowerCase();
const siteOf = async env => (JSON.parse((await env.INNA_KV.get('content')) || 'null') || {}).site || {};
const readList = async (env, key) => JSON.parse((await env.INNA_KV.get(key)) || '[]');
const sha = async text => b64u(await crypto.subtle.digest('SHA-256', enc.encode(text)));

async function hashPass(pass, saltB64) {
  const salt = saltB64 ? fromB64u(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  return { salt: b64u(salt), hash: b64u(bits) };
}

/* Token de clienta: firmado con otro secreto, así no sirve para el panel */
async function customerFrom(request, env) {
  const t = bearer(request);
  if (!t || !env.SESSION_SECRET) return null;
  try {
    const payload = JSON.parse(dec.decode(fromB64u(t.split('.')[0])));
    if (payload.role !== 'cliente' || !(await verify(t, custSecret(env)))) return null;
    return payload.email;
  } catch (e) { return null; }
}
const tokenCliente = (env, email) => sign({ exp: Date.now() + 30 * 24 * 3600 * 1000, role: 'cliente', email }, custSecret(env));

function fidelidadState(site, compras, usos) {
  const f = site.fidelidad || {};
  const T = Math.max(1, Number(f.compras) || 5);
  const pct = Math.min(95, Math.max(0, Number(f.porcentaje) || 0));
  const ganadas = Math.floor(compras / (T + 1));
  return {
    activo: !!f.activo && pct > 0, umbral: T, porcentaje: pct,
    disponibles: Math.max(0, ganadas - usos),
    faltan: (T + 1) - (compras % (T + 1))
  };
}

/* Compras de un mail: pedidos confirmados (no pendientes) y ventas presenciales con ese mail */
async function cuentaResumen(email, env, site, orders, presencial) {
  const mine = orders.filter(o => normEmail(o.buyer && o.buyer.email) === email);
  const confirmadas = mine.filter(o => o.estado !== 'pendiente');
  const ventas = presencial.filter(s => normEmail(s.cliente && s.cliente.email) === email);
  const compras = confirmadas.length + ventas.length;
  const gastado = confirmadas.reduce((a, o) => a + (o.total || 0), 0) + ventas.reduce((a, s) => a + (s.total || 0), 0);
  const usos = mine.filter(o => o.fidelidadPct).length;
  return { compras, gastado, fid: fidelidadState(site, compras, usos) };
}

async function codigoEnMail(env, email, origin, codigo) {
  return sendMail(env, email, 'Tu código de verificación · ïnna', mailShell(origin, 'Código de verificación',
    `<p>Tu código para crear la cuenta es:</p><p style="font-size:26px;letter-spacing:.3em;">${codigo}</p><p>Vence en 15 minutos. Si no lo pediste, ignorá este mail.</p>`,
    (await siteOf(env)).bg));
}

async function cuentaCodigo(request, env) {
  const b = await request.json().catch(() => ({}));
  const email = normEmail(b.email);
  if (!emailOk(email)) return json({ error: 'Poné un mail válido' }, 400);
  if (await env.INNA_KV.get('cust:' + email)) return json({ error: 'Ya existe una cuenta con ese mail. Ingresá con tu contraseña.' }, 409);
  const codigo = String(100000 + Math.floor(Math.random() * 900000));
  await env.INNA_KV.put('vc:' + email, JSON.stringify({ hash: await sha(email + ':' + codigo), intentos: 0 }), { expirationTtl: 900 });
  await codigoEnMail(env, email, new URL(request.url).origin, codigo);
  return json({ ok: true });
}

async function cuentaRegistro(request, env) {
  const b = await request.json().catch(() => ({}));
  const email = normEmail(b.email), codigo = clean(b.codigo, 10), pass = typeof b.password === 'string' ? b.password : '';
  if (!emailOk(email)) return json({ error: 'Mail inválido' }, 400);
  const vc = JSON.parse((await env.INNA_KV.get('vc:' + email)) || 'null');
  if (!vc) return json({ error: 'El código venció. Pedí uno nuevo.' }, 400);
  if (vc.intentos >= 5) return json({ error: 'Demasiados intentos. Pedí un código nuevo.' }, 429);
  if ((await sha(email + ':' + codigo)) !== vc.hash) {
    vc.intentos++;
    await env.INNA_KV.put('vc:' + email, JSON.stringify(vc), { expirationTtl: 900 });
    return json({ error: 'El código no es correcto' }, 400);
  }
  if (pass.length < 6) return json({ error: 'La contraseña tiene que tener al menos 6 caracteres' }, 400);
  if (await env.INNA_KV.get('cust:' + email)) return json({ error: 'Ya existe una cuenta con ese mail' }, 409);
  const h = await hashPass(pass);
  await env.INNA_KV.put('cust:' + email, JSON.stringify({ email, nombre: clean(b.nombre, 80), salt: h.salt, hash: h.hash, creada: new Date().toISOString() }));
  await env.INNA_KV.delete('vc:' + email);
  return json({ token: await tokenCliente(env, email) });
}

async function cuentaLogin(request, env) {
  const b = await request.json().catch(() => ({}));
  const email = normEmail(b.email);
  const acc = JSON.parse((await env.INNA_KV.get('cust:' + email)) || 'null');
  if (!acc || typeof b.password !== 'string' || (await hashPass(b.password, acc.salt)).hash !== acc.hash) {
    return json({ error: 'Mail o contraseña incorrectos' }, 401);
  }
  return json({ token: await tokenCliente(env, email) });
}

async function cuentaDatos(email, env) {
  const acc = JSON.parse((await env.INNA_KV.get('cust:' + email)) || 'null');
  if (!acc) return null;
  const [site, orders, presencial] = await Promise.all([siteOf(env), readList(env, 'orders'), readList(env, 'presencial')]);
  const r = await cuentaResumen(email, env, site, orders, presencial);
  return { email, nombre: acc.nombre || '', creada: acc.creada, compras: r.compras, gastado: r.gastado, fidelidad: r.fid };
}

async function cuentaGet(request, env) {
  const email = await customerFrom(request, env);
  if (!email) return json({ error: 'No autorizado' }, 401);
  const d = await cuentaDatos(email, env);
  return d ? json(d) : json({ error: 'No autorizado' }, 401);
}

async function clientesList(request, env) {
  if (!(await verify(bearer(request), env.SESSION_SECRET))) return json({ error: 'No autorizado' }, 401);
  const keys = await env.INNA_KV.list({ prefix: 'cust:' });
  const [site, orders, presencial] = await Promise.all([siteOf(env), readList(env, 'orders'), readList(env, 'presencial')]);
  const out = [];
  for (const k of keys.keys) {
    const acc = JSON.parse((await env.INNA_KV.get(k.name)) || 'null');
    if (!acc) continue;
    const r = await cuentaResumen(acc.email, env, site, orders, presencial);
    out.push({ email: acc.email, nombre: acc.nombre || '', creada: acc.creada, compras: r.compras, gastado: r.gastado, disponibles: r.fid.disponibles, porcentaje: r.fid.porcentaje });
  }
  out.sort((a, b) => String(b.creada).localeCompare(String(a.creada)));
  return json(out);
}

/* Ticket de venta presencial: se imprime desde el panel o se manda al mail de la clienta */
const ticketBody = s => `<p>${s.evento ? 'Gracias por tu compra en ' + escH(s.evento) + '.' : 'Gracias por tu compra.'}</p>
<p><b>Ticket ${escH(s.id)}</b> · ${escH(new Date(s.fecha).toLocaleDateString('es-AR'))}</p>
<table role="presentation" width="100%" style="font-size:13px;color:${INK};">
${(s.items || []).map(i => `<tr><td style="color:${INK};padding:6px 0;">${escH(i.qty)} × ${escH(i.name)}</td><td align="right" style="color:${INK};padding:6px 0;">${money(i.unit * i.qty)}</td></tr>`).join('')}
${s.descuento ? `<tr><td style="color:${INK};padding:6px 0;">Descuento ${escH(s.metodo)} ${escH(s.descuentoPct)}%</td><td align="right" style="color:${INK};padding:6px 0;">− ${money(s.descuento)}</td></tr>` : ''}
<tr><td style="color:${INK};padding:12px 0 0;border-top:1px solid ${RULE};font-weight:700;">Total</td><td align="right" style="color:${INK};padding:12px 0 0;border-top:1px solid ${RULE};font-weight:700;">${money(s.total)}</td></tr></table>
<p>Pago: ${escH(s.metodo)}.</p>
<p>Esta compra suma a tu fidelización con este mismo mail.</p>`;

async function presencialMail(request, env) {
  if (!(await verify(bearer(request), env.SESSION_SECRET))) return json({ error: 'No autorizado' }, 401);
  const b = await request.json().catch(() => ({}));
  const sale = (await readList(env, 'presencial')).find(s => s.id === b.id);
  if (!sale) return json({ error: 'No encontramos ese ticket' }, 404);
  const to = normEmail(sale.cliente && sale.cliente.email);
  if (!emailOk(to)) return json({ error: 'Ese ticket no tiene mail' }, 400);
  await sendMail(env, to, 'Tu ticket · ïnna ' + sale.id, mailShell(new URL(request.url).origin, 'Tu ticket', ticketBody(sale), (await siteOf(env)).bg));
  return json({ ok: true });
}

// ---------- Resumen para el panel (contadores y avisos) ----------
async function resumen(request, env) {
  if (!(await verify(bearer(request), env.SESSION_SECRET))) return json({ error: 'No autorizado' }, 401);
  const [orders, encargos, msgs] = await Promise.all([readList(env, 'orders'), readList(env, 'encargos'), readList(env, 'messages')]);
  const pedidos = orders.filter(o => o.estado === 'pendiente');
  const nuevos = encargos.filter(x => x.estado === 'nuevo');
  const sinLeer = msgs.filter(m => !m.leido);
  const items = [
    ...pedidos.map(o => ({ tipo: 'pedido', sec: 'pedidos', id: o.id, fecha: o.fecha, texto: [(o.buyer && o.buyer.nombre) || '', (o.buyer && o.buyer.apellido) || ''].join(' ').trim() + ' · ' + money(o.total) })),
    ...nuevos.map(e => ({ tipo: 'encargo', sec: 'encargos', id: e.id, fecha: e.fecha, texto: [e.nombre, e.apellido].filter(Boolean).join(' ') + ' · ' + (e.tipo || 'pieza') })),
    ...sinLeer.map(m => ({ tipo: 'mensaje', sec: 'mensajes', id: m.id, fecha: m.fecha, texto: [m.nombre, m.apellido].filter(Boolean).join(' ') }))
  ].sort((a, b) => String(b.fecha || '').localeCompare(String(a.fecha || ''))).slice(0, 40);
  return json({ pedidos: pedidos.length, encargos: nuevos.length, mensajes: sinLeer.length, items });
}

// ---------- Opciones del paso a paso (Crea tu ïnna) ----------
const OPCIONES_VACIAS = { piezas: [], cueros: [], avios: [] };
// Ejemplos iniciales: se muestran hasta que el admin guarde las opciones por primera vez.
const OPCIONES_EJEMPLO = {
  piezas: [
    { id: 'tipo-clutch', nombre: 'Clutch', img: '' },
    { id: 'tipo-cartera', nombre: 'Cartera', img: '' },
    { id: 'tipo-billetera', nombre: 'Billetera', img: '' },
    { id: 'tipo-tarjetero', nombre: 'Tarjetero', img: '' },
    { id: 'tipo-sobre', nombre: 'Sobre', img: '' },
    { id: 'tipo-cinturon', nombre: 'Cinturón', img: '' }
  ],
  cueros: [
    { id: 'cuero-gamuza-camel', nombre: 'Gamuza camel', img: 'assets/opciones/cuero-gamuza-camel.png' },
    { id: 'cuero-gamuza-chocolate', nombre: 'Gamuza chocolate', img: 'assets/opciones/cuero-gamuza-chocolate.png' },
    { id: 'cuero-ladrillo', nombre: 'Cuero ladrillo', img: 'assets/opciones/cuero-ladrillo.png' },
    { id: 'cuero-marron-envejecido', nombre: 'Cuero marrón envejecido', img: 'assets/opciones/cuero-marron-envejecido.png' },
    { id: 'cuero-gamuza-bordo', nombre: 'Gamuza bordó', img: 'assets/opciones/cuero-gamuza-bordo.png' },
    { id: 'cuero-negro-relieve', nombre: 'Cuero negro con relieve', img: 'assets/opciones/cuero-negro-relieve.png' },
    { id: 'cuero-marron-granulado', nombre: 'Cuero marrón granulado', img: 'assets/opciones/cuero-marron-granulado.png' }
  ],
  avios: [
    { id: 'avio-tachuelas-bronce', nombre: 'Tachuelas de bronce', img: 'assets/opciones/avio-tachuelas-bronce.png' }
  ]
};
async function getOpciones(env) {
  const stored = await env.INNA_KV.get('opciones');
  return json(stored ? JSON.parse(stored) : OPCIONES_EJEMPLO);
}
async function putOpciones(request, env) {
  if (!(await verify(bearer(request), env.SESSION_SECRET))) return json({ error: 'No autorizado' }, 401);
  const b = await request.json().catch(() => null);
  if (!b || typeof b !== 'object') return json({ error: 'Datos inválidos' }, 400);
  const norm = (list, kind) => (Array.isArray(list) ? list : []).slice(0, 60).map((o, i) => ({
    id: clean(String((o && o.id) || ''), 40) || (kind + i + Date.now().toString(36)),
    nombre: clean(o && o.nombre, 60),
    img: o && typeof o.img === 'string' && (o.img.startsWith('/img/') || o.img.startsWith('assets/opciones/')) ? o.img.slice(0, 200) : ''
  })).filter(o => o.nombre);
  await env.INNA_KV.put('opciones', JSON.stringify({ piezas: norm(b.piezas, 'p'), cueros: norm(b.cueros, 'c'), avios: norm(b.avios, 'a') }));
  return json({ ok: true });
}

// ---------- Encargos a medida ----------
const storeMail = env => env.STORE_EMAIL || 'pedidosinna@gmail.com';
const cleanList = (v, n, max) => (Array.isArray(v) ? v : []).slice(0, n).map(x => clean(x, max)).filter(Boolean);

async function encargoFoto(request, env) {
  // Foto de referencia que sube quien pide el encargo: solo imágenes, hasta 5 MB
  const form = await request.formData().catch(() => null);
  const file = form && form.get('file');
  if (!file || typeof file === 'string' || !['image/jpeg', 'image/png', 'image/webp'].includes(file.type)) {
    return json({ error: 'Subí una foto en JPG, PNG o WEBP' }, 400);
  }
  if (file.size > 5 * 1024 * 1024) return json({ error: 'La foto supera los 5 MB' }, 400);
  const safe = (file.name || 'foto').replace(/[^a-zA-Z0-9._-]/g, '_');
  const key = `encargo-${crypto.randomUUID()}-${safe}`;
  await env.INNA_KV.put('img:' + key, await file.arrayBuffer(), { metadata: { contentType: file.type } });
  return json({ url: `/img/${encodeURIComponent(key)}` });
}

const encargoStoreBody = (e, origin) => `
<p><b>${escH(e.nombre)} ${escH(e.apellido)}</b> · ${escH(e.email)}${e.telefono ? ' · ' + escH(e.telefono) : ''}</p>
<p><b>Pieza:</b> ${escH(e.tipo)}</p>
<p><b>Cuero:</b> ${escH(e.cuero || '—')}</p>
<p><b>Colores:</b> ${escH(e.colores || '—')}</p>
<p><b>Medidas (cm):</b> alto ${escH(e.medidas.alto || '?')} · ancho ${escH(e.medidas.ancho || '?')} · profundidad ${escH(e.medidas.profundidad || '?')}</p>
<p><b>Accesorios:</b> ${escH(e.accesorios || '—')}</p>
${e.iniciales ? `<p><b>Iniciales:</b> ${escH(e.iniciales)}</p>` : ''}
${e.fechaDeseada ? `<p><b>La necesita para:</b> ${escH(e.fechaDeseada)}</p>` : ''}
<p><b>La idea:</b><br>${escH(e.descripcion).replace(/\n/g, '<br>')}</p>
${e.otros ? `<p><b>Otros detalles:</b><br>${escH(e.otros).replace(/\n/g, '<br>')}</p>` : ''}
${(e.fotos || []).map(u => `<p><a href="${escH(origin + u)}">Ver foto de referencia</a></p>`).join('')}
<p>Para mandarle el presupuesto por mail, entrá al admin → Crea tu ïnna. Después avisale por WhatsApp para que lo revise.</p>`;

const encargoClienteBody = (e, env) => `
<p>Hola ${escH(e.nombre)}, recibimos tu pedido de <b>Crea tu ïnna</b>. Gracias por contarnos tu idea.</p>
<p><b>Tu número de pedido:</b> ${escH(e.id)}</p>
<p style="margin-top:18px;"><b>Lo que pediste</b></p>
<p><b>Pieza:</b> ${escH(e.tipo)}<br>
<b>Cuero:</b> ${escH(e.cuero || '—')}<br>
<b>Accesorios:</b> ${escH(e.accesorios || '—')}<br>
<b>Colores:</b> ${escH(e.colores || '—')}<br>
<b>Medidas (cm):</b> alto ${escH(e.medidas.alto || '?')} · ancho ${escH(e.medidas.ancho || '?')} · profundidad ${escH(e.medidas.profundidad || '?')}${e.fechaDeseada ? `<br><b>La necesitás para:</b> ${escH(e.fechaDeseada)}` : ''}</p>
<p><b>Tu idea:</b><br>${escH(e.descripcion).replace(/\n/g, '<br>')}</p>
${(e.fotos || []).length ? `<p>Fotos de referencia que nos mandaste: ${e.fotos.length}.</p>` : ''}
<p style="margin-top:18px;"><b>Qué sigue</b></p>
<p>Dentro de las próximas 24 horas te vamos a contactar por <b>WhatsApp</b> al número que nos dejaste (${escH(e.telefono || 'sin número')}) para charlar tu idea y resolver dudas. Cuando tengamos el presupuesto, te lo mandamos por mail y te avisamos por WhatsApp para que lo revises.</p>
<p>No te vamos a pedir datos de pago por mail. Cualquier duda, respondé este mail o escribinos a ${escH(storeMail(env))}.</p>
<p>Antes de fabricar tu pieza te mandamos bocetos para que los revises. Nada se fabrica sin que lo apruebes.</p>
<p>Con cariño,<br>Inés y Juana</p>`;

async function createEncargo(request, env) {
  const b = await request.json().catch(() => null);
  if (!b || typeof b !== 'object') return json({ error: 'Datos inválidos' }, 400);
  const nombre = clean(b.nombre, 80), apellido = clean(b.apellido, 80), email = normEmail(b.email);
  const tipo = clean(b.tipo, 80), descripcion = clean(b.descripcion, 2000);
  const telefono = clean(b.telefono, 40);
  if (!nombre || !apellido || !emailOk(email) || !tipo || !descripcion || !telefono) {
    return json({ error: 'Completá nombre, mail, teléfono (para WhatsApp), tipo de pieza y contanos la idea' }, 400);
  }
  if (b.terminos !== true) return json({ error: 'Tenés que aceptar los términos y condiciones' }, 400);
  const m = b.medidas && typeof b.medidas === 'object' ? b.medidas : {};
  const siteNow = await siteOf(env);
  const encargo = {
    id: 'EN' + Date.now().toString(36).toUpperCase() + Math.random().toString(36).slice(2, 6).toUpperCase(),
    fecha: new Date().toISOString(), estado: 'nuevo',
    nombre, apellido, email, telefono, tipo,
    colores: clean(b.colores, 300),
    medidas: { alto: clean(m.alto, 20), ancho: clean(m.ancho, 20), profundidad: clean(m.profundidad, 20) },
    cuero: clean(b.cuero, 120), accesorios: clean(b.accesorios, 300), iniciales: '',
    terminos: 'Aceptados el ' + new Date().toISOString() + ' · términos de Crea tu ïnna vigentes desde ' + (siteNow.terminosMedidaFecha || 'sin fecha'), bocetos: [],
    descripcion, otros: clean(b.otros, 1000), fechaDeseada: clean(b.fechaDeseada, 20),
    fotos: cleanList(b.fotos, 3, 200).filter(u => u.startsWith('/img/')),
    presupuesto: null, detalle: '', plazo: '', enviado: null
  };
  const list = await readList(env, 'encargos');
  list.unshift(encargo);
  await env.INNA_KV.put('encargos', JSON.stringify(list.slice(0, 300)));
  const origin = new URL(request.url).origin;
  const bg = (await siteOf(env)).bg;
  await sendMail(env, storeMail(env), 'Nuevo encargo a medida · ' + encargo.id,
    mailShell(origin, 'Nuevo encargo a medida', encargoStoreBody(encargo, origin), bg));
  try {
    await sendMail(env, encargo.email, 'Recibimos tu pedido · ' + encargo.id,
      mailShell(origin, 'Recibimos tu pedido', encargoClienteBody(encargo, env), bg));
  } catch (err) { /* el pedido ya quedó guardado; el mail al cliente es un extra */ }
  return json({ ok: true, id: encargo.id });
}

async function encargoBocetos(request, env) {
  if (!(await verify(bearer(request), env.SESSION_SECRET))) return json({ error: 'No autorizado' }, 401);
  const b = await request.json().catch(() => ({}));
  const urls = cleanList(b.urls, 10, 200).filter(u => u.startsWith('/img/'));
  if (!urls.length) return json({ error: 'Subí al menos una imagen' }, 400);
  const list = await readList(env, 'encargos');
  const e = list.find(x => x.id === b.id);
  if (!e) return json({ error: 'No encontramos ese encargo' }, 404);
  e.bocetos = [...(e.bocetos || []), ...urls].slice(-20);
  e.estado = 'boceto enviado';
  e.bocetosEnviados = new Date().toISOString();
  await env.INNA_KV.put('encargos', JSON.stringify(list));
  if (emailOk(e.email)) {
    const origin = new URL(request.url).origin;
    const body = `
<p>Hola ${escH(e.nombre)}, te mandamos los bocetos de tu ${escH(e.tipo.toLowerCase())}.</p>
${urls.map(u => `<p><img src="${escH(origin + u)}" alt="Boceto" width="480" style="display:block;max-width:100%;height:auto;border:0;margin:10px 0;"></p>`).join('')}
<p>Revisalos y respondé este mail si querés algún cambio. Tenés 5 días corridos para pedirlos. Cuando nos confirmes, pasamos a fabricarla.</p>
<p>Los cambios de detalle (color, tamaño o ubicación de accesorios) se pueden hacer sin costo, hasta dos veces. Si el cambio es de diseño, lo presupuestamos aparte.</p>
<p>Más información en <a href="${escH(origin)}/#terminos">nuestros términos y condiciones</a>.</p>`;
    await sendMail(env, e.email, 'Bocetos de tu pieza · ïnna ' + e.id, mailShell(origin, 'Bocetos de tu pieza', body, (await siteOf(env)).bg));
  }
  return json({ ok: true });
}

const presupuestoBody = (e, origin) => `
<p>Hola ${escH(e.nombre)}, gracias por tu encargo.</p>
<p>Este es el presupuesto para tu ${escH(e.tipo.toLowerCase())}:</p>
<p style="font-size:20px;margin:18px 0;"><b>${money(e.presupuesto)}</b></p>
${e.detalle ? `<p>${escH(e.detalle).replace(/\n/g, '<br>')}</p>` : ''}
${e.plazo ? `<p>Tiempo de entrega: ${escH(e.plazo)}.</p>` : ''}
<p>Si te cierra, respondé este mail o escribinos por WhatsApp y te pasamos los datos para reservar tu pieza. Antes de fabricarla te mandamos bocetos o fotos previas para que los revises.</p>
<p>Al confirmar, aceptás nuestros <a href="${escH(origin)}/#terminos">términos y condiciones</a>.</p>`;

async function encargoPresupuesto(request, env) {
  if (!(await verify(bearer(request), env.SESSION_SECRET))) return json({ error: 'No autorizado' }, 401);
  const b = await request.json().catch(() => ({}));
  const monto = Math.max(0, Math.round(Number(b.monto) || 0));
  if (!monto) return json({ error: 'Poné el monto del presupuesto' }, 400);
  const list = await readList(env, 'encargos');
  const e = list.find(x => x.id === b.id);
  if (!e) return json({ error: 'No encontramos ese encargo' }, 404);
  e.presupuesto = monto; e.detalle = clean(b.detalle, 1000); e.plazo = clean(b.plazo, 120);
  e.estado = 'presupuestado'; e.enviado = new Date().toISOString();
  await env.INNA_KV.put('encargos', JSON.stringify(list));
  if (emailOk(e.email)) {
    await sendMail(env, e.email, 'Tu presupuesto · ïnna ' + e.id,
      mailShell(new URL(request.url).origin, 'Tu presupuesto', presupuestoBody(e, new URL(request.url).origin), (await siteOf(env)).bg));
  }
  return json({ ok: true });
}

// ---------- Botón de arrepentimiento ----------
const arrepentimientoStoreBody = (r, o) => `
<p><b>Pedido:</b> ${escH(o.id)} · ${money(o.total)}</p>
<p><b>Quien lo pide:</b> ${escH(r.nombre)} ${escH(r.apellido)} · ${escH(r.email)}</p>
<p><b>Fecha de compra:</b> ${escH(r.fechaCompra || '—')}</p>
<p><b>Estado del pedido:</b> ${r.entregado ? 'ya entregado (el derecho vale dentro de los 10 días desde la recepción)' : 'todavía no entregado'}</p>
<p><b>Motivo:</b> ${escH(r.motivo || '—')}</p>
<p>Para coordinar la devolución y el reembolso, entrá a Compras en el admin.</p>`;

const arrepentimientoClienteBody = r => `
<p>Hola ${escH(r.nombre)}, recibimos tu solicitud de arrepentimiento para el pedido ${escH(r.pedido)}.</p>
<p>Te vamos a escribir a este mail para coordinar la devolución de la pieza. Tiene que llegar sin uso y con su envoltorio. El reembolso se hace por el mismo medio de pago que usaste.</p>`;

async function arrepentimiento(request, env) {
  const b = await request.json().catch(() => null);
  if (!b || typeof b !== 'object') return json({ error: 'Datos inválidos' }, 400);
  const nombre = clean(b.nombre, 80), apellido = clean(b.apellido, 80), email = normEmail(b.email);
  const pedido = clean(b.pedido, 40).toUpperCase(), motivo = clean(b.motivo, 1000), fechaCompra = clean(b.fechaCompra, 20);
  if (!nombre || !apellido || !emailOk(email) || !pedido) return json({ error: 'Completá nombre, mail y número de pedido' }, 400);
  if (b.confirmo !== true) return json({ error: 'Confirmá que querés arrepentirte de la compra' }, 400);
  const orders = await readList(env, 'orders');
  const o = orders.find(x => x.id === pedido);
  if (!o || normEmail(o.buyer && o.buyer.email) !== email) return json({ error: 'No encontramos un pedido con ese número y ese mail' }, 404);
  if (o.arrepentimiento) return json({ error: 'Ya recibimos una solicitud de arrepentimiento para este pedido' }, 409);
  const now = new Date().toISOString();
  o.arrepentimiento = { fecha: now, motivo, fechaCompra };
  await env.INNA_KV.put('orders', JSON.stringify(orders));
  const rec = { id: 'AR' + Date.now().toString(36).toUpperCase(), fecha: now, pedido: o.id, nombre, apellido, email, motivo, fechaCompra, entregado: o.estado === 'entregado', estado: 'nuevo' };
  const lista = await readList(env, 'arrepentimientos');
  lista.unshift(rec);
  await env.INNA_KV.put('arrepentimientos', JSON.stringify(lista.slice(0, 300)));
  const origin = new URL(request.url).origin;
  const bg = (await siteOf(env)).bg;
  await sendMail(env, storeMail(env), 'Arrepentimiento · ' + o.id, mailShell(origin, 'Arrepentimiento', arrepentimientoStoreBody(rec, o), bg));
  await sendMail(env, email, 'Recibimos tu solicitud · ' + o.id, mailShell(origin, 'Recibimos tu solicitud', arrepentimientoClienteBody(rec), bg));
  return json({ ok: true });
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    const m = request.method;
    if (pathname === '/api/login' && m === 'POST') return login(request, env);
    if (pathname === '/api/content' && m === 'GET') return getContent(request, env);
    if (pathname === '/api/cuenta/codigo' && m === 'POST') return cuentaCodigo(request, env);
    if (pathname === '/api/cuenta/registro' && m === 'POST') return cuentaRegistro(request, env);
    if (pathname === '/api/cuenta/login' && m === 'POST') return cuentaLogin(request, env);
    if (pathname === '/api/cuenta' && m === 'GET') return cuentaGet(request, env);
    if (pathname === '/api/clientes' && m === 'GET') return clientesList(request, env);
    if (pathname === '/api/presencial' && m === 'GET') return listAdmin('presencial', request, env);
    if (pathname === '/api/presencial' && m === 'PUT') return saveAdmin('presencial', request, env);
    if (pathname === '/api/presencial/mail' && m === 'POST') return presencialMail(request, env);
    if (pathname === '/api/content' && m === 'PUT') return putContent(request, env);
    if (pathname === '/api/upload' && m === 'POST') return upload(request, env);
    if (pathname === '/api/encargos/foto' && m === 'POST') return encargoFoto(request, env);
    if (pathname === '/api/encargos' && m === 'POST') return createEncargo(request, env);
    if (pathname === '/api/encargos' && m === 'GET') return listAdmin('encargos', request, env);
    if (pathname === '/api/encargos' && m === 'PUT') return saveAdmin('encargos', request, env);
    if (pathname === '/api/encargos/presupuesto' && m === 'POST') return encargoPresupuesto(request, env);
    if (pathname === '/api/encargos/bocetos' && m === 'POST') return encargoBocetos(request, env);
    if (pathname === '/api/arrepentimiento' && m === 'POST') return arrepentimiento(request, env);
    if (pathname === '/api/admin/resumen' && m === 'GET') return resumen(request, env);
    if (pathname === '/api/opciones' && m === 'GET') return getOpciones(env);
    if (pathname === '/api/opciones' && m === 'PUT') return putOpciones(request, env);
    if (pathname === '/api/contact' && m === 'POST') return contact(request, env);
    if (pathname === '/api/orders' && m === 'POST') return createOrder(request, env);
    if (pathname === '/api/orders' && m === 'GET') return listAdmin('orders', request, env);
    if (pathname === '/api/orders' && m === 'PUT') return saveAdmin('orders', request, env);
    if (pathname === '/api/messages' && m === 'GET') return listAdmin('messages', request, env);
    if (pathname === '/api/messages' && m === 'PUT') return saveAdmin('messages', request, env);
    if (pathname.startsWith('/img/') && m === 'GET') return image(pathname.slice(5), env);
    return json({ error: 'No encontrado' }, 404);
  }
};
