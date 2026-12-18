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
const money = n => '$ ' + Math.round(Number(n) || 0).toLocaleString('es-AR');
const escH = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const MAIL_BG = {
  original: { file: 'mail-textura-hq.jpg', color: '#6c4e28' },
  rosa: { file: 'mail-textura-rosa.jpg', color: '#9f6b61' }
};

function mailShell(origin, title, body, bgKey) {
  const bg = MAIL_BG[bgKey] || MAIL_BG.original;
  const url = `${origin}/assets/${bg.file}`;
  const C = BRAND.cream;
  // Mismo fondo y texto que la página. data-ogsb / data-ogsc son los atributos que respetan los clientes que invierten colores
  return `<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark"><style>:root{color-scheme:light dark}@media (prefers-color-scheme: dark){.mail-txt,.mail-txt *{color:${C} !important}.mail-bg{background-color:${bg.color} !important}}</style><title>${title}</title></head>
<body bgcolor="${bg.color}" data-ogsb="${bg.color}" data-ogsc="${C}" style="margin:0;padding:0;background-color:${bg.color};color:${C};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" class="mail-bg" bgcolor="${bg.color}" data-ogsb="${bg.color}" data-ogsc="${C}" background="${url}" style="background-color:${bg.color};background-image:url(${url});background-repeat:repeat;background-size:603px auto;padding:36px 16px;font-family:'IBM Plex Mono',Menlo,Consolas,monospace;color:${C};">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;">
<tr><td align="center" style="color:${BRAND.cream};padding-bottom:28px;"><img src="${origin}/assets/wordmark.png" alt="ïnna" width="220" style="display:block;border:0;"></td></tr>
<tr><td style="color:${BRAND.cream};border-top:1px solid ${BRAND.line};padding-top:26px;font-size:14px;line-height:1.7;color:${BRAND.cream};">
<h1 style="color:${BRAND.cream};font-weight:500;font-size:15px;letter-spacing:.14em;text-transform:uppercase;margin:0 0 18px;">${title}</h1>
<font class="mail-txt" color="${BRAND.cream}" style="color:${BRAND.cream}">${body}</font>
</td></tr>
<tr><td align="center" style="color:${BRAND.cream};padding-top:34px;border-top:1px solid ${BRAND.line};font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:${BRAND.cream};">ïnna · Piezas únicas hechas a mano</td></tr>
</table></td></tr></table></body></html>`;
}

function summaryHtml(o) {
  const items = o.items.map(i => `<tr><td style="color:${BRAND.cream};padding:6px 0;">${escH(i.qty)} × ${escH(i.name)}</td><td align="right" style="color:${BRAND.cream};padding:6px 0;">${money(i.unit * i.qty)}</td></tr>`).join('');
  const desc = o.descuento ? `<tr><td style="color:${BRAND.cream};padding:6px 0;">Cupón ${escH(o.cupon)}</td><td align="right" style="color:${BRAND.cream};padding:6px 0;">− ${money(o.descuento)}</td></tr>` : '';
  const envio = o.envioPendiente ? 'a coordinar' : (o.envioCosto ? money(o.envioCosto) : 'gratis');
  const fid = o.fidelidadMonto ? `<tr><td style="color:${BRAND.cream};padding:6px 0;">Fidelidad ${escH(o.fidelidadPct)}%</td><td align="right" style="color:${BRAND.cream};padding:6px 0;">− ${money(o.fidelidadMonto)}</td></tr>` : '';
  const total = o.envioPendiente ? money(o.subtotal - (o.descuento || 0) - (o.fidelidadMonto || 0)) + ' + envío' : money(o.total);
  return `<table role="presentation" width="100%" style="font-size:13px;color:${BRAND.cream};">${items}${desc}${fid}
<tr><td style="color:${BRAND.cream};padding:6px 0;">Envío · ${escH(o.envioLabel)}</td><td align="right" style="color:${BRAND.cream};padding:6px 0;">${envio}</td></tr>
<tr><td style="color:${BRAND.cream};padding:12px 0 0;border-top:1px solid ${BRAND.line};font-weight:700;">Total</td><td align="right" style="color:${BRAND.cream};padding:12px 0 0;border-top:1px solid ${BRAND.line};font-weight:700;">${total}</td></tr></table>`;
}

function transferHtml(t) {
  const rows = [['Titular', t.titular], ['CUIT', t.cuit], ['Banco', t.banco], ['CBU', t.cbu], ['Alias', t.alias]]
    .filter(([, v]) => v).map(([k, v]) => `<div><b>${k}:</b> ${escH(v)}</div>`).join('');
  const note = t.instrucciones ? `<div style="color:${BRAND.cream};color:${BRAND.cream};margin-top:10px;">${escH(t.instrucciones)}</div>` : '';
  return `<div style="color:${BRAND.cream};border:1px solid ${BRAND.cream};padding:16px;margin:18px 0;font-size:13px;line-height:1.9;">${rows}${note}</div>`;
}

const pedidoBody = (o, site) => `<p style="color:${BRAND.cream};color:${BRAND.cream};">Hola ${escH(o.buyer.nombre)}, recibimos tu pedido <b>${escH(o.id)}</b>.</p>
${summaryHtml(o)}
<p style="color:${BRAND.cream};margin-top:22px;">Para confirmarlo, pagá por transferencia:</p>
${transferHtml(site.transfer || {})}
<p style="color:${BRAND.cream};color:${BRAND.cream};font-size:12px;">Tu pedido no está confirmado hasta que realices la transferencia y envíes el comprobante por WhatsApp.</p>`;

const pagoBody = o => `<p style="color:${BRAND.cream};color:${BRAND.cream};">Hola ${escH(o.buyer.nombre)}, recibimos tu pago del pedido <b>${escH(o.id)}</b>. Ya lo estamos preparando.</p>${summaryHtml(o)}`;

const enviadoBody = o => o.envio === 'retiro'
  ? `<p style="color:${BRAND.cream};color:${BRAND.cream};">Hola ${escH(o.buyer.nombre)}, tu pedido <b>${escH(o.id)}</b> ya fue entregado. ¡Gracias por tu compra!</p>`
  : `<p style="color:${BRAND.cream};color:${BRAND.cream};">Hola ${escH(o.buyer.nombre)}, tu pedido <b>${escH(o.id)}</b> ya salió. ¡Gracias por tu compra!</p>${summaryHtml(o)}`;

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
<table role="presentation" width="100%" style="font-size:13px;color:${BRAND.cream};">
${(s.items || []).map(i => `<tr><td style="color:${BRAND.cream};padding:6px 0;">${escH(i.qty)} × ${escH(i.name)}</td><td align="right" style="color:${BRAND.cream};padding:6px 0;">${money(i.unit * i.qty)}</td></tr>`).join('')}
${s.descuento ? `<tr><td style="color:${BRAND.cream};padding:6px 0;">Descuento ${escH(s.metodo)} ${escH(s.descuentoPct)}%</td><td align="right" style="color:${BRAND.cream};padding:6px 0;">− ${money(s.descuento)}</td></tr>` : ''}
<tr><td style="color:${BRAND.cream};padding:12px 0 0;border-top:1px solid ${BRAND.line};font-weight:700;">Total</td><td align="right" style="color:${BRAND.cream};padding:12px 0 0;border-top:1px solid ${BRAND.line};font-weight:700;">${money(s.total)}</td></tr></table>
<p>Pago: ${escH(s.metodo)}.</p>`;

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
