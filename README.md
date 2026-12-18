# _inna — tienda

Sitio estático en `public/` y panel de administración en `#admin`. Corre en Cloudflare Workers.
`src/worker.js` atiende la API (login, contenido, subida de imágenes) y `public/` se sirve como sitio.

## Configuración en Cloudflare

1. Crear la aplicación desde el repositorio de GitHub `inna`.
   - Build command: vacío.
   - Deploy command: `npx wrangler deploy` (el valor por defecto).
2. Crear un namespace de **KV** (Workers & Pages → KV → Create), por ejemplo `inna-kv`.
3. Crear un bucket de **R2** (R2 Object Storage → Create bucket), por ejemplo `inna-img`.
4. En la aplicación, Settings → Bindings:
   - KV namespace: variable `INNA_KV` → `inna-kv`
   - R2 bucket: variable `INNA_IMG` → `inna-img`
5. En Settings → Variables and secrets, agregar como secretos:
   - `ADMIN_PASSWORD`: la contraseña del panel.
   - `SESSION_SECRET`: una cadena larga y aleatoria.
6. Volver a desplegar.

Panel: `https://TU-SITIO.workers.dev/#admin`.
