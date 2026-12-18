# _inna · tienda y panel de administrador

Sitio estático (carpeta `public/`) con un Worker de Cloudflare que guarda los textos,
productos e imágenes en Workers KV. No usa R2 ni tarjeta de crédito.

## Estructura
- `public/index.html`: la tienda y el panel de administrador (todo en un archivo).
- `public/assets/`: logo, moño, productos, texturas y favicon.
- `src/worker.js`: API del panel (login, contenido, subida de imágenes).
- `wrangler.jsonc`: configuración del Worker (enlace KV `INNA_KV`).

## Puesta en marcha en Cloudflare
1. Crear el Worker desde el repositorio de GitHub. Build command vacío, Deploy command `npx wrangler deploy`, Root directory `/`.
2. Crear el KV `inna-kv` (Workers & Pages → KV).
3. En el Worker, **Settings → Bindings → Add binding → KV namespace**: variable `INNA_KV`, namespace `inna-kv`.
4. En el Worker, **Settings → Runtime variables and secrets** (sección de runtime, no Build variables), agregar como **Secret**:
   - `ADMIN_PASSWORD`: la contraseña del panel.
   - `SESSION_SECRET`: un texto largo y aleatorio (por ejemplo `openssl rand -hex 32`).
5. Desplegar de nuevo (Deployments → Retry deployment).

El panel está en `https://TU-SUBDOMINIO.workers.dev/#admin`.

## Notas
- Cambiar `ADMIN_PASSWORD` después: Rotate en la misma sección y volver a desplegar.
- Las imágenes subidas desde el panel se guardan en el mismo KV (máximo 8 MB por imagen).
