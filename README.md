# Nubecita

Nube de archivos construida con **Hono v5** y **Bun**, con:

- Inicio de sesión con cookies firmadas (`hono/cookie`) y sesiones en `bun:sqlite` (usuario administrador inicial vía `.env`, esquema preparado para múltiples usuarios).
- Panel web SSR con `hono/jsx` y `hono/css`.
- Subida y descarga en *streaming* **sin límite máximo de tamaño** (`maxRequestBodySize: Number.MAX_SAFE_INTEGER`, `idleTimeout: 0`, memoria constante O(1)).
- **Modo encriptado**: cifrado y descifrado en servidor con **AES-256-GCM + PBKDF2** por bloques (`v2`). Cualquiera con el enlace `/files/:id` puede intentar descargar el archivo, pero solo se entrega si ingresa la clave correcta.
- **Modo sin encriptar**: archivos públicos por defecto en `/f/:id` (URL directa con soporte `Range`/`206` y `ETag`) y `/d/:id` (descarga forzada), con opción para ocultarlos desde el panel y protección `attachment` + `nosniff` para tipos peligrosos (`HTML`, `SVG`, `JS`, `XML`).

## Configuración

```sh
bun install
cp .env.example .env
# Edita COOKIE_SECRET, ADMIN_EMAIL y ADMIN_PASSWORD en .env
```

## Uso

```sh
# Desarrollo
bun run dev

# Pruebas
bun test
```

Abre `http://localhost:3000`.
