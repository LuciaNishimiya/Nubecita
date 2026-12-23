import { afterEach, beforeEach, describe, expect, it } from 'bun:test'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Database } from 'bun:sqlite'
import { createApp } from '../src/app'
import { createMemoryDatabase } from '../src/db'
import { ensureAdminUser, getFileById } from '../src/db/queries'
import { loadConfig } from '../src/env'
import {
  CorruptEnvelopeError,
  HEADER_SIZE,
  WrongPasswordError,
  createEncryptionMaterial,
  encryptStreamToSink,
  openVerifiedDecryptStream,
} from '../src/lib/crypto'

function makeStream(data: Uint8Array, splitSize = 37): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (let i = 0; i < data.byteLength; i += splitSize) {
        controller.enqueue(data.slice(i, Math.min(i + splitSize, data.byteLength)))
      }
      controller.close()
    },
  })
}

async function readAll(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    chunks.push(value)
    total += value.byteLength
  }
  const out = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    out.set(chunk, offset)
    offset += chunk.byteLength
  }
  return out
}

describe('Motor de cifrado en streaming v2 (AES-256-GCM)', () => {
  it('cifra y descifra archivos multi-bloque de forma exacta', async () => {
    const plain = new Uint8Array(5_500)
    crypto.getRandomValues(plain)
    const material = await createEncryptionMaterial('u1', 'clave-segura', 1024, 1_000)

    const encryptedChunks: Uint8Array[] = []
    const result = await encryptStreamToSink(makeStream(plain, 333), material, (chunk) => {
      encryptedChunks.push(chunk)
    })

    expect(result.plainBytes).toBe(plain.byteLength)
    const encrypted = await readAll(makeStream(Buffer.concat(encryptedChunks), 500))
    expect(encrypted.byteLength).toBe(result.storedBytes)
    expect(encrypted.byteLength).toBeGreaterThan(plain.byteLength + HEADER_SIZE)

    const decryptedStream = await openVerifiedDecryptStream(
      makeStream(encrypted, 123),
      'clave-segura'
    )
    const decrypted = await readAll(decryptedStream)
    expect(decrypted).toEqual(plain)
  })

  it('cifra y descifra archivos vacíos (0 bytes) y rechaza clave incorrecta', async () => {
    const plain = new Uint8Array(0)
    const material = await createEncryptionMaterial('u1', 'clave-vacia', 1024, 1_000)

    const encryptedChunks: Uint8Array[] = []
    const result = await encryptStreamToSink(makeStream(plain), material, (chunk) => {
      encryptedChunks.push(chunk)
    })
    expect(result.plainBytes).toBe(0)
    const encrypted = Buffer.concat(encryptedChunks)

    await expect(openVerifiedDecryptStream(makeStream(encrypted), 'otra-clave')).rejects.toThrow(
      WrongPasswordError
    )

    const okStream = await openVerifiedDecryptStream(makeStream(encrypted), 'clave-vacia')
    const out = await readAll(okStream)
    expect(out.byteLength).toBe(0)
  })

  it('detecta archivo truncado (falta bloque final)', async () => {
    const plain = new Uint8Array(3_000)
    crypto.getRandomValues(plain)
    const material = await createEncryptionMaterial('u1', 'clave', 1024, 1_000)
    const chunks: Uint8Array[] = []
    await encryptStreamToSink(makeStream(plain), material, (c) => {
      chunks.push(c)
    })
    const encrypted = Buffer.concat(chunks)
    // Cortar después del primer bloque para simular truncamiento
    const truncated = encrypted.subarray(0, HEADER_SIZE + 5 + 1024 + 16)

    const decStream = await openVerifiedDecryptStream(makeStream(truncated), 'clave')
    await expect(readAll(decStream)).rejects.toThrow(CorruptEnvelopeError)
  })

  it('detecta manipulación de bandera isFinal en un bloque intermedio', async () => {
    const plain = new Uint8Array(2_500)
    crypto.getRandomValues(plain)
    const material = await createEncryptionMaterial('u1', 'clave', 1024, 1_000)
    const chunks: Uint8Array[] = []
    await encryptStreamToSink(makeStream(plain), material, (c) => {
      chunks.push(c)
    })
    const encrypted = new Uint8Array(Buffer.concat(chunks))
    // Cambiar bandera del bloque 0 de 0x00 (MORE) a 0x01 (FINAL)
    encrypted[HEADER_SIZE] = 0x01

    await expect(openVerifiedDecryptStream(makeStream(encrypted), 'clave')).rejects.toThrow(
      WrongPasswordError
    )
  })
})

describe('Aplicación Nubecita (auth, streaming, cifrado y URLs públicas)', () => {
  let db: Database
  let storageDir: string
  let app: ReturnType<typeof createApp>

  const ADMIN_EMAIL = 'admin@nubecita.local'
  const ADMIN_PASS = 'super-secreto-123'

  beforeEach(async () => {
    storageDir = mkdtempSync(join(tmpdir(), 'nubecita-test-'))
    db = createMemoryDatabase()
    await ensureAdminUser(db, ADMIN_EMAIL, ADMIN_PASS)
    const config = loadConfig({
      cookieSecret: 'test-secret-0123456789abcdef0123456789abcdef',
      storageDir,
      dataDir: storageDir,
      chunkSizeBytes: 1024,
      transferChunkSizeBytes: 2048,
      pbkdf2Iterations: 1_000,
      isProduction: false,
    })
    app = createApp({ db, config, enableLogger: false })
  })

  afterEach(() => {
    db.close()
    rmSync(storageDir, { recursive: true, force: true })
  })

  async function loginCookie(): Promise<string> {
    const form = new URLSearchParams({ email: ADMIN_EMAIL, password: ADMIN_PASS })
    const res = await app.request('http://localhost/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: 'http://localhost',
      },
      body: form.toString(),
    })
    expect(res.status).toBe(302)
    expect(res.headers.get('location')).toBe('/')
    const setCookie = res.headers.get('set-cookie')
    expect(setCookie).toBeTruthy()
    return setCookie!.split(';')[0]!
  }

  it('redirecciona a /login sin sesión y rechaza credenciales inválidas', async () => {
    const dashRes = await app.request('http://localhost/')
    expect(dashRes.status).toBe(302)
    expect(dashRes.headers.get('location')).toBe('/login')

    const apiRes = await app.request('http://localhost/api/files/init', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'a.txt' }),
    })
    expect(apiRes.status).toBe(401)

    const badLogin = await app.request('http://localhost/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: 'http://localhost',
      },
      body: new URLSearchParams({ email: ADMIN_EMAIL, password: 'mal' }).toString(),
    })
    expect(badLogin.status).toBe(401)
  })

  it('sube un archivo cifrado, bloquea acceso raw, rechaza clave errónea y descifra con la clave correcta (incluso sin sesión)', async () => {
    const cookie = await loginCookie()
    const payload = new Uint8Array(3_200)
    crypto.getRandomValues(payload)

    const initRes = await app.request('http://localhost/api/files/init', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        name: '../secreto reporte.bin',
        size: payload.byteLength,
        mime: 'application/octet-stream',
        encrypted: true,
        password: 'mi-clave-de-descarga',
      }),
    })
    expect(initRes.status).toBe(201)
    const init = (await initRes.json()) as { id: string; uploadUrl: string }

    const uploadRes = await app.request(`http://localhost${init.uploadUrl}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream', Cookie: cookie },
      body: payload,
    })
    expect(uploadRes.status).toBe(200)
    const uploaded = (await uploadRes.json()) as { id: string; name: string; isEncrypted: boolean }
    expect(uploaded.isEncrypted).toBe(true)
    expect(uploaded.name).toBe('secreto reporte.bin')

    // Verificar en disco que el archivo guardado NO contiene el texto plano
    const row = getFileById(db, init.id)!
    const rawOnDisk = readFileSync(join(storageDir, row.storage_name))
    expect(Buffer.from(rawOnDisk).equals(Buffer.from(payload))).toBe(false)

    // No se puede servir raw por /f/:id ni /d/:id
    expect((await app.request(`http://localhost/f/${init.id}`)).status).toBe(403)
    expect((await app.request(`http://localhost/d/${init.id}`)).status).toBe(403)

    // Vista de desbloqueo accesible sin sesión
    const unlockPage = await app.request(`http://localhost/files/${init.id}`)
    expect(unlockPage.status).toBe(200)

    // Clave incorrecta -> 403
    const wrongRes = await app.request(`http://localhost/api/files/${init.id}/decrypt`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ password: 'clave-incorrecta' }),
    })
    expect(wrongRes.status).toBe(403)

    // Clave correcta (sin cookie de sesión y sin Origin/Sec-Fetch-Site, p. ej. curl o proxy) -> 200 con bytes exactos
    const okRes = await app.request(`http://localhost/api/files/${init.id}/decrypt`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ password: 'mi-clave-de-descarga' }).toString(),
    })
    expect(okRes.status).toBe(200)
    expect(okRes.headers.get('content-disposition')).toContain('attachment;')
    expect(okRes.headers.get('cache-control')).toBe('no-store')
    expect(okRes.headers.get('content-length')).toBe(String(payload.byteLength))
    const downloaded = new Uint8Array(await okRes.arrayBuffer())
    expect(downloaded).toEqual(payload)

    // Rate limiting NO se puede evadir rotando X-Forwarded-For cuando trustProxy=false
    // (tras el éxito anterior el contador se reinició; 5 fallos con X-Forwarded-For falso alcanzan el bloqueo)
    for (let i = 0; i < 5; i++) {
      const r = await app.request(`http://localhost/api/files/${init.id}/decrypt`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-Forwarded-For': `10.0.0.${i + 10}`,
        },
        body: JSON.stringify({ password: 'nope' }),
      })
      expect(r.status).toBe(403)
    }
    const blocked = await app.request(`http://localhost/api/files/${init.id}/decrypt`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'X-Forwarded-For': '203.0.113.55',
      },
      body: JSON.stringify({ password: 'mi-clave-de-descarga' }),
    })
    expect(blocked.status).toBe(429)
  })

  it('sube archivo sin encriptar público por defecto con soporte Range, ETag y protección XSS para HTML/SVG', async () => {
    const cookie = await loginCookie()
    const content = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'

    const initRes = await app.request('http://localhost/api/files/init', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        name: 'nota.txt',
        size: content.length,
        mime: 'text/plain',
        encrypted: false,
      }),
    })
    const init = (await initRes.json()) as { id: string; uploadUrl: string; isPublic: boolean }
    expect(init.isPublic).toBe(true)

    const putRes = await app.request(`http://localhost${init.uploadUrl}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream', Cookie: cookie },
      body: content,
    })
    expect(putRes.status).toBe(200)

    // URL pública inline sin sesión (con CSP sandbox)
    const publicRes = await app.request(`http://localhost/f/${init.id}`)
    expect(publicRes.status).toBe(200)
    expect(publicRes.headers.get('content-disposition')).toContain('inline;')
    expect(publicRes.headers.get('content-security-policy')).toContain('sandbox')
    expect(await publicRes.text()).toBe(content)
    const etag = publicRes.headers.get('etag')!

    // ETag -> 304
    const notMod = await app.request(`http://localhost/f/${init.id}`, {
      headers: { 'If-None-Match': etag },
    })
    expect(notMod.status).toBe(304)

    // Range -> 206
    const rangeRes = await app.request(`http://localhost/f/${init.id}`, {
      headers: { Range: 'bytes=10-15' },
    })
    expect(rangeRes.status).toBe(206)
    expect(rangeRes.headers.get('content-range')).toBe(`bytes 10-15/${content.length}`)
    expect(await rangeRes.text()).toBe('ABCDEF')

    // Descarga forzada -> attachment
    const dlRes = await app.request(`http://localhost/d/${init.id}`)
    expect(dlRes.status).toBe(200)
    expect(dlRes.headers.get('content-disposition')).toContain('attachment;')

    // Ocultar archivo -> público recibe 403, dueño sigue pudiendo acceder
    const hideRes = await app.request(`http://localhost/api/files/${init.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ isPublic: false }),
    })
    expect(hideRes.status).toBe(200)
    expect((await app.request(`http://localhost/f/${init.id}`)).status).toBe(403)
    expect((await app.request(`http://localhost/f/${init.id}`, { headers: { Cookie: cookie } })).status).toBe(200)

    // Archivo HTML peligroso -> forzado a attachment incluso por /f/:id
    const htmlInit = (await (
      await app.request('http://localhost/api/files/init', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: JSON.stringify({ name: 'xss.html', mime: 'text/html', encrypted: false }),
      })
    ).json()) as { id: string; uploadUrl: string }
    await app.request(`http://localhost${htmlInit.uploadUrl}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream', Cookie: cookie },
      body: '<script>alert(1)</script>',
    })
    const htmlRes = await app.request(`http://localhost/f/${htmlInit.id}`)
    expect(htmlRes.status).toBe(200)
    expect(htmlRes.headers.get('content-disposition')).toContain('attachment;')
    expect(htmlRes.headers.get('x-content-type-options')).toBe('nosniff')

    // Eliminar sin Origin -> bloqueado por CSRF (403)
    const csrfBlocked = await app.request(`http://localhost/api/files/${init.id}`, {
      method: 'DELETE',
      headers: { Cookie: cookie },
    })
    expect(csrfBlocked.status).toBe(403)

    // Eliminar archivo con Origin válido -> 404 después y borrado en disco
    const row = getFileById(db, init.id)!
    const delRes = await app.request(`http://localhost/api/files/${init.id}`, {
      method: 'DELETE',
      headers: { Cookie: cookie, Origin: 'http://localhost' },
    })
    expect(delRes.status).toBe(200)
    expect((await app.request(`http://localhost/f/${init.id}`)).status).toBe(404)
    expect(await Bun.file(join(storageDir, row.storage_name)).exists()).toBe(false)
  })

  it('bloquea CSRF en JSON cross-origin, claves > 1024 bytes y tipos MIME no permitidos para inline', async () => {
    const cookie = await loginCookie()

    // CSRF en POST JSON con Origin ajeno -> 403
    const crossOriginJson = await app.request('http://localhost/api/files/init', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: 'https://evil.example',
      },
      body: JSON.stringify({ name: 'a.txt', encrypted: false }),
    })
    expect(crossOriginJson.status).toBe(403)

    // CSRF con Sec-Fetch-Site: cross-site -> 403
    const crossSite = await app.request('http://localhost/api/files/init', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        'Sec-Fetch-Site': 'cross-site',
      },
      body: JSON.stringify({ name: 'a.txt', encrypted: false }),
    })
    expect(crossSite.status).toBe(403)

    // Clave > 1024 bytes en init -> 400
    const longPass = 'a'.repeat(1025)
    const tooLongRes = await app.request('http://localhost/api/files/init', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ name: 'secret.bin', encrypted: true, password: longPass }),
    })
    expect(tooLongRes.status).toBe(400)

    // Allowlist inline: text/css y .mhtml se fuerzan a attachment
    const cssInit = (await (
      await app.request('http://localhost/api/files/init', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: JSON.stringify({ name: 'estilo.css', mime: 'text/css', encrypted: false }),
      })
    ).json()) as { id: string; uploadUrl: string }
    await app.request(`http://localhost${cssInit.uploadUrl}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream', Cookie: cookie },
      body: 'body { background: red; }',
    })
    const cssRes = await app.request(`http://localhost/f/${cssInit.id}`)
    expect(cssRes.status).toBe(200)
    expect(cssRes.headers.get('content-disposition')).toContain('attachment;')
    expect(cssRes.headers.get('x-content-type-options')).toBe('nosniff')
  })

  it('sube archivo cifrado por chunks (con rechazo de orden/tamaño), desbloquea y descarga por Range (206)', async () => {
    const cookie = await loginCookie()
    const payload = new Uint8Array(5_333)
    crypto.getRandomValues(payload)

    const initRes = await app.request('http://localhost/api/files/init', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        name: 'clip-demo.mp4',
        size: payload.byteLength,
        mime: 'video/mp4',
        encrypted: true,
        password: 'clave-chunked-video',
      }),
    })
    expect(initRes.status).toBe(201)
    const init = (await initRes.json()) as {
      id: string
      chunkUrlPrefix: string
      completeUrl: string
      abortUrl: string
      transferChunkSize: number
      totalChunks: number
    }
    expect(init.transferChunkSize).toBe(2048)
    expect(init.totalChunks).toBe(3)

    // Fragmento fuera de orden -> 409 con nextIndex=0
    const badOrder = await app.request(`http://localhost${init.chunkUrlPrefix}/1`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream', Cookie: cookie },
      body: payload.subarray(0, 100),
    })
    expect(badOrder.status).toBe(409)
    expect(((await badOrder.json()) as { nextIndex: number }).nextIndex).toBe(0)

    // Fragmento demasiado grande -> 413 (y hace rollback limpio permitiendo reintentar índice 0)
    const oversize = await app.request(`http://localhost${init.chunkUrlPrefix}/0`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream', Cookie: cookie },
      body: new Uint8Array(init.transferChunkSize + 10),
    })
    expect(oversize.status).toBe(413)

    // Subir los 3 chunks en orden (incluso usando un tamaño no múltiplo de 1024 en el último)
    for (let i = 0; i < init.totalChunks; i++) {
      const start = i * init.transferChunkSize
      const end = Math.min(payload.byteLength, start + init.transferChunkSize)
      const partRes = await app.request(`http://localhost${init.chunkUrlPrefix}/${i}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/octet-stream', Cookie: cookie },
        body: payload.subarray(start, end),
      })
      expect(partRes.status).toBe(200)
      const partData = (await partRes.json()) as { nextIndex: number }
      expect(partData.nextIndex).toBe(i + 1)
    }

    // Finalizar subida
    const completeRes = await app.request(`http://localhost${init.completeUrl}`, {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'http://localhost' },
    })
    expect(completeRes.status).toBe(200)
    const done = (await completeRes.json()) as { sizeBytes: number; isEncrypted: boolean }
    expect(done.sizeBytes).toBe(payload.byteLength)
    expect(done.isEncrypted).toBe(true)

    // Desbloquear vista previa con clave errónea -> 403
    const badUnlock = await app.request(`http://localhost/files/${init.id}/preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ password: 'mal' }).toString(),
    })
    expect(badUnlock.status).toBe(403)

    // Desbloquear vista previa con clave correcta -> 303 + cookie HttpOnly
    const okUnlock = await app.request(`http://localhost/files/${init.id}/preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ password: 'clave-chunked-video' }).toString(),
    })
    expect(okUnlock.status).toBe(303)
    const pvCookie = okUnlock.headers.get('set-cookie')?.split(';')[0]
    expect(pvCookie).toBeTruthy()

    // Página muestra <video> y botón "Descargar por partes"
    const pvPage = await app.request(`http://localhost/files/${init.id}`, {
      headers: { Cookie: pvCookie! },
    })
    expect(pvPage.status).toBe(200)
    const pvHtml = await pvPage.text()
    expect(pvHtml).toContain('<video')
    expect(pvHtml).toContain('Descargar por partes')

    // Descargar por fragmentos Range (206) usando /api/files/:id/download y reconstruir exacto
    const rebuilt = new Uint8Array(payload.byteLength)
    const dlChunk = 1500 // incluso distinto de chunkSize=1024 para probar cruce de bloques GCM
    for (let start = 0; start < payload.byteLength; start += dlChunk) {
      const end = Math.min(payload.byteLength - 1, start + dlChunk - 1)
      const rRes = await app.request(`http://localhost/api/files/${init.id}/download`, {
        headers: { Cookie: pvCookie!, Range: `bytes=${start}-${end}` },
      })
      expect(rRes.status).toBe(206)
      expect(rRes.headers.get('content-range')).toBe(
        `bytes ${start}-${end}/${payload.byteLength}`
      )
      const buf = new Uint8Array(await rRes.arrayBuffer())
      rebuilt.set(buf, start)
    }
    expect(rebuilt).toEqual(payload)

    // Cerrar vista previa -> invalida la sesión (401)
    const closeRes = await app.request(`http://localhost/api/files/${init.id}/preview/close`, {
      method: 'POST',
      headers: { Cookie: pvCookie!, Origin: 'http://localhost' },
    })
    expect(closeRes.status).toBe(303)
    const afterClose = await app.request(`http://localhost/api/files/${init.id}/download`, {
      headers: { Cookie: pvCookie! },
    })
    expect(afterClose.status).toBe(401)
  })

  it('sube archivo cifrado vacío por chunks, soporta descarga chunked para no-multimedia y limpia abortos', async () => {
    const cookie = await loginCookie()

    // 1. Archivo cifrado de 0 bytes
    const zeroInit = (await (
      await app.request('http://localhost/api/files/init', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: JSON.stringify({
          name: 'vacio.zip',
          size: 0,
          mime: 'application/zip',
          encrypted: true,
          password: 'zero-key',
        }),
      })
    ).json()) as { id: string; chunkUrlPrefix: string; completeUrl: string }

    const zChunk = await app.request(`http://localhost${zeroInit.chunkUrlPrefix}/0`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream', Cookie: cookie },
      body: new Uint8Array(0),
    })
    expect(zChunk.status).toBe(200)
    const zComplete = await app.request(`http://localhost${zeroInit.completeUrl}`, {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'http://localhost' },
    })
    expect(zComplete.status).toBe(200)

    const zUnlock = await app.request(`http://localhost/files/${zeroInit.id}/preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ password: 'zero-key' }).toString(),
    })
    expect(zUnlock.status).toBe(303)
    const zCookie = zUnlock.headers.get('set-cookie')!.split(';')[0]!
    const zDl = await app.request(`http://localhost/api/files/${zeroInit.id}/download`, {
      headers: { Cookie: zCookie },
    })
    expect(zDl.status).toBe(200)
    expect(zDl.headers.get('content-disposition')).toContain('attachment;')
    expect((await zDl.arrayBuffer()).byteLength).toBe(0)

    // 2. Abortar subida limpia archivo .part y registro en BD
    const abortInit = (await (
      await app.request('http://localhost/api/files/init', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: JSON.stringify({ name: 'cancelado.bin', size: 1000, encrypted: false }),
      })
    ).json()) as { id: string; chunkUrlPrefix: string; abortUrl: string }
    await app.request(`http://localhost${abortInit.chunkUrlPrefix}/0`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream', Cookie: cookie },
      body: new Uint8Array(500),
    })
    const partPath = join(storageDir, `${abortInit.id}.part`)
    expect(await Bun.file(partPath).exists()).toBe(true)

    const abortRes = await app.request(`http://localhost${abortInit.abortUrl}`, {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'http://localhost' },
    })
    expect(abortRes.status).toBe(200)
    expect(await Bun.file(partPath).exists()).toBe(false)
    expect(getFileById(db, abortInit.id)).toBeNull()
  })

  it('sube archivo sin encriptar por chunks y lo descarga por Range 206 exacto', async () => {
    const cookie = await loginCookie()
    const payload = new Uint8Array(4_500)
    crypto.getRandomValues(payload)

    const init = (await (
      await app.request('http://localhost/api/files/init', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: JSON.stringify({
          name: 'publico-partes.bin',
          size: payload.byteLength,
          mime: 'application/octet-stream',
          encrypted: false,
        }),
      })
    ).json()) as { id: string; chunkUrlPrefix: string; completeUrl: string; transferChunkSize: number }

    let idx = 0
    for (let start = 0; start < payload.byteLength; start += init.transferChunkSize) {
      const end = Math.min(payload.byteLength, start + init.transferChunkSize)
      const r = await app.request(`http://localhost${init.chunkUrlPrefix}/${idx}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/octet-stream', Cookie: cookie },
        body: payload.subarray(start, end),
      })
      expect(r.status).toBe(200)
      idx += 1
    }

    const done = await app.request(`http://localhost${init.completeUrl}`, {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'http://localhost' },
    })
    expect(done.status).toBe(200)

    const rebuilt = new Uint8Array(payload.byteLength)
    for (let start = 0; start < payload.byteLength; start += 2048) {
      const end = Math.min(payload.byteLength - 1, start + 2048 - 1)
      const r = await app.request(`http://localhost/d/${init.id}`, {
        headers: { Range: `bytes=${start}-${end}` },
      })
      expect(r.status).toBe(206)
      rebuilt.set(new Uint8Array(await r.arrayBuffer()), start)
    }
    expect(rebuilt).toEqual(payload)
  })

  it('muestra páginas de error HTML para rutas/archivos inexistentes y JSON para /api/*', async () => {
    const notFoundPage = await app.request('http://localhost/ruta-que-no-existe')
    expect(notFoundPage.status).toBe(404)
    expect(notFoundPage.headers.get('content-type')).toContain('text/html')
    expect(await notFoundPage.text()).toContain('Página no encontrada')

    const missingFile = await app.request('http://localhost/files/00000000-0000-0000-0000-000000000000')
    expect(missingFile.status).toBe(404)
    expect(missingFile.headers.get('content-type')).toContain('text/html')
    expect(await missingFile.text()).toContain('Archivo no encontrado')

    const apiNotFound = await app.request('http://localhost/api/no-existe')
    expect(apiNotFound.status).toBe(404)
    expect(apiNotFound.headers.get('content-type')).toContain('application/json')

    const headMissing = await app.request('http://localhost/f/00000000-0000-0000-0000-000000000000', {
      method: 'HEAD',
    })
    expect(headMissing.status).toBe(404)
    expect(await headMissing.text()).toBe('')
  })
})
