import { unlink } from 'node:fs/promises'
import type { Context } from 'hono'
import { deleteCookie, getCookie, setCookie } from 'hono/cookie'
import { factory } from '../factory'
import type { AppEnv } from '../factory'
import {
  countUploadingFilesByOwner,
  deleteFileRecord,
  finalizeUploadingFile,
  forceDeleteFileRecord,
  getFileById,
  insertUploadingFile,
  updateFile,
} from '../db/queries'
import {
  CorruptEnvelopeError,
  WrongPasswordError,
  createDecryptedRangeStream,
  createEncryptionMaterial,
  encryptStreamToSink,
  isPasswordTooLong,
  openVerifiedDecryptStream,
  verifyPasswordForPreview,
} from '../lib/crypto'
import {
  buildContentDisposition,
  getPreviewKind,
  parseRangeHeader,
  resolveSafeMimeType,
  sanitizeFileName,
} from '../lib/files'
import {
  ensureStorageDir,
  finalizePartFile,
  getFinalStorageName,
  getPartStorageName,
  removeStoredFile,
  resolveStoragePath,
  writeRawStreamToDisk,
} from '../lib/storage'
import {
  ChunkOrderError,
  ChunkTooLargeError,
  UploadBusyError,
  alignTransferChunkSize,
  appendUploadChunk,
  finalizeChunkedUploadFile,
} from '../lib/uploads'
import { requireAuthApi } from '../middleware/auth'
import { getClientIp } from '../middleware/rateLimit'
import { renderError } from '../pages/error'
import { UnlockPage } from '../pages/unlock'

export const fileRoutes = factory.createApp()

export function getPreviewCookieName(fileId: string): string {
  return `nubecita_pv_${fileId}`
}

function emptyReadableStream(): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.close()
    },
  })
}

const MAX_PENDING_UPLOADS_PER_USER = 10

fileRoutes.post('/api/files/init', requireAuthApi, async (c) => {
  const { db, config, uploads, chunkedUploads, kdfLimiter } = c.var.deps
  const user = c.var.user!

  if (
    Math.max(uploads.countByOwner(user.id), chunkedUploads.countByOwner(user.id)) >=
      MAX_PENDING_UPLOADS_PER_USER ||
    countUploadingFilesByOwner(db, user.id) >= MAX_PENDING_UPLOADS_PER_USER
  ) {
    return c.json(
      { error: 'Tienes demasiadas subidas pendientes. Espera a que terminen.' },
      429
    )
  }

  let payload: {
    name?: unknown
    size?: unknown
    mime?: unknown
    encrypted?: unknown
    isPublic?: unknown
    password?: unknown
  }

  try {
    payload = await c.req.json()
  } catch {
    return c.json({ error: 'Cuerpo JSON inválido' }, 400)
  }

  if (typeof payload.name !== 'string' || payload.name.trim().length === 0) {
    return c.json({ error: 'El nombre del archivo es obligatorio' }, 400)
  }

  const encrypted = payload.encrypted === true
  const isPublic = encrypted ? false : payload.isPublic !== false
  const expectedSize =
    typeof payload.size === 'number' && Number.isFinite(payload.size) && payload.size >= 0
      ? Math.floor(payload.size)
      : 0

  let password = ''
  if (encrypted) {
    if (typeof payload.password !== 'string' || payload.password.length === 0) {
      return c.json({ error: 'Debes indicar una clave para encriptar el archivo' }, 400)
    }
    if (isPasswordTooLong(payload.password)) {
      return c.json({ error: 'La clave excede la longitud máxima permitida (1024 bytes)' }, 400)
    }
    password = payload.password
  }

  const fileId = crypto.randomUUID()
  const originalName = sanitizeFileName(payload.name)
  const mimeType = resolveSafeMimeType(
    typeof payload.mime === 'string' ? payload.mime : undefined,
    originalName
  )
  const partName = getPartStorageName(fileId)
  const partPath = resolveStoragePath(config.storageDir, partName)
  const finalName = getFinalStorageName(fileId, encrypted)
  const transferChunkSize = encrypted
    ? alignTransferChunkSize(config.transferChunkSizeBytes, config.chunkSizeBytes)
    : config.transferChunkSizeBytes

  ensureStorageDir(config.storageDir)

  let encMaterial:
    | {
        key: CryptoKey
        salt: Uint8Array<ArrayBuffer>
        noncePrefix: Uint8Array<ArrayBuffer>
        chunkSize: number
        iterations: number
      }
    | undefined

  if (encrypted) {
    if (!kdfLimiter.tryAcquire()) {
      return c.json(
        { error: 'El servidor está ocupado procesando cifrados. Reintenta en unos segundos.' },
        429
      )
    }
    try {
      const material = await createEncryptionMaterial(
        user.id,
        password,
        config.chunkSizeBytes,
        config.pbkdf2Iterations
      )
      uploads.set(fileId, material)
      encMaterial = {
        key: material.key,
        salt: material.salt,
        noncePrefix: material.noncePrefix,
        chunkSize: material.chunkSize,
        iterations: material.iterations,
      }
    } finally {
      kdfLimiter.release()
    }
  }

  chunkedUploads.create({
    fileId,
    ownerId: user.id,
    isEncrypted: encrypted,
    partName,
    partPath,
    finalName,
    expectedSize,
    transferChunkSize,
    material: encMaterial,
  })

  insertUploadingFile(db, {
    id: fileId,
    ownerId: user.id,
    originalName,
    storageName: partName,
    mimeType,
    expectedSize,
    isEncrypted: encrypted,
    isPublic,
    chunkSize: encrypted ? config.chunkSizeBytes : null,
  })

  const totalChunks = expectedSize === 0 ? 1 : Math.ceil(expectedSize / transferChunkSize)

  return c.json(
    {
      id: fileId,
      uploadUrl: `/api/files/${fileId}/content`,
      chunkUrlPrefix: `/api/files/${fileId}/chunks`,
      completeUrl: `/api/files/${fileId}/complete`,
      abortUrl: `/api/files/${fileId}/abort`,
      transferChunkSize,
      totalChunks,
      encrypted,
      isPublic,
    },
    201
  )
})

fileRoutes.put('/api/files/:id/chunks/:index', requireAuthApi, async (c) => {
  const { db, uploads, chunkedUploads } = c.var.deps
  const user = c.var.user!
  const fileId = c.req.param('id')
  const rawIndex = c.req.param('index')

  if (!/^\d+$/.test(rawIndex)) {
    return c.json({ error: 'Índice de fragmento inválido' }, 400)
  }
  const index = Number.parseInt(rawIndex, 10)
  if (!Number.isSafeInteger(index) || index < 0) {
    return c.json({ error: 'Índice de fragmento inválido' }, 400)
  }

  const file = getFileById(db, fileId)
  if (!file || file.owner_id !== user.id) {
    return c.json({ error: 'Archivo no encontrado' }, 404)
  }
  if (file.status !== 'uploading') {
    return c.json({ error: 'Esta subida ya fue completada' }, 409)
  }

  const state = chunkedUploads.get(fileId, user.id)
  if (!state) {
    return c.json({ error: 'La sesión de subida expiró. Inicia la subida nuevamente.' }, 410)
  }

  const declaredLen = c.req.header('content-length')
  if (declaredLen) {
    const parsedLen = Number.parseInt(declaredLen, 10)
    if (Number.isFinite(parsedLen) && parsedLen > state.transferChunkSize) {
      return c.json(
        { error: `El fragmento supera el límite de ${state.transferChunkSize} bytes` },
        413
      )
    }
  }

  // En cuanto empieza la subida por chunks, liberamos el duplicado de la ruta single-stream
  uploads.delete(fileId)

  const bodyStream = c.req.raw.body ?? emptyReadableStream()
  try {
    const result = await appendUploadChunk(state, index, bodyStream)
    chunkedUploads.touch(state)
    return c.json({
      index,
      nextIndex: result.nextIndex,
      plainBytes: result.plainBytes,
      storedBytes: result.storedBytes,
    })
  } catch (err) {
    if (err instanceof ChunkOrderError) {
      return c.json({ error: err.message, nextIndex: err.expectedIndex }, 409)
    }
    if (err instanceof UploadBusyError) {
      return c.json({ error: err.message }, 409)
    }
    if (err instanceof ChunkTooLargeError) {
      return c.json({ error: err.message }, 413)
    }
    console.error('[nubecita] Error al procesar fragmento de subida:', err)
    return c.json({ error: 'Error al guardar el fragmento. Puedes reintentar.' }, 500)
  }
})

fileRoutes.post('/api/files/:id/complete', requireAuthApi, async (c) => {
  const { db, config, uploads, chunkedUploads } = c.var.deps
  const user = c.var.user!
  const fileId = c.req.param('id')

  const file = getFileById(db, fileId)
  if (!file || file.owner_id !== user.id) {
    return c.json({ error: 'Archivo no encontrado' }, 404)
  }
  if (file.status !== 'uploading') {
    return c.json({ error: 'Esta subida ya fue completada' }, 409)
  }

  const state = chunkedUploads.get(fileId, user.id)
  if (!state) {
    return c.json({ error: 'La sesión de subida expiró. Inicia la subida nuevamente.' }, 410)
  }

  try {
    const { plainBytes, storedBytes } = await finalizeChunkedUploadFile(state)
    await finalizePartFile(config.storageDir, state.partName, state.finalName)
    chunkedUploads.delete(fileId)
    uploads.delete(fileId)

    const finalized = finalizeUploadingFile(
      db,
      file.id,
      user.id,
      state.finalName,
      plainBytes,
      storedBytes
    )
    if (!finalized) {
      await removeStoredFile(config.storageDir, state.finalName).catch(() => {})
      return c.json({ error: 'La subida fue cancelada o el archivo fue eliminado' }, 404)
    }

    return c.json({
      id: file.id,
      name: file.original_name,
      sizeBytes: plainBytes,
      storedBytes,
      isEncrypted: file.is_encrypted === 1,
      isPublic: file.is_public === 1,
      url: file.is_encrypted === 1 ? `/files/${file.id}` : `/f/${file.id}`,
      downloadUrl: file.is_encrypted === 1 ? `/files/${file.id}` : `/d/${file.id}`,
    })
  } catch (err) {
    if (err instanceof UploadBusyError) {
      return c.json({ error: err.message }, 409)
    }
    chunkedUploads.delete(fileId)
    uploads.delete(fileId)
    await removeStoredFile(config.storageDir, state.partName).catch(() => {})
    forceDeleteFileRecord(db, file.id)
    console.error('[nubecita] Error al finalizar subida por fragmentos:', err)
    return c.json({ error: 'No se pudo finalizar la subida del archivo' }, 500)
  }
})

async function handleAbortUpload(c: Context<AppEnv>): Promise<Response> {
  const { db, config, uploads, chunkedUploads } = c.var.deps
  const user = c.var.user!
  const fileId = c.req.param('id')

  const file = getFileById(db, fileId)
  if (!file || file.owner_id !== user.id || file.status !== 'uploading') {
    return c.json({ ok: false }, 404)
  }

  chunkedUploads.delete(fileId)
  uploads.delete(fileId)
  await removeStoredFile(config.storageDir, file.storage_name).catch(() => {})
  forceDeleteFileRecord(db, fileId)
  return c.json({ ok: true, id: fileId })
}

fileRoutes.post('/api/files/:id/abort', requireAuthApi, handleAbortUpload)
fileRoutes.delete('/api/files/:id/abort', requireAuthApi, handleAbortUpload)

fileRoutes.put('/api/files/:id/content', requireAuthApi, async (c) => {
  const { db, config, uploads, chunkedUploads } = c.var.deps
  const user = c.var.user!
  const fileId = c.req.param('id')

  const file = getFileById(db, fileId)
  if (!file || file.owner_id !== user.id) {
    return c.json({ error: 'Archivo no encontrado' }, 404)
  }
  if (file.status !== 'uploading') {
    return c.json({ error: 'Esta subida ya fue completada' }, 409)
  }

  chunkedUploads.delete(fileId)

  const partName = file.storage_name
  const partPath = resolveStoragePath(config.storageDir, partName)
  const finalName = getFinalStorageName(file.id, file.is_encrypted === 1)
  const bodyStream = c.req.raw.body ?? emptyReadableStream()

  try {
    let plainBytes = 0
    let storedBytes = 0

    if (file.is_encrypted === 1) {
      const material = uploads.take(file.id, user.id)
      if (!material) {
        forceDeleteFileRecord(db, file.id)
        return c.json(
          { error: 'La sesión de cifrado expiró. Inicia la subida nuevamente.' },
          410
        )
      }

      const sink = Bun.file(partPath).writer({ highWaterMark: Math.max(material.chunkSize, 1024 * 1024) })
      try {
        const result = await encryptStreamToSink(bodyStream, material, async (chunk) => {
          sink.write(chunk)
          await sink.flush()
        })
        await sink.end()
        plainBytes = result.plainBytes
        storedBytes = result.storedBytes
      } catch (err) {
        await sink.end().catch(() => {})
        await unlink(partPath).catch(() => {})
        throw err
      }
    } else {
      const written = await writeRawStreamToDisk(bodyStream, partPath)
      plainBytes = written
      storedBytes = written
    }

    await finalizePartFile(config.storageDir, partName, finalName)
    const finalized = finalizeUploadingFile(
      db,
      file.id,
      user.id,
      finalName,
      plainBytes,
      storedBytes
    )
    if (!finalized) {
      // El registro fue eliminado o expirado mientras se subía: no dejar blob huérfano
      await removeStoredFile(config.storageDir, finalName).catch(() => {})
      return c.json({ error: 'La subida fue cancelada o el archivo fue eliminado' }, 404)
    }

    return c.json({
      id: file.id,
      name: file.original_name,
      sizeBytes: plainBytes,
      storedBytes,
      isEncrypted: file.is_encrypted === 1,
      isPublic: file.is_public === 1,
      url: file.is_encrypted === 1 ? `/files/${file.id}` : `/f/${file.id}`,
      downloadUrl: file.is_encrypted === 1 ? `/files/${file.id}` : `/d/${file.id}`,
    })
  } catch (err) {
    uploads.delete(file.id)
    await removeStoredFile(config.storageDir, partName).catch(() => {})
    forceDeleteFileRecord(db, file.id)
    console.error('[nubecita] Error durante subida en streaming:', err)
    return c.json({ error: 'No se pudo completar la subida del archivo' }, 500)
  }
})

fileRoutes.post('/api/files/:id/decrypt', async (c) => {
  const { db, config, decryptLimiter, decryptFileLimiter, kdfLimiter } = c.var.deps
  const fileId = c.req.param('id')
  const wantsJson = (c.req.header('accept') ?? '').includes('application/json')

  const file = getFileById(db, fileId)
  if (!file || file.status !== 'ready') {
    return wantsJson ? c.json({ error: 'Archivo no encontrado' }, 404) : renderError(c, 'fileNotFound')
  }
  if (file.is_encrypted !== 1) {
    return wantsJson
      ? c.json({ error: 'Este archivo no está encriptado' }, 400)
      : c.redirect(`/d/${file.id}`)
  }

  const limiterKey = `${getClientIp(c, config.trustProxy)}:${file.id}`
  const fileLimiterKey = `file:${file.id}`
  if (decryptLimiter.isBlocked(limiterKey) || decryptFileLimiter.isBlocked(fileLimiterKey)) {
    const message = 'Demasiados intentos con clave incorrecta. Espera un momento e inténtalo de nuevo.'
    if (wantsJson) return c.json({ error: message }, 429)
    c.status(429)
    return c.render(
      <UnlockPage file={file} error={message} isAuthenticated={Boolean(c.var.user)} />,
      { title: `Desencriptar ${file.original_name}` }
    )
  }

  let password = ''
  const contentType = c.req.header('content-type') ?? ''
  if (contentType.includes('application/json')) {
    try {
      const json = (await c.req.json()) as { password?: unknown }
      password = typeof json.password === 'string' ? json.password : ''
    } catch {
      return c.json({ error: 'JSON inválido' }, 400)
    }
  } else {
    const body = await c.req.parseBody()
    password = typeof body.password === 'string' ? body.password : ''
  }

  if (!password) {
    const message = 'Debes ingresar la clave de desencriptado.'
    if (wantsJson) return c.json({ error: message }, 400)
    c.status(400)
    return c.render(
      <UnlockPage file={file} error={message} isAuthenticated={Boolean(c.var.user)} />,
      { title: `Desencriptar ${file.original_name}` }
    )
  }

  if (isPasswordTooLong(password)) {
    const message = 'La clave excede la longitud máxima permitida (1024 bytes).'
    if (wantsJson) return c.json({ error: message }, 400)
    c.status(400)
    return c.render(
      <UnlockPage file={file} error={message} isAuthenticated={Boolean(c.var.user)} />,
      { title: `Desencriptar ${file.original_name}` }
    )
  }

  const encryptedPath = resolveStoragePath(config.storageDir, file.storage_name)
  const storedFile = Bun.file(encryptedPath)
  if (!(await storedFile.exists())) {
    return wantsJson
      ? c.json({ error: 'Archivo cifrado no disponible en disco' }, 404)
      : renderError(c, 'fileMissingOnDisk')
  }

  if (!kdfLimiter.tryAcquire()) {
    const message = 'Servidor ocupado desencriptando otros archivos. Reintenta en unos segundos.'
    if (wantsJson) return c.json({ error: message }, 429)
    c.status(429)
    return c.render(
      <UnlockPage file={file} error={message} isAuthenticated={Boolean(c.var.user)} />,
      { title: `Desencriptar ${file.original_name}` }
    )
  }

  try {
    const plainStream = await openVerifiedDecryptStream(storedFile.stream(), password)
    decryptLimiter.reset(limiterKey)
    decryptFileLimiter.reset(fileLimiterKey)

    const headers = new Headers({
      'Content-Type': file.mime_type || 'application/octet-stream',
      'Content-Disposition': buildContentDisposition('attachment', file.original_name),
      'Content-Length': String(file.size_bytes),
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    })

    return new Response(plainStream, { status: 200, headers })
  } catch (err) {
    if (err instanceof WrongPasswordError) {
      decryptLimiter.recordFailure(limiterKey)
      decryptFileLimiter.recordFailure(fileLimiterKey)
      const message = 'Clave incorrecta. No se pudo desencriptar el archivo.'
      if (wantsJson) return c.json({ error: message }, 403)
      c.status(403)
      return c.render(
        <UnlockPage file={file} error={message} isAuthenticated={Boolean(c.var.user)} />,
        { title: `Desencriptar ${file.original_name}` }
      )
    }
    if (err instanceof CorruptEnvelopeError) {
      console.error('[nubecita] Archivo cifrado corrupto:', file.id, err.message)
      const message = 'El archivo cifrado está dañado o tiene un formato inválido.'
      if (wantsJson) return c.json({ error: message }, 500)
      c.status(500)
      return c.render(
        <UnlockPage file={file} error={message} isAuthenticated={Boolean(c.var.user)} />,
        { title: `Desencriptar ${file.original_name}` }
      )
    }
    throw err
  } finally {
    kdfLimiter.release()
  }
})

fileRoutes.post('/files/:id/preview', async (c) => {
  const { db, config, previews, decryptLimiter, decryptFileLimiter, kdfLimiter } = c.var.deps
  const fileId = c.req.param('id')

  const file = getFileById(db, fileId)
  if (!file || file.status !== 'ready') {
    return renderError(c, 'fileNotFound')
  }
  if (file.is_encrypted !== 1) {
    return c.redirect(`/f/${file.id}`)
  }

  const previewKind = getPreviewKind(file.mime_type, file.original_name)

  const limiterKey = `${getClientIp(c, config.trustProxy)}:${file.id}`
  const fileLimiterKey = `file:${file.id}`
  if (decryptLimiter.isBlocked(limiterKey) || decryptFileLimiter.isBlocked(fileLimiterKey)) {
    c.status(429)
    return c.render(
      <UnlockPage
        file={file}
        previewKind={previewKind}
        error="Demasiados intentos con clave incorrecta. Espera un momento e inténtalo de nuevo."
        isAuthenticated={Boolean(c.var.user)}
      />,
      { title: `Desencriptar ${file.original_name}` }
    )
  }

  const body = await c.req.parseBody()
  const password = typeof body.password === 'string' ? body.password : ''
  if (!password) {
    c.status(400)
    return c.render(
      <UnlockPage
        file={file}
        previewKind={previewKind}
        error="Debes ingresar la clave de desencriptado."
        isAuthenticated={Boolean(c.var.user)}
      />,
      { title: `Desencriptar ${file.original_name}` }
    )
  }
  if (isPasswordTooLong(password)) {
    c.status(400)
    return c.render(
      <UnlockPage
        file={file}
        previewKind={previewKind}
        error="La clave excede la longitud máxima permitida (1024 bytes)."
        isAuthenticated={Boolean(c.var.user)}
      />,
      { title: `Desencriptar ${file.original_name}` }
    )
  }

  const encryptedPath = resolveStoragePath(config.storageDir, file.storage_name)
  if (!(await Bun.file(encryptedPath).exists())) {
    return renderError(c, 'fileMissingOnDisk')
  }

  if (!kdfLimiter.tryAcquire()) {
    c.status(429)
    return c.render(
      <UnlockPage
        file={file}
        previewKind={previewKind}
        error="Servidor ocupado desencriptando otros archivos. Reintenta en unos segundos."
        isAuthenticated={Boolean(c.var.user)}
      />,
      { title: `Desencriptar ${file.original_name}` }
    )
  }

  try {
    const material = await verifyPasswordForPreview(
      encryptedPath,
      file.id,
      file.size_bytes,
      password
    )
    decryptLimiter.reset(limiterKey)
    decryptFileLimiter.reset(fileLimiterKey)

    const token = previews.create(material)
    setCookie(c, getPreviewCookieName(file.id), token, {
      httpOnly: true,
      sameSite: 'Lax',
      secure: config.isProduction,
      path: '/',
      maxAge: 30 * 60,
    })

    return c.redirect(`/files/${file.id}`, 303)
  } catch (err) {
    if (err instanceof WrongPasswordError) {
      decryptLimiter.recordFailure(limiterKey)
      decryptFileLimiter.recordFailure(fileLimiterKey)
      c.status(403)
      return c.render(
        <UnlockPage
          file={file}
          previewKind={previewKind}
          error="Clave incorrecta. No se pudo desencriptar el archivo."
          isAuthenticated={Boolean(c.var.user)}
        />,
        { title: `Desencriptar ${file.original_name}` }
      )
    }
    if (err instanceof CorruptEnvelopeError) {
      console.error('[nubecita] Archivo cifrado corrupto:', file.id, err.message)
      c.status(500)
      return c.render(
        <UnlockPage
          file={file}
          previewKind={previewKind}
          error="El archivo cifrado está dañado o tiene un formato inválido."
          isAuthenticated={Boolean(c.var.user)}
        />,
        { title: `Desencriptar ${file.original_name}` }
      )
    }
    throw err
  } finally {
    kdfLimiter.release()
  }
})

async function serveEncryptedPreview(c: Context<AppEnv>): Promise<Response> {
  const { db, config, previews } = c.var.deps
  const fileId = c.req.param('id')
  const file = getFileById(db, fileId)
  if (!file || file.status !== 'ready' || file.is_encrypted !== 1) {
    return c.text('Archivo no encontrado', 404)
  }

  const previewKind = getPreviewKind(file.mime_type, file.original_name)

  const token = getCookie(c, getPreviewCookieName(file.id))
  const session = token ? previews.get(token, file.id) : null
  if (!session) {
    return c.text('Vista previa no autorizada o expirada', 401)
  }

  const encryptedPath = resolveStoragePath(config.storageDir, file.storage_name)
  if (!(await Bun.file(encryptedPath).exists())) {
    return c.text('Archivo no disponible', 404)
  }

  const forceDownload = c.req.query('download') === '1' || !previewKind
  const totalSize = session.plainSize

  const headers = new Headers({
    'Content-Type': file.mime_type || 'application/octet-stream',
    'Content-Disposition': buildContentDisposition(
      forceDownload ? 'attachment' : 'inline',
      file.original_name
    ),
    'Accept-Ranges': 'bytes',
    'Cache-Control': 'private, no-store',
    'X-Content-Type-Options': 'nosniff',
  })

  if (!forceDownload && previewKind === 'image') {
    headers.set('Content-Security-Policy', "default-src 'none'; sandbox")
  }

  if (c.req.method === 'HEAD') {
    headers.set('Content-Length', String(totalSize))
    return new Response(null, { status: 200, headers })
  }

  const rangeHeader = c.req.header('range')
  if (rangeHeader && totalSize > 0) {
    const parsed = parseRangeHeader(rangeHeader, totalSize)
    if (parsed === 'unsatisfiable') {
      headers.set('Content-Range', `bytes */${totalSize}`)
      return new Response(null, { status: 416, headers })
    }
    if (parsed) {
      headers.set('Content-Range', `bytes ${parsed.start}-${parsed.end}/${totalSize}`)
      headers.set('Content-Length', String(parsed.end - parsed.start + 1))
      const stream = createDecryptedRangeStream(encryptedPath, session, parsed.start, parsed.end)
      return new Response(stream, { status: 206, headers })
    }
  }

  headers.set('Content-Length', String(totalSize))
  const stream = createDecryptedRangeStream(
    encryptedPath,
    session,
    0,
    Math.max(0, totalSize - 1)
  )
  return new Response(stream, { status: 200, headers })
}

fileRoutes.get('/api/files/:id/preview', serveEncryptedPreview)
fileRoutes.on('HEAD', ['/api/files/:id/preview'], serveEncryptedPreview)
fileRoutes.get('/api/files/:id/download', serveEncryptedPreview)
fileRoutes.on('HEAD', ['/api/files/:id/download'], serveEncryptedPreview)

fileRoutes.post('/api/files/:id/preview/close', (c) => {
  const { previews } = c.var.deps
  const fileId = c.req.param('id')
  const cookieName = getPreviewCookieName(fileId)
  const token = getCookie(c, cookieName)
  if (token) {
    previews.delete(token)
  }
  deleteCookie(c, cookieName, { path: '/' })
  return c.redirect(`/files/${fileId}`, 303)
})

fileRoutes.patch('/api/files/:id', requireAuthApi, async (c) => {
  const { db } = c.var.deps
  const user = c.var.user!
  const fileId = c.req.param('id')

  let payload: { originalName?: unknown; isPublic?: unknown }
  try {
    payload = await c.req.json()
  } catch {
    return c.json({ error: 'Cuerpo JSON inválido' }, 400)
  }

  const patch: { originalName?: string; isPublic?: boolean } = {}
  if (typeof payload.originalName === 'string' && payload.originalName.trim().length > 0) {
    patch.originalName = sanitizeFileName(payload.originalName)
  }
  if (typeof payload.isPublic === 'boolean') {
    patch.isPublic = payload.isPublic
  }

  const updated = updateFile(db, fileId, user.id, patch)
  if (!updated) {
    return c.json({ error: 'Archivo no encontrado' }, 404)
  }

  const row = getFileById(db, fileId)
  return c.json({
    id: fileId,
    originalName: row?.original_name,
    isPublic: row?.is_public === 1,
  })
})

fileRoutes.delete('/api/files/:id', requireAuthApi, async (c) => {
  const { db, config, uploads, chunkedUploads, previews } = c.var.deps
  const user = c.var.user!
  const fileId = c.req.param('id')

  const deleted = deleteFileRecord(db, fileId, user.id)
  if (!deleted) {
    return c.json({ error: 'Archivo no encontrado' }, 404)
  }

  chunkedUploads.delete(fileId)
  uploads.delete(fileId)
  previews.deleteByFileId(fileId)
  await removeStoredFile(config.storageDir, deleted.storage_name)
  return c.json({ ok: true, id: fileId })
})

