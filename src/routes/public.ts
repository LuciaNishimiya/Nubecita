import type { Context } from 'hono'
import { factory } from '../factory'
import type { AppEnv } from '../factory'
import { getFileById } from '../db/queries'
import { buildContentDisposition, mustForceAttachment, parseRangeHeader } from '../lib/files'
import { resolveStoragePath } from '../lib/storage'
import { renderError } from '../pages/error'

export const publicRoutes = factory.createApp()

async function serveUnencryptedFile(
  c: Context<AppEnv>,
  requestedMode: 'inline' | 'attachment'
): Promise<Response> {
  const { db, config } = c.var.deps
  const fileId = c.req.param('id')
  const file = getFileById(db, fileId)

  if (!file || file.status !== 'ready') {
    return renderError(c, 'fileNotFound')
  }

  if (file.is_encrypted === 1) {
    return renderError(c, 'encryptedFile')
  }

  const isOwner = Boolean(c.var.user && c.var.user.id === file.owner_id)
  if (file.is_public !== 1 && !isOwner) {
    return renderError(c, 'forbidden')
  }

  const filePath = resolveStoragePath(config.storageDir, file.storage_name)
  const bunFile = Bun.file(filePath)
  if (!(await bunFile.exists())) {
    return renderError(c, 'fileMissingOnDisk')
  }

  const totalSize = bunFile.size
  const etag = `"${file.id}-${totalSize}-${file.created_at}"`
  const ifNoneMatch = c.req.header('if-none-match')
  if (ifNoneMatch && ifNoneMatch === etag) {
    return new Response(null, { status: 304, headers: { ETag: etag } })
  }

  const effectiveMode =
    requestedMode === 'inline' && mustForceAttachment(file.mime_type, file.original_name)
      ? 'attachment'
      : requestedMode

  const baseHeaders = new Headers({
    'Content-Type': file.mime_type || 'application/octet-stream',
    'Content-Disposition': buildContentDisposition(effectiveMode, file.original_name),
    'Accept-Ranges': 'bytes',
    'X-Content-Type-Options': 'nosniff',
    'ETag': etag,
    'Cache-Control': file.is_public === 1 ? 'public, max-age=300' : 'private, no-store',
  })

  if (effectiveMode === 'inline') {
    const baseMime = (file.mime_type || '').split(';')[0]?.trim().toLowerCase()
    if (baseMime !== 'application/pdf') {
      baseHeaders.set('Content-Security-Policy', "default-src 'none'; sandbox")
    }
  }

  if (c.req.method === 'HEAD') {
    baseHeaders.set('Content-Length', String(totalSize))
    return new Response(null, { status: 200, headers: baseHeaders })
  }

  const rangeHeader = c.req.header('range')
  if (rangeHeader && totalSize > 0) {
    const parsed = parseRangeHeader(rangeHeader, totalSize)
    if (parsed === 'unsatisfiable') {
      baseHeaders.set('Content-Range', `bytes */${totalSize}`)
      return new Response(null, { status: 416, headers: baseHeaders })
    }
    if (parsed) {
      const { start, end } = parsed
      baseHeaders.set('Content-Range', `bytes ${start}-${end}/${totalSize}`)
      baseHeaders.set('Content-Length', String(end - start + 1))
      return new Response(bunFile.slice(start, end + 1).stream(), {
        status: 206,
        headers: baseHeaders,
      })
    }
  }

  baseHeaders.set('Content-Length', String(totalSize))
  return new Response(bunFile.stream(), { status: 200, headers: baseHeaders })
}

publicRoutes.get('/f/:id', (c) => serveUnencryptedFile(c, 'inline'))
publicRoutes.on('HEAD', ['/f/:id'], (c) => serveUnencryptedFile(c, 'inline'))
publicRoutes.get('/d/:id', (c) => serveUnencryptedFile(c, 'attachment'))
publicRoutes.on('HEAD', ['/d/:id'], (c) => serveUnencryptedFile(c, 'attachment'))

