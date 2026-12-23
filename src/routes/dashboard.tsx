import { getCookie } from 'hono/cookie'
import { factory } from '../factory'
import { getFileById, listFilesByOwner } from '../db/queries'
import { getPreviewKind } from '../lib/files'
import { requireAuthPage } from '../middleware/auth'
import { DashboardPage } from '../pages/dashboard'
import { renderError } from '../pages/error'
import { UnlockPage } from '../pages/unlock'
import { getPreviewCookieName } from './files'

export const dashboardRoutes = factory.createApp()

dashboardRoutes.get('/', requireAuthPage, (c) => {
  const { db, config } = c.var.deps
  const user = c.var.user!
  const files = listFilesByOwner(db, user.id)
  const origin = new URL(c.req.url).origin
  return c.render(
    <DashboardPage
      user={user}
      files={files}
      origin={origin}
      transferChunkSize={config.transferChunkSizeBytes}
    />,
    {
      title: 'Panel',
    }
  )
})

dashboardRoutes.get('/files/:id', (c) => {
  const { db, previews, config } = c.var.deps
  const fileId = c.req.param('id')
  const file = getFileById(db, fileId)

  if (!file || file.status !== 'ready') {
    return renderError(c, 'fileNotFound')
  }

  if (file.is_encrypted === 1) {
    const previewKind = getPreviewKind(file.mime_type, file.original_name)
    const token = getCookie(c, getPreviewCookieName(file.id))
    const hasValidSession = Boolean(token && previews.get(token, file.id))
    return c.render(
      <UnlockPage
        file={file}
        isAuthenticated={Boolean(c.var.user)}
        previewKind={previewKind}
        unlocked={hasValidSession}
        previewUrl={hasValidSession ? `/api/files/${file.id}/preview` : undefined}
        transferChunkSize={config.transferChunkSizeBytes}
      />,
      { title: hasValidSession ? file.original_name : `Desencriptar ${file.original_name}` }
    )
  }

  // Archivo sin encriptar: redirigir a su URL directa si es público o pertenece al usuario
  if (file.is_public === 1 || (c.var.user && c.var.user.id === file.owner_id)) {
    return c.redirect(`/f/${file.id}`)
  }

  return renderError(c, 'forbidden')
})

