import { Hono } from 'hono'
import { HTTPException } from 'hono/http-exception'
import { csrf } from 'hono/csrf'
import { logger } from 'hono/logger'
import { secureHeaders } from 'hono/secure-headers'
import type { Database } from 'bun:sqlite'
import { getConfig, type AppConfig } from './env'
import { openDatabase } from './db'
import {
  deleteExpiredSessions,
  ensureAdminUser,
  forceDeleteFileRecord,
  listStaleUploadingFiles,
} from './db/queries'
import type { AppDeps, AppEnv } from './factory'
import { PendingUploadStore, PreviewSessionStore } from './lib/crypto'
import { ChunkedUploadStore } from './lib/uploads'
import { ensureStorageDir, removeStoredFile } from './lib/storage'
import { attachSession } from './middleware/auth'
import { ConcurrencyLimiter, RateLimiter } from './middleware/rateLimit'
import { renderError } from './pages/error'
import { layoutMiddleware } from './pages/layout'
import { authRoutes } from './routes/auth'
import { dashboardRoutes } from './routes/dashboard'
import { fileRoutes } from './routes/files'
import { publicRoutes } from './routes/public'

export interface CreateAppOptions {
  db?: Database
  config?: AppConfig
  enableLogger?: boolean
}

export async function cleanupOrphans(db: Database, storageDir: string): Promise<void> {
  deleteExpiredSessions(db)
  // Elimina registros de subidas huérfanas con más de 1 hora (o al reiniciar)
  const stale = listStaleUploadingFiles(db, Date.now() - 60 * 60 * 1000)
  for (const row of stale) {
    await removeStoredFile(storageDir, row.storage_name).catch(() => { })
    forceDeleteFileRecord(db, row.id)
  }
}

export function createApp(options: CreateAppOptions = {}): Hono<AppEnv> {
  const config = options.config ?? getConfig()
  const db = options.db ?? openDatabase(config.dataDir)
  ensureStorageDir(config.storageDir)

  const deps: AppDeps = {
    db,
    config,
    uploads: new PendingUploadStore(),
    chunkedUploads: new ChunkedUploadStore(),
    previews: new PreviewSessionStore(),
    loginLimiter: new RateLimiter(5, 5 * 60 * 1000),
    decryptLimiter: new RateLimiter(5, 60 * 1000),
    decryptFileLimiter: new RateLimiter(20, 5 * 60 * 1000),
    kdfLimiter: new ConcurrencyLimiter(4),
  }

  const app = new Hono<AppEnv>()

  if (options.enableLogger !== false) {
    app.use('*', logger())
  }

  const isPublicPasswordPost = (path: string, method: string): boolean =>
    method === 'POST' && /^\/(?:api\/files\/[^/]+\/decrypt|files\/[^/]+\/preview)$/.test(path)

  app.use('*', secureHeaders())
  app.use('*', async (c, next) => {
    // /api/files/:id/decrypt y /files/:id/preview no usan cookies de sesión para autorizar:
    // solo responden si se aporta la clave correcta (protegidos por rateLimit y kdfLimiter).
    if (isPublicPasswordPost(c.req.path, c.req.method)) {
      await next()
      return
    }

    const method = c.req.method
    if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
      const secFetchSite = c.req.header('sec-fetch-site')
      const origin = c.req.header('origin')
      const reqUrl = new URL(c.req.url)
      const expectedOrigin =
        config.trustProxy && c.req.header('x-forwarded-proto')
          ? `${c.req.header('x-forwarded-proto')}://${c.req.header('x-forwarded-host') || reqUrl.host}`
          : reqUrl.origin

      if (secFetchSite && secFetchSite !== 'same-origin') {
        console.warn(
          `[nubecita] CSRF bloqueado (${method} ${c.req.path}): sec-fetch-site=${secFetchSite}`
        )
        return c.text('Forbidden', 403)
      }
      // Si el navegador ya confirmó same-origin (ej. detrás de un proxy HTTP/HTTPS), permitir;
      // de lo contrario validar que Origin coincida con el origen esperado.
      if (secFetchSite !== 'same-origin' && origin && origin !== expectedOrigin) {
        console.warn(
          `[nubecita] CSRF bloqueado (${method} ${c.req.path}): origin=${origin} esperado=${expectedOrigin}`
        )
        return c.text('Forbidden', 403)
      }
    }
    await next()
  })
  app.use('*', async (c, next) => {
    if (isPublicPasswordPost(c.req.path, c.req.method)) {
      await next()
      return
    }
    return csrf({
      origin: (origin, ctx) => {
        const reqUrl = new URL(ctx.req.url)
        const expected =
          config.trustProxy && ctx.req.header('x-forwarded-proto')
            ? `${ctx.req.header('x-forwarded-proto')}://${ctx.req.header('x-forwarded-host') || reqUrl.host}`
            : reqUrl.origin
        return origin === expected
      },
    })(c, next)
  })
  app.use('*', async (c, next) => {
    c.set('deps', deps)
    await next()
  })
  app.use('*', attachSession)
  app.use('*', layoutMiddleware)

  app.notFound((c) => {
    return renderError(c, 'pageNotFound')
  })

  app.onError((err, c) => {
    if (err instanceof HTTPException) {
      if (c.req.path.startsWith('/api/')) {
        return err.getResponse()
      }
      if (err.status === 403) return renderError(c, 'forbidden')
      if (err.status === 404) return renderError(c, 'pageNotFound')
      if (err.status === 429) return renderError(c, 'tooManyRequests')
      return err.getResponse()
    }
    console.error('[nubecita] Error no controlado:', err)
    if (c.req.path.startsWith('/api/')) {
      return c.json({ error: 'Error interno del servidor' }, 500)
    }
    return renderError(c, 'internalError')
  })

  app.route('/', authRoutes)
  app.route('/', dashboardRoutes)
  app.route('/', fileRoutes)
  app.route('/', publicRoutes)

  return app
}

export async function bootstrapDefaultApp(): Promise<Hono<AppEnv>> {
  const config = getConfig()
  const db = openDatabase(config.dataDir)
  ensureStorageDir(config.storageDir)
  await cleanupOrphans(db, config.storageDir)
  // Limpieza periódica de sesiones expiradas y subidas huérfanas cada 15 min
  const app = createApp({ db, config })
  const cleanupTimer = setInterval(() => {
    cleanupOrphans(db, config.storageDir).catch((err) => {
      console.error('[nubecita] Error en limpieza periódica:', err)
    })
  }, 15 * 60 * 1000)
  if (typeof cleanupTimer.unref === 'function') cleanupTimer.unref()
  await ensureAdminUser(db, config.adminEmail, config.adminPassword)
  return app
}

