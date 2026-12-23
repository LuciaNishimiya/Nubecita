import { deleteCookie, getSignedCookie } from 'hono/cookie'
import { factory } from '../factory'
import { getSessionUser } from '../db/queries'

export const SESSION_COOKIE_NAME = 'nubecita_session'

export const attachSession = factory.defineMiddleware(async (c, next) => {
  const { db, config } = c.var.deps
  c.set('user', null)
  c.set('sessionId', null)

  const sessionId = await getSignedCookie(c, config.cookieSecret, SESSION_COOKIE_NAME)
  if (typeof sessionId === 'string' && sessionId.length > 0) {
    const user = getSessionUser(db, sessionId)
    if (user) {
      c.set('user', user)
      c.set('sessionId', sessionId)
    } else {
      deleteCookie(c, SESSION_COOKIE_NAME, { path: '/' })
    }
  }

  await next()
})

export const requireAuthPage = factory.defineMiddleware(async (c, next) => {
  if (!c.var.user) {
    return c.redirect('/login')
  }
  await next()
})

export const requireAuthApi = factory.defineMiddleware(async (c, next) => {
  if (!c.var.user) {
    return c.json({ error: 'Sesión requerida' }, 401)
  }
  await next()
})

