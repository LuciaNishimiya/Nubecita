import { deleteCookie, setSignedCookie } from 'hono/cookie'
import { factory } from '../factory'
import { createSession, deleteSession, getUserByEmail } from '../db/queries'
import { SESSION_COOKIE_NAME } from '../middleware/auth'
import { getClientIp } from '../middleware/rateLimit'
import { LoginPage } from '../pages/login'

export const authRoutes = factory.createApp()

let dummyPasswordHashPromise: Promise<string> | null = null
function getDummyPasswordHash(): Promise<string> {
  if (!dummyPasswordHashPromise) {
    dummyPasswordHashPromise = Bun.password.hash(crypto.randomUUID(), { algorithm: 'argon2id' })
  }
  return dummyPasswordHashPromise
}

authRoutes.get('/login', (c) => {
  if (c.var.user) return c.redirect('/')
  c.status(404)
  return c.render(<LoginPage />,
    { title: 'Login', customTitle: true })
})

authRoutes.post('/login', async (c) => {
  const { db, config, loginLimiter } = c.var.deps
  const ip = getClientIp(c, config.trustProxy)

  if (loginLimiter.isBlocked(ip)) {
    c.status(429)
    return c.render(
      <LoginPage error="Demasiados intentos fallidos. Espera unos minutos e inténtalo de nuevo." />,
      { title: 'Login', customTitle: true }
    )
  }

  const body = await c.req.parseBody()
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : ''
  const password = typeof body.password === 'string' ? body.password : ''

  if (!email || !password) {
    c.status(400)
    return c.render(<LoginPage email={email} error="Ingresa tu correo y contraseña." />,
      { title: 'Login', customTitle: true })
  }

  const user = getUserByEmail(db, email)
  const hashToCheck = user ? user.password_hash : await getDummyPasswordHash()
  const passwordOk = await Bun.password.verify(password, hashToCheck)
  if (!user || !passwordOk) {
    loginLimiter.recordFailure(ip)
    c.status(401)
    return c.render(<LoginPage email={email} error="Correo o contraseña incorrectos." />,
      { title: 'Login', customTitle: true })
  }

  loginLimiter.reset(ip)

  const sessionId = crypto.randomUUID()
  const expiresAt = Date.now() + config.sessionTtlSeconds * 1000
  createSession(db, { id: sessionId, userId: user.id, expiresAt })

  await setSignedCookie(c, SESSION_COOKIE_NAME, sessionId, config.cookieSecret, {
    httpOnly: true,
    sameSite: 'Lax',
    secure: config.isProduction,
    path: '/',
    maxAge: config.sessionTtlSeconds,
  })

  return c.redirect('/')
})

authRoutes.post('/logout', (c) => {
  const { db } = c.var.deps
  if (c.var.sessionId) {
    deleteSession(db, c.var.sessionId)
  }
  deleteCookie(c, SESSION_COOKIE_NAME, { path: '/' })
  return c.redirect('/login')
})
