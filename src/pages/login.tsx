import type { FC } from 'hono/jsx'

interface LoginPageProps {
  error?: string
  email?: string
}

export const LoginPage: FC<LoginPageProps> = ({ error, email }) => (
  <main
    style={{
      minHeight: '100vh',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      padding: '1.5rem',
    }}
  >
    <div class="card" style={{ width: '100%', maxWidth: '410px', padding: '2rem' }}>
      <div >

      </div>

      {error && (
        <div class="alert alert-error" role="alert">
          {error}
        </div>
      )}

      <form method="post" action="/login" style={{ display: 'grid', gap: '1rem' }}>
        <div class="field">
          <label for="email"></label>
          <input
            id="email"
            name="email"
            type="email"
            class="input"
            required
            placeholder="Enter email"
            value={email ?? ''}
          />
        </div>

        <div class="field">
          <label for="password"></label>
          <input
            id="password"
            name="password"
            type="password"
            class="input"
            required
            autocomplete="current-password"
            placeholder="••••••••"
          />
        </div>

        <button type="submit" class="btn btn-primary" style={{ width: '100%', marginTop: '0.4rem' }}>
          Login
        </button>
      </form>
    </div>
  </main>
)

