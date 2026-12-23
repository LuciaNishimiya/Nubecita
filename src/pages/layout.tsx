import { jsxRenderer } from 'hono/jsx-renderer'
import { Style, css } from 'hono/css'

declare module 'hono' {
  interface ContextRenderer {
    (content: string | Promise<string>, props?: { title?: string, customTitle?: boolean }): Response | Promise<Response>
  }
}

export const globalStyles = css`
  :-hono-global {
    :root {
      --bg: #f3f7fb;
      --surface: #ffffff;
      --surface-muted: #f8fafd;
      --border: #d9e4f0;
      --text: #152238;
      --text-muted: #5a6d85;
      --primary: #2563eb;
      --primary-hover: #1d4ed8;
      --primary-soft: #e8f0fe;
      --danger: #dc2626;
      --danger-soft: #fee2e2;
      --success: #0f766e;
      --success-soft: #ccfbf1;
      --lock: #7c3aed;
      --lock-soft: #ede9fe;
      --shadow: 0 10px 30px rgba(21, 34, 56, 0.06);
      --radius: 14px;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      min-height: 100vh;
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto,
        Helvetica, Arial, sans-serif;
      background: radial-gradient(circle at top right, #e0eeff 0%, var(--bg) 48%);
      color: var(--text);
      line-height: 1.5;
    }

    a {
      color: var(--primary);
      text-decoration: none;
    }

    a:hover {
      text-decoration: underline;
    }

    button,
    input,
    select {
      font: inherit;
    }

    .container {
      width: min(1040px, 100% - 2rem);
      margin: 0 auto;
      padding: 1.5rem 0 3rem;
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      box-shadow: var(--shadow);
      padding: 1.5rem;
    }

    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 0.45rem;
      padding: 0.58rem 1rem;
      border-radius: 10px;
      border: 1px solid transparent;
      font-weight: 600;
      font-size: 0.92rem;
      cursor: pointer;
      transition: background 0.15s ease, border-color 0.15s ease, transform 0.05s ease;
      text-decoration: none;
    }

    .btn:hover {
      text-decoration: none;
    }

    .btn:active {
      transform: translateY(1px);
    }

    .btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }

    .btn-primary {
      background: var(--primary);
      color: #fff;
    }

    .btn-primary:hover {
      background: var(--primary-hover);
    }

    .btn-secondary {
      background: var(--surface-muted);
      color: var(--text);
      border-color: var(--border);
    }

    .btn-secondary:hover {
      background: #edf2f8;
    }

    .btn-danger {
      background: var(--danger-soft);
      color: var(--danger);
      border-color: #fecaca;
    }

    .btn-danger:hover {
      background: #fecaca;
    }

    .btn-sm {
      padding: 0.38rem 0.7rem;
      font-size: 0.82rem;
      border-radius: 8px;
    }

    .field {
      display: flex;
      flex-direction: column;
      gap: 0.35rem;
    }

    .field label {
      font-size: 0.88rem;
      font-weight: 600;
      color: var(--text);
    }

    .input {
      width: 100%;
      padding: 0.62rem 0.82rem;
      border: 1px solid var(--border);
      border-radius: 10px;
      background: #fff;
      color: var(--text);
      outline: none;
    }

    .input:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.14);
    }

    .badge {
      display: inline-flex;
      align-items: center;
      gap: 0.3rem;
      padding: 0.2rem 0.6rem;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
      white-space: nowrap;
    }

    .badge-encrypted {
      background: var(--lock-soft);
      color: var(--lock);
    }

    .badge-public {
      background: var(--success-soft);
      color: var(--success);
    }

    .badge-private {
      background: var(--surface-muted);
      color: var(--text-muted);
      border: 1px solid var(--border);
    }

    .alert {
      padding: 0.78rem 1rem;
      border-radius: 10px;
      font-size: 0.92rem;
      margin-bottom: 1rem;
    }

    .alert-error {
      background: var(--danger-soft);
      color: var(--danger);
      border: 1px solid #fecaca;
    }

    .alert-success {
      background: var(--success-soft);
      color: var(--success);
      border: 1px solid #99f6e4;
    }

    .muted {
      color: var(--text-muted);
    }

    .brand {
      display: inline-flex;
      align-items: center;
      gap: 0.6rem;
      font-weight: 800;
      font-size: 1.25rem;
      color: var(--text);
      letter-spacing: -0.02em;
    }

    .brand:hover {
      text-decoration: none;
    }
  }
`

export const layoutMiddleware = jsxRenderer(({ children, title, customTitle }) => {
  const pageTitle = title ? `${title} ${customTitle ? '' : ' · Nubecita'} ` : 'Nubecita'
  return (
    <html lang="en">
      <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>{pageTitle}</title>
        <Style>{globalStyles}</Style>
      </head>
      <body class={globalStyles}>{children}</body>
    </html>
  )
})

