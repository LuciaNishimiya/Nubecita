import type { Context } from 'hono'
import type { ContentfulStatusCode } from 'hono/utils/http-status'
import type { FC } from 'hono/jsx'
import type { AppEnv } from '../factory'

export type ErrorPreset =
  | 'pageNotFound'
  | 'fileNotFound'
  | 'fileMissingOnDisk'
  | 'forbidden'
  | 'encryptedFile'
  | 'unauthorized'
  | 'badRequest'
  | 'payloadTooLarge'
  | 'tooManyRequests'
  | 'internalError'
  | 'serviceUnavailable'

export interface ErrorPageProps {
  status: ContentfulStatusCode
  title: string
  message: string
  badge?: string
  hint?: string
}

const ERROR_PRESETS: Record<ErrorPreset, ErrorPageProps> = {
  pageNotFound: {
    status: 404,
    badge: 'No encontrada',
    title: 'Página no encontrada',
    message: 'La dirección que intentaste abrir no existe',
  },
  fileNotFound: {
    status: 404,
    badge: 'No encontrado',
    title: 'Archivo no encontrado',
    message: 'Este archivo no existe, fue eliminado o el enlace no es válido.',
  },
  fileMissingOnDisk: {
    status: 404,
    badge: 'No disponible',
    title: 'Archivo no disponible',
    message: 'El registro existe, pero el contenido del archivo ya no se encuentra en el servidor.',
  },
  forbidden: {
    status: 403,
    badge: 'Acceso denegado',
    title: 'No tienes permiso para acceder',
    message: 'Este recurso es privado y solo su propietario puede verlo.',
  },
  encryptedFile: {
    status: 403,
    badge: 'Encriptado',
    title: 'Este archivo está protegido con clave',
    message: 'Para verlo o descargarlo primero debes ingresar su clave de desencriptado.',
  },
  unauthorized: {
    status: 401,
    badge: 'No autorizado',
    title: 'Sesión requerida o expirada',
    message: 'Necesitas iniciar sesión o volver a validar tu clave para continuar.',
  },
  badRequest: {
    status: 400,
    badge: 'Solicitud inválida',
    title: 'No pudimos procesar la solicitud',
    message: 'Los datos enviados no son válidos o están incompletos.',
  },
  payloadTooLarge: {
    status: 413,
    badge: 'Demasiado grande',
    title: 'El fragmento supera el límite permitido',
    message: 'La solicitud excede el tamaño máximo aceptado por este endpoint.',
  },
  tooManyRequests: {
    status: 429,
    badge: 'Límite alcanzado',
    title: 'Demasiados intentos seguidos',
    message: 'Por seguridad bloqueamos temporalmente las solicitudes desde tu conexión.',
  },
  internalError: {
    status: 500,
    badge: 'Error del servidor',
    title: 'Ocurrió un error inesperado',
    message: 'No pudimos completar tu solicitud en este momento.',
  },
  serviceUnavailable: {
    status: 503,
    badge: 'No disponible',
    title: 'Servicio temporalmente ocupado',
    message: 'El servidor está atendiendo demasiadas operaciones simultáneas.',
  },
}

export const ErrorPage: FC<ErrorPageProps> = ({
  status,
  title,
  message,
  badge,
}) => (
  <main
    style={{
      minHeight: '100vh',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      padding: '1.5rem',
    }}
  >
    <div
      class="card"
      style={{
        width: '100%',
        maxWidth: '480px',
        padding: '2.25rem 2rem',
        textAlign: 'center',
      }}
    >
      <div
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: '0.5rem',
          marginBottom: '0.9rem',
        }}
      >
        <span
          class="badge"
          style="background: var(--danger-soft); color: var(--danger)"
        >
          {status}
          {badge ? ` · ${badge}` : ''}
        </span>
      </div>

      <h1
        style={{
          margin: '0 0 0.6rem',
          fontSize: '1.45rem',
          letterSpacing: '-0.02em',
          wordBreak: 'break-word',
        }}
      >
        {title}
      </h1>

      <p class="muted" style={{ margin: '0 0 0.75rem', fontSize: '0.95rem' }}>
        {message}
      </p>
    </div>
  </main>
)

export function getErrorPreset(preset: ErrorPreset): ErrorPageProps {
  return ERROR_PRESETS[preset]
}

export function renderError(
  c: Context<AppEnv>,
  preset: ErrorPreset,
  overrides: Partial<ErrorPageProps> = {}
): Response | Promise<Response> {
  const props: ErrorPageProps = {
    ...ERROR_PRESETS[preset],
    ...overrides,
  }

  if (c.req.method === 'HEAD') {
    return c.body(null, props.status)
  }

  c.status(props.status)
  return c.render(<ErrorPage {...props} />, { title: `${props.status} · ${props.title}`, customTitle: true })
}

