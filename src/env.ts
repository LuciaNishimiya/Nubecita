import { randomBytes } from 'node:crypto'

export interface AppConfig {
  cookieSecret: string
  dataDir: string
  storageDir: string
  chunkSizeBytes: number
  transferChunkSizeBytes: number
  pbkdf2Iterations: number
  sessionTtlSeconds: number
  isProduction: boolean
  trustProxy: boolean
  adminEmail?: string
  adminPassword?: string
}

let cachedDefaultConfig: AppConfig | null = null

function parsePositiveInt(value: string | undefined, fallback: number, name: string): number {
  if (!value) return fallback
  const parsed = Number.parseInt(value, 10)
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`La variable de entorno ${name} debe ser un entero positivo`)
  }
  return parsed
}

export function loadConfig(overrides: Partial<AppConfig> = {}): AppConfig {
  const isProduction = overrides.isProduction ?? process.env.NODE_ENV === 'production'

  let cookieSecret = overrides.cookieSecret ?? process.env.COOKIE_SECRET
  if (!cookieSecret) {
    if (isProduction) {
      throw new Error('COOKIE_SECRET es obligatorio cuando NODE_ENV=production')
    }
    cookieSecret = randomBytes(32).toString('hex')
    console.warn(
      '[nubecita] COOKIE_SECRET no definido; usando un secreto temporal para desarrollo. Las sesiones se cerrarán al reiniciar.'
    )
  }

  return {
    cookieSecret,
    dataDir: overrides.dataDir ?? process.env.DATA_DIR ?? './data',
    storageDir: overrides.storageDir ?? process.env.STORAGE_DIR ?? './storage',
    chunkSizeBytes:
      overrides.chunkSizeBytes ??
      parsePositiveInt(process.env.CHUNK_SIZE_BYTES, 1_048_576, 'CHUNK_SIZE_BYTES'),
    transferChunkSizeBytes:
      overrides.transferChunkSizeBytes ??
      parsePositiveInt(
        process.env.TRANSFER_CHUNK_SIZE_BYTES,
        60 * 1024 * 1024,
        'TRANSFER_CHUNK_SIZE_BYTES'
      ),
    pbkdf2Iterations:
      overrides.pbkdf2Iterations ??
      parsePositiveInt(process.env.PBKDF2_ITERATIONS, 310_000, 'PBKDF2_ITERATIONS'),
    sessionTtlSeconds:
      overrides.sessionTtlSeconds ??
      parsePositiveInt(process.env.SESSION_TTL_SECONDS, 60 * 60 * 24 * 7, 'SESSION_TTL_SECONDS'),
    isProduction,
    trustProxy: overrides.trustProxy ?? process.env.TRUST_PROXY === 'true',
    adminEmail: overrides.adminEmail ?? process.env.ADMIN_EMAIL,
    adminPassword: overrides.adminPassword ?? process.env.ADMIN_PASSWORD,
  }
}

export function getConfig(): AppConfig {
  if (!cachedDefaultConfig) {
    cachedDefaultConfig = loadConfig()
  }
  return cachedDefaultConfig
}

