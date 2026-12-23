import { createFactory } from 'hono/factory'
import type { Database } from 'bun:sqlite'
import type { AppConfig } from './env'
import type { AuthUser } from './db/queries'
import type { PendingUploadStore, PreviewSessionStore } from './lib/crypto'
import type { ChunkedUploadStore } from './lib/uploads'
import type { ConcurrencyLimiter, RateLimiter } from './middleware/rateLimit'

export interface AppDeps {
  db: Database
  config: AppConfig
  uploads: PendingUploadStore
  chunkedUploads: ChunkedUploadStore
  previews: PreviewSessionStore
  loginLimiter: RateLimiter
  decryptLimiter: RateLimiter
  decryptFileLimiter: RateLimiter
  kdfLimiter: ConcurrencyLimiter
}

export interface AppEnv {
  Variables: {
    user: AuthUser | null
    sessionId: string | null
    deps: AppDeps
  }
}

export const factory = createFactory<AppEnv>()

