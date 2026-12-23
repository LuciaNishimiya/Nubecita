import type { Context } from 'hono'

interface Bucket {
  failures: number[]
}

export class RateLimiter {
  private readonly buckets = new Map<string, Bucket>()
  private readonly maxFailures: number
  private readonly windowMs: number
  private readonly maxBuckets: number
  private opsSincePrune = 0

  constructor(maxFailures: number, windowMs: number, maxBuckets = 5_000) {
    this.maxFailures = maxFailures
    this.windowMs = windowMs
    this.maxBuckets = maxBuckets
  }

  private pruneBucket(bucket: Bucket, now: number): void {
    const cutoff = now - this.windowMs
    bucket.failures = bucket.failures.filter((ts) => ts > cutoff)
  }

  private maybePruneAll(now: number): void {
    this.opsSincePrune += 1
    if (this.opsSincePrune < 100 && this.buckets.size < this.maxBuckets) return
    this.opsSincePrune = 0
    for (const [key, bucket] of this.buckets.entries()) {
      this.pruneBucket(bucket, now)
      if (bucket.failures.length === 0) {
        this.buckets.delete(key)
      }
    }
    // Si aún supera el límite por inundación de claves distintas, elimina las más antiguas (orden de inserción)
    while (this.buckets.size > this.maxBuckets) {
      const oldestKey = this.buckets.keys().next().value
      if (oldestKey === undefined) break
      this.buckets.delete(oldestKey)
    }
  }

  isBlocked(key: string): boolean {
    const bucket = this.buckets.get(key)
    if (!bucket) return false
    const now = Date.now()
    this.pruneBucket(bucket, now)
    if (bucket.failures.length === 0) {
      this.buckets.delete(key)
      return false
    }
    return bucket.failures.length >= this.maxFailures
  }

  recordFailure(key: string): void {
    const now = Date.now()
    this.maybePruneAll(now)
    let bucket = this.buckets.get(key)
    if (!bucket) {
      bucket = { failures: [] }
      this.buckets.set(key, bucket)
    }
    this.pruneBucket(bucket, now)
    bucket.failures.push(now)
  }

  reset(key: string): void {
    this.buckets.delete(key)
  }
}

export class ConcurrencyLimiter {
  private active = 0
  private readonly maxConcurrent: number

  constructor(maxConcurrent: number) {
    this.maxConcurrent = maxConcurrent
  }

  tryAcquire(): boolean {
    if (this.active >= this.maxConcurrent) return false
    this.active += 1
    return true
  }

  release(): void {
    if (this.active > 0) this.active -= 1
  }
}

interface BunServerLike {
  requestIP?: (req: Request) => { address: string } | null
}

/**
 * Obtiene la IP del cliente de forma segura:
 * - Solo confía en X-Real-IP / X-Forwarded-For cuando TRUST_PROXY=true.
 * - En X-Forwarded-For usa el ÚLTIMO salto (añadido por el proxy de confianza),
 *   no el primero (falsificable por el cliente).
 * - Por defecto usa la IP real del socket de Bun (server.requestIP).
 */
export function getClientIp(c: Context, trustProxy = false): string {
  if (trustProxy) {
    const realIp = c.req.header('x-real-ip')?.trim()
    if (realIp) return realIp
    const forwarded = c.req.header('x-forwarded-for')
    if (forwarded) {
      const parts = forwarded.split(',').map((p) => p.trim()).filter(Boolean)
      const proxyAppended = parts[parts.length - 1]
      if (proxyAppended) return proxyAppended
    }
  }

  const server = c.env as BunServerLike | undefined
  if (server && typeof server.requestIP === 'function') {
    const addr = server.requestIP(c.req.raw)?.address
    if (addr) return addr
  }

  return 'local'
}
