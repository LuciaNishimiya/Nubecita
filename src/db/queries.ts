import type { Database } from 'bun:sqlite'

export interface UserRow {
  id: string
  email: string
  password_hash: string
  role: 'admin' | 'user'
  created_at: number
}

export interface AuthUser {
  id: string
  email: string
  role: 'admin' | 'user'
}

export interface FileRow {
  id: string
  owner_id: string
  original_name: string
  storage_name: string
  mime_type: string
  size_bytes: number
  stored_bytes: number
  is_encrypted: number
  is_public: number
  status: 'uploading' | 'ready'
  chunk_size: number | null
  created_at: number
}

export function countUsers(db: Database): number {
  const row = db.query<{ count: number }, []>('SELECT COUNT(*) AS count FROM users').get()
  return row?.count ?? 0
}

export function createUser(
  db: Database,
  user: { id: string; email: string; passwordHash: string; role: 'admin' | 'user' }
): void {
  db.query(
    `INSERT INTO users (id, email, password_hash, role, created_at)
     VALUES (?, ?, ?, ?, ?)`
  ).run(user.id, user.email.trim().toLowerCase(), user.passwordHash, user.role, Date.now())
}

export function getUserByEmail(db: Database, email: string): UserRow | null {
  return (
    db
      .query<UserRow, [string]>('SELECT * FROM users WHERE email = ?')
      .get(email.trim().toLowerCase()) ?? null
  )
}

export function createSession(
  db: Database,
  session: { id: string; userId: string; expiresAt: number }
): void {
  db.query(
    `INSERT INTO sessions (id, user_id, expires_at, created_at)
     VALUES (?, ?, ?, ?)`
  ).run(session.id, session.userId, session.expiresAt, Date.now())
}

export function getSessionUser(db: Database, sessionId: string): AuthUser | null {
  const row = db
    .query<{ id: string; email: string; role: 'admin' | 'user'; expires_at: number }, [string]>(
      `SELECT u.id, u.email, u.role, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.id = ?`
    )
    .get(sessionId)

  if (!row) return null
  if (row.expires_at <= Date.now()) {
    deleteSession(db, sessionId)
    return null
  }
  return { id: row.id, email: row.email, role: row.role }
}

export function deleteSession(db: Database, sessionId: string): void {
  db.query('DELETE FROM sessions WHERE id = ?').run(sessionId)
}

export function deleteExpiredSessions(db: Database): void {
  db.query('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now())
}

export function insertUploadingFile(
  db: Database,
  file: {
    id: string
    ownerId: string
    originalName: string
    storageName: string
    mimeType: string
    expectedSize: number
    isEncrypted: boolean
    isPublic: boolean
    chunkSize: number | null
  }
): void {
  db.query(
    `INSERT INTO files (
      id, owner_id, original_name, storage_name, mime_type,
      size_bytes, stored_bytes, is_encrypted, is_public, status, chunk_size, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, 'uploading', ?, ?)`
  ).run(
    file.id,
    file.ownerId,
    file.originalName,
    file.storageName,
    file.mimeType,
    file.expectedSize,
    file.isEncrypted ? 1 : 0,
    file.isEncrypted ? 0 : file.isPublic ? 1 : 0,
    file.chunkSize,
    Date.now()
  )
}

export function finalizeUploadingFile(
  db: Database,
  fileId: string,
  ownerId: string,
  storageName: string,
  sizeBytes: number,
  storedBytes: number
): boolean {
  const result = db
    .query(
      `UPDATE files
       SET status = 'ready', storage_name = ?, size_bytes = ?, stored_bytes = ?
       WHERE id = ? AND owner_id = ? AND status = 'uploading'`
    )
    .run(storageName, sizeBytes, storedBytes, fileId, ownerId)
  return result.changes === 1
}

export function countUploadingFilesByOwner(db: Database, ownerId: string): number {
  const row = db
    .query<{ count: number }, [string]>(
      `SELECT COUNT(*) AS count FROM files WHERE owner_id = ? AND status = 'uploading'`
    )
    .get(ownerId)
  return row?.count ?? 0
}

export function getFileById(db: Database, fileId: string): FileRow | null {
  return db.query<FileRow, [string]>('SELECT * FROM files WHERE id = ?').get(fileId) ?? null
}

export function listFilesByOwner(db: Database, ownerId: string): FileRow[] {
  return db
    .query<FileRow, [string]>(
      `SELECT * FROM files
       WHERE owner_id = ? AND status = 'ready'
       ORDER BY created_at DESC`
    )
    .all(ownerId)
}

export function listStaleUploadingFiles(db: Database, olderThanMs: number): FileRow[] {
  return db
    .query<FileRow, [number]>(
      `SELECT * FROM files
       WHERE status = 'uploading' AND created_at <= ?`
    )
    .all(olderThanMs)
}

export function updateFile(
  db: Database,
  fileId: string,
  ownerId: string,
  patch: { originalName?: string; isPublic?: boolean }
): boolean {
  const existing = db
    .query<FileRow, [string, string]>('SELECT * FROM files WHERE id = ? AND owner_id = ?')
    .get(fileId, ownerId)
  if (!existing) return false

  const nextName = patch.originalName ?? existing.original_name
  const nextPublic =
    existing.is_encrypted === 1
      ? 0
      : patch.isPublic !== undefined
        ? patch.isPublic
          ? 1
          : 0
        : existing.is_public

  db.query('UPDATE files SET original_name = ?, is_public = ? WHERE id = ? AND owner_id = ?').run(
    nextName,
    nextPublic,
    fileId,
    ownerId
  )
  return true
}

export function deleteFileRecord(db: Database, fileId: string, ownerId: string): FileRow | null {
  const existing = db
    .query<FileRow, [string, string]>('SELECT * FROM files WHERE id = ? AND owner_id = ?')
    .get(fileId, ownerId)
  if (!existing) return null
  db.query('DELETE FROM files WHERE id = ? AND owner_id = ?').run(fileId, ownerId)
  return existing
}

export function forceDeleteFileRecord(db: Database, fileId: string): void {
  db.query('DELETE FROM files WHERE id = ?').run(fileId)
}

export async function ensureAdminUser(
  db: Database,
  adminEmail?: string,
  adminPassword?: string
): Promise<void> {
  if (countUsers(db) > 0) return
  if (!adminEmail || !adminPassword) {
    console.warn(
      '[nubecita] No hay usuarios registrados. Define ADMIN_EMAIL y ADMIN_PASSWORD en .env para crear el usuario administrador inicial.'
    )
    return
  }
  const passwordHash = await Bun.password.hash(adminPassword, { algorithm: 'argon2id' })
  createUser(db, {
    id: crypto.randomUUID(),
    email: adminEmail,
    passwordHash,
    role: 'admin',
  })
  console.log(`[nubecita] Usuario administrador inicial creado: ${adminEmail.trim().toLowerCase()}`)
}

