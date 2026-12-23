import { mkdirSync } from 'node:fs'
import { rename, unlink } from 'node:fs/promises'
import { basename, join } from 'node:path'

const SAFE_STORAGE_NAME_RE = /^[a-f0-9-]+\.(enc|raw|part)$/i

export function ensureStorageDir(storageDir: string): void {
  mkdirSync(storageDir, { recursive: true })
}

export function resolveStoragePath(storageDir: string, storageName: string): string {
  const safe = basename(storageName)
  if (safe !== storageName || !SAFE_STORAGE_NAME_RE.test(safe)) {
    throw new Error(`Nombre de almacenamiento inválido: ${storageName}`)
  }
  return join(storageDir, safe)
}

export function getPartStorageName(fileId: string): string {
  return `${fileId}.part`
}

export function getFinalStorageName(fileId: string, isEncrypted: boolean): string {
  return `${fileId}.${isEncrypted ? 'enc' : 'raw'}`
}

export async function finalizePartFile(
  storageDir: string,
  partName: string,
  finalName: string
): Promise<void> {
  const partPath = resolveStoragePath(storageDir, partName)
  const finalPath = resolveStoragePath(storageDir, finalName)
  await rename(partPath, finalPath)
}

export async function removeStoredFile(storageDir: string, storageName: string): Promise<void> {
  const filePath = resolveStoragePath(storageDir, storageName)
  try {
    await unlink(filePath)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code !== 'ENOENT') throw err
  }
}

export async function writeRawStreamToDisk(
  source: ReadableStream<Uint8Array>,
  destinationPath: string
): Promise<number> {
  const file = Bun.file(destinationPath)
  const writer = file.writer({ highWaterMark: 1024 * 1024 })
  let bytesWritten = 0
  const reader = source.getReader()

  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value || value.byteLength === 0) continue
      writer.write(value)
      bytesWritten += value.byteLength
      // Presión de retorno simple para no acumular buffers en subidas muy rápidas
      await writer.flush()
    }
    await writer.end()
    return bytesWritten
  } catch (err) {
    await writer.end().catch(() => {})
    await unlink(destinationPath).catch(() => {})
    throw err
  } finally {
    reader.releaseLock()
  }
}

