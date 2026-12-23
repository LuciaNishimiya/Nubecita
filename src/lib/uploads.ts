import { open, unlink } from 'node:fs/promises'
import {
  encodeHeader,
  encryptChunk,
  type PendingEncryptionMaterial,
} from './crypto'

export interface ChunkedUploadState {
  fileId: string
  ownerId: string
  isEncrypted: boolean
  partName: string
  partPath: string
  finalName: string
  expectedSize: number
  transferChunkSize: number
  nextPartIndex: number
  plainBytes: number
  storedBytes: number
  headerWritten: boolean
  cryptoChunkIndex: number
  material?: {
    key: CryptoKey
    salt: Uint8Array<ArrayBuffer>
    noncePrefix: Uint8Array<ArrayBuffer>
    chunkSize: number
    iterations: number
  }
  pendingBuf: Uint8Array<ArrayBuffer>
  pendingLen: number
  pendingFullBlock: Uint8Array<ArrayBuffer> | null
  busy: boolean
  expiresAt: number
}

export class ChunkTooLargeError extends Error {
  constructor(message = 'El fragmento excede el tamaño máximo permitido') {
    super(message)
    this.name = 'ChunkTooLargeError'
  }
}

export class ChunkOrderError extends Error {
  readonly expectedIndex: number
  constructor(expectedIndex: number) {
    super(`Índice de fragmento inesperado; se esperaba ${expectedIndex}`)
    this.name = 'ChunkOrderError'
    this.expectedIndex = expectedIndex
  }
}

export class UploadBusyError extends Error {
  constructor(message = 'Ya hay otro fragmento procesándose para esta subida') {
    super(message)
    this.name = 'UploadBusyError'
  }
}

function copyToOwnedBytes(view: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(view.byteLength))
  copy.set(view)
  return copy
}

export function alignTransferChunkSize(requested: number, cryptoChunkSize: number): number {
  const safeMax = Math.max(cryptoChunkSize, requested)
  if (safeMax <= cryptoChunkSize) return cryptoChunkSize
  return Math.floor(safeMax / cryptoChunkSize) * cryptoChunkSize
}

export class ChunkedUploadStore {
  private readonly items = new Map<string, ChunkedUploadState>()
  private readonly ttlMs: number

  constructor(ttlMs = 30 * 60 * 1000) {
    this.ttlMs = ttlMs
  }

  create(params: {
    fileId: string
    ownerId: string
    isEncrypted: boolean
    partName: string
    partPath: string
    finalName: string
    expectedSize: number
    transferChunkSize: number
    material?: Omit<PendingEncryptionMaterial, 'ownerId' | 'expiresAt'>
  }): ChunkedUploadState {
    this.prune()
    const chunkSize = params.material?.chunkSize ?? 0
    const state: ChunkedUploadState = {
      fileId: params.fileId,
      ownerId: params.ownerId,
      isEncrypted: params.isEncrypted,
      partName: params.partName,
      partPath: params.partPath,
      finalName: params.finalName,
      expectedSize: params.expectedSize,
      transferChunkSize: params.transferChunkSize,
      nextPartIndex: 0,
      plainBytes: 0,
      storedBytes: 0,
      headerWritten: false,
      cryptoChunkIndex: 0,
      material: params.material,
      pendingBuf: new Uint8Array(new ArrayBuffer(chunkSize)),
      pendingLen: 0,
      pendingFullBlock: null,
      busy: false,
      expiresAt: Date.now() + this.ttlMs,
    }
    this.items.set(params.fileId, state)
    return state
  }

  get(fileId: string, ownerId: string): ChunkedUploadState | null {
    this.prune()
    const state = this.items.get(fileId)
    if (!state || state.ownerId !== ownerId) return null
    return state
  }

  delete(fileId: string): void {
    this.items.delete(fileId)
  }

  touch(state: ChunkedUploadState): void {
    state.expiresAt = Date.now() + this.ttlMs
  }

  countByOwner(ownerId: string): number {
    this.prune()
    let count = 0
    for (const item of this.items.values()) {
      if (item.ownerId === ownerId) count += 1
    }
    return count
  }

  prune(): void {
    const now = Date.now()
    for (const [id, state] of this.items.entries()) {
      if (!state.busy && state.expiresAt <= now) {
        this.items.delete(id)
        unlink(state.partPath).catch(() => {})
      }
    }
  }
}

async function writeAllAt(
  fh: Awaited<ReturnType<typeof open>>,
  data: Uint8Array,
  position: number
): Promise<number> {
  let offset = 0
  while (offset < data.byteLength) {
    const { bytesWritten } = await fh.write(data, offset, data.byteLength - offset, position + offset)
    if (bytesWritten <= 0) {
      throw new Error('Escritura incompleta en disco')
    }
    offset += bytesWritten
  }
  return data.byteLength
}

/**
 * Añade un fragmento HTTP al archivo .part (cifrado por bloques o plano).
 * Si la conexión se corta a mitad del fragmento, revierte el archivo y el estado
 * al punto exacto anterior para que el cliente pueda reintentar el mismo índice.
 */
export async function appendUploadChunk(
  state: ChunkedUploadState,
  index: number,
  source: ReadableStream<Uint8Array>
): Promise<{ plainBytes: number; storedBytes: number; nextIndex: number }> {
  if (state.busy) {
    throw new UploadBusyError()
  }
  if (index !== state.nextPartIndex) {
    throw new ChunkOrderError(state.nextPartIndex)
  }

  state.busy = true

  // Snapshot para rollback atómico en caso de corte de red o ChunkTooLargeError
  const prevPlainBytes = state.plainBytes
  const prevStoredBytes = state.storedBytes
  const prevHeaderWritten = state.headerWritten
  const prevCryptoChunkIndex = state.cryptoChunkIndex
  const prevPendingLen = state.pendingLen
  const prevPendingBuf = state.isEncrypted
    ? copyToOwnedBytes(state.pendingBuf.subarray(0, state.pendingLen))
    : null
  const prevPendingFullBlock = state.pendingFullBlock
    ? copyToOwnedBytes(state.pendingFullBlock)
    : null

  const openFlags = state.storedBytes === 0 && !state.headerWritten ? 'w+' : 'r+'
  const fh = await open(state.partPath, openFlags)
  const reader = source.getReader()
  let receivedForThisPart = 0

  try {
    if (state.isEncrypted) {
      const mat = state.material!
      if (!state.headerWritten) {
        const header = encodeHeader(mat.chunkSize, mat.iterations, mat.salt, mat.noncePrefix)
        state.storedBytes += await writeAllAt(fh, header, state.storedBytes)
        state.headerWritten = true
      }

      const flushPendingFull = async (): Promise<void> => {
        const payload = state.pendingFullBlock!
        state.pendingFullBlock = null
        if (state.cryptoChunkIndex === 0xffffffff) {
          throw new Error('Se excedió el límite máximo de bloques cifrables')
        }
        const frame = await encryptChunk(
          mat.key,
          mat.noncePrefix,
          state.cryptoChunkIndex,
          payload,
          false
        )
        state.cryptoChunkIndex += 1
        state.storedBytes += await writeAllAt(fh, frame, state.storedBytes)
      }

      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        if (!value || value.byteLength === 0) continue

        receivedForThisPart += value.byteLength
        if (receivedForThisPart > state.transferChunkSize) {
          throw new ChunkTooLargeError(
            `El fragmento supera el límite de ${state.transferChunkSize} bytes`
          )
        }

        let pos = 0
        while (pos < value.byteLength) {
          if (state.pendingFullBlock !== null) {
            await flushPendingFull()
          }
          const space = mat.chunkSize - state.pendingLen
          const copyLen = Math.min(space, value.byteLength - pos)
          state.pendingBuf.set(value.subarray(pos, pos + copyLen), state.pendingLen)
          state.pendingLen += copyLen
          pos += copyLen
          state.plainBytes += copyLen

          if (state.pendingLen === mat.chunkSize) {
            state.pendingFullBlock = copyToOwnedBytes(state.pendingBuf)
            state.pendingLen = 0
          }
        }
      }
    } else {
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        if (!value || value.byteLength === 0) continue

        receivedForThisPart += value.byteLength
        if (receivedForThisPart > state.transferChunkSize) {
          throw new ChunkTooLargeError(
            `El fragmento supera el límite de ${state.transferChunkSize} bytes`
          )
        }

        const written = await writeAllAt(fh, value, state.storedBytes)
        state.storedBytes += written
        state.plainBytes += written
      }
    }

    state.nextPartIndex += 1
    return {
      plainBytes: state.plainBytes,
      storedBytes: state.storedBytes,
      nextIndex: state.nextPartIndex,
    }
  } catch (err) {
    // Revertir exactamente al estado previo al fragmento fallido
    await fh.truncate(prevStoredBytes).catch(() => {})
    state.plainBytes = prevPlainBytes
    state.storedBytes = prevStoredBytes
    state.headerWritten = prevHeaderWritten
    state.cryptoChunkIndex = prevCryptoChunkIndex
    state.pendingLen = prevPendingLen
    if (prevPendingBuf) {
      state.pendingBuf.set(prevPendingBuf, 0)
    }
    state.pendingFullBlock = prevPendingFullBlock
    throw err
  } finally {
    reader.releaseLock()
    await fh.close().catch(() => {})
    state.busy = false
  }
}

/**
 * Cierra el archivo .part escribiendo la cabecera (si el archivo pesa 0 bytes)
 * y el bloque final con bandera FLAG_FINAL en modo cifrado.
 */
export async function finalizeChunkedUploadFile(
  state: ChunkedUploadState
): Promise<{ plainBytes: number; storedBytes: number }> {
  if (state.busy) {
    throw new UploadBusyError()
  }
  state.busy = true
  const openFlags = state.storedBytes === 0 && !state.headerWritten ? 'w+' : 'r+'
  const fh = await open(state.partPath, openFlags)

  try {
    if (state.isEncrypted) {
      const mat = state.material!
      if (!state.headerWritten) {
        const header = encodeHeader(mat.chunkSize, mat.iterations, mat.salt, mat.noncePrefix)
        state.storedBytes += await writeAllAt(fh, header, state.storedBytes)
        state.headerWritten = true
      }

      if (state.pendingFullBlock !== null && state.pendingLen > 0) {
        const moreFrame = await encryptChunk(
          mat.key,
          mat.noncePrefix,
          state.cryptoChunkIndex,
          state.pendingFullBlock,
          false
        )
        state.cryptoChunkIndex += 1
        state.storedBytes += await writeAllAt(fh, moreFrame, state.storedBytes)
        state.pendingFullBlock = null

        const tail = copyToOwnedBytes(state.pendingBuf.subarray(0, state.pendingLen))
        const finalFrame = await encryptChunk(
          mat.key,
          mat.noncePrefix,
          state.cryptoChunkIndex,
          tail,
          true
        )
        state.cryptoChunkIndex += 1
        state.storedBytes += await writeAllAt(fh, finalFrame, state.storedBytes)
        state.pendingLen = 0
      } else if (state.pendingFullBlock !== null) {
        const finalFrame = await encryptChunk(
          mat.key,
          mat.noncePrefix,
          state.cryptoChunkIndex,
          state.pendingFullBlock,
          true
        )
        state.cryptoChunkIndex += 1
        state.storedBytes += await writeAllAt(fh, finalFrame, state.storedBytes)
        state.pendingFullBlock = null
      } else {
        // Archivo de 0 bytes o menor a chunkSize
        const tail = copyToOwnedBytes(state.pendingBuf.subarray(0, state.pendingLen))
        const finalFrame = await encryptChunk(
          mat.key,
          mat.noncePrefix,
          state.cryptoChunkIndex,
          tail,
          true
        )
        state.cryptoChunkIndex += 1
        state.storedBytes += await writeAllAt(fh, finalFrame, state.storedBytes)
        state.pendingLen = 0
      }
    }
    return {
      plainBytes: state.plainBytes,
      storedBytes: state.storedBytes,
    }
  } finally {
    await fh.close().catch(() => {})
    state.busy = false
  }
}

