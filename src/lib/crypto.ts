export const ENVELOPE_VERSION = 0x02
export const HEADER_SIZE = 33 // 1 version + 4 chunkSize + 4 iterations + 16 salt + 8 noncePrefix
export const FRAME_HEADER_SIZE = 5 // 1 flags + 4 ciphertextLen
export const GCM_TAG_BYTES = 16
export const FLAG_MORE = 0x00
export const FLAG_FINAL = 0x01
export const SALT_BYTES = 16
export const NONCE_PREFIX_BYTES = 8
export const IV_BYTES = 12
export const MAX_ALLOWED_CHUNK_SIZE = 16 * 1024 * 1024 // 16 MiB de cota de seguridad de encabezado
export const MAX_ALLOWED_ITERATIONS = 1_000_000
export const MAX_PASSWORD_BYTES = 1024

const passwordEncoder = new TextEncoder()

export function isPasswordTooLong(password: string): boolean {
  return passwordEncoder.encode(password).byteLength > MAX_PASSWORD_BYTES
}

export class WrongPasswordError extends Error {
  constructor(message = 'Clave incorrecta o archivo dañado') {
    super(message)
    this.name = 'WrongPasswordError'
  }
}

export class CorruptEnvelopeError extends Error {
  constructor(message = 'Formato cifrado inválido o archivo corrupto') {
    super(message)
    this.name = 'CorruptEnvelopeError'
  }
}

export interface PendingEncryptionMaterial {
  ownerId: string
  key: CryptoKey
  salt: Uint8Array<ArrayBuffer>
  noncePrefix: Uint8Array<ArrayBuffer>
  chunkSize: number
  iterations: number
  expiresAt: number
}

export class PendingUploadStore {
  private readonly items = new Map<string, PendingEncryptionMaterial>()
  private readonly ttlMs: number

  constructor(ttlMs = 15 * 60 * 1000) {
    this.ttlMs = ttlMs
  }

  set(fileId: string, material: Omit<PendingEncryptionMaterial, 'expiresAt'>): void {
    this.prune()
    this.items.set(fileId, {
      ...material,
      expiresAt: Date.now() + this.ttlMs,
    })
  }

  take(fileId: string, ownerId: string): PendingEncryptionMaterial | null {
    this.prune()
    const item = this.items.get(fileId)
    if (!item || item.ownerId !== ownerId) return null
    this.items.delete(fileId)
    return item
  }

  delete(fileId: string): void {
    this.items.delete(fileId)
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
    for (const [key, item] of this.items.entries()) {
      if (item.expiresAt <= now) {
        this.items.delete(key)
      }
    }
  }
}

export interface PreviewSession {
  fileId: string
  key: CryptoKey
  noncePrefix: Uint8Array<ArrayBuffer>
  chunkSize: number
  plainSize: number
  expiresAt: number
}

export class PreviewSessionStore {
  private readonly items = new Map<string, PreviewSession>()
  private readonly ttlMs: number
  private readonly maxSessions: number

  constructor(ttlMs = 30 * 60 * 1000, maxSessions = 500) {
    this.ttlMs = ttlMs
    this.maxSessions = maxSessions
  }

  create(session: Omit<PreviewSession, 'expiresAt'>): string {
    this.prune()
    while (this.items.size >= this.maxSessions) {
      const oldest = this.items.keys().next().value
      if (oldest === undefined) break
      this.items.delete(oldest)
    }
    const token = Array.from(randomBytes(32), (b) => b.toString(16).padStart(2, '0')).join('')
    this.items.set(token, {
      ...session,
      expiresAt: Date.now() + this.ttlMs,
    })
    return token
  }

  get(token: string, expectedFileId: string): PreviewSession | null {
    this.prune()
    const session = this.items.get(token)
    if (!session || session.fileId !== expectedFileId) return null
    if (session.expiresAt <= Date.now()) {
      this.items.delete(token)
      return null
    }
    return session
  }

  delete(token: string): void {
    this.items.delete(token)
  }

  deleteByFileId(fileId: string): void {
    for (const [token, session] of this.items.entries()) {
      if (session.fileId === fileId) {
        this.items.delete(token)
      }
    }
  }

  prune(): void {
    const now = Date.now()
    for (const [token, session] of this.items.entries()) {
      if (session.expiresAt <= now) {
        this.items.delete(token)
      }
    }
  }
}

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(length))
  crypto.getRandomValues(bytes)
  return bytes
}

function toArrayBufferView(view: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(view.byteLength))
  copy.set(view)
  return copy
}

export async function deriveFileKey(
  password: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number,
  usage: 'encrypt' | 'decrypt'
): Promise<CryptoKey> {
  const encoder = new TextEncoder()
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  )

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    {
      name: 'AES-GCM',
      length: 256,
    },
    false,
    [usage]
  )
}

export async function createEncryptionMaterial(
  ownerId: string,
  password: string,
  chunkSize: number,
  iterations: number
): Promise<Omit<PendingEncryptionMaterial, 'expiresAt'>> {
  const salt = randomBytes(SALT_BYTES)
  const noncePrefix = randomBytes(NONCE_PREFIX_BYTES)
  const key = await deriveFileKey(password, salt, iterations, 'encrypt')
  return {
    ownerId,
    key,
    salt,
    noncePrefix,
    chunkSize,
    iterations,
  }
}

export function encodeHeader(
  chunkSize: number,
  iterations: number,
  salt: Uint8Array,
  noncePrefix: Uint8Array
): Uint8Array<ArrayBuffer> {
  const header = new Uint8Array(new ArrayBuffer(HEADER_SIZE))
  const view = new DataView(header.buffer)
  header[0] = ENVELOPE_VERSION
  view.setUint32(1, chunkSize, false)
  view.setUint32(5, iterations, false)
  header.set(salt, 9)
  header.set(noncePrefix, 25)
  return header
}

export function decodeHeader(header: Uint8Array): {
  chunkSize: number
  iterations: number
  salt: Uint8Array<ArrayBuffer>
  noncePrefix: Uint8Array<ArrayBuffer>
} {
  if (header.byteLength !== HEADER_SIZE) {
    throw new CorruptEnvelopeError('Cabecera cifrada incompleta')
  }
  if (header[0] !== ENVELOPE_VERSION) {
    throw new CorruptEnvelopeError(`Versión de cifrado no soportada: ${header[0]}`)
  }
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength)
  const chunkSize = view.getUint32(1, false)
  const iterations = view.getUint32(5, false)
  if (chunkSize === 0 || chunkSize > MAX_ALLOWED_CHUNK_SIZE) {
    throw new CorruptEnvelopeError('Tamaño de bloque inválido en cabecera')
  }
  if (iterations === 0 || iterations > MAX_ALLOWED_ITERATIONS) {
    throw new CorruptEnvelopeError('Número de iteraciones PBKDF2 inválido')
  }
  return {
    chunkSize,
    iterations,
    salt: toArrayBufferView(header.subarray(9, 25)),
    noncePrefix: toArrayBufferView(header.subarray(25, 33)),
  }
}

function makeIv(noncePrefix: Uint8Array, chunkIndex: number): Uint8Array<ArrayBuffer> {
  const iv = new Uint8Array(new ArrayBuffer(IV_BYTES))
  iv.set(noncePrefix, 0)
  new DataView(iv.buffer).setUint32(8, chunkIndex, false)
  return iv
}

function makeAad(chunkIndex: number, isFinal: boolean): Uint8Array<ArrayBuffer> {
  const aad = new Uint8Array(new ArrayBuffer(5))
  new DataView(aad.buffer).setUint32(0, chunkIndex, false)
  aad[4] = isFinal ? FLAG_FINAL : FLAG_MORE
  return aad
}

export async function encryptChunk(
  key: CryptoKey,
  noncePrefix: Uint8Array,
  chunkIndex: number,
  plainChunk: Uint8Array<ArrayBuffer>,
  isFinal: boolean
): Promise<Uint8Array<ArrayBuffer>> {
  const iv = makeIv(noncePrefix, chunkIndex)
  const additionalData = makeAad(chunkIndex, isFinal)
  const cipherBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData },
    key,
    plainChunk
  )
  const frame = new Uint8Array(new ArrayBuffer(FRAME_HEADER_SIZE + cipherBuffer.byteLength))
  frame[0] = isFinal ? FLAG_FINAL : FLAG_MORE
  new DataView(frame.buffer).setUint32(1, cipherBuffer.byteLength, false)
  frame.set(new Uint8Array(cipherBuffer), FRAME_HEADER_SIZE)
  return frame
}

export async function decryptChunk(
  key: CryptoKey,
  noncePrefix: Uint8Array,
  chunkIndex: number,
  cipherBytes: Uint8Array<ArrayBuffer>,
  isFinal: boolean
): Promise<Uint8Array<ArrayBuffer>> {
  const iv = makeIv(noncePrefix, chunkIndex)
  const additionalData = makeAad(chunkIndex, isFinal)
  const plainBuffer = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData },
    key,
    cipherBytes
  )
  return new Uint8Array(plainBuffer)
}

class ExactStreamReader {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>
  private stash: Uint8Array = new Uint8Array(0)
  private offset = 0
  private eof = false

  constructor(stream: ReadableStream<Uint8Array>) {
    this.reader = stream.getReader()
  }

  private async pull(): Promise<boolean> {
    if (this.eof) return false
    const { done, value } = await this.reader.read()
    if (done || !value) {
      this.eof = true
      return false
    }
    this.stash = value
    this.offset = 0
    return true
  }

  async readExact(length: number): Promise<Uint8Array<ArrayBuffer> | null> {
    if (length === 0) return new Uint8Array(new ArrayBuffer(0))
    const out = new Uint8Array(new ArrayBuffer(length))
    let written = 0

    while (written < length) {
      const available = this.stash.byteLength - this.offset
      if (available === 0) {
        const hasMore = await this.pull()
        if (!hasMore) {
          if (written === 0) return null
          throw new CorruptEnvelopeError('Fin de archivo inesperado al leer bloque')
        }
        continue
      }
      const take = Math.min(available, length - written)
      out.set(this.stash.subarray(this.offset, this.offset + take), written)
      this.offset += take
      written += take
    }
    return out
  }

  async hasRemainingData(): Promise<boolean> {
    if (this.stash.byteLength - this.offset > 0) return true
    return this.pull()
  }

  async cancel(reason?: unknown): Promise<void> {
    await this.reader.cancel(reason)
  }

  release(): void {
    this.reader.releaseLock()
  }
}

export interface StreamingEncryptResult {
  plainBytes: number
  storedBytes: number
}

/**
 * Cifra un ReadableStream de tamaño arbitrario escribiendo directamente a un sink
 * (por ejemplo Bun.file(...).writer()) con memoria constante O(chunkSize).
 */
export async function encryptStreamToSink(
  source: ReadableStream<Uint8Array>,
  material: Omit<PendingEncryptionMaterial, 'ownerId' | 'expiresAt'>,
  writeChunk: (chunk: Uint8Array<ArrayBuffer>) => void | Promise<void>
): Promise<StreamingEncryptResult> {
  const { key, salt, noncePrefix, chunkSize, iterations } = material
  const header = encodeHeader(chunkSize, iterations, salt, noncePrefix)
  await writeChunk(header)

  let storedBytes = header.byteLength
  let plainBytes = 0
  let chunkIndex = 0

  const currentBuf = new Uint8Array(new ArrayBuffer(chunkSize))
  let currentLen = 0
  let pendingReady: Uint8Array<ArrayBuffer> | null = null

  const flushPending = async (isFinal: boolean): Promise<void> => {
    const payload = pendingReady ?? new Uint8Array(new ArrayBuffer(0))
    pendingReady = null
    const frame = await encryptChunk(key, noncePrefix, chunkIndex, payload, isFinal)
    if (chunkIndex === 0xffffffff && !isFinal) {
      throw new Error('Se excedió el límite máximo de bloques cifrables')
    }
    chunkIndex += 1
    await writeChunk(frame)
    storedBytes += frame.byteLength
  }

  const reader = source.getReader()
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value || value.byteLength === 0) continue

      let pos = 0
      while (pos < value.byteLength) {
        if (pendingReady !== null) {
          // Ya sabemos que existe al menos un byte más: pendingReady NO es el último bloque
          await flushPending(false)
        }
        const space = chunkSize - currentLen
        const copyLen = Math.min(space, value.byteLength - pos)
        currentBuf.set(value.subarray(pos, pos + copyLen), currentLen)
        currentLen += copyLen
        pos += copyLen
        plainBytes += copyLen

        if (currentLen === chunkSize) {
          // Copiamos el bloque lleno y esperamos para saber si hay más datos antes de decidir isFinal
          pendingReady = toArrayBufferView(currentBuf)
          currentLen = 0
        }
      }
    }

    if (pendingReady !== null && currentLen > 0) {
      await flushPending(false)
      const tail = toArrayBufferView(currentBuf.subarray(0, currentLen))
      pendingReady = tail
      await flushPending(true)
    } else if (pendingReady !== null) {
      await flushPending(true)
    } else {
      // Archivo de 0 bytes o menor a chunkSize
      pendingReady = toArrayBufferView(currentBuf.subarray(0, currentLen))
      await flushPending(true)
    }
  } finally {
    reader.releaseLock()
  }

  return { plainBytes, storedBytes }
}

/**
 * Abre un stream cifrado v2, verifica la contraseña autenticando el bloque 0
 * ANTES de devolver el ReadableStream (permite responder 403 limpio en HTTP),
 * y luego entrega el resto en streaming O(chunkSize).
 */
export async function openVerifiedDecryptStream(
  encryptedSource: ReadableStream<Uint8Array>,
  password: string
): Promise<ReadableStream<Uint8Array<ArrayBuffer>>> {
  const reader = new ExactStreamReader(encryptedSource)

  try {
    const headerBytes = await reader.readExact(HEADER_SIZE)
    if (!headerBytes) {
      throw new CorruptEnvelopeError('Archivo cifrado vacío')
    }
    const { chunkSize, iterations, salt, noncePrefix } = decodeHeader(headerBytes)
    const key = await deriveFileKey(password, salt, iterations, 'decrypt')

    const readAndDecryptFrame = async (
      chunkIndex: number
    ): Promise<{ plain: Uint8Array<ArrayBuffer>; isFinal: boolean }> => {
      const frameHeader = await reader.readExact(FRAME_HEADER_SIZE)
      if (!frameHeader) {
        throw new CorruptEnvelopeError('Archivo cifrado truncado: falta bloque final')
      }
      const flag = frameHeader[0]
      if (flag !== FLAG_MORE && flag !== FLAG_FINAL) {
        throw new CorruptEnvelopeError('Bandera de bloque inválida')
      }
      const cipherLen = new DataView(
        frameHeader.buffer,
        frameHeader.byteOffset,
        frameHeader.byteLength
      ).getUint32(1, false)
      if (cipherLen < GCM_TAG_BYTES || cipherLen > chunkSize + GCM_TAG_BYTES) {
        throw new CorruptEnvelopeError('Longitud de bloque cifrado inválida')
      }
      const cipherBytes = await reader.readExact(cipherLen)
      if (!cipherBytes) {
        throw new CorruptEnvelopeError('Archivo cifrado truncado en mitad de un bloque')
      }
      const isFinal = flag === FLAG_FINAL
      const plain = await decryptChunk(key, noncePrefix, chunkIndex, cipherBytes, isFinal)

      if (isFinal && (await reader.hasRemainingData())) {
        throw new CorruptEnvelopeError('Datos adicionales inesperados después del bloque final')
      }
      return { plain, isFinal }
    }

    // Autenticar el bloque 0 antes de empezar la respuesta HTTP 200
    let firstFrame: { plain: Uint8Array<ArrayBuffer>; isFinal: boolean }
    try {
      firstFrame = await readAndDecryptFrame(0)
    } catch (err) {
      if (err instanceof CorruptEnvelopeError) throw err
      throw new WrongPasswordError()
    }

    let nextIndex = 1
    let done = firstFrame.isFinal
    let firstPending: Uint8Array<ArrayBuffer> | null = firstFrame.plain

    return new ReadableStream<Uint8Array<ArrayBuffer>>({
      async pull(controller) {
        try {
          if (firstPending !== null) {
            if (firstPending.byteLength > 0) {
              controller.enqueue(firstPending)
            }
            firstPending = null
            if (done) {
              await reader.cancel().catch(() => {})
              controller.close()
            }
            return
          }

          if (done) {
            await reader.cancel().catch(() => {})
            controller.close()
            return
          }

          const frame = await readAndDecryptFrame(nextIndex)
          nextIndex += 1
          done = frame.isFinal
          if (frame.plain.byteLength > 0) {
            controller.enqueue(frame.plain)
          }
          if (done) {
            await reader.cancel().catch(() => {})
            controller.close()
          }
        } catch (err) {
          await reader.cancel(err).catch(() => {})
          controller.error(err)
        }
      },
      async cancel(reason) {
        await reader.cancel(reason).catch(() => {})
      },
    })
  } catch (err) {
    await reader.cancel(err).catch(() => {})
    throw err
  }
}

/**
 * Verifica la contraseña autenticando el bloque 0 y devuelve la CryptoKey derivada
 * (sin almacenar nunca la contraseña en texto plano) para habilitar vista previa con Range.
 */
export async function verifyPasswordForPreview(
  filePath: string,
  fileId: string,
  plainSize: number,
  password: string
): Promise<Omit<PreviewSession, 'expiresAt'>> {
  const bunFile = Bun.file(filePath)
  const headerBuf = await bunFile.slice(0, HEADER_SIZE).arrayBuffer()
  const { chunkSize, iterations, salt, noncePrefix } = decodeHeader(new Uint8Array(headerBuf))
  const key = await deriveFileKey(password, salt, iterations, 'decrypt')

  const totalChunks = Math.max(1, Math.ceil(plainSize / chunkSize))
  const firstPlainLen = plainSize === 0 ? 0 : Math.min(chunkSize, plainSize)
  const firstFrameLen = FRAME_HEADER_SIZE + firstPlainLen + GCM_TAG_BYTES
  const frameBuf = new Uint8Array(
    await bunFile.slice(HEADER_SIZE, HEADER_SIZE + firstFrameLen).arrayBuffer()
  )
  if (frameBuf.byteLength !== firstFrameLen) {
    throw new CorruptEnvelopeError('Archivo cifrado truncado en el bloque inicial')
  }

  const expectedFlag = totalChunks === 1 ? FLAG_FINAL : FLAG_MORE
  if (frameBuf[0] !== expectedFlag) {
    throw new CorruptEnvelopeError('Bandera de bloque inicial inválida')
  }
  const cipherLen = new DataView(frameBuf.buffer, frameBuf.byteOffset, frameBuf.byteLength).getUint32(
    1,
    false
  )
  if (cipherLen !== firstPlainLen + GCM_TAG_BYTES) {
    throw new CorruptEnvelopeError('Longitud de bloque inicial inválida')
  }

  try {
    await decryptChunk(
      key,
      noncePrefix,
      0,
      toArrayBufferView(frameBuf.subarray(FRAME_HEADER_SIZE)),
      totalChunks === 1
    )
  } catch {
    throw new WrongPasswordError()
  }

  return {
    fileId,
    key,
    noncePrefix,
    chunkSize,
    plainSize,
  }
}

/**
 * Descifra en acceso aleatorio únicamente los bloques necesarios para servir el rango [start, end]
 * en O(chunkSize) RAM (permite adelantar/retroceder videos grandes al instante).
 */
export function createDecryptedRangeStream(
  filePath: string,
  session: PreviewSession,
  start: number,
  end: number
): ReadableStream<Uint8Array<ArrayBuffer>> {
  const { key, noncePrefix, chunkSize, plainSize } = session
  const bunFile = Bun.file(filePath)
  const totalChunks = Math.max(1, Math.ceil(plainSize / chunkSize))
  const frameStride = FRAME_HEADER_SIZE + chunkSize + GCM_TAG_BYTES

  if (plainSize === 0 || start > end) {
    return new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(controller) {
        controller.close()
      },
    })
  }

  let chunkIndex = Math.floor(start / chunkSize)
  const lastRequestedChunk = Math.floor(end / chunkSize)

  return new ReadableStream<Uint8Array<ArrayBuffer>>({
    async pull(controller) {
      try {
        if (chunkIndex > lastRequestedChunk || chunkIndex >= totalChunks) {
          controller.close()
          return
        }

        const chunkStartByte = chunkIndex * chunkSize
        const expectedPlainLen = Math.min(chunkSize, plainSize - chunkStartByte)
        const expectedCipherLen = expectedPlainLen + GCM_TAG_BYTES
        const frameOffset = HEADER_SIZE + chunkIndex * frameStride
        const frameSize = FRAME_HEADER_SIZE + expectedCipherLen
        const isFinal = chunkIndex === totalChunks - 1

        const frameBuf = new Uint8Array(
          await bunFile.slice(frameOffset, frameOffset + frameSize).arrayBuffer()
        )
        if (frameBuf.byteLength !== frameSize) {
          throw new CorruptEnvelopeError('Archivo cifrado truncado al leer bloque')
        }
        if (frameBuf[0] !== (isFinal ? FLAG_FINAL : FLAG_MORE)) {
          throw new CorruptEnvelopeError('Bandera de bloque inválida')
        }
        const cipherLen = new DataView(
          frameBuf.buffer,
          frameBuf.byteOffset,
          frameBuf.byteLength
        ).getUint32(1, false)
        if (cipherLen !== expectedCipherLen) {
          throw new CorruptEnvelopeError('Longitud de bloque inválida')
        }

        const plain = await decryptChunk(
          key,
          noncePrefix,
          chunkIndex,
          toArrayBufferView(frameBuf.subarray(FRAME_HEADER_SIZE)),
          isFinal
        )

        const sliceStart = Math.max(0, start - chunkStartByte)
        const sliceEnd = Math.min(plain.byteLength, end - chunkStartByte + 1)
        if (sliceEnd > sliceStart) {
          controller.enqueue(
            sliceStart === 0 && sliceEnd === plain.byteLength
              ? plain
              : toArrayBufferView(plain.subarray(sliceStart, sliceEnd))
          )
        }

        chunkIndex += 1
        if (chunkIndex > lastRequestedChunk || chunkIndex >= totalChunks) {
          controller.close()
        }
      } catch (err) {
        controller.error(err)
      }
    },
  })
}

