const SAFE_INLINE_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'image/avif',
  'image/x-icon',
  'audio/mpeg',
  'audio/wav',
  'audio/ogg',
  'audio/mp4',
  'audio/flac',
  'video/mp4',
  'video/webm',
  'video/quicktime',
  'text/plain',
  'application/pdf',
])

const DANGEROUS_INLINE_EXTS = new Set([
  '.html',
  '.htm',
  '.xhtml',
  '.shtml',
  '.svg',
  '.svgz',
  '.xml',
  '.xsl',
  '.xslt',
  '.js',
  '.mjs',
  '.cjs',
  '.css',
  '.mhtml',
  '.mht',
  '.swf',
  '.wasm',
])

const EXT_MIME_MAP: Record<string, string> = {
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.avif': 'image/avif',
  '.ico': 'image/x-icon',
  '.pdf': 'application/pdf',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/plain; charset=utf-8',
  '.csv': 'text/csv; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.mov': 'video/quicktime',
  '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav',
  '.ogg': 'audio/ogg',
  '.m4a': 'audio/mp4',
  '.flac': 'audio/flac',
  '.zip': 'application/zip',
  '.tar': 'application/x-tar',
  '.gz': 'application/gzip',
  '.7z': 'application/x-7z-compressed',
  '.rar': 'application/vnd.rar',
}

function getExtension(name: string): string {
  const dot = name.lastIndexOf('.')
  if (dot <= 0) return ''
  return name.slice(dot).toLowerCase()
}

export function sanitizeFileName(raw: string): string {
  const withoutPaths = raw.replaceAll('\\', '/').split('/').pop() ?? ''
  // Elimina caracteres de control, comillas y delimitadores peligrosos para cabeceras HTTP
  const cleaned = withoutPaths
    .replace(/[\u0000-\u001f\u007f"<>|:*?]/g, '')
    .trim()
    .slice(0, 200)

  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return 'archivo'
  }
  return cleaned
}

export function resolveSafeMimeType(rawMime: string | undefined, fileName: string): string {
  const normalized = (rawMime ?? '').split(';')[0]?.trim().toLowerCase() ?? ''
  if (normalized && /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(normalized)) {
    return normalized
  }
  return EXT_MIME_MAP[getExtension(fileName)] ?? 'application/octet-stream'
}

export type PreviewKind = 'image' | 'video' | null

const PREVIEWABLE_IMAGE_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'image/avif',
])

const PREVIEWABLE_VIDEO_MIMES = new Set([
  'video/mp4',
  'video/webm',
  'video/quicktime',
])

export function getPreviewKind(mimeType: string, fileName: string): PreviewKind {
  if (DANGEROUS_INLINE_EXTS.has(getExtension(fileName))) return null
  const baseMime = mimeType.split(';')[0]?.trim().toLowerCase() ?? ''
  if (PREVIEWABLE_IMAGE_MIMES.has(baseMime)) return 'image'
  if (PREVIEWABLE_VIDEO_MIMES.has(baseMime)) return 'video'
  return null
}

export function mustForceAttachment(mimeType: string, fileName: string): boolean {
  const baseMime = mimeType.split(';')[0]?.trim().toLowerCase() ?? ''
  if (DANGEROUS_INLINE_EXTS.has(getExtension(fileName))) return true
  if (!SAFE_INLINE_MIMES.has(baseMime)) return true
  return false
}

export function buildContentDisposition(
  mode: 'inline' | 'attachment',
  fileName: string
): string {
  const safe = sanitizeFileName(fileName)
  const asciiFallback = safe.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_')
  const encoded = encodeURIComponent(safe).replace(/['()*]/g, (ch) =>
    `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  )
  return `${mode}; filename="${asciiFallback}"; filename*=UTF-8''${encoded}`
}

export function parseRangeHeader(
  rangeHeader: string,
  totalSize: number
): { start: number; end: number } | 'unsatisfiable' | null {
  const match = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim())
  if (!match) return null

  const [, rawStart, rawEnd] = match
  if (rawStart === '' && rawEnd === '') return null

  if (rawStart === '') {
    const suffix = Number.parseInt(rawEnd, 10)
    if (!Number.isFinite(suffix) || suffix <= 0 || totalSize === 0) {
      return 'unsatisfiable'
    }
    const start = Math.max(0, totalSize - suffix)
    return { start, end: totalSize - 1 }
  }

  const start = Number.parseInt(rawStart, 10)
  if (!Number.isFinite(start) || start < 0 || start >= totalSize) {
    return 'unsatisfiable'
  }

  if (rawEnd === '') {
    return { start, end: totalSize - 1 }
  }

  const end = Number.parseInt(rawEnd, 10)
  if (!Number.isFinite(end) || end < start) {
    return 'unsatisfiable'
  }

  return { start, end: Math.min(end, totalSize - 1) }
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const value = bytes / 1024 ** idx
  return `${value >= 10 || idx === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`
}

