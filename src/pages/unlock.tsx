import { raw } from 'hono/html'
import type { FC } from 'hono/jsx'
import type { FileRow } from '../db/queries'
import { CHUNKED_DOWNLOAD_HELPER_JS } from '../lib/clientScripts'
import { formatBytes, getPreviewKind, type PreviewKind } from '../lib/files'

interface UnlockPageProps {
  file: FileRow
  error?: string
  isAuthenticated?: boolean
  unlocked?: boolean
  previewUrl?: string
  previewKind?: PreviewKind
  transferChunkSize?: number
}

const UNLOCK_CLIENT_SCRIPT = `
(() => {
  ${CHUNKED_DOWNLOAD_HELPER_JS}

  const btn = document.getElementById('chunked-dl-btn');
  if (!btn) return;
  const wrap = document.getElementById('dl-progress-wrap');
  const bar = document.getElementById('dl-progress-bar');
  const label = document.getElementById('dl-progress-label');
  const statusEl = document.getElementById('dl-status');

  btn.addEventListener('click', async () => {
    const url = btn.getAttribute('data-url');
    const fileName = btn.getAttribute('data-file-name') || 'archivo';
    const totalSize = Number(btn.getAttribute('data-file-size') || '0');
    const chunkSize = Number(btn.getAttribute('data-chunk-size') || String(60 * 1024 * 1024));

    statusEl.style.display = 'none';
    wrap.style.display = 'block';
    bar.style.width = '0%';
    label.textContent = 'Preparando descarga por partes...';
    btn.disabled = true;

    try {
      const result = await nbDownloadByChunks({
        url,
        fileName,
        totalSize,
        chunkSize,
        onProgress: ({ loaded, total, part, totalParts, retrying }) => {
          const pct = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : 100;
          bar.style.width = pct + '%';
          label.textContent =
            pct + '% (' + nbFormatBytes(loaded) + ' / ' + nbFormatBytes(total) + ') · Parte ' +
            part + '/' + totalParts + (retrying ? ' (reintento ' + retrying + ')' : '');
        },
      });
      if (result && result.cancelled) {
        wrap.style.display = 'none';
      } else {
        bar.style.width = '100%';
        label.textContent = '¡Descarga completada!';
      }
    } catch (err) {
      wrap.style.display = 'none';
      statusEl.textContent = err instanceof Error ? err.message : 'Error al descargar.';
      statusEl.className = 'alert alert-error';
      statusEl.style.display = 'block';
    } finally {
      btn.disabled = false;
    }
  });
})();
`

export const UnlockPage: FC<UnlockPageProps> = ({
  file,
  error,
  unlocked,
  previewUrl,
  previewKind,
  transferChunkSize = 60 * 1024 * 1024,
}) => {
  const availableKind = previewKind ?? getPreviewKind(file.mime_type, file.original_name)
  const isUnlocked = Boolean(unlocked ?? previewUrl)
  const isPreviewing = Boolean(isUnlocked && previewUrl && availableKind)
  const downloadUrl = `/api/files/${file.id}/download`

  return (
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
          maxWidth: isPreviewing ? '860px' : '460px',
          padding: '2rem',
        }}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            marginBottom: '1.25rem',
          }}
        >
          <span class="badge badge-encrypted">
            {isUnlocked ? 'Desencriptado' : 'Encriptado'}
          </span>
        </div>

        <h1 style={{ margin: '0 0 0.35rem', fontSize: '1.25rem', wordBreak: 'break-word' }}>
          {file.original_name}
        </h1>
        <p class="muted" style={{ margin: '0 0 1.4rem', fontSize: '0.9rem' }}>
          {formatBytes(file.size_bytes)} ·{' '}
          {isPreviewing
            ? 'Vista previa desencriptada en el servidor.'
            : isUnlocked
              ? `Listo para descargar en fragmentos de ${formatBytes(transferChunkSize)}.`
              : 'Se desencriptará al verificar tu clave.'}
        </p>

        {error && (
          <div class="alert alert-error" role="alert">
            {error}
          </div>
        )}

        {isUnlocked ? (
          <div style={{ display: 'grid', gap: '1.1rem' }}>
            {isPreviewing && (
              <div
                style={{
                  background: availableKind === 'video' ? '#0b1220' : 'var(--surface-muted)',
                  border: '1px solid var(--border)',
                  borderRadius: '12px',
                  overflow: 'hidden',
                  padding: availableKind === 'image' ? '0.5rem' : '0',
                }}
              >
                {availableKind === 'video' ? (
                  <video
                    controls
                    playsinline
                    preload="metadata"
                    src={previewUrl}
                    style={{
                      width: '100%',
                      maxHeight: '70vh',
                      display: 'block',
                      background: '#0b1220',
                    }}
                  >
                    Tu navegador no soporta reproducción de video.
                  </video>
                ) : (
                  <img
                    src={previewUrl}
                    alt={file.original_name}
                    style={{
                      maxWidth: '100%',
                      maxHeight: '70vh',
                      display: 'block',
                      margin: '0 auto',
                      borderRadius: '8px',
                      objectFit: 'contain',
                    }}
                  />
                )}
              </div>
            )}

            <div id="dl-status" style={{ display: 'none' }} role="alert" />
            <div id="dl-progress-wrap" style={{ display: 'none' }}>
              <div
                style={{
                  height: '8px',
                  background: '#e5edf7',
                  borderRadius: '999px',
                  overflow: 'hidden',
                  marginBottom: '0.35rem',
                }}
              >
                <div
                  id="dl-progress-bar"
                  style={{
                    height: '100%',
                    width: '0%',
                    background: 'var(--primary)',
                    transition: 'width 0.1s linear',
                  }}
                />
              </div>
              <div id="dl-progress-label" class="muted" style={{ fontSize: '0.84rem' }} />
            </div>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.65rem' }}>
              <button
                id="chunked-dl-btn"
                type="button"
                class="btn btn-primary"
                style={{ flex: '1 1 210px' }}
                data-url={downloadUrl}
                data-file-name={file.original_name}
                data-file-size={String(file.size_bytes)}
                data-chunk-size={String(transferChunkSize)}
              >
                Descargar por partes
              </button>
              <a
                href={`${downloadUrl}?download=1`}
                class="btn btn-secondary"
                style={{ flex: '1 1 150px' }}
              >
                Descarga directa
              </a>
              <form
                method="post"
                action={`/api/files/${file.id}/preview/close`}
                style={{ margin: 0, flex: '1 1 160px' }}
              >
                <button type="submit" class="btn btn-secondary" style={{ width: '100%' }}>
                  {isPreviewing ? 'Cerrar vista previa' : 'Bloquear archivo'}
                </button>
              </form>
            </div>
          </div>
        ) : (
          <form
            method="post"
            action={`/files/${file.id}/preview`}
            style={{ display: 'grid', gap: '1rem' }}
          >
            <div class="field">
              <label for="decrypt-password">Clave de desencriptado</label>
              <input
                id="decrypt-password"
                name="password"
                type="password"
                class="input"
                required
                autofocus
                placeholder="Introduce la clave del archivo"
              />
            </div>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.65rem' }}>
              <button type="submit" class="btn btn-primary" style={{ flex: '1 1 200px' }}>
                {availableKind === 'video'
                  ? 'Desencriptar y ver video'
                  : availableKind === 'image'
                    ? 'Desencriptar y ver foto'
                    : 'Desencriptar'}
              </button>
              <button
                type="submit"
                formaction={`/api/files/${file.id}/decrypt`}
                class="btn btn-secondary"
                style={{ flex: '1 1 140px' }}
              >
                Solo descargar
              </button>
            </div>
          </form>
        )}
      </div>

      {isUnlocked && <script>{raw(UNLOCK_CLIENT_SCRIPT)}</script>}
    </main>
  )
}
