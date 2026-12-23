import { raw } from 'hono/html'
import type { FC } from 'hono/jsx'
import type { AuthUser, FileRow } from '../db/queries'
import { CHUNKED_DOWNLOAD_HELPER_JS } from '../lib/clientScripts'
import { formatBytes } from '../lib/files'

interface DashboardPageProps {
  user: AuthUser
  files: FileRow[]
  origin: string
  transferChunkSize: number
}

const CLIENT_SCRIPT = `
(() => {
  ${CHUNKED_DOWNLOAD_HELPER_JS}

  const form = document.getElementById('upload-form');
  const fileInput = document.getElementById('file-input');
  const modeEncrypted = document.getElementById('mode-encrypted');
  const modePublic = document.getElementById('mode-public');
  const passwordGroup = document.getElementById('password-group');
  const passwordInput = document.getElementById('upload-password');
  const submitBtn = document.getElementById('upload-submit');
  const statusEl = document.getElementById('upload-status');
  const progressWrap = document.getElementById('progress-wrap');
  const progressBar = document.getElementById('progress-bar');
  const progressLabel = document.getElementById('progress-label');

  const dlWrap = document.getElementById('download-progress-wrap');
  const dlBar = document.getElementById('download-progress-bar');
  const dlLabel = document.getElementById('download-progress-label');
  const dlStatus = document.getElementById('download-status');

  function syncMode() {
    const isEncrypted = modeEncrypted.checked;
    passwordGroup.style.display = isEncrypted ? 'flex' : 'none';
    passwordInput.required = isEncrypted;
    if (!isEncrypted) passwordInput.value = '';
  }

  modeEncrypted.addEventListener('change', syncMode);
  modePublic.addEventListener('change', syncMode);
  syncMode();

  function setStatus(message, type) {
    statusEl.textContent = message;
    statusEl.className = type === 'error' ? 'alert alert-error' : 'alert alert-success';
    statusEl.style.display = 'block';
  }

  function uploadSingleChunk(url, blob, onLoaded) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('PUT', url);
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');

      xhr.upload.addEventListener('progress', (e) => {
        if (e.lengthComputable && onLoaded) onLoaded(e.loaded);
      });

      xhr.addEventListener('load', () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            resolve({ ok: true, status: xhr.status, data: JSON.parse(xhr.responseText) });
          } catch {
            resolve({ ok: true, status: xhr.status, data: {} });
          }
        } else {
          let payload = {};
          try { payload = JSON.parse(xhr.responseText); } catch {}
          resolve({
            ok: false,
            status: xhr.status,
            data: payload,
            error: payload.error || 'Error al subir fragmento (' + xhr.status + ').',
          });
        }
      });

      xhr.addEventListener('error', () => reject(new Error('Error de red al subir fragmento.')));
      xhr.addEventListener('abort', () => reject(new Error('Subida cancelada.')));
      xhr.send(blob);
    });
  }

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    statusEl.style.display = 'none';

    const file = fileInput.files && fileInput.files[0];
    if (!file) {
      setStatus('Selecciona un archivo primero.', 'error');
      return;
    }

    const encrypted = modeEncrypted.checked;
    const password = passwordInput.value;
    if (encrypted && !password) {
      setStatus('Ingresa una clave para encriptar el archivo.', 'error');
      return;
    }

    submitBtn.disabled = true;
    progressWrap.style.display = 'block';
    progressBar.style.width = '0%';
    progressLabel.textContent = encrypted ? 'Derivando clave...' : 'Preparando subida...';

    let abortUrl = null;
    try {
      const initRes = await fetch('/api/files/init', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: file.name,
          size: file.size,
          mime: file.type || undefined,
          encrypted,
          isPublic: !encrypted,
          password: encrypted ? password : undefined,
        }),
      });

      const initData = await initRes.json();
      if (!initRes.ok) {
        throw new Error(initData.error || 'No se pudo iniciar la subida.');
      }

      abortUrl = initData.abortUrl;
      const chunkSize = Number(initData.transferChunkSize) || 60 * 1024 * 1024;
      const totalParts = file.size === 0 ? 1 : Math.ceil(file.size / chunkSize);

      let uploadedBase = 0;
      let index = 0;

      while (index < totalParts) {
        const start = index * chunkSize;
        const end = Math.min(file.size, start + chunkSize);
        const slice = file.slice(start, end);
        const partUrl = initData.chunkUrlPrefix + '/' + index;

        let done = false;
        let lastErr = null;

        for (let attempt = 1; attempt <= 3; attempt++) {
          try {
            const res = await uploadSingleChunk(partUrl, slice, (loadedInChunk) => {
              const totalLoaded = uploadedBase + loadedInChunk;
              const pct = file.size > 0 ? Math.min(100, Math.round((totalLoaded / file.size) * 100)) : 0;
              progressBar.style.width = pct + '%';
              progressLabel.textContent =
                pct + '% (' + nbFormatBytes(totalLoaded) + ' / ' + nbFormatBytes(file.size) + ')' +
                ' · Parte ' + (index + 1) + '/' + totalParts +
                (attempt > 1 ? ' (reintento ' + attempt + ')' : '');
            });

            if (res.ok) {
              done = true;
              uploadedBase = end;
              index = (res.data && typeof res.data.nextIndex === 'number') ? res.data.nextIndex : index + 1;
              break;
            }

            if (res.status === 409 && res.data && typeof res.data.nextIndex === 'number' && res.data.nextIndex > index) {
              // El servidor ya confirmó este fragmento (ACK perdido en red)
              done = true;
              index = res.data.nextIndex;
              uploadedBase = Math.min(file.size, index * chunkSize);
              break;
            }

            lastErr = new Error(res.error);
            if (res.status >= 400 && res.status < 500 && res.status !== 408 && res.status !== 429) {
              throw lastErr;
            }
          } catch (err) {
            lastErr = err;
          }

          if (attempt < 3) {
            await nbSleep(700 * attempt);
          }
        }

        if (!done) {
          throw lastErr || new Error('No se pudo subir la parte ' + (index + 1) + '.');
        }
      }

      progressBar.style.width = '100%';
      progressLabel.textContent = encrypted ? 'Finalizando cifrado...' : 'Finalizando archivo...';

      const completeRes = await fetch(initData.completeUrl, { method: 'POST' });
      const completeData = await completeRes.json();
      if (!completeRes.ok) {
        throw new Error(completeData.error || 'No se pudo completar la subida.');
      }

      abortUrl = null;
      progressLabel.textContent = '¡Archivo guardado!';
      window.location.reload();
    } catch (err) {
      if (abortUrl) {
        fetch(abortUrl, { method: 'POST' }).catch(() => {});
      }
      submitBtn.disabled = false;
      progressWrap.style.display = 'none';
      setStatus(err instanceof Error ? err.message : 'Error inesperado al subir.', 'error');
    }
  });

  document.querySelectorAll('[data-chunked-download]').forEach((link) => {
    link.addEventListener('click', async (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0) return;
      ev.preventDefault();

      const url = link.getAttribute('href');
      const fileName = link.getAttribute('data-file-name') || 'archivo';
      const totalSize = Number(link.getAttribute('data-file-size') || '0');
      const chunkSize = Number(link.getAttribute('data-chunk-size') || String(60 * 1024 * 1024));

      dlStatus.style.display = 'none';
      dlWrap.style.display = 'block';
      dlBar.style.width = '0%';
      dlLabel.textContent = 'Preparando descarga de "' + fileName + '"...';

      try {
        const result = await nbDownloadByChunks({
          url,
          fileName,
          totalSize,
          chunkSize,
          onProgress: ({ loaded, total, part, totalParts, retrying }) => {
            const pct = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : 100;
            dlBar.style.width = pct + '%';
            dlLabel.textContent =
              'Descargando "' + fileName + '": ' + pct + '% (' +
              nbFormatBytes(loaded) + ' / ' + nbFormatBytes(total) + ') · Parte ' + part + '/' + totalParts +
              (retrying ? ' (reintento ' + retrying + ')' : '');
          },
        });
        if (result && result.cancelled) {
          dlWrap.style.display = 'none';
        } else {
          dlBar.style.width = '100%';
          dlLabel.textContent = '¡Descarga completada: ' + fileName + '!';
        }
      } catch (err) {
        dlWrap.style.display = 'none';
        dlStatus.textContent = err instanceof Error ? err.message : 'Error al descargar el archivo.';
        dlStatus.className = 'alert alert-error';
        dlStatus.style.display = 'block';
      }
    });
  });

  document.querySelectorAll('[data-copy-url]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const url = btn.getAttribute('data-copy-url');
      if (!url) return;
      const original = btn.textContent;
      try {
        await navigator.clipboard.writeText(url);
        btn.textContent = '¡Copiado!';
        setTimeout(() => { btn.textContent = original; }, 1600);
      } catch {
        window.prompt('Copia este enlace:', url);
      }
    });
  });

  document.querySelectorAll('[data-toggle-visibility]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-id');
      const nextPublic = btn.getAttribute('data-next-public') === '1';
      btn.disabled = true;
      try {
        const res = await fetch('/api/files/' + id, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ isPublic: nextPublic }),
        });
        if (!res.ok) throw new Error('No se pudo actualizar la visibilidad.');
        window.location.reload();
      } catch (err) {
        btn.disabled = false;
        alert(err instanceof Error ? err.message : 'Error al actualizar.');
      }
    });
  });

  document.querySelectorAll('[data-delete-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-delete-id');
      const name = btn.getAttribute('data-delete-name') || 'este archivo';
      if (!confirm('¿Eliminar permanentemente "' + name + '"?')) return;
      btn.disabled = true;
      try {
        const res = await fetch('/api/files/' + id, { method: 'DELETE' });
        if (!res.ok) throw new Error('No se pudo eliminar el archivo.');
        window.location.reload();
      } catch (err) {
        btn.disabled = false;
        alert(err instanceof Error ? err.message : 'Error al eliminar.');
      }
    });
  });
})();
`

export const DashboardPage: FC<DashboardPageProps> = ({
  user,
  files,
  origin,
  transferChunkSize,
}) => {
  const totalBytes = files.reduce((acc, f) => acc + f.size_bytes, 0)
  const encryptedCount = files.filter((f) => f.is_encrypted === 1).length
  const publicCount = files.filter((f) => f.is_encrypted === 0 && f.is_public === 1).length

  return (
    <div class="container">
      <header
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '1rem',
          marginBottom: '1.5rem',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
          <span class="muted" style={{ fontSize: '0.9rem' }}>
            {user.email}
          </span>
          <form method="post" action="/logout" style={{ margin: 0 }}>
            <button type="submit" class="btn btn-secondary btn-sm">
              Cerrar sesión
            </button>
          </form>
        </div>
      </header>

      <section
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
          gap: '0.9rem',
          marginBottom: '1.25rem',
        }}
      >
        <div class="card" style={{ padding: '1rem 1.25rem' }}>
          <div class="muted" style={{ fontSize: '0.82rem' }}>
            Archivos
          </div>
          <div style={{ fontSize: '1.5rem', fontWeight: 800 }}>{files.length}</div>
        </div>
        <div class="card" style={{ padding: '1rem 1.25rem' }}>
          <div class="muted" style={{ fontSize: '0.82rem' }}>
            Encriptados
          </div>
          <div style={{ fontSize: '1.5rem', fontWeight: 800, color: 'var(--lock)' }}>
            {encryptedCount}
          </div>
        </div>
        <div class="card" style={{ padding: '1rem 1.25rem' }}>
          <div class="muted" style={{ fontSize: '0.82rem' }}>
            Públicos por URL
          </div>
          <div style={{ fontSize: '1.5rem', fontWeight: 800, color: 'var(--success)' }}>
            {publicCount}
          </div>
        </div>
        <div class="card" style={{ padding: '1rem 1.25rem' }}>
          <div class="muted" style={{ fontSize: '0.82rem' }}>
            Espacio usado
          </div>
          <div style={{ fontSize: '1.5rem', fontWeight: 800 }}>{formatBytes(totalBytes)}</div>
        </div>
      </section>

      <section class="card" style={{ marginBottom: '1.25rem' }}>
        <h2 style={{ margin: '0 0 0.35rem', fontSize: '1.1rem' }}>Subir archivo</h2>
        <p class="muted" style={{ margin: '0 0 1.1rem', fontSize: '0.88rem' }}>
          Sin límite máximo de tamaño. Subida y descarga por fragmentos de {formatBytes(transferChunkSize)}.
        </p>

        <div id="upload-status" style={{ display: 'none' }} role="alert" />

        <form id="upload-form" style={{ display: 'grid', gap: '1rem' }}>
          <div class="field">
            <label for="file-input">Archivo</label>
            <input id="file-input" type="file" class="input" required />
          </div>

          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              gap: '0.85rem',
            }}
          >
            <label
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.45rem',
                padding: '0.55rem 0.85rem',
                border: '1px solid var(--border)',
                borderRadius: '10px',
                cursor: 'pointer',
                background: 'var(--surface-muted)',
                fontSize: '0.9rem',
                fontWeight: 600,
              }}
            >
              <input id="mode-public" type="radio" name="mode" value="public" checked />
              Sin encriptar (público por URL)
            </label>

            <label
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.45rem',
                padding: '0.55rem 0.85rem',
                border: '1px solid var(--border)',
                borderRadius: '10px',
                cursor: 'pointer',
                background: 'var(--surface-muted)',
                fontSize: '0.9rem',
                fontWeight: 600,
              }}
            >
              <input id="mode-encrypted" type="radio" name="mode" value="encrypted" />
              Encriptar con clave (AES-256-GCM)
            </label>
          </div>

          <div id="password-group" class="field" style={{ display: 'none' }}>
            <label for="upload-password">Clave de cifrado (no se guarda en el servidor)</label>
            <input
              id="upload-password"
              type="password"
              class="input"
              placeholder="Elige una clave para proteger y descargar este archivo"
              autocomplete="new-password"
            />
          </div>

          <div id="progress-wrap" style={{ display: 'none' }}>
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
                id="progress-bar"
                style={{
                  height: '100%',
                  width: '0%',
                  background: 'var(--primary)',
                  transition: 'width 0.1s linear',
                }}
              />
            </div>
            <div id="progress-label" class="muted" style={{ fontSize: '0.84rem' }} />
          </div>

          <div>
            <button id="upload-submit" type="submit" class="btn btn-primary">
              Subir a Nubecita
            </button>
          </div>
        </form>
      </section>

      <section class="card">
        <h2 style={{ margin: '0 0 1rem', fontSize: '1.1rem' }}>Tus archivos</h2>

        <div id="download-status" style={{ display: 'none' }} role="alert" />
        <div id="download-progress-wrap" style={{ display: 'none', marginBottom: '1rem' }}>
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
              id="download-progress-bar"
              style={{
                height: '100%',
                width: '0%',
                background: 'var(--success)',
                transition: 'width 0.1s linear',
              }}
            />
          </div>
          <div id="download-progress-label" class="muted" style={{ fontSize: '0.84rem' }} />
        </div>

        {files.length === 0 ? (
          <p class="muted" style={{ margin: 0, fontSize: '0.94rem' }}>
            Todavía no has subido ningún archivo.
          </p>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.9rem' }}>
              <thead>
                <tr
                  style={{
                    textAlign: 'left',
                    borderBottom: '1px solid var(--border)',
                    color: 'var(--text-muted)',
                    fontSize: '0.8rem',
                  }}
                >
                  <th style={{ padding: '0.6rem 0.5rem' }}>Nombre</th>
                  <th style={{ padding: '0.6rem 0.5rem' }}>Estado</th>
                  <th style={{ padding: '0.6rem 0.5rem' }}>Tamaño</th>
                  <th style={{ padding: '0.6rem 0.5rem' }}>Subido</th>
                  <th style={{ padding: '0.6rem 0.5rem', textAlign: 'right' }}>Acciones</th>
                </tr>
              </thead>
              <tbody>
                {files.map((file) => {
                  const isEncrypted = file.is_encrypted === 1
                  const isPublic = file.is_public === 1
                  const shareUrl = isEncrypted ? `${origin}/files/${file.id}` : `${origin}/f/${file.id}`
                  const createdLabel = new Date(file.created_at).toLocaleString('es-ES', {
                    dateStyle: 'short',
                    timeStyle: 'short',
                  })

                  return (
                    <tr key={file.id} style={{ borderBottom: '1px solid #edf2f8' }}>
                      <td style={{ padding: '0.75rem 0.5rem', fontWeight: 600, maxWidth: '280px', wordBreak: 'break-word' }}>
                        {isEncrypted ? (
                          <a href={`/files/${file.id}`}>{file.original_name}</a>
                        ) : (
                          <a href={`/f/${file.id}`} target="_blank" rel="noopener noreferrer">
                            {file.original_name}
                          </a>
                        )}
                      </td>
                      <td style={{ padding: '0.75rem 0.5rem' }}>
                        {isEncrypted ? (
                          <span class="badge badge-encrypted">Encriptado</span>
                        ) : isPublic ? (
                          <span class="badge badge-public">Público</span>
                        ) : (
                          <span class="badge badge-private">Privado</span>
                        )}
                      </td>
                      <td style={{ padding: '0.75rem 0.5rem', whiteSpace: 'nowrap' }}>
                        {formatBytes(file.size_bytes)}
                      </td>
                      <td
                        class="muted"
                        style={{ padding: '0.75rem 0.5rem', whiteSpace: 'nowrap', fontSize: '0.84rem' }}
                      >
                        {createdLabel}
                      </td>
                      <td style={{ padding: '0.75rem 0.5rem' }}>
                        <div
                          style={{
                            display: 'flex',
                            justifyContent: 'flex-end',
                            gap: '0.4rem',
                            flexWrap: 'wrap',
                          }}
                        >
                          <button
                            type="button"
                            class="btn btn-secondary btn-sm"
                            data-copy-url={shareUrl}
                          >
                            {isEncrypted ? 'Copiar enlace' : 'Copiar URL'}
                          </button>
                          {isEncrypted ? (
                            <a href={`/files/${file.id}`} class="btn btn-primary btn-sm">
                              Desencriptar
                            </a>
                          ) : (
                            <>
                              <a
                                href={`/d/${file.id}`}
                                class="btn btn-primary btn-sm"
                                data-chunked-download="1"
                                data-file-name={file.original_name}
                                data-file-size={String(file.size_bytes)}
                                data-chunk-size={String(transferChunkSize)}
                              >
                                Descargar
                              </a>
                              <button
                                type="button"
                                class="btn btn-secondary btn-sm"
                                data-toggle-visibility="1"
                                data-id={file.id}
                                data-next-public={isPublic ? '0' : '1'}
                              >
                                {isPublic ? 'Ocultar' : 'Hacer público'}
                              </button>
                            </>
                          )}
                          <button
                            type="button"
                            class="btn btn-danger btn-sm"
                            data-delete-id={file.id}
                            data-delete-name={file.original_name}
                          >
                            Eliminar
                          </button>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <script>{raw(CLIENT_SCRIPT)}</script>
    </div>
  )
}

