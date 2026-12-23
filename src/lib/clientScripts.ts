/**
 * Helper compartido en el navegador para descargar archivos por fragmentos HTTP Range (206),
 * evitando límites de respuesta/timeout de proxies como cloudflared.
 * - Usa File System Access API (showSaveFilePicker) cuando está disponible para escribir O(1) en disco.
 * - En navegadores sin esa API (Firefox/Safari/móvil), reúne los fragmentos en Blob.
 */
export const CHUNKED_DOWNLOAD_HELPER_JS = `
function nbFormatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const v = bytes / Math.pow(1024, i);
  return (v >= 10 || i === 0 ? v.toFixed(0) : v.toFixed(1)) + ' ' + units[i];
}

function nbSleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function nbDownloadByChunks({ url, fileName, totalSize, chunkSize, onProgress, signal }) {
  const safeChunkSize = Math.max(1024 * 1024, Number(chunkSize) || 60 * 1024 * 1024);
  let writable = null;
  let blobParts = null;

  if (typeof window.showSaveFilePicker === 'function') {
    try {
      const handle = await window.showSaveFilePicker({ suggestedName: fileName });
      writable = await handle.createWritable();
    } catch (err) {
      if (err && err.name === 'AbortError') {
        return { cancelled: true };
      }
      // Si el navegador bloquea o falla el selector, caer al modo Blob
      writable = null;
    }
  }

  if (!writable) {
    blobParts = [];
  }

  try {
    if (totalSize === 0) {
      const res = await fetch(url, { credentials: 'same-origin', signal });
      if (!res.ok) throw new Error('Error al descargar (' + res.status + ').');
      const data = new Uint8Array(await res.arrayBuffer());
      if (writable) {
        await writable.write(data);
      } else {
        blobParts.push(data);
      }
      if (onProgress) onProgress({ loaded: 0, total: 0, part: 1, totalParts: 1 });
    } else {
      const totalParts = Math.ceil(totalSize / safeChunkSize);
      let loaded = 0;

      for (let part = 0; part < totalParts; part++) {
        const start = part * safeChunkSize;
        const end = Math.min(totalSize - 1, start + safeChunkSize - 1);
        const expectedLen = end - start + 1;

        let chunkBuf = null;
        let lastErr = null;

        for (let attempt = 1; attempt <= 3; attempt++) {
          try {
            const res = await fetch(url, {
              method: 'GET',
              headers: { Range: 'bytes=' + start + '-' + end },
              credentials: 'same-origin',
              signal,
            });
            if (res.status === 401) {
              throw new Error('La sesión de vista previa expiró. Vuelve a ingresar la clave.');
            }
            if (res.status !== 206 && !(res.status === 200 && totalParts === 1)) {
              throw new Error('Error al descargar parte ' + (part + 1) + ' (' + res.status + ').');
            }
            const ab = await res.arrayBuffer();
            if (ab.byteLength !== expectedLen) {
              throw new Error('Parte incompleta (' + ab.byteLength + '/' + expectedLen + ').');
            }
            chunkBuf = new Uint8Array(ab);
            break;
          } catch (err) {
            if (err && err.name === 'AbortError') throw err;
            lastErr = err;
            if (String(err && err.message || '').includes('expiró')) throw err;
            if (attempt < 3) {
              if (onProgress) {
                onProgress({
                  loaded,
                  total: totalSize,
                  part: part + 1,
                  totalParts,
                  retrying: attempt + 1,
                });
              }
              await nbSleep(600 * attempt);
            }
          }
        }

        if (!chunkBuf) {
          throw lastErr || new Error('No se pudo descargar la parte ' + (part + 1) + '.');
        }

        if (writable) {
          await writable.write(chunkBuf);
        } else {
          blobParts.push(chunkBuf);
        }

        loaded += chunkBuf.byteLength;
        if (onProgress) {
          onProgress({ loaded, total: totalSize, part: part + 1, totalParts });
        }
      }
    }

    if (writable) {
      await writable.close();
      writable = null;
    } else {
      const blob = new Blob(blobParts, { type: 'application/octet-stream' });
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = objUrl;
      a.download = fileName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(objUrl), 60000);
    }

    return { cancelled: false };
  } catch (err) {
    if (writable) {
      await writable.abort().catch(() => {});
    }
    throw err;
  }
}
`

