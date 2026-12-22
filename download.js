'use strict';
// Checks the key, downloads the encrypted APK and decrypts it on this device.
// The key never leaves the page.
{
  const $ = (id) => document.getElementById(id);
  const form = $('form'), input = $('key'), go = $('go'), bar = $('bar');
  const status = $('status'), save = $('save');
  const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const text = new TextEncoder();
  let url;

  class WrongKey extends Error {}

  function say(message, error = false) {
    status.textContent = message;
    status.classList.toggle('error', error);
    // On small phones the message sits below the fold.
    status.scrollIntoView({ block: 'nearest' });
  }

  // Forgives capitals, accents and spaces instead of dashes.
  const clean = (value) =>
    value.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
      .trim().replace(/[\s\-‐-―]+/g, '-');

  async function deriveKey(passphrase, manifest) {
    const base = await crypto.subtle.importKey(
      'raw', text.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: bytes(manifest.salt), iterations: manifest.iterations },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    try {
      await open(key, bytes(manifest.check.iv), 'check', bytes(manifest.check.data));
    } catch {
      throw new WrongKey();
    }
    return key;
  }

  const open = (key, iv, aad, data) => crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: text.encode(aad) }, key, data);

  async function download(id, file, chunk, key, onProgress) {
    const response = await fetch(file.file);
    if (!response.ok || !response.body) throw new Error('network');
    const reader = response.body.getReader();
    const sealed = chunk + 16;
    const parts = [];
    let buffer = new Uint8Array(sealed), used = 0, received = 0, index = 0;

    async function flush() {
      const iv = new Uint8Array(12);
      iv.set(bytes(file.prefix));
      new DataView(iv.buffer).setUint32(8, index);
      const plain = await open(key, iv, `${id}|${index}|${file.chunks}`, buffer.subarray(0, used));
      // A Blob can live on disk: phones with little memory keep one chunk.
      parts.push(new Blob([plain]));
      index++;
      used = 0;
    }

    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.length;
      for (let at = 0; at < value.length;) {
        const take = Math.min(sealed - used, value.length - at);
        buffer.set(value.subarray(at, at + take), used);
        used += take;
        at += take;
        if (used === sealed) await flush();
      }
      onProgress(received / file.encryptedSize);
    }
    if (used) await flush();
    const blob = new Blob(parts, { type: 'application/vnd.android.package-archive' });
    if (index !== file.chunks || blob.size !== file.size) throw new Error('incomplete');
    return blob;
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const passphrase = clean(input.value);
    input.removeAttribute('aria-invalid');
    if (!passphrase) {
      input.setAttribute('aria-invalid', 'true');
      say('Escribe la clave que te dio el equipo.', true);
      input.focus();
      return;
    }
    if (!window.crypto?.subtle) {
      say('Este navegador no puede abrir el archivo. Usa Chrome.', true);
      return;
    }
    const id = new FormData(form).get('apk');
    go.disabled = true;
    save.hidden = true;
    if (url) URL.revokeObjectURL(url);
    say('Revisando la clave…');
    try {
      const response = await fetch('manifest.json', { cache: 'no-store' });
      if (!response.ok) throw new Error('network');
      const manifest = await response.json();
      const key = await deriveKey(passphrase, manifest);
      const file = manifest.files[id];
      bar.hidden = false;
      bar.value = 0;
      const blob = await download(id, file, manifest.chunk, key, (part) => {
        const percent = Math.min(100, Math.floor(part * 100));
        if (percent === bar.value && percent) return;
        bar.value = percent;
        // Few announcements for screen readers.
        if (percent % 10 === 0) say(`Descargando… ${percent} %. No cierres esta página.`);
      });
      url = URL.createObjectURL(blob);
      save.href = url;
      save.download = file.name;
      save.hidden = false;
      save.click();
      say('Listo. Busca el archivo en tus descargas y tócalo para instalar. Si no empezó a guardarse, toca “Guardar el archivo”.');
    } catch (error) {
      if (error instanceof WrongKey) {
        input.setAttribute('aria-invalid', 'true');
        say('Esa clave no es. Revísala e intenta de nuevo.', true);
        input.focus();
      } else {
        say('La descarga se cortó. Revisa tu conexión e intenta de nuevo.', true);
      }
    } finally {
      bar.hidden = true;
      go.disabled = false;
    }
  });
}
