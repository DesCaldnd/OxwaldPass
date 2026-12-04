(() => {
  const image = document.getElementById('qr-login-image');
  const number = document.getElementById('qr-match-num');
  const status = document.getElementById('qr-login-status');
  const retry = document.getElementById('qr-login-retry');
  const qrTab = document.getElementById('tab-qr');
  const passwordTab = document.getElementById('tab-pass');
  if (!image || !number || !status || !retry || !qrTab || !passwordTab) return;

  let controller;
  let timer;

  function stop() {
    controller?.abort();
    controller = undefined;
    clearTimeout(timer);
    image.classList.add('hidden');
    image.removeAttribute('src');
    number.textContent = '—';
  }

  function setError(message) {
    stop();
    status.textContent = message;
    retry.classList.remove('hidden');
  }

  function rawBase64(bytes) {
    return btoa(String.fromCharCode(...bytes))
      .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
  }

  async function request(operation, data, signal) {
    const response = await fetch('/pass/api/v1/auth/qr/' + operation, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(data),
      signal,
    });
    if (!response.ok) throw new Error('QR request failed');
    return response.json();
  }

  async function start() {
    if (controller) return;
    const current = new AbortController();
    controller = current;
    retry.classList.add('hidden');
    status.textContent = 'Создаём QR-код…';
    try {
      const verifier = rawBase64(crypto.getRandomValues(new Uint8Array(32)));
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
      const session = await request('start', {
        challenge: rawBase64(new Uint8Array(digest)),
        device_name: 'Браузер OxwaldPass',
        render_qr: true,
      }, current.signal);
      if (current.signal.aborted) return;
      image.src = 'data:image/png;base64,' + session.image_png;
      image.classList.remove('hidden');
      number.textContent = String(session.expected_number);
      status.textContent = 'Ожидаем подтверждения на другом устройстве';

      async function poll() {
        if (Date.now() >= Date.parse(session.expires_at)) {
          setError('Срок действия QR-кода истёк.');
          return;
        }
        try {
          const result = await request('poll', {
            id: session.id,
            verifier,
            browser_session: true,
          }, current.signal);
          if (current.signal.aborted) return;
          if (result.state === 'pending') {
            timer = setTimeout(poll, 1000);
          } else if (result.state === 'approved') {
            const next = new URL(document.querySelector('input[name="next"]').value, location.origin);
            location.assign(next.origin === location.origin ? next.href : '/pulse');
          } else {
            setError(result.state === 'denied' ? 'Запрос входа отклонён.' : 'Срок действия QR-кода истёк.');
          }
        } catch (_) {
          if (!current.signal.aborted) setError('Не удалось завершить вход по QR.');
        }
      }

      timer = setTimeout(poll, 1000);
    } catch (_) {
      if (!current.signal.aborted) setError('Не удалось создать QR-код.');
    }
  }

  qrTab.addEventListener('click', start);
  retry.addEventListener('click', start);
  passwordTab.addEventListener('click', stop);
  window.addEventListener('pagehide', stop);
})();
