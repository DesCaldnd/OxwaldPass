'use strict';

async function passkeyPost(path, body) {
  const response = await fetch('/pass/api/v1/auth/passkeys/' + path, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body),
    credentials: 'same-origin',
  });
  const result = await response.json();
  if (!response.ok) {
    throw new Error(result.message || 'Ошибка входа с passkey.');
  }
  return result;
}

function decodeBase64Url(value) {
  return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')),
    byte => byte.charCodeAt(0));
}

function encodeBase64Url(buffer) {
  const binary = Array.from(new Uint8Array(buffer), byte => String.fromCharCode(byte)).join('');
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeOptions(options, create) {
  const parsed = {...options, challenge: decodeBase64Url(options.challenge)};
  if (create) {
    parsed.user = {...options.user, id: decodeBase64Url(options.user.id)};
  }
  const credentials = create ? 'excludeCredentials' : 'allowCredentials';
  if (options[credentials]) {
    parsed[credentials] = options[credentials].map(item => ({...item, id: decodeBase64Url(item.id)}));
  }
  return parsed;
}

function encodeCredential(credential, create) {
  const response = {clientDataJSON: encodeBase64Url(credential.response.clientDataJSON)};
  if (create) {
    response.attestationObject = encodeBase64Url(credential.response.attestationObject);
    response.transports = credential.response.getTransports?.() || [];
  } else {
    response.authenticatorData = encodeBase64Url(credential.response.authenticatorData);
    response.signature = encodeBase64Url(credential.response.signature);
    response.userHandle = credential.response.userHandle
      ? encodeBase64Url(credential.response.userHandle)
      : null;
  }
  return {
    id: credential.id,
    rawId: encodeBase64Url(credential.rawId),
    type: credential.type,
    response,
    clientExtensionResults: credential.getClientExtensionResults(),
  };
}

function loginWithPasskey(button) {
  const identifier = document.getElementById('identifier').value.trim();
  if (!identifier) {
    showLoginError('Введите логин или email.');
    document.getElementById('identifier').focus();
    return;
  }
  runPasskey(button, showLoginError, async () => {
    const options = await passkeyPost('login/start', {identifier});
    const credential = await navigator.credentials.get({publicKey: decodeOptions(options.publicKey, false)});
    await passkeyPost('login/finish', {
      session_id: options.session_id,
      identifier,
      credential: encodeCredential(credential, false),
    });
    location.assign(document.querySelector('input[name="next"]').value || '/pulse');
  });
}

function runPasskey(button, reportError, action) {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    reportError('Этот браузер не поддерживает passkey.');
    return;
  }
  button.disabled = true;
  action().catch(error => {
    reportError(error.name === 'NotAllowedError' ? 'Действие отменено или истекло.' : error.message);
  }).finally(() => {
    button.disabled = false;
  });
}

const loginPasskeyButton = document.getElementById('btn-passkey');
if (loginPasskeyButton) {
  loginPasskeyButton.addEventListener('click', () => loginWithPasskey(loginPasskeyButton));
}

const registerPasskeyForm = document.getElementById('passkey-register');
if (registerPasskeyForm) {
  const report = (message, success) => {
    const status = document.getElementById('passkey-status');
    status.classList.remove('hidden', 'error', 'success');
    status.classList.add(success ? 'success' : 'error');
    status.textContent = message;
  };
  registerPasskeyForm.addEventListener('submit', event => {
    event.preventDefault();
    const fields = new FormData(registerPasskeyForm);
    runPasskey(registerPasskeyForm.querySelector('button[type="submit"]'), report, async () => {
      const options = await passkeyPost('register/start', {
        password: fields.get('password'),
        totp_code: (fields.get('totp_code') || '').replace(/\s+/g, ''),
      });
      const credential = await navigator.credentials.create({publicKey: decodeOptions(options.publicKey, true)});
      await passkeyPost('register/finish', {
        session_id: options.session_id,
        name: fields.get('name'),
        credential: encodeCredential(credential, true),
      });
      registerPasskeyForm.reset();
      report('Ключ доступа добавлен.', true);
    });
  });
}
