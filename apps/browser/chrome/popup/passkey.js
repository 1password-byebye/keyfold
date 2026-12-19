(() => {
  const params = new URLSearchParams(location.search);
  const promptId = params.get('promptId') || '';
  let settled = false;
  let pollTimer = null;

  function startPolling() {
    clearInterval(pollTimer);
    pollTimer = setInterval(async () => {
      if (settled) return;
      const poll = await sendBg({ type: 'PASSKEY_PROMPT_POLL', promptId });
      if (!poll.ok || !poll.data?.active) {
        settled = true;
        clearInterval(pollTimer);
        window.close();
      }
    }, 1000);
  }

  function tr(chromeKey, fallback, vars) {
    let raw = '';
    try {
      raw = chrome.i18n?.getMessage?.(chromeKey) || '';
    } catch {}
    const tpl = raw || fallback;
    if (!vars) return tpl;
    return String(tpl).replace(/\{([a-zA-Z0-9_]+)\}/g, (_, k) =>
      vars[k] !== undefined && vars[k] !== null ? String(vars[k]) : `{${k}}`
    );
  }

  function sendBg(payload) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(payload, (resp) => {
          if (chrome.runtime.lastError) {
            resolve({ ok: false, error: chrome.runtime.lastError.message });
          } else {
            resolve(resp || { ok: false, error: 'empty_response' });
          }
        });
      } catch (e) {
        resolve({ ok: false, error: e?.message || 'runtime_error' });
      }
    });
  }

  const titleEl = document.getElementById('pkTitle');
  const subEl = document.getElementById('pkSub');
  const originEl = document.getElementById('pkOrigin');
  const listEl = document.getElementById('pkList');
  const errEl = document.getElementById('pkErr');
  const btnPrimary = document.getElementById('btnPrimary');
  const btnFallback = document.getElementById('btnFallback');
  const btnCancel = document.getElementById('btnCancel');

  btnFallback.textContent = tr('passkey_fallbackSystem', 'Use System / Hardware Key');
  btnCancel.textContent = tr('app_cancel', 'Cancel');

  function showError(msg) {
    errEl.textContent = msg;
    errEl.style.display = 'block';
  }

  async function decide(decision, extra = {}) {
    if (settled) return;
    settled = true;
    clearInterval(pollTimer);
    btnPrimary.disabled = true;
    btnFallback.disabled = true;
    btnCancel.disabled = true;
    const res = await sendBg({
      type: 'PASSKEY_PROMPT_DECIDE',
      promptId,
      decision,
      userGesture: true,
      ...extra
    });
    if (res.ok && res.data?.excludedMatch) {
      location.reload();
      return;
    }
    if (!res.ok && decision.startsWith('approve_')) {
      const poll = await sendBg({ type: 'PASSKEY_PROMPT_POLL', promptId });
      if (!poll.ok || !poll.data?.active) {
        window.close();
        return;
      }
      settled = false;
      btnPrimary.disabled = false;
      btnFallback.disabled = false;
      btnCancel.disabled = false;
      showError(res.error === 'migrate.busy'
        ? tr('migrate_busy', 'An import is in progress. Try again when it finishes.')
        : res.error || 'Operation failed');
      startPolling();
      return;
    }
    window.close();
  }

  btnFallback.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    decide('fallback');
  });
  btnCancel.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    decide('cancel');
  });

  async function init() {
    if (!promptId) {
      window.close();
      return;
    }
    const res = await sendBg({ type: 'PASSKEY_PROMPT_GET', promptId });
    if (!res.ok || !res.data || !res.data.active) {
      window.close();
      return;
    }
    const p = res.data;
    originEl.textContent = `${p.origin}  (RP: ${p.rpId})`;

    if (p.action === 'create' && p.excludedMatch) {
      titleEl.textContent = tr('passkey_registerTitle', 'Create Passkey');
      subEl.textContent = tr(
        'passkey_excludedSub',
        '{rpId} already has a matching passkey in Keyfold. Choose System / Hardware Key below to register an additional authenticator.',
        { rpId: p.rpId }
      );
      btnPrimary.textContent = tr('passkey_fallbackSystem', 'Use System / Hardware Key');
      btnPrimary.style.display = 'block';
      btnPrimary.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        decide('fallback');
      });
      btnFallback.textContent = tr('passkey_reportExcludedBtn', 'Report Already Registered');
      btnFallback.onclick = null;
      btnFallback.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        e.stopImmediatePropagation();
        decide('report_excluded');
      }, true);
    } else if (p.action === 'create') {
      titleEl.textContent = tr('passkey_registerTitle', 'Create Passkey');
      subEl.textContent = p.userName
        ? `${p.userName} · ${tr('passkey_registerSub', 'Generates a P-256 key pair locally and encrypts it into Keyfold.')}`
        : tr('passkey_registerSub', 'Generates a P-256 key pair locally and encrypts it into Keyfold.');
      btnPrimary.textContent = tr('passkey_registerConfirm', 'Create & Save Passkey');
      btnPrimary.style.display = 'block';
      btnPrimary.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        decide('approve_create');
      });
    } else {
      titleEl.textContent = tr('passkey_signInTitle', 'Sign In with Passkey');
      subEl.textContent = tr('passkey_signInConfirm', 'Choose a Keyfold passkey to sign in.');
      listEl.style.display = 'flex';
      listEl.innerHTML = '';
      for (const pk of p.passkeys || []) {
        const row = document.createElement('button');
        row.type = 'button';
        row.className = 'item';
        const info = document.createElement('div');
        const t1 = document.createElement('div');
        t1.className = 'item-title';
        t1.textContent = pk.userName || pk.userDisplayName || pk.title || pk.rpId;
        const t2 = document.createElement('div');
        t2.className = 'item-sub';
        t2.textContent = `${pk.title || pk.rpId} · ${pk.rpId}`;
        info.append(t1, t2);
        const badge = document.createElement('span');
        badge.className = 'badge';
        badge.textContent = tr('passkey_badge', 'Passkey');
        row.append(info, badge);
        row.addEventListener('click', (e) => {
          if (!e.isTrusted) return;
          decide('approve_assert', { itemId: pk.itemId, credentialId: pk.credentialId });
        });
        listEl.appendChild(row);
      }
    }

    startPolling();
  }

  init();
})();
