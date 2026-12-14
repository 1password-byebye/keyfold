/**
 * Keyfold Chrome Extension Content Script — 1Password-style Inline Autofill,
 * CSPRNG Password Generator & Smart Save/Update Capture.
 *
 * Security invariants:
 * - ALL Keyfold UI renders inside a Closed Shadow DOM (`mode: 'closed'`) invisible to page JS.
 * - NEVER auto-fills on page load; credentials are requested ONLY after `event.isTrusted === true`.
 * - NEVER decides or spoofs domain authority; Background Service Worker verifies `sender.tab.url`.
 * - Uses native `HTMLInputElement.prototype.value` setter so React/Vue/Angular forms update reliably.
 */

(() => {
  if (window.__KEYFOLD_CONTENT_INITIALIZED__) return;
  window.__KEYFOLD_CONTENT_INITIALIZED__ = true;

  const nativeValueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;

  function tr(chromeKey, fallback, params) {
    let raw = '';
    try {
      raw = chrome.i18n?.getMessage?.(chromeKey) || '';
    } catch {}
    const tpl = raw || fallback;
    if (!params) return tpl;
    return String(tpl).replace(/\{([a-zA-Z0-9_]+)\}/g, (_, k) =>
      params[k] !== undefined && params[k] !== null ? String(params[k]) : `{${k}}`
    );
  }

  function setInputValueSafely(input, value) {
    if (!input) return;
    input.focus();
    if (nativeValueSetter) {
      nativeValueSetter.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    input.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
  }

  function isVisibleInput(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width < 24 || rect.height < 14) return false;
    const style = window.getComputedStyle(el);
    return style.visibility !== 'hidden' && style.display !== 'none' && parseFloat(style.opacity || '1') > 0;
  }

  function isPasswordInput(el) {
    return el instanceof HTMLInputElement && el.type === 'password' && isVisibleInput(el);
  }

  function isUsernameCandidate(el) {
    if (!(el instanceof HTMLInputElement) || !isVisibleInput(el)) return false;
    const type = (el.type || 'text').toLowerCase();
    if (!['text', 'email', 'tel', ''].includes(type)) return false;
    const hint = `${el.autocomplete} ${el.name} ${el.id} ${el.placeholder}`.toLowerCase();
    if (/(search|query|captcha|otp|code|coupon|promo|zip|postal)/.test(hint)) return false;
    return (
      type === 'email' ||
      /(user|login|email|mail|account|phone|mobile|member|id|name)/.test(hint) ||
      Boolean(findPairedPasswordInput(el))
    );
  }

  function getFormScope(input) {
    return input.form || input.closest('form, [role="dialog"], main, section') || document.body;
  }

  function findPairedPasswordInput(input) {
    if (isPasswordInput(input)) return input;
    const scope = getFormScope(input);
    const pwds = Array.from(scope.querySelectorAll('input[type="password"]')).filter(isVisibleInput);
    return pwds[0] || null;
  }

  function findAllPasswordInputs(input) {
    const scope = getFormScope(input);
    return Array.from(scope.querySelectorAll('input[type="password"]')).filter(isVisibleInput);
  }

  function findPairedUsernameInput(input) {
    if (!isPasswordInput(input) && isUsernameCandidate(input)) return input;
    const scope = getFormScope(input);
    const all = Array.from(scope.querySelectorAll('input')).filter(isVisibleInput);
    const pwdIdx = all.indexOf(input);
    // Prefer the closest visible username/email input appearing BEFORE the password field.
    for (let i = (pwdIdx > 0 ? pwdIdx - 1 : all.length - 1); i >= 0; i--) {
      if (isUsernameCandidate(all[i]) && !isPasswordInput(all[i])) return all[i];
    }
    return all.find((el) => isUsernameCandidate(el) && !isPasswordInput(el)) || null;
  }

  function isSignupOrChangePasswordForm(input) {
    const pwds = findAllPasswordInputs(input);
    if (pwds.length >= 2) return true;
    const p = pwds[0];
    if (!p) return false;
    const ac = (p.autocomplete || '').toLowerCase();
    return ac.includes('new-password');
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

  // --- Closed Shadow DOM Host (completely isolated from page scripts & CSS) ---

  const uiHost = document.createElement('keyfold-ui-host');
  uiHost.style.cssText = 'all:initial;position:fixed;inset:0;pointer-events:none;z-index:2147483647;';
  const shadow = uiHost.attachShadow({ mode: 'closed' });

  const KEYHOLE_SVG = `<svg width="16" height="16" viewBox="0 0 108 108" fill="none">
    <rect width="108" height="108" rx="26" fill="#3E5176"/>
    <path d="M54 56 L82 70 L54 84 L26 70 Z" fill="#DCE2ED"/>
    <path d="M54 43 L82 57 L54 71 L26 57 Z" fill="#B2C2DF"/>
    <path d="M54 30 L82 44 L54 58 L26 44 Z" fill="#60769D"/>
    <circle cx="54" cy="42" r="5" fill="#FFFDF8"/>
    <path d="M51 45 L57 45 L58.5 52 L49.5 52 Z" fill="#FFFDF8"/>
  </svg>`;

  const styleEl = document.createElement('style');
  styleEl.textContent = `
    * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Segoe UI", sans-serif; }
    .kf-badge {
      position: fixed;
      width: 24px; height: 24px;
      border-radius: 7px;
      border: 1px solid rgba(62,81,118,0.22);
      background: #FFFFFD;
      display: flex; align-items: center; justify-content: center;
      cursor: pointer; pointer-events: auto;
      box-shadow: 0 2px 6px rgba(34,44,61,0.14);
      padding: 0;
      transition: transform 0.12s ease, box-shadow 0.12s ease;
    }
    .kf-badge:hover { transform: scale(1.06); box-shadow: 0 4px 10px rgba(62,81,118,0.28); }
    .kf-popover {
      position: fixed;
      width: 312px;
      background: #FFFFFD;
      border: 1px solid #D9E0EC;
      border-radius: 16px;
      box-shadow: 0 16px 40px rgba(34,44,61,0.22);
      pointer-events: auto;
      overflow: hidden;
      color: #222C3D;
    }
    .kf-pop-head {
      background: linear-gradient(135deg, #3E5176, #324260);
      color: #fff;
      padding: 10px 14px;
      display: flex; align-items: center; justify-content: space-between;
      font-size: 12.5px; font-weight: 600;
    }
    .kf-pop-head-left { display: flex; align-items: center; gap: 8px; }
    .kf-pop-domain { font-family: ui-monospace, monospace; font-size: 11px; color: #DBE1EC; }
    .kf-pop-list { max-height: 240px; overflow-y: auto; padding: 6px; }
    .kf-row {
      width: 100%; border: none; background: transparent;
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      padding: 9px 10px; border-radius: 11px; cursor: pointer; text-align: left;
      color: #222C3D;
    }
    .kf-row:hover { background: #E9ECF1; }
    .kf-row-title { font-size: 13.5px; font-weight: 650; }
    .kf-row-sub { font-size: 12px; color: #5B5F5F; margin-top: 1px; word-break: break-all; }
    .kf-pill {
      font-size: 10.5px; font-weight: 700; padding: 2px 7px; border-radius: 999px;
      background: #D9E0EC; color: #3A4B6D; white-space: nowrap;
    }
    .kf-pill.ok { background: #E0F5EF; color: #087567; }
    .kf-empty { padding: 14px; font-size: 12.5px; color: #5B5F5F; line-height: 1.5; }
    .kf-empty.danger { color: #C32B41; background: #FFEAED; }
    .kf-pop-foot {
      border-top: 1px solid #E1E3E7; padding: 8px 10px; background: #F4F5F8;
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
    }
    .kf-gen-btn {
      width: 100%; border: none; border-radius: 10px; padding: 8px 10px;
      background: #3E5176; color: #fff; font-size: 12.5px; font-weight: 600;
      cursor: pointer;
    }
    .kf-gen-btn:hover { background: #324260; }
    .kf-save-banner {
      position: fixed; top: 18px; right: 18px; width: 348px;
      background: #FFFFFD; border: 1px solid #D9E0EC; border-radius: 18px;
      box-shadow: 0 18px 46px rgba(34,44,61,0.26);
      pointer-events: auto; overflow: hidden; color: #222C3D;
    }
    .kf-save-body { padding: 14px 16px; display: flex; flex-direction: column; gap: 9px; }
    .kf-field label { display: block; font-size: 11px; color: #636767; margin-bottom: 3px; font-weight: 600; }
    .kf-field input {
      width: 100%; padding: 8px 10px; border: 1px solid #D9E0EC; border-radius: 10px;
      font-size: 13px; color: #222C3D; background: #F4F5F8; outline: none;
    }
    .kf-field input:focus { border-color: #3E5176; background: #fff; }
    .kf-actions { display: flex; gap: 8px; margin-top: 4px; }
    .kf-btn-primary {
      flex: 1; border: none; border-radius: 11px; padding: 9px 12px;
      background: #3E5176; color: #fff; font-size: 13px; font-weight: 650; cursor: pointer;
    }
    .kf-btn-primary:hover { background: #324260; }
    .kf-btn-ghost {
      border: 1px solid #E1E3E7; border-radius: 11px; padding: 9px 12px;
      background: #fff; color: #5B5F5F; font-size: 13px; font-weight: 600; cursor: pointer;
    }
    .kf-toast {
      position: fixed; top: 18px; left: 50%; transform: translateX(-50%);
      background: #324260; color: #fff; padding: 9px 16px; border-radius: 999px;
      font-size: 12.5px; font-weight: 600; box-shadow: 0 10px 26px rgba(34,44,61,0.28);
      pointer-events: none;
    }
    .hidden { display: none !important; }
  `;
  shadow.appendChild(styleEl);

  const badgeBtn = document.createElement('button');
  badgeBtn.className = 'kf-badge hidden';
  badgeBtn.type = 'button';
  badgeBtn.title = '使用 Keyfold 自动填充或生成密码';
  badgeBtn.innerHTML = KEYHOLE_SVG;
  shadow.appendChild(badgeBtn);

  const popoverEl = document.createElement('div');
  popoverEl.className = 'kf-popover hidden';
  shadow.appendChild(popoverEl);

  const saveBannerEl = document.createElement('div');
  saveBannerEl.className = 'kf-save-banner hidden';
  shadow.appendChild(saveBannerEl);

  const toastEl = document.createElement('div');
  toastEl.className = 'kf-toast hidden';
  shadow.appendChild(toastEl);

  function ensureHostMounted() {
    if (!uiHost.isConnected && document.documentElement) {
      document.documentElement.appendChild(uiHost);
    }
  }

  let toastTimer = null;
  function showToast(text) {
    ensureHostMounted();
    toastEl.textContent = text;
    toastEl.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add('hidden'), 3000);
  }

  let activeInput = null;
  let popoverOpen = false;

  function positionBadgeForInput(input) {
    if (!input || !isVisibleInput(input)) {
      badgeBtn.classList.add('hidden');
      return;
    }
    ensureHostMounted();
    const rect = input.getBoundingClientRect();
    const top = Math.round(rect.top + (rect.height - 24) / 2);
    const left = Math.round(rect.right - 30);
    badgeBtn.style.top = `${Math.max(4, top)}px`;
    badgeBtn.style.left = `${Math.max(4, left)}px`;
    badgeBtn.classList.remove('hidden');
  }

  function closePopover() {
    popoverOpen = false;
    popoverEl.classList.add('hidden');
  }

  function escHtml(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  async function fillIntoForm(targetInput, creds) {
    const base = targetInput || document.querySelector('input[type="password"]');
    if (!base) {
      showToast('当前页面未检测到可填充的登录表单');
      return;
    }
    const pwdInput = findPairedPasswordInput(base);
    const userInput = findPairedUsernameInput(pwdInput || base);
    if (userInput && creds.username) setInputValueSafely(userInput, creds.username);
    if (pwdInput && creds.password) setInputValueSafely(pwdInput, creds.password);
    else if (!pwdInput && userInput && creds.username) setInputValueSafely(userInput, creds.username);

    if (creds.totpCode) {
      try {
        await navigator.clipboard.writeText(creds.totpCode);
        showToast(`✓ 已填充 ${creds.title || ''} · 6 位验证码 ${creds.totpCode} 已复制`);
        return;
      } catch {}
    }
    showToast(`✓ 已安全填充 ${creds.title || creds.username}`);
  }

  async function openPopoverForActiveInput() {
    if (!activeInput) return;
    ensureHostMounted();
    const rect = activeInput.getBoundingClientRect();
    const popTop = Math.min(window.innerHeight - 280, rect.bottom + 6);
    const popLeft = Math.min(window.innerWidth - 324, Math.max(8, rect.left));
    popoverEl.style.top = `${Math.max(8, popTop)}px`;
    popoverEl.style.left = `${popLeft}px`;
    popoverEl.innerHTML = `<div class="kf-pop-head"><div class="kf-pop-head-left">${KEYHOLE_SVG}<span>Keyfold</span></div><span class="kf-pop-domain">校验源站中…</span></div><div class="kf-empty">正在通过加密通道校验当前精确域名…</div>`;
    popoverEl.classList.remove('hidden');
    popoverOpen = true;

    const resp = await sendBg({ type: 'CONTENT_QUERY_DOMAIN' });
    if (!popoverOpen) return;

    if (!resp.ok) {
      popoverEl.innerHTML = `<div class="kf-pop-head"><div class="kf-pop-head-left">${KEYHOLE_SVG}<span>Keyfold</span></div></div><div class="kf-empty danger">连接保险库失败：${escHtml(resp.error)}</div>`;
      return;
    }

    const data = resp.data;
    if (data.blocked) {
      popoverEl.innerHTML = `
        <div class="kf-pop-head"><div class="kf-pop-head-left">${KEYHOLE_SVG}<span>安全拦截</span></div></div>
        <div class="kf-empty danger">🛡️ ${escHtml(data.message || '当前站点不符合精确 HTTPS 匹配安全策略')}</div>
      `;
      return;
    }

    if (data.locked) {
      popoverEl.innerHTML = `
        <div class="kf-pop-head"><div class="kf-pop-head-left">${KEYHOLE_SVG}<span>${escHtml(tr('app_name', 'Keyfold'))}</span></div><span class="kf-pop-domain">${escHtml(data.domain)}</span></div>
        <div class="kf-empty">🔒 ${escHtml(tr('chrome_content_lockedHint', 'Keyfold 已锁定 · 请点击浏览器工具栏图标解锁'))}</div>
      `;
      return;
    }

    const accounts = data.accounts || [];
    const isSignup = isSignupOrChangePasswordForm(activeInput);

    let listHtml = '';
    if (accounts.length > 0) {
      listHtml = accounts
        .map(
          (acc) => `
          <button class="kf-row" type="button" data-item-id="${escHtml(acc.id)}">
            <div>
              <div class="kf-row-title">${escHtml(acc.title || acc.domain)}</div>
              <div class="kf-row-sub">${escHtml(acc.username)}</div>
            </div>
            <div style="display:flex;gap:4px;align-items:center">
              ${acc.isDefault ? '<span class="kf-pill">默认</span>' : ''}
              ${acc.hasTotp ? '<span class="kf-pill ok">TOTP</span>' : ''}
            </div>
          </button>`
        )
        .join('');
    } else {
      listHtml = `<div class="kf-empty">${escHtml(tr('chrome_content_noAccounts', '当前站点暂无已保存登录账号'))} (<strong>${escHtml(data.domain)}</strong>)</div>`;
    }

    popoverEl.innerHTML = `
      <div class="kf-pop-head">
        <div class="kf-pop-head-left">${KEYHOLE_SVG}<span>${escHtml(tr('chrome_content_autofillTitle', 'Keyfold · {domain}', { domain: data.domain }))}</span></div>
        <span class="kf-pop-domain">${escHtml(data.domain)}</span>
      </div>
      <div class="kf-pop-list">${listHtml}</div>
      <div class="kf-pop-foot">
        <button class="kf-gen-btn" type="button" data-action="generate">⚡ ${escHtml(tr('gen_title', isSignup ? '生成高强度新密码并填入' : '使用 CSPRNG 生成强密码'))}</button>
      </div>
    `;

    popoverEl.querySelectorAll('.kf-row').forEach((btn) => {
      btn.addEventListener('click', async (ev) => {
        if (!ev.isTrusted) return; // Defeat synthetic JS click spoofing!
        ev.preventDefault();
        ev.stopPropagation();
        const itemId = btn.getAttribute('data-item-id');
        closePopover();
        const fillResp = await sendBg({
          type: 'CONTENT_REQUEST_FILL',
          itemId,
          userGesture: true
        });
        if (!fillResp.ok) {
          showToast(`填充被安全策略拒绝：${fillResp.error}`);
          return;
        }
        await fillIntoForm(activeInput, fillResp.data);
      });
    });

    const genBtn = popoverEl.querySelector('[data-action="generate"]');
    genBtn?.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      ev.preventDefault();
      ev.stopPropagation();
      const genResp = await sendBg({
        type: 'CONTENT_GENERATE_PASSWORD',
        mode: 'random',
        length: 22,
        includeSymbols: true,
        userGesture: true
      });
      closePopover();
      if (!genResp.ok || !genResp.data?.password) {
        showToast('密码生成失败');
        return;
      }
      const pw = genResp.data.password;
      const pwds = findAllPasswordInputs(activeInput);
      pwds.forEach((p) => setInputValueSafely(p, pw));
      try {
        await navigator.clipboard.writeText(pw);
      } catch {}
      showToast('⚡ 已填入 22 位强密码并复制备用');
      const userEl = findPairedUsernameInput(pwds[0] || activeInput);
      maybeOfferCapture(userEl?.value || '', pw);
    });
  }

  badgeBtn.addEventListener('mousedown', (e) => {
    e.preventDefault();
    e.stopPropagation();
  });
  badgeBtn.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopPropagation();
    if (popoverOpen) closePopover();
    else openPopoverForActiveInput();
  });

  // Track focus on login/signup inputs
  document.addEventListener(
    'focusin',
    (e) => {
      const target = e.target;
      if (isPasswordInput(target) || isUsernameCandidate(target)) {
        activeInput = target;
        positionBadgeForInput(target);
      }
    },
    true
  );

  document.addEventListener(
    'mousedown',
    (e) => {
      if (popoverOpen && e.target !== uiHost) {
        closePopover();
      }
    },
    true
  );

  window.addEventListener('scroll', () => {
    if (activeInput) positionBadgeForInput(activeInput);
    if (popoverOpen) closePopover();
  }, { passive: true });
  window.addEventListener('resize', () => {
    if (activeInput) positionBadgeForInput(activeInput);
    if (popoverOpen) closePopover();
  }, { passive: true });

  // --- 1Password-style Smart Save / Update Password Capture ---

  let lastCapturedSig = '';

  function showSaveBanner({ action, existingId, title, domain, username, password }) {
    ensureHostMounted();
    const isUpdate = action === 'update';
    const defaultTitle = title || (document.title ? document.title.split(/[-|·]/)[0].trim().slice(0, 40) : domain);

    saveBannerEl.innerHTML = `
      <div class="kf-pop-head">
        <div class="kf-pop-head-left">${KEYHOLE_SVG}<span>${escHtml(tr('chrome_content_savePromptTitle', isUpdate ? '更新 Keyfold 密码' : '保存到 Keyfold？'))}</span></div>
        <span class="kf-pop-domain">${escHtml(domain)}</span>
      </div>
      <div class="kf-save-body">
        <div class="kf-field">
          <label>${escHtml(tr('kind_login', '平台名称'))}</label>
          <input id="kf-cap-title" type="text" value="${escHtml(defaultTitle)}" />
        </div>
        <div class="kf-field">
          <label>${escHtml(tr('kind_userLabel_login', '用户名 / 邮箱'))}</label>
          <input id="kf-cap-user" type="text" value="${escHtml(username)}" />
        </div>
        <div style="font-size:11.5px;color:#5B5F5F">
          🔐 AES-256-GCM · <code>${escHtml(domain)}</code>
        </div>
        <div class="kf-actions">
          <button class="kf-btn-ghost" type="button" id="kf-cap-dismiss">${escHtml(tr('chrome_content_notNow', '暂不'))}</button>
          <button class="kf-btn-primary" type="button" id="kf-cap-save">${escHtml(tr('chrome_content_saveBtn', isUpdate ? '加密更新密码' : '加密保存'))}</button>
        </div>
      </div>
    `;
    saveBannerEl.classList.remove('hidden');

    saveBannerEl.querySelector('#kf-cap-dismiss')?.addEventListener('click', (ev) => {
      if (!ev.isTrusted) return;
      saveBannerEl.classList.add('hidden');
    });

    saveBannerEl.querySelector('#kf-cap-save')?.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      const newTitle = saveBannerEl.querySelector('#kf-cap-title')?.value?.trim() || domain;
      const newUser = saveBannerEl.querySelector('#kf-cap-user')?.value?.trim() || username;
      const res = await sendBg({
        type: 'CONTENT_SAVE_CAPTURED',
        userGesture: true,
        existingId: existingId || null,
        title: newTitle,
        username: newUser,
        password
      });
      saveBannerEl.classList.add('hidden');
      if (res.ok) {
        showToast(isUpdate ? `✓ 已加密更新 ${newTitle} 密码` : `✓ 已加密保存 ${newTitle} 至 Keyfold`);
      } else {
        showToast(`保存失败：${res.error}`);
      }
    });
  }

  async function maybeOfferCapture(username, password) {
    const cleanUser = String(username || '').trim();
    const cleanPwd = String(password || '');
    if (!cleanPwd || cleanPwd.length < 2) return;
    const sig = `${cleanUser}\u0000${cleanPwd}`;
    if (sig === lastCapturedSig) return;
    lastCapturedSig = sig;

    const resp = await sendBg({
      type: 'CONTENT_FORM_SUBMIT',
      username: cleanUser,
      password: cleanPwd
    });
    if (!resp.ok || !resp.data) return;
    if (resp.data.action === 'new' || resp.data.action === 'update') {
      showSaveBanner({
        action: resp.data.action,
        existingId: resp.data.existingId,
        title: resp.data.title,
        domain: resp.data.domain,
        username: cleanUser || 'default',
        password: cleanPwd
      });
    }
  }

  function inspectAndCaptureFromScope(scopeEl) {
    const scope = scopeEl || document.body;
    const pwds = Array.from(scope.querySelectorAll('input[type="password"]')).filter((el) => el.value && el.value.length > 0);
    if (!pwds.length) return;
    const primaryPwd = pwds[0];
    const userEl = findPairedUsernameInput(primaryPwd);
    maybeOfferCapture(userEl?.value || '', primaryPwd.value);
  }

  document.addEventListener(
    'submit',
    (e) => {
      inspectAndCaptureFromScope(e.target instanceof Element ? e.target : document.body);
    },
    true
  );

  document.addEventListener(
    'keydown',
    (e) => {
      if (e.key === 'Enter' && e.target instanceof HTMLInputElement && e.target.type === 'password') {
        inspectAndCaptureFromScope(getFormScope(e.target));
      }
    },
    true
  );

  document.addEventListener(
    'click',
    (e) => {
      if (!e.isTrusted) return;
      const btn = e.target instanceof Element ? e.target.closest('button, input[type="submit"], [role="button"]') : null;
      if (!btn) return;
      const scope = btn.closest('form, [role="dialog"], main') || document.body;
      inspectAndCaptureFromScope(scope);
    },
    true
  );

  // Popup-triggered explicit fill
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === 'KEYFOLD_FILL_FROM_POPUP') {
      fillIntoForm(activeInput, msg)
        .then(() => sendResponse({ ok: true }))
        .catch((err) => sendResponse({ ok: false, error: err?.message }));
      return true;
    }
    return false;
  });
})();
