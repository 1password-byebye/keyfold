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
    if (!(el instanceof HTMLInputElement) || !el.isConnected || el.matches(':disabled') || el.readOnly) return false;
    if (el.closest('[hidden], [inert], [aria-hidden="true"]')) return false;
    if (el.checkVisibility?.({ opacityProperty: true, visibilityProperty: true }) === false) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width < 24 || rect.height < 14) return false;
    const style = window.getComputedStyle(el);
    return style.visibility !== 'hidden' && style.display !== 'none' && parseFloat(style.opacity || '1') > 0;
  }

  // Some sites mask their second factor with type="password". Classify codes
  // before looking for passwords, including when inspecting a submitted form.
  function codeKind(el) {
    const label = el.labels?.[0]?.textContent || '';
    const hint = [el.name, el.id, el.placeholder, el.getAttribute('aria-label'), label]
      .join(' ').replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ').toLowerCase();
    const oneTime = el.autocomplete.split(/\s+/).includes('one-time-code');
    const other = /\b(sms|e ?mail|phone|text message|recovery|backup|captcha|coupon|promo|postal|zip|cvv|cvc)\b|短信|簡訊|手机|手機|邮箱|郵箱|邮件|郵件|图形|圖形|备用|備用/;
    if (other.test(hint) && (oneTime || /otp|code|验证码|驗證碼/.test(hint))) return 'other';
    const authenticator = /\b(totp|otp|2fa|mfa|one time (code|password)|authenticator code|verification code|two factor code)\b|动态口令|动态验证码|動態驗證碼|身份验证器|驗證器/;
    if (oneTime || authenticator.test(hint)) return 'totp';
    if (/验证码|驗證碼|\b(captcha|cvv|cvc)\b/.test(hint)) return 'other';
    return null;
  }

  function isOtpInput(el) {
    return el instanceof HTMLInputElement && ['text', 'tel', 'number', 'password'].includes(el.type) &&
      (el.maxLength < 0 || el.maxLength >= 6) && isVisibleInput(el) && codeKind(el) === 'totp';
  }

  function isPasswordInput(el) {
    return el instanceof HTMLInputElement && el.type === 'password' && isVisibleInput(el) && !codeKind(el);
  }

  function isUsernameCandidate(el) {
    if (!(el instanceof HTMLInputElement) || !isVisibleInput(el)) return false;
    const type = (el.type || 'text').toLowerCase();
    if (!['text', 'email', 'tel', ''].includes(type) || codeKind(el)) return false;
    const hint = `${el.autocomplete} ${el.name} ${el.id} ${el.placeholder}`.toLowerCase();
    if (/(search|query|captcha|otp|code|coupon|promo|zip|postal)/.test(hint)) return false;
    return (
      type === 'email' ||
      /(user|login|email|mail|account|phone|mobile|member|id|name|用户名|用戶名|账号|帳號|邮箱|郵箱|手机|手機)/.test(hint) ||
      Boolean(findPairedPasswordInput(el))
    );
  }

  function getFormScope(input) {
    return input.form || input.closest('form, [role="dialog"], main, section') || document.body;
  }

  function formInputs(input) {
    const scope = getFormScope(input);
    const fields = input.form ? input.form.elements : scope.querySelectorAll('input');
    return Array.from(fields).filter((el) => el instanceof HTMLInputElement && getFormScope(el) === scope);
  }

  function findPairedPasswordInput(input) {
    if (isPasswordInput(input)) return input;
    return formInputs(input).find(isPasswordInput) || null;
  }

  function findAllPasswordInputs(input) {
    return formInputs(input).filter(isPasswordInput);
  }

  function findPairedUsernameInput(input) {
    if (isUsernameCandidate(input)) return input;
    const fields = formInputs(input);
    // A password-only step can have unrelated inputs after the password.
    return fields.slice(0, fields.indexOf(input)).reverse().find(isUsernameCandidate) || null;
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
      position: fixed; top: 16px; left: 50%; transform: translateX(-50%);
      width: min(420px, calc(100vw - 24px)); max-height: calc(100vh - 32px);
      display: flex; flex-direction: column; background: #fff; color: #202d45;
      border: 1px solid #d7deeb; border-radius: 17px;
      box-shadow: 0 12px 32px #20355824, 0 2px 6px #2035580a;
      pointer-events: auto; overflow: hidden; -webkit-font-smoothing: antialiased;
    }
    .kf-pop-head, .kf-pop-head-left, .kf-row, .kf-gen-btn, .kf-strip, .kf-switch { display: flex; align-items: center; }
    .kf-strip { gap: 6px; padding: 9px 10px 9px 12px; }
    .kf-strip button, .kf-close {
      border: none; background: transparent; cursor: pointer; font-size: 13px;
      color: #243653; padding: 0; border-radius: 9px;
    }
    .kf-strip button:hover, .kf-close:hover { background: #edf2fa; }
    .kf-popover button:focus-visible { outline: 2px solid #6c83ad; outline-offset: -2px; }
    .kf-strip .kf-switch { flex: 1; min-width: 0; text-align: left; padding: 4px 8px 4px 2px; gap: 11px; }
    .kf-switch > svg:first-child { width: 34px; height: 34px; flex: none; }
    .kf-strip .kf-account { font-size: 14px; font-weight: 600; }
    .kf-strip .kf-account small { margin-top: 2px; font-size: 11.5px; }
    .kf-strip .kf-fill {
      padding: 9px 15px; background: #3e5176; color: #fff; font-size: 12.5px; font-weight: 600;
      max-width: 32%; overflow-wrap: anywhere;
    }
    .kf-strip .kf-fill:hover { background: #2a3b5b; }
    .kf-strip .kf-close, .kf-close { flex: none; display: grid; place-items: center; width: 28px; height: 28px; color: #67748b; }
    .kf-pop-head {
      flex: none; gap: 12px;
      padding: 10px 10px 10px 15px; border-bottom: 1px solid #edf0f5;
      font-size: 13px; font-weight: 650; color: #243653;
    }
    .kf-pop-head-left { gap: 8px; }
    .kf-pop-head-left svg { width: 20px; height: 20px; }
    .kf-pop-domain { flex: 1; border-left: 1px solid #dce2ee; padding-left: 12px; font-size: 11.5px; font-weight: 450; color: #647189; overflow-wrap: anywhere; }
    .kf-pop-list { max-height: 290px; overflow-y: auto; overscroll-behavior: contain; padding: 5px; }
    .kf-row, .kf-gen-btn {
      gap: 10px; width: 100%; background: transparent; border: none; color: inherit;
      padding: 10px; border-radius: 10px; text-align: left; cursor: pointer;
    }
    .kf-row:hover, .kf-gen-btn:hover, .kf-row:focus-visible, .kf-gen-btn:focus-visible {
      background: #edf2fa; outline: none;
    }
    .kf-avatar {
      width: 30px; height: 30px; border-radius: 50%; flex: none; display: grid; place-items: center;
      font-weight: 650; font-size: 13px; background: #e7edfa; color: #435f96;
    }
    .kf-avatar[data-tone="1"] { background: #f0eafa; color: #715591; }
    .kf-avatar[data-tone="2"] { background: #e1f2ed; color: #2d7466; }
    .kf-avatar[data-tone="3"] { background: #f8ede1; color: #956336; }
    .kf-avatar[data-tone="4"] { background: #edeff5; color: #526383; }
    .kf-account { flex: 1; min-width: 0; overflow-wrap: anywhere; font-size: 13px; font-weight: 550; line-height: 1.45; }
    .kf-account small { display: block; color: #647189; font-size: 11px; font-weight: 450; }
    .kf-tag { font-size: 10.5px; font-weight: 550; color: #647189; white-space: nowrap; }
    .kf-tag.code { color: #14705f; background: #e5f5ef; border-radius: 6px; padding: 3px 6px; }
    .kf-row-action { color: #4a6084; font-size: 11.5px; font-weight: 550; padding-left: 5px; }
    .kf-row:hover .kf-row-action { color: #233959; }
    @media (max-width: 390px) {
      .kf-strip { gap: 3px; padding: 8px; }
      .kf-strip .kf-fill { padding: 9px; }
      .kf-row { gap: 6px; }
      .kf-row-action { display: none; }
    }
    .kf-empty { padding: 14px; font-size: 12.5px; color: #586982; }
    .kf-empty.danger { color: #b43a4e; background: #fdecef; }
    .kf-pop-foot { flex: none; border-top: 1px solid #edf0f5; padding: 4px 5px; }
    .kf-gen-btn { color: #3e5176; font-size: 12.5px; font-weight: 550; padding-left: 16px; gap: 17px; }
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
  badgeBtn.title = 'Keyfold';
  badgeBtn.setAttribute('aria-expanded', 'false');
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
  toastEl.setAttribute('role', 'status');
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
  let pickerRequest = 0;

  function positionBadgeForInput(input) {
    if (!input || !isVisibleInput(input)) {
      badgeBtn.classList.add('hidden');
      return;
    }
    ensureHostMounted();
    const rect = input.getBoundingClientRect();
    if (rect.bottom <= 0 || rect.top >= window.innerHeight || rect.right <= 0 || rect.left >= window.innerWidth) {
      badgeBtn.classList.add('hidden');
      return;
    }
    const top = Math.round(rect.top + (rect.height - 24) / 2);
    const left = Math.round(rect.right - 30);
    badgeBtn.style.top = `${Math.max(4, top)}px`;
    badgeBtn.style.left = `${Math.max(4, left)}px`;
    badgeBtn.classList.remove('hidden');
  }

  function closePopover() {
    pickerRequest++;
    popoverOpen = false;
    badgeBtn.setAttribute('aria-expanded', 'false');
    popoverEl.classList.add('hidden');
    popoverEl.replaceChildren();
  }

  function escHtml(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function popupTarget() {
    if (isOtpInput(activeInput) || isPasswordInput(activeInput) || isUsernameCandidate(activeInput)) return activeInput;
    const fields = Array.from(document.querySelectorAll('input')).filter((input) => {
      const rect = input.getBoundingClientRect();
      return rect.bottom > 0 && rect.top < innerHeight && rect.right > 0 && rect.left < innerWidth;
    });
    return fields.find(isPasswordInput) || fields.find(isOtpInput) || fields.find(isUsernameCandidate);
  }

  function fillTargets(base) {
    if (isOtpInput(base)) return { totpCode: base };
    if (!isPasswordInput(base) && !isUsernameCandidate(base)) return {};
    const codes = formInputs(base).filter(isOtpInput);
    return {
      username: findPairedUsernameInput(base),
      password: findPairedPasswordInput(base),
      totpCode: codes.length === 1 ? codes[0] : null
    };
  }

  // Both the toolbar and inline picker use the same per-click request. Never
  // retain a password or a code for the next step of a sign-in.
  async function fillAccount(base, itemId) {
    const targets = fillTargets(base);
    const fields = Object.keys(targets).filter((key) => targets[key]);
    if (!fields.length) return 'noFields';
    const scope = getFormScope(base);
    const resp = await sendBg({ type: 'CONTENT_REQUEST_FILL', itemId, fields, userGesture: true });
    if (!resp.ok) throw new Error(resp.error);

    const checks = { username: isUsernameCandidate, password: isPasswordInput, totpCode: isOtpInput };
    let filled = false;
    for (const key of fields) {
      const input = targets[key];
      const value = resp.data[key];
      if (!value || !checks[key](input) || getFormScope(input) !== scope) continue;
      setInputValueSafely(input, value);
      filled = true;
    }
    if (targets.totpCode && !resp.data.totpCode && !filled) return 'noTotp';
    return filled ? 'filled' : 'noFields';
  }

  const closeButton = `<button type="button" class="kf-close" aria-label="${escHtml(tr('app_close', '关闭'))}">
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="m6 6 12 12M6 18 18 6"/></svg>
  </button>`;

  async function openPopoverForActiveInput(compact = false) {
    const input = activeInput;
    if (!isVisibleInput(input)) return;
    closePopover();
    toastEl.classList.add('hidden');
    const request = pickerRequest;
    const otpOnly = isOtpInput(input);
    const resp = await sendBg({ type: 'CONTENT_QUERY_DOMAIN' });
    if (request !== pickerRequest || input !== activeInput || !isVisibleInput(input)) return;

    const data = resp.data || {};
    const accounts = (data.accounts || []).filter((account) => !otpOnly || account.hasTotp);
    // A click in a field is enough to offer metadata. The user must still click
    // the fill button or an account before any secret leaves the worker.
    if (compact && !accounts.length) return;
    ensureHostMounted();
    popoverEl.classList.remove('hidden');
    badgeBtn.setAttribute('aria-expanded', 'true');
    popoverOpen = true;

    const head = `<div class="kf-pop-head">
      <div class="kf-pop-head-left">${KEYHOLE_SVG}Keyfold</div>
      <span class="kf-pop-domain">${escHtml(data.domain || '')}</span>${closeButton}
    </div>`;
    if (!resp.ok || data.blocked || data.locked) {
      const message = data.locked ? tr('chrome_content_lockedHint', 'Keyfold 已锁定') : data.message || resp.error;
      popoverEl.innerHTML = `${head}<div class="kf-empty ${data.locked ? '' : 'danger'}">${escHtml(message)}</div>`;
      return;
    }

    const continuing = data.previousId && (otpOnly || !findPairedUsernameInput(input));
    const suggested = continuing ? accounts.find((acc) => acc.id === data.previousId) : accounts[0];
    const fillLabel = escHtml(otpOnly ? tr('autofill_fillOtp', '填充验证码') : tr('chrome_fillNow', '填写'));
    if (compact) {
      const name = escHtml(suggested ? suggested.username || suggested.title || data.domain : tr('chrome_chooseAccount', '选择账号'));
      const count = tr('chrome_accountCount', '', { count: accounts.length });
      popoverEl.innerHTML = `<div class="kf-strip">
        <button type="button" class="kf-switch" aria-expanded="false">
          ${KEYHOLE_SVG}
          <span class="kf-account"><bdi>${name}</bdi>
            <small>${escHtml(data.domain)}${accounts.length > 1 ? ' · ' + escHtml(count) : ''}</small>
          </span>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="m6 9 6 6 6-6"/></svg>
        </button>
        ${suggested ? `<button type="button" class="kf-fill" data-item-id="${escHtml(suggested.id)}" aria-label="${fillLabel} · ${name}">${fillLabel}</button>` : ''}
        ${closeButton}
      </div>`;
      return;
    }

    const canGenerate = !otpOnly && findPairedPasswordInput(input);
    const showTitles = accounts.some((acc) => acc.title !== accounts[0].title);
    let listHtml = '';
    if (accounts.length > 0) {
      listHtml = accounts.map((acc) => {
        const name = acc.username || acc.title || data.domain;
        const letter = Array.from(name)[0].toUpperCase();
        return `<button class="kf-row" type="button" data-item-id="${escHtml(acc.id)}">
          <span aria-hidden="true" class="kf-avatar" data-tone="${letter.codePointAt(0) % 5}">${escHtml(letter)}</span>
          <span class="kf-account">
            <bdi>${escHtml(name)}</bdi>
            ${showTitles && acc.title ? `<small>${escHtml(acc.title)}</small>` : ''}
          </span>
          ${acc.isDefault && accounts.length > 1 ? `<span class="kf-tag">${escHtml(tr('chrome_defaultAccount', '默认'))}</span>` : ''}
          ${acc.hasTotp ? '<span class="kf-tag code">TOTP</span>' : ''}
          <span class="kf-row-action">${escHtml(tr('chrome_fillNow', '填写'))}</span>
        </button>`;
      }).join('');
    } else if (otpOnly && data.accounts?.length) {
      listHtml = `<div class="kf-empty">${escHtml(tr('chrome_content_noTotp', '未设置动态验证码'))}</div>`;
    } else {
      listHtml = `<div class="kf-empty">${escHtml(tr('chrome_content_noAccounts', '当前站点暂无已保存登录账号'))} (<strong>${escHtml(data.domain)}</strong>)</div>`;
    }

    popoverEl.innerHTML = `${head}
      <div class="kf-pop-list">${listHtml}</div>
      ${canGenerate ? `<div class="kf-pop-foot">
        <button class="kf-gen-btn" type="button" data-action="generate">
          <svg aria-hidden="true" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linejoin="round"><path d="M14 14a6 6 0 1 0-4-4l-7 7v4h4v-3h3v-2z"/><circle cx="16.5" cy="7.5" r="1"/></svg>
          ${escHtml(tr('chrome_generatePassword', '生成强密码'))}
        </button>
      </div>` : ''}
    `;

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
      const pwds = findAllPasswordInputs(input);
      pwds.forEach((p) => setInputValueSafely(p, pw));
      try {
        await navigator.clipboard.writeText(pw);
      } catch {}
      showToast('⚡ 已填入 22 位强密码并复制备用');
      const userEl = findPairedUsernameInput(pwds[0] || input);
      maybeOfferCapture(userEl?.value || '', pw);
    });
  }

  popoverEl.addEventListener('click', async (event) => {
    const button = event.target.closest('button');
    if (!event.isTrusted || !button) return;
    event.preventDefault();
    event.stopPropagation();
    if (button.matches('.kf-close')) return closePopover();
    if (button.matches('.kf-switch')) return openPopoverForActiveInput();
    const input = activeInput;
    if (!button.dataset.itemId || !isVisibleInput(input)) return;
    closePopover();
    try {
      const result = await fillAccount(input, button.dataset.itemId);
      showToast(tr(`chrome_content_${result}`, result));
    } catch (error) {
      showToast(`填充失败：${error.message}`);
    }
  });

  document.addEventListener('click', (event) => {
    if (event.isTrusted && event.target === activeInput) openPopoverForActiveInput(true);
  }, true);

  badgeBtn.addEventListener('mousedown', (e) => {
    e.preventDefault();
    e.stopPropagation();
  });
  badgeBtn.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopPropagation();
    if (popoverOpen && !popoverEl.querySelector('.kf-strip')) closePopover();
    else openPopoverForActiveInput();
  });

  document.addEventListener('keydown', (event) => {
    if (!popoverOpen || !event.isTrusted || !['Escape', 'ArrowUp', 'ArrowDown'].includes(event.key)) return;
    if (event.key !== 'Escape' && popoverEl.querySelector('.kf-strip')) return;
    event.preventDefault();
    event.stopPropagation();
    if (event.key === 'Escape') {
      closePopover();
      activeInput?.focus();
      return;
    }
    const rows = Array.from(popoverEl.querySelectorAll('.kf-row'));
    if (!rows.length) return;
    const index = rows.indexOf(shadow.activeElement);
    const next = event.key === 'ArrowDown' ? index + 1 : index < 0 ? rows.length - 1 : index - 1;
    rows[(next + rows.length) % rows.length].focus();
  }, true);

  // Track focus on login/signup inputs
  document.addEventListener(
    'focusin',
    (e) => {
      const target = e.target;
      if (isPasswordInput(target) || isUsernameCandidate(target) || isOtpInput(target)) {
        if (activeInput !== target) closePopover();
        activeInput = target;
        positionBadgeForInput(target);
      } else if (target instanceof HTMLInputElement) {
        activeInput = null;
        closePopover();
        badgeBtn.classList.add('hidden');
      }
    },
    true
  );

  document.addEventListener(
    'mousedown',
    (e) => {
      if (e.target !== uiHost) {
        closePopover();
      }
    },
    true
  );

  window.addEventListener('scroll', () => {
    if (activeInput) positionBadgeForInput(activeInput);
  }, { passive: true });
  window.addEventListener('resize', () => {
    if (activeInput) positionBadgeForInput(activeInput);
  }, { passive: true });
  window.addEventListener('pagehide', closePopover);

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
    const pwds = Array.from(scope.querySelectorAll('input[type="password"]')).filter((el) => el.value && isPasswordInput(el));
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
      if (e.key === 'Enter' && isPasswordInput(e.target)) {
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
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id || sender.tab) return false;
    if (msg?.type === 'KEYFOLD_SITE_CONTEXT') {
      const otpOnly = isOtpInput(popupTarget());
      if (msg.verifySender) {
        sendBg({ type: 'CONTENT_SITE' }).then((resp) => sendResponse({ site: resp.data, otpOnly }));
        return true;
      }
      sendResponse({ otpOnly });
      return false;
    }
    if (msg?.type === 'KEYFOLD_FILL_FROM_POPUP' && msg.origin === location.origin) {
      closePopover();
      fillAccount(popupTarget(), msg.itemId)
        .then((result) => sendResponse({ ok: true, result }))
        .catch((err) => sendResponse({ ok: false, error: err?.message }));
      return true;
    }
    return false;
  });
})();
