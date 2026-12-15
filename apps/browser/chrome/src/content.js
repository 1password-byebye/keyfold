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

  // Brand SVGs from scripts/generate-icons.mjs
  const SMALL_ICON_SVG = `<svg width="16" height="16" viewBox="0 0 256 256" aria-hidden="true">
    <path fill="#E5EEFF" d="M82 0H174C200 0 212 0 225 6.6A56 56 0 0 1 249.4 31C256 44 256 56 256 82V174C256 200 256 212 249.4 225A56 56 0 0 1 225 249.4C212 256 200 256 174 256H82C56 256 44 256 31 249.4A56 56 0 0 1 6.6 225C0 212 0 200 0 174V82C0 56 0 44 6.6 31A56 56 0 0 1 31 6.6C44 0 56 0 82 0Z"/>
    <path fill="none" stroke="#1B3459" stroke-width="19.5" stroke-linecap="round" d="M37.55 146A100 100 0 0 0 40 124A88 88 0 0 1 196.39 68.62 M213.39 102.71A88 88 0 0 1 216 124A184 184 0 0 1 203.76 190 M54.89 191A133 133 0 0 0 73 124A55 55 0 0 1 183 124A151 151 0 0 1 150.17 218 M87 214C96 202 106 198 118 198"/>
    <path fill="#1865FA" d="M114.3 143.42A28 28 0 1 1 141.7 143.42C139.95 144.4 139.4 145.82 140 147.82L148.6 168.9C149.6 172.04 148.2 174 144.6 174H111.4C107.8 174 106.4 172.04 107.4 168.9L116 147.82C116.6 145.82 116.05 144.4 114.3 143.42Z"/>
  </svg>`;
  const BRAND_ICON_SVG = `<svg width="34" height="34" viewBox="0 0 256 256" aria-hidden="true">
    <path fill="#E5EEFF" d="M82 0H174C200 0 212 0 225 6.6A56 56 0 0 1 249.4 31C256 44 256 56 256 82V174C256 200 256 212 249.4 225A56 56 0 0 1 225 249.4C212 256 200 256 174 256H82C56 256 44 256 31 249.4A56 56 0 0 1 6.6 225C0 212 0 200 0 174V82C0 56 0 44 6.6 31A56 56 0 0 1 31 6.6C44 0 56 0 82 0Z"/>
    <path fill="none" stroke="#1B3459" stroke-width="12.5" stroke-linecap="round" d="M35.33 137A96.5 96.5 0 0 0 36.5 122A91.5 91.5 0 0 1 202.03 68.22 M215.02 93.72A91.5 91.5 0 0 1 219.5 122A189.5 189.5 0 0 1 209.75 182 M49.09 172A120 120 0 0 0 60 122A68 68 0 0 1 163.02 63.71 M183.7 83A68 68 0 0 1 196 122A166 166 0 0 1 173.18 206 M62.34 197A143.5 143.5 0 0 0 83.5 122A44.5 44.5 0 0 1 172.5 122A142.5 142.5 0 0 1 132.01 221.5 M86 212C94 199 108 192 124 192"/>
    <path fill="#1865FA" d="M114.55 140.66A23 23 0 1 1 141.45 140.66C139.7 141.92 139.15 143.06 139.75 145.06L147.6 165.9C148.6 169.04 147.2 171 143.6 171H112.4C108.8 171 107.4 169.04 108.4 165.9L116.25 145.06C116.85 143.06 116.3 141.92 114.55 140.66Z"/>
  </svg>`;
  // End brand SVGs

  // Keyfold icon kit. Keep identical in popup/popup.js and src/content.js; tests/icon_kit_test.mjs
  // compares them. Content scripts cannot import modules, and the Windows desktop embeds a fixed
  // list of extension files, so each context carries its own copy.

  // Outline glyphs: 24×24, stroke 1.8, round caps and joins, one color (currentColor).
  const KF_GLYPHS = {
    key: '<path d="M14 14a6 6 0 1 0-4-4l-7 7v4h4v-3h3v-2z"/><circle cx="16.5" cy="7.5" r="1"/>',
    keyH: '<circle cx="7.5" cy="12" r="4"/><path d="M11.5 12H21v3.2M17.6 12v2.6"/>',
    terminal: '<rect x="3" y="4.5" width="18" height="15" rx="3"/><path d="m7.5 9.5 2.5 2.5-2.5 2.5M12.5 14.5h4"/>',
    cylinder: '<ellipse cx="12" cy="6" rx="7" ry="2.75"/><path d="M5 6v12c0 1.52 3.13 2.75 7 2.75s7-1.23 7-2.75V6M5 12c0 1.52 3.13 2.75 7 2.75s7-1.23 7-2.75"/>',
    doc: '<path d="M14 3H7.5A2.5 2.5 0 0 0 5 5.5v13A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5V8z"/><path d="M14 3v3.5A1.5 1.5 0 0 0 15.5 8H19M8.5 13h7M8.5 16.5h5"/>',
    rack: '<rect x="3.5" y="4" width="17" height="7" rx="2"/><rect x="3.5" y="13" width="17" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/>',
    briefcase: '<rect x="3" y="7" width="18" height="13" rx="2.5"/><path d="M9 7V5.5A1.5 1.5 0 0 1 10.5 4h3A1.5 1.5 0 0 1 15 5.5V7M3 12.5h18M12 11.5v2"/>',
    globe: '<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',
    dice: '<rect x="4" y="4" width="16" height="16" rx="4"/><path stroke-width="2.6" d="M8.6 8.6h.01M15.4 8.6h.01M12 12h.01M8.6 15.4h.01M15.4 15.4h.01"/>',
    shieldCheck: '<path d="m12 2.5 7.5 2.8v5.6c0 4.8-3 8.3-7.5 10.6-4.5-2.3-7.5-5.8-7.5-10.6V5.3z"/><path d="m9 12 2 2 4-4"/>',
    lockShield: '<path d="m12 2.5 7.5 2.8v5.6c0 4.8-3 8.3-7.5 10.6-4.5-2.3-7.5-5.8-7.5-10.6V5.3z"/><rect x="9" y="10.5" width="6" height="5" rx="1.2"/><path d="M10.3 10.5V9.2a1.7 1.7 0 0 1 3.4 0v1.3"/>',
    lock: '<rect x="5" y="10" width="14" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/>',
    copy: '<rect x="8" y="8" width="12" height="13" rx="3"/><path d="M15 5a2 2 0 0 0-2-2H6a3 3 0 0 0-3 3v8a2 2 0 0 0 2 2"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    clipboard: '<path d="M9 5H7.5A2.5 2.5 0 0 0 5 7.5v11A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5v-11A2.5 2.5 0 0 0 16.5 5H15"/><rect x="9" y="3" width="6" height="4" rx="1.2"/>',
    qr: '<path d="M4 8.5v-2A2.5 2.5 0 0 1 6.5 4h2m7 0h2A2.5 2.5 0 0 1 20 6.5v2m0 7v2a2.5 2.5 0 0 1-2.5 2.5h-2m-7 0h-2A2.5 2.5 0 0 1 4 17.5v-2"/><path d="M8.5 8.5h2.5V11H8.5zM13 8.5h2.5V11H13zM8.5 13h2.5v2.5H8.5zM13.5 13.5h.01M15.5 15.5h.01"/>',
    photo: '<rect x="3.5" y="5" width="17" height="14" rx="2.5"/><circle cx="9" cy="10" r="1.6"/><path d="m20.5 15-4.2-4.2a1 1 0 0 0-1.4 0L7 18.8"/>',
    plus: '<path d="M5 12h14M12 5v14"/>',
    x: '<path d="m6 6 12 12M18 6 6 18"/>',
    chevronLeft: '<path d="m15 18-6-6 6-6"/>',
    chevronDown: '<path d="m6 9 6 6 6-6"/>'
  };

  function kfIcon(name, size = 18) {
    return `<svg class="kf-glyph" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor"`
      + ` stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${KF_GLYPHS[name]}</svg>`;
  }

  // Single-color platform marks. Path data: Simple Icons (simpleicons.org, CC0-1.0), 24×24.
  // Trademarks belong to their owners. Never load remote favicons.
  const KF_BRANDS = [
    ['github', ['github.com'], 'M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12'],
    ['google', ['google.com', 'gmail.com'], 'M12.48 10.92v3.28h7.84c-.24 1.84-.853 3.187-1.787 4.133-1.147 1.147-2.933 2.4-6.053 2.4-4.827 0-8.6-3.893-8.6-8.72s3.773-8.72 8.6-8.72c2.6 0 4.507 1.027 5.907 2.347l2.307-2.307C18.747 1.44 16.133 0 12.48 0 5.867 0 .307 5.387.307 12s5.56 12 12.173 12c3.573 0 6.267-1.173 8.373-3.36 2.16-2.16 2.84-5.213 2.84-7.667 0-.76-.053-1.467-.173-2.053H12.48z'],
    ['apple', ['apple.com', 'icloud.com'], 'M12.152 6.896c-.948 0-2.415-1.078-3.96-1.04-2.04.027-3.91 1.183-4.961 3.014-2.117 3.675-.546 9.103 1.519 12.09 1.013 1.454 2.208 3.09 3.792 3.039 1.52-.065 2.09-.987 3.935-.987 1.831 0 2.35.987 3.96.948 1.637-.026 2.676-1.48 3.676-2.948 1.156-1.688 1.636-3.325 1.662-3.415-.039-.013-3.182-1.221-3.22-4.857-.026-3.04 2.48-4.494 2.597-4.559-1.429-2.09-3.623-2.324-4.39-2.376-2-.156-3.675 1.09-4.61 1.09zM15.53 3.83c.843-1.012 1.4-2.427 1.245-3.83-1.207.052-2.662.805-3.532 1.818-.78.896-1.454 2.338-1.273 3.714 1.338.104 2.715-.688 3.559-1.701'],
    ['figma', ['figma.com'], 'M15.852 8.981h-4.588V0h4.588c2.476 0 4.49 2.014 4.49 4.49s-2.014 4.491-4.49 4.491zM12.735 7.51h3.117c1.665 0 3.019-1.355 3.019-3.019s-1.355-3.019-3.019-3.019h-3.117V7.51zm0 1.471H8.148c-2.476 0-4.49-2.014-4.49-4.49S5.672 0 8.148 0h4.588v8.981zm-4.587-7.51c-1.665 0-3.019 1.355-3.019 3.019s1.354 3.02 3.019 3.02h3.117V1.471H8.148zm4.587 15.019H8.148c-2.476 0-4.49-2.014-4.49-4.49s2.014-4.49 4.49-4.49h4.588v8.98zM8.148 8.981c-1.665 0-3.019 1.355-3.019 3.019s1.355 3.019 3.019 3.019h3.117V8.981H8.148zM8.172 24c-2.489 0-4.515-2.014-4.515-4.49s2.014-4.49 4.49-4.49h4.588v4.441c0 2.503-2.047 4.539-4.563 4.539zm-.024-7.51a3.023 3.023 0 0 0-3.019 3.019c0 1.665 1.365 3.019 3.044 3.019 1.705 0 3.093-1.376 3.093-3.068v-2.97H8.148zm7.704 0h-.098c-2.476 0-4.49-2.014-4.49-4.49s2.014-4.49 4.49-4.49h.098c2.476 0 4.49 2.014 4.49 4.49s-2.014 4.49-4.49 4.49zm-.097-7.509c-1.665 0-3.019 1.355-3.019 3.019s1.355 3.019 3.019 3.019h.098c1.665 0 3.019-1.355 3.019-3.019s-1.355-3.019-3.019-3.019h-.098z'],
    ['dropbox', ['dropbox.com'], 'M6 1.807L0 5.629l6 3.822 6.001-3.822L6 1.807zM18 1.807l-6 3.822 6 3.822 6-3.822-6-3.822zM0 13.274l6 3.822 6.001-3.822L6 9.452l-6 3.822zM18 9.452l-6 3.822 6 3.822 6-3.822-6-3.822zM6 18.371l6.001 3.822 6-3.822-6-3.822L6 18.371z'],
    ['notion', ['notion.so', 'notion.com'], 'M4.459 4.208c.746.606 1.026.56 2.428.466l13.215-.793c.28 0 .047-.28-.046-.326L17.86 1.968c-.42-.326-.981-.7-2.055-.607L3.01 2.295c-.466.046-.56.28-.374.466zm.793 3.08v13.904c0 .747.373 1.027 1.214.98l14.523-.84c.841-.046.935-.56.935-1.167V6.354c0-.606-.233-.933-.748-.887l-15.177.887c-.56.047-.747.327-.747.933zm14.337.745c.093.42 0 .84-.42.888l-.7.14v10.264c-.608.327-1.168.514-1.635.514-.748 0-.935-.234-1.495-.933l-4.577-7.186v6.952L12.21 19s0 .84-1.168.84l-3.222.186c-.093-.186 0-.653.327-.746l.84-.233V9.854L7.822 9.76c-.094-.42.14-1.026.793-1.073l3.456-.233 4.764 7.279v-6.44l-1.215-.139c-.093-.514.28-.887.747-.933zM1.936 1.035l13.31-.98c1.634-.14 2.055-.047 3.082.7l4.249 2.986c.7.513.934.653.934 1.213v16.378c0 1.026-.373 1.634-1.68 1.726l-15.458.934c-.98.047-1.448-.093-1.962-.747l-3.129-4.06c-.56-.747-.793-1.306-.793-1.96V2.667c0-.839.374-1.54 1.447-1.632z'],
    ['cloudflare', ['cloudflare.com'], 'M16.5088 16.8447c.1475-.5068.0908-.9707-.1553-1.3154-.2246-.3164-.6045-.499-1.0615-.5205l-8.6592-.1123a.1559.1559 0 0 1-.1333-.0713c-.0283-.042-.0351-.0986-.021-.1553.0278-.084.1123-.1484.2036-.1562l8.7359-.1123c1.0351-.0489 2.1601-.8868 2.5537-1.9136l.499-1.3013c.0215-.0561.0293-.1128.0147-.168-.5625-2.5463-2.835-4.4453-5.5499-4.4453-2.5039 0-4.6284 1.6177-5.3876 3.8614-.4927-.3658-1.1187-.5625-1.794-.499-1.2026.119-2.1665 1.083-2.2861 2.2856-.0283.31-.0069.6128.0635.894C1.5683 13.171 0 14.7754 0 16.752c0 .1748.0142.3515.0352.5273.0141.083.0844.1475.1689.1475h15.9814c.0909 0 .1758-.0645.2032-.1553l.12-.4268zm2.7568-5.5634c-.0771 0-.1611 0-.2383.0112-.0566 0-.1054.0415-.127.0976l-.3378 1.1744c-.1475.5068-.0918.9707.1543 1.3164.2256.3164.6055.498 1.0625.5195l1.8437.1133c.0557 0 .1055.0263.1329.0703.0283.043.0351.1074.0214.1562-.0283.084-.1132.1485-.204.1553l-1.921.1123c-1.041.0488-2.1582.8867-2.5527 1.914l-.1406.3585c-.0283.0713.0215.1416.0986.1416h6.5977c.0771 0 .1474-.0489.169-.126.1122-.4082.1757-.837.1757-1.2803 0-2.6025-2.125-4.727-4.7344-4.727']
  ];

  // Monogram tones, in the order every platform uses.
  const KF_TONES = ['cobalt', 'teal', 'violet', 'amber', 'rose', 'slate'];

  // Same stable hash as KeyfoldMonogramTone.stable on iOS: h = h * 31 + code point (mod 2^32), from 7.
  function kfToneIndex(seed) {
    let h = 7;
    for (const ch of String(seed).toLowerCase()) h = (Math.imul(h, 31) + ch.codePointAt(0)) >>> 0;
    return h % KF_TONES.length;
  }

  // First letter or digit, uppercased; CJK stays as-is.
  function kfInitial(text) {
    for (const { segment } of new Intl.Segmenter().segment(String(text).trim())) {
      if (/^[\p{Alphabetic}\p{N}]/u.test(segment)) return segment.toUpperCase();
    }
    return null;
  }

  // Item emblem, as PlatformLogoView on iOS. Decorative: the row text carries the name.
  function kfEmblem({ title = '', domain = '', itemKind = 'login' } = {}) {
    const host = String(domain || '').toLowerCase();
    const tile = (variant, attr, body) => `<span class="kf-emblem ${variant}"${attr} aria-hidden="true">${body}</span>`;
    const symbol = (name) => tile('symbol', '', kfIcon(name));
    const kind = { apiCredential: 'keyH', server: 'terminal', database: 'cylinder', secureNote: 'doc' }[itemKind];
    if (kind) return symbol(kind);
    const brand = KF_BRANDS.find(([, hosts]) => hosts.some((h) => host.includes(h)));
    if (brand) {
      return tile('mark', ` data-mark="${brand[0]}"`,
        `<svg class="kf-mark" viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="${brand[2]}"/></svg>`);
    }
    if (['microsoft', 'live.com', 'office.com'].some((h) => host.includes(h))) {
      return tile('mark', ' data-mark="microsoft"', '<span class="kf-ms"><span></span><span></span><span></span><span></span></span>');
    }
    if (host.includes('nas.') || host.endsWith('.arpa') || host.includes('synology')) return symbol('rack');
    if (host.includes('corp.') || host.includes('sso.')) return symbol('briefcase');
    const seed = String(title || '') || host;
    const initial = kfInitial(seed);
    return initial ? tile('mono', ` data-tone="${KF_TONES[kfToneIndex(seed)]}"`, initial) : symbol('globe');
  }

  // Needs --tint, --brand, --tray, --sub, --ink, --line and --logo-tile from the host page.
  const KF_KIT_CSS = `
    .kf-emblem {
      --kf-s: 34px;
      box-sizing: border-box; flex: none; display: inline-grid; place-items: center;
      width: var(--kf-s); height: var(--kf-s); border-radius: calc(var(--kf-s) * .295);
      background: var(--tint); color: var(--brand); user-select: none; letter-spacing: 0;
      font: 600 calc(var(--kf-s) * .44)/1 ui-rounded, "SF Pro Rounded", -apple-system, BlinkMacSystemFont,
        "PingFang SC", "Segoe UI", "Microsoft YaHei UI", sans-serif;
    }
    /* Glyphs draw on ~18 of 24 units, so this box gives a visible glyph of about 0.42 × size. */
    .kf-emblem .kf-glyph { width: calc(var(--kf-s) * .56); height: calc(var(--kf-s) * .56); }
    .kf-emblem.mark { background: var(--logo-tile); border: .75px solid var(--line); color: var(--ink); }
    .kf-emblem .kf-mark { width: calc(var(--kf-s) * .54); height: calc(var(--kf-s) * .54); fill: currentColor; stroke: none; }
    .kf-emblem[data-mark="google"] { color: #4285f4; }
    .kf-emblem[data-mark="figma"] { color: #f24e1e; }
    .kf-emblem[data-mark="dropbox"] { color: #0061ff; }
    .kf-emblem[data-mark="cloudflare"] { color: #f38020; }
    .kf-ms {
      display: grid; grid-template-columns: 1fr 1fr; opacity: .86;
      width: calc(var(--kf-s) * .46); height: calc(var(--kf-s) * .46); gap: max(1.5px, calc(var(--kf-s) * .035));
    }
    .kf-ms > span { background: var(--ink); }
    .kf-emblem[data-tone="teal"] { background: #dcf3ef; color: #0b6e63; }
    .kf-emblem[data-tone="violet"] { background: #eee9fd; color: #5a3fc0; }
    .kf-emblem[data-tone="amber"] { background: #fcefd9; color: #8a5300; }
    .kf-emblem[data-tone="rose"] { background: #fde7eb; color: #b0213d; }
    .kf-emblem[data-tone="slate"] { background: var(--tray); color: var(--sub); }
    @media (prefers-color-scheme: dark) {
      .kf-emblem[data-mark="dropbox"] { color: #3d86ff; }
      .kf-emblem[data-tone="teal"] { background: #0d2b28; color: #5ed3c3; }
      .kf-emblem[data-tone="violet"] { background: #221a42; color: #b7a4ff; }
      .kf-emblem[data-tone="amber"] { background: #33240c; color: #ffc266; }
      .kf-emblem[data-tone="rose"] { background: #3a1620; color: #ff8fa2; }
    }
  `;
  // End icon kit

  const styleEl = document.createElement('style');
  styleEl.textContent = `
    * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Segoe UI", sans-serif; }
    /* Keyfold 钥孔蓝 tokens (Indigo21 in Theme.swift). Declared on each root so page styles on the
       host element cannot restyle them. Follows the system appearance, not the page. */
    .kf-badge, .kf-popover, .kf-save-banner, .kf-toast {
      color-scheme: light;
      --brand: #1556e0; --action: #1865fa; --press: #1250d6;
      --card: #fff; --tint: #e6edff; --tray: #e8ecf3; --logo-tile: #fff; --hover: #edf1f8;
      --line: #e1e5ed; --ink: #0b1733; --sub: #586480; --muted: #5f6b86;
      --ok: #0b7a4f; --ok-bg: #dff5ea; --danger: #c41e3a; --danger-bg: #ffe7ea;
      --toast-bg: #0b1733; --toast-ink: #fff; --edge: rgba(13, 27, 56, .16);
      --shadow: 0 12px 32px rgba(13, 27, 56, .14), 0 2px 6px rgba(13, 27, 56, .04);
    }
    @media (prefers-color-scheme: dark) {
      .kf-badge, .kf-popover, .kf-save-banner, .kf-toast {
        color-scheme: dark;
        --brand: #7aa9ff; --action: #2a68fa; --press: #2158e0;
        --card: #10151f; --tint: #132449; --tray: #1a2130; --logo-tile: #1a2130; --hover: #1a2130;
        --line: #232b3b; --ink: #eef2fa; --sub: #98a3bb; --muted: #8e99b2;
        --ok: #3dd68c; --ok-bg: #0e2e21; --danger: #ff6b7e; --danger-bg: #3a1620;
        --toast-bg: #1a2130; --toast-ink: #eef2fa; --edge: rgba(255, 255, 255, .18);
        --shadow: 0 12px 32px rgba(0, 0, 0, .5), 0 0 0 1px rgba(0, 0, 0, .3);
      }
    }
    @media (prefers-contrast: more) {
      .kf-badge, .kf-popover, .kf-save-banner, .kf-toast { --line: #b9c1d0; --sub: #3e4964; --muted: #3e4964; }
    }
    @media (prefers-contrast: more) and (prefers-color-scheme: dark) {
      .kf-badge, .kf-popover, .kf-save-banner, .kf-toast { --line: #46516a; --sub: #c3cbdc; --muted: #c3cbdc; }
    }
    .kf-badge {
      position: fixed;
      width: 24px; height: 24px;
      border-radius: 7px;
      border: 1px solid var(--edge);
      background: #fff;
      display: flex; align-items: center; justify-content: center;
      cursor: pointer; pointer-events: auto;
      box-shadow: 0 2px 6px rgba(13, 27, 56, .14);
      padding: 0;
      transition: transform 0.12s ease, box-shadow 0.12s ease;
    }
    .kf-badge > svg { width: 100%; height: 100%; }
    .kf-badge:hover { transform: scale(1.06); box-shadow: 0 4px 10px rgba(13, 27, 56, .24); }
    .kf-popover {
      position: fixed; top: 16px; left: 50%; transform: translateX(-50%);
      width: min(420px, calc(100vw - 24px)); max-height: calc(100vh - 32px);
      display: flex; flex-direction: column; background: var(--card); color: var(--ink);
      border: 1px solid var(--line); border-radius: 17px;
      box-shadow: var(--shadow);
      pointer-events: auto; overflow: hidden; -webkit-font-smoothing: antialiased;
    }
    .kf-pop-head, .kf-pop-head-left, .kf-row, .kf-gen-btn, .kf-strip, .kf-switch { display: flex; align-items: center; }
    .kf-strip { gap: 6px; padding: 9px 10px 9px 12px; }
    .kf-strip button, .kf-close {
      border: none; background: transparent; cursor: pointer; font-size: 13px;
      color: var(--ink); padding: 0; border-radius: 9px;
    }
    .kf-strip button:hover, .kf-close:hover { background: var(--hover); }
    .kf-popover button:focus-visible { outline: 2px solid var(--brand); outline-offset: -2px; }
    .kf-strip .kf-switch { flex: 1; min-width: 0; text-align: left; padding: 4px 8px 4px 2px; gap: 11px; }
    .kf-switch > svg:first-child { width: 34px; height: 34px; flex: none; }
    .kf-strip .kf-account { font-size: 14px; font-weight: 600; }
    .kf-strip .kf-account small { margin-top: 2px; font-size: 11.5px; }
    .kf-strip .kf-fill {
      padding: 9px 15px; background: var(--action); color: #fff; font-size: 12.5px; font-weight: 600;
      max-width: 32%; overflow-wrap: anywhere;
    }
    .kf-strip .kf-fill:hover { background: var(--press); }
    .kf-strip .kf-close, .kf-close { flex: none; display: grid; place-items: center; width: 28px; height: 28px; color: var(--muted); }
    .kf-pop-head {
      flex: none; gap: 12px;
      padding: 10px 10px 10px 15px; border-bottom: 1px solid var(--line);
      font-size: 13px; font-weight: 650; color: var(--ink);
    }
    .kf-pop-head-left { gap: 8px; }
    .kf-pop-head-left svg { width: 20px; height: 20px; }
    .kf-pop-domain { flex: 1; border-left: 1px solid var(--line); padding-left: 12px; font-size: 11.5px; font-weight: 450; color: var(--muted); overflow-wrap: anywhere; }
    .kf-pop-list { max-height: 290px; overflow-y: auto; overscroll-behavior: contain; padding: 5px; }
    .kf-row, .kf-gen-btn {
      gap: 10px; width: 100%; background: transparent; border: none; color: inherit;
      padding: 10px; border-radius: 10px; text-align: left; cursor: pointer;
    }
    .kf-row:hover, .kf-gen-btn:hover, .kf-row:focus-visible, .kf-gen-btn:focus-visible {
      background: var(--hover); outline: none;
    }
    .kf-row .kf-emblem { --kf-s: 30px; }
    .kf-account { flex: 1; min-width: 0; overflow-wrap: anywhere; font-size: 13px; font-weight: 550; line-height: 1.45; }
    .kf-account small { display: block; color: var(--muted); font-size: 11px; font-weight: 450; }
    .kf-tag { font-size: 10.5px; font-weight: 550; color: var(--muted); white-space: nowrap; }
    .kf-tag.code { color: var(--ok); background: var(--ok-bg); border-radius: 6px; padding: 3px 6px; }
    .kf-row-action { color: var(--brand); font-size: 11.5px; font-weight: 550; padding-left: 5px; }
    @media (max-width: 390px) {
      .kf-strip { gap: 3px; padding: 8px; }
      .kf-strip .kf-fill { padding: 9px; }
      .kf-row { gap: 6px; }
      .kf-row-action { display: none; }
    }
    .kf-empty { padding: 14px; font-size: 12.5px; color: var(--sub); }
    .kf-empty.danger { color: var(--danger); background: var(--danger-bg); }
    .kf-pop-foot { flex: none; border-top: 1px solid var(--line); padding: 4px 5px; }
    .kf-gen-btn { color: var(--brand); font-size: 12.5px; font-weight: 550; padding-left: 16px; gap: 17px; }
    .kf-save-banner {
      position: fixed; top: 18px; right: 18px; width: 348px;
      background: var(--card); border: 1px solid var(--line); border-radius: 18px;
      box-shadow: var(--shadow);
      pointer-events: auto; overflow: hidden; color: var(--ink);
    }
    .kf-save-body { padding: 14px 16px; display: flex; flex-direction: column; gap: 9px; }
    .kf-field label { display: block; font-size: 11px; color: var(--sub); margin-bottom: 3px; font-weight: 600; }
    .kf-field input {
      width: 100%; padding: 8px 10px; border: 1px solid var(--line); border-radius: 10px;
      font-size: 13px; color: var(--ink); background: var(--tray); outline: none;
    }
    .kf-field input:focus { border-color: var(--action); background: var(--card); }
    .kf-save-note { display: flex; align-items: center; gap: 5px; font-size: 11.5px; color: var(--sub); }
    .kf-save-note svg { flex: none; color: var(--ok); }
    .kf-save-note code { overflow-wrap: anywhere; }
    .kf-actions { display: flex; gap: 8px; margin-top: 4px; }
    .kf-btn-primary {
      flex: 1; border: none; border-radius: 11px; padding: 9px 12px;
      background: var(--action); color: #fff; font-size: 13px; font-weight: 650; cursor: pointer;
    }
    .kf-btn-primary:hover { background: var(--press); }
    .kf-btn-ghost {
      border: 1px solid var(--line); border-radius: 11px; padding: 9px 12px;
      background: var(--card); color: var(--sub); font-size: 13px; font-weight: 600; cursor: pointer;
    }
    .kf-btn-ghost:hover { background: var(--hover); }
    .kf-toast {
      position: fixed; top: 18px; left: 50%; transform: translateX(-50%);
      background: var(--toast-bg); color: var(--toast-ink); padding: 9px 16px; border-radius: 999px;
      font-size: 12.5px; font-weight: 600; box-shadow: 0 10px 26px rgba(13, 27, 56, .28);
      pointer-events: none;
    }
    .hidden { display: none !important; }
  ` + KF_KIT_CSS;
  shadow.appendChild(styleEl);

  const badgeBtn = document.createElement('button');
  badgeBtn.className = 'kf-badge hidden';
  badgeBtn.type = 'button';
  badgeBtn.title = 'Keyfold';
  badgeBtn.setAttribute('aria-expanded', 'false');
  badgeBtn.innerHTML = SMALL_ICON_SVG;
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
  let sessionTimer;
  function closeSaveBanner() {
    saveBannerEl.classList.add('hidden');
    saveBannerEl.replaceChildren();
  }

  // Only watch while a password suggestion or an unsaved login is visible.
  function watchSession(viewToken) {
    clearTimeout(sessionTimer);
    if (!viewToken) return;
    sessionTimer = setTimeout(async () => {
      if (!popoverOpen && saveBannerEl.classList.contains('hidden')) return;
      const reply = await sendBg({ type: 'CONTENT_SESSION', viewToken });
      if (reply.data?.active) watchSession(viewToken);
      else {
        closePopover();
        closeSaveBanner();
      }
    }, 1000);
  }
  window.addEventListener('pagehide', () => {
    clearTimeout(sessionTimer);
    closePopover();
    closeSaveBanner();
  });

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
    ${kfIcon('x', 16)}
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
      <div class="kf-pop-head-left">${SMALL_ICON_SVG}Keyfold</div>
      <span class="kf-pop-domain">${escHtml(data.domain || '')}</span>${closeButton}
    </div>`;
    if (!resp.ok || data.blocked || data.locked) {
      const message = data.locked ? (data.state === 'locked'
        ? tr('chrome_content_lockedHint', '请在电脑上解锁 Keyfold')
        : tr('bridge_openPopup', '请点击工具栏中的 Keyfold 连接电脑')) : data.message || resp.error;
      popoverEl.innerHTML = `${head}<div class="kf-empty ${data.locked ? '' : 'danger'}">${escHtml(message)}</div>`;
      return;
    }

    watchSession(data.viewToken);
    const continuing = data.previousId && (otpOnly || !findPairedUsernameInput(input));
    const suggested = continuing ? accounts.find((acc) => acc.id === data.previousId) : accounts[0];
    const fillLabel = escHtml(otpOnly ? tr('autofill_fillOtp', '填充验证码') : tr('chrome_fillNow', '填写'));
    if (compact) {
      const name = escHtml(suggested ? suggested.username || suggested.title || data.domain : tr('chrome_chooseAccount', '选择账号'));
      const count = tr('chrome_accountCount', '', { count: accounts.length });
      popoverEl.innerHTML = `<div class="kf-strip">
        <button type="button" class="kf-switch" aria-expanded="false">
          ${BRAND_ICON_SVG}
          <span class="kf-account"><bdi>${name}</bdi>
            <small>${escHtml(data.domain)}${accounts.length > 1 ? ' · ' + escHtml(count) : ''}</small>
          </span>
          ${kfIcon('chevronDown', 16)}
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
        return `<button class="kf-row" type="button" data-item-id="${escHtml(acc.id)}">
          ${kfEmblem({ title: acc.title, domain: acc.domain || data.domain })}
          <span class="kf-account">
            <bdi>${escHtml(name)}</bdi>
            ${showTitles && acc.title ? `<small>${escHtml(acc.title)}</small>` : ''}
          </span>
          ${acc.isDefault && accounts.length > 1 ? `<span class="kf-tag">${escHtml(tr('chrome_defaultAccount', '默认'))}</span>` : ''}
          ${acc.hasTotp ? `<span class="kf-tag code">${escHtml(tr('otp_code', '验证码'))}</span>` : ''}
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
          ${kfIcon('dice', 17)}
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

  let lastCaptureTime = -Infinity;

  function showSaveBanner({ action, existingId, title, suggestedTitle, domain, username, password, viewToken }) {
    watchSession(viewToken);
    ensureHostMounted();
    const isUpdate = action === 'update';
    const defaultTitle = title || suggestedTitle || (document.title ? document.title.split(/[-|·]/)[0].trim().slice(0, 40) : domain);

    saveBannerEl.innerHTML = `
      <div class="kf-pop-head">
        <div class="kf-pop-head-left">${SMALL_ICON_SVG}<span>${escHtml(tr('chrome_content_savePromptTitle', isUpdate ? '更新 Keyfold 密码' : '保存到 Keyfold？'))}</span></div>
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
        <div class="kf-save-note">
          ${kfIcon('lockShield', 15)}<span>${escHtml(tr('win_saveEncrypted', '加密保存'))} · <code>${escHtml(domain)}</code></span>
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
      closeSaveBanner();
    });

    saveBannerEl.querySelector('#kf-cap-save')?.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      const newTitle = saveBannerEl.querySelector('#kf-cap-title')?.value?.trim() || domain;
      const newUser = saveBannerEl.querySelector('#kf-cap-user')?.value?.trim() || username;
      const res = await sendBg({
        type: 'CONTENT_SAVE_CAPTURED', viewToken,
        userGesture: true,
        existingId: existingId || null,
        title: newTitle,
        username: newUser,
        password
      });
      closeSaveBanner();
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
    // Deduplicate click and submit without retaining the submitted password.
    if (performance.now() - lastCaptureTime < 350) return;
    lastCaptureTime = performance.now();

    const resp = await sendBg({
      type: 'CONTENT_FORM_SUBMIT',
      username: cleanUser,
      password: cleanPwd
    });
    if (!resp.ok || !resp.data) return;
    if (resp.data.action === 'new' || resp.data.action === 'update') {
      showSaveBanner({
        action: resp.data.action, viewToken: resp.data.viewToken,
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
