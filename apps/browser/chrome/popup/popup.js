/**
 * Keyfold Chrome Extension Popup Controller (Indigo 21).
 */

const $ = (id) => document.getElementById(id);

let appState = null;
let currentTab = 'Site';
let genMode = 'random';
let editingItemId = null;
let detailItem = null;
let totpTimer = null;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function sendBg(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else if (!resp || !resp.ok) {
        reject(new Error(resp?.error || 'request_failed'));
      } else {
        resolve(resp.data);
      }
    });
  });
}

let toastHandle = null;
function showToast(text) {
  const el = $('toast');
  el.textContent = text;
  el.classList.remove('hidden');
  clearTimeout(toastHandle);
  toastHandle = setTimeout(() => el.classList.add('hidden'), 2400);
}

async function copySecret(text, label) {
  await navigator.clipboard.writeText(text);
  showToast(`✓ 已复制${label}`);
}

async function refreshState() {
  try {
    appState = await sendBg({ type: 'POPUP_STATUS' });
    render();
  } catch (e) {
    showToast(`状态加载失败：${e.message}`);
  }
}

function render() {
  if (!appState) return;
  const isNative = appState.backendMode === 'native_kfnm1';
  $('channelPill').textContent = isNative
    ? `🔐 Rust Native Host · KFNM1 (SAS ${appState.sasCode || '---'})`
    : '🔒 浏览器本地零明文加密库（未连接 Native Host）';

  const extId = chrome.runtime.id || '<CHROME_EXTENSION_ID>';
  $('installCmdBox').textContent = `./scripts/install-chrome-native-host.sh ${extId}`;
  $('autoLockSelect').value = String(appState.autoLockMinutes || 5);

  if (appState.locked) {
    $('btnAddTop').classList.add('hidden');
    $('btnLockTop').classList.add('hidden');
    $('unlockedView').classList.add('hidden');
    $('bottomNav').classList.add('hidden');
    $('lockedView').classList.remove('hidden');

    const ids = appState.identities || [];
    if (ids.length === 0) {
      $('lockedTitle').textContent = '欢迎使用 Keyfold';
      $('lockedSub').textContent = '创建第一个本地端到端加密身份';
      $('unlockFormCard').classList.add('hidden');
      $('createFormCard').classList.remove('hidden');
      $('btnBackUnlock').classList.add('hidden');
    } else {
      $('lockedTitle').textContent = '解锁 Keyfold';
      $('lockedSub').textContent = '输入主密码离线解包根密钥';
      $('identitySelect').innerHTML = ids
        .map((p) => `<option value="${esc(p.id)}" ${p.id === appState.activeIdentityId ? 'selected' : ''}>${esc(p.displayName)} (${esc((p.spaceId || '').slice(0, 10))}…)</option>`)
        .join('');
      if ($('kitCard').classList.contains('hidden') && $('createFormCard').classList.contains('hidden')) {
        $('unlockFormCard').classList.remove('hidden');
      }
      $('btnBackUnlock').classList.remove('hidden');
    }
    return;
  }

  // Unlocked view
  $('lockedView').classList.add('hidden');
  $('btnAddTop').classList.remove('hidden');
  $('btnLockTop').classList.remove('hidden');
  $('unlockedView').classList.remove('hidden');
  $('bottomNav').classList.remove('hidden');

  renderSiteTab();
  renderSecurityTab();
  if (currentTab === 'Vault') loadVaultItems();
  if (currentTab === 'Gen') runGenerator();
}

function renderSiteTab() {
  const site = appState.activeSite || { ok: false, message: '无活动标签页' };
  const statusEl = $('siteStatusCard');
  const listEl = $('siteAccountsList');
  const newBtn = $('btnNewForSite');

  if (!site.ok) {
    const isDanger = ['insecure_scheme', 'homograph_non_ascii', 'homograph_punycode', 'cross_origin_iframe'].includes(site.reason);
    statusEl.className = `callout ${isDanger ? 'danger' : 'neutral'}`;
    statusEl.innerHTML = `<strong>${isDanger ? '🛡️ 安全策略已阻断自动填充' : '当前页面不可自动填充'}</strong><br/>${esc(site.message)}`;
    listEl.innerHTML = '';
    newBtn.classList.add('hidden');
    return;
  }

  statusEl.className = 'callout ok';
  statusEl.innerHTML = `<strong>✓ 精确 HTTPS 域名校验通过</strong><br/>仅匹配 <code>${esc(site.domain)}</code>（零子域模糊匹配）`;
  newBtn.classList.remove('hidden');

  const accounts = appState.siteAccounts || [];
  if (accounts.length === 0) {
    listEl.innerHTML = `<div class="card"><p class="muted-sm" style="margin:0">站点 <strong>${esc(site.domain)}</strong> 暂无已保存账号。点击下方按钮新增，或直接登录网页由 Keyfold 捕获保存。</p></div>`;
    return;
  }

  listEl.innerHTML = accounts
    .map(
      (acc) => `
      <div class="item-card">
        <div class="item-top" data-open-id="${esc(acc.id)}">
          <div>
            <div class="item-title">${esc(acc.title)}</div>
            <div class="item-sub">${esc(acc.username)}</div>
          </div>
          <div class="row-gap">
            ${acc.isDefault ? '<span class="pill">默认</span>' : ''}
            ${acc.hasTotp ? '<span class="pill ok">TOTP</span>' : ''}
          </div>
        </div>
        <div class="row-gap">
          <button class="btn primary" data-fill-id="${esc(acc.id)}">一键填充</button>
          <button class="btn secondary" data-copy-pw-id="${esc(acc.id)}" style="width:92px;flex:none">复制密码</button>
        </div>
      </div>`
    )
    .join('');

  listEl.querySelectorAll('[data-open-id]').forEach((el) => {
    el.addEventListener('click', () => openDetail(el.getAttribute('data-open-id')));
  });
  listEl.querySelectorAll('[data-fill-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        const res = await sendBg({ type: 'POPUP_FILL_ACTIVE_TAB', itemId: btn.getAttribute('data-fill-id') });
        if (res.totpCode) {
          await navigator.clipboard.writeText(res.totpCode).catch(() => {});
          showToast(`✓ 已填充 · 验证码 ${res.totpCode} 已复制`);
        } else {
          showToast('✓ 已安全填充至当前网页');
        }
      } catch (e) {
        showToast(`填充失败：${e.message}`);
      }
    });
  });
  listEl.querySelectorAll('[data-copy-pw-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        const creds = await sendBg({
          type: 'POPUP_GET_CREDENTIALS',
          itemId: btn.getAttribute('data-copy-pw-id'),
          expectedDomain: site.domain
        });
        await copySecret(creds.password, '密码');
      } catch (e) {
        showToast(`读取失败：${e.message}`);
      }
    });
  });
}

async function loadVaultItems() {
  const query = $('vaultSearch').value || '';
  try {
    const res = await sendBg({ type: 'POPUP_LIST_ITEMS', query });
    const items = res.items || [];
    const listEl = $('vaultItemsList');
    if (items.length === 0) {
      listEl.innerHTML = '<div class="card"><p class="muted-sm" style="margin:0">没有找到匹配的加密凭据。</p></div>';
      return;
    }
    listEl.innerHTML = items
      .map(
        (it) => `
        <div class="item-card">
          <div class="item-top" data-open-id="${esc(it.id)}">
            <div>
              <div class="item-title">${esc(it.title)}</div>
              <div class="item-sub">${esc(it.username)} · ${esc(it.domain)}</div>
            </div>
            ${it.hasTotp ? '<span class="pill ok">TOTP</span>' : '<span class="pill">查看 ›</span>'}
          </div>
        </div>`
      )
      .join('');
    listEl.querySelectorAll('[data-open-id]').forEach((el) => {
      el.addEventListener('click', () => openDetail(el.getAttribute('data-open-id')));
    });
  } catch (e) {
    showToast(`加载失败：${e.message}`);
  }
}

async function openDetail(itemId) {
  clearInterval(totpTimer);
  try {
    const creds = await sendBg({ type: 'POPUP_GET_CREDENTIALS', itemId });
    detailItem = creds;
    editingItemId = creds.id;
    $('sheetTitle').textContent = creds.title || creds.domain;
    $('btnEditMode').classList.remove('hidden');
    $('editorForm').classList.add('hidden');
    $('detailContent').classList.remove('hidden');
    $('editorSheet').classList.remove('hidden');

    let revealed = false;
    const renderDetailBody = () => {
      $('detailContent').innerHTML = `
        <div class="card">
          <div class="field-label">精确域名</div>
          <div style="font-family:ui-monospace,monospace;font-size:13px;margin-bottom:10px">${esc(creds.domain)}</div>
          <div class="field-label">用户名</div>
          <div class="row-between" style="margin-bottom:10px">
            <span style="word-break:break-all">${esc(creds.username)}</span>
            <button id="dtCopyUser" class="btn secondary" style="width:68px;flex:none;padding:6px">复制</button>
          </div>
          <div class="field-label">密码</div>
          <div class="row-between">
            <span style="font-family:ui-monospace,monospace;word-break:break-all">${revealed ? esc(creds.password) : '••••••••••••••••'}</span>
            <div class="row-gap">
              <button id="dtTogglePw" class="btn secondary" style="width:54px;padding:6px">${revealed ? '隐藏' : '显示'}</button>
              <button id="dtCopyPw" class="btn primary" style="width:58px;padding:6px">复制</button>
            </div>
          </div>
        </div>
        ${
          creds.hasTotp
            ? `<div class="card">
                <div class="row-between">
                  <div>
                    <div class="field-label">动态验证码 (RFC 6238)</div>
                    <div id="dtTotpDigits" style="font-family:ui-monospace,monospace;font-size:24px;font-weight:700;color:#3E5176">${esc(creds.totpCode || '------')}</div>
                  </div>
                  <div class="row-gap">
                    <span id="dtTotpRem" class="pill">${creds.totpRemaining || 30}s</span>
                    <button id="dtCopyTotp" class="btn secondary" style="width:64px;padding:6px">复制</button>
                  </div>
                </div>
              </div>`
            : ''
        }
        ${creds.notes ? `<div class="card"><div class="field-label">备注</div><div>${esc(creds.notes)}</div></div>` : ''}
      `;
      $('dtCopyUser')?.addEventListener('click', () => copySecret(creds.username, '用户名'));
      $('dtCopyPw')?.addEventListener('click', () => copySecret(creds.password, '密码'));
      $('dtTogglePw')?.addEventListener('click', () => {
        revealed = !revealed;
        renderDetailBody();
      });
      $('dtCopyTotp')?.addEventListener('click', () => copySecret(creds.totpCode || '', '动态验证码'));
    };

    renderDetailBody();
    if (creds.hasTotp) {
      totpTimer = setInterval(async () => {
        try {
          const fresh = await sendBg({ type: 'POPUP_GET_CREDENTIALS', itemId });
          creds.totpCode = fresh.totpCode;
          creds.totpRemaining = fresh.totpRemaining;
          const dEl = $('dtTotpDigits');
          const rEl = $('dtTotpRem');
          if (dEl) dEl.textContent = fresh.totpCode || '------';
          if (rEl) rEl.textContent = `${fresh.totpRemaining || 30}s`;
        } catch {
          clearInterval(totpTimer);
        }
      }, 1000);
    }
  } catch (e) {
    showToast(`打开详情失败：${e.message}`);
  }
}

function openEditor(prefill = {}) {
  clearInterval(totpTimer);
  editingItemId = prefill.id || null;
  $('sheetTitle').textContent = editingItemId ? '编辑账号' : '新增账号';
  $('btnEditMode').classList.add('hidden');
  $('detailContent').classList.add('hidden');
  $('editorForm').classList.remove('hidden');
  $('editorSheet').classList.remove('hidden');
  $('edTitle').value = prefill.title || '';
  $('edDomain').value = prefill.domain || (appState?.activeSite?.ok ? appState.activeSite.domain : '');
  $('edUsername').value = prefill.username || '';
  $('edPassword').value = prefill.password || '';
  $('edTotp').value = '';
  $('edNotes').value = prefill.notes || '';
  $('edErr').textContent = '';
}

function closeSheet() {
  clearInterval(totpTimer);
  $('editorSheet').classList.add('hidden');
}

async function runGenerator() {
  try {
    const res = await sendBg({
      type: 'POPUP_GENERATE_PASSWORD',
      mode: genMode,
      length: Number($('genLenRange').value),
      includeSymbols: $('genSymbols').checked,
      wordCount: Number($('genWordsRange').value)
    });
    $('genPreview').textContent = res.password;
  } catch (e) {
    $('genPreview').textContent = `生成失败: ${e.message}`;
  }
}

function renderSecurityTab() {
  const isNative = appState.backendMode === 'native_kfnm1';
  $('bridgeDetails').innerHTML = `
    <div class="spec-row"><span>通讯后端</span><strong>${isNative ? 'Rust keyfold-native-host' : '浏览器本地加密库'}</strong></div>
    <div class="spec-row"><span>隧道协议</span><strong>${isNative ? 'KFNM1 (ECDH P-256 + AES-256-GCM)' : 'Web Crypto PBKDF2 600k + AES-256-GCM'}</strong></div>
    <div class="spec-row"><span>会话核对码 (SAS)</span><strong style="font-family:ui-monospace,monospace">${esc(appState.sasCode || '未建立 Native 隧道')}</strong></div>
    <div class="spec-row"><span>防重放与隔离</span><strong>单调递增 64-bit seq · Closed Shadow DOM</strong></div>
    <div class="spec-row"><span>域名防钓鱼</span><strong>严格精确 HTTPS · 阻断 Punycode/跨源 iframe</strong></div>
  `;
}

function switchTab(name) {
  currentTab = name;
  document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
  ['Site', 'Vault', 'Gen', 'Security'].forEach((t) => $('tab' + t).classList.toggle('hidden', t !== name));
  closeSheet();
  if (name === 'Vault') loadVaultItems();
  if (name === 'Gen') runGenerator();
}

// --- Wire Events ---

document.querySelectorAll('.nav-btn').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

$('btnUnlock').addEventListener('click', async () => {
  $('unlockErr').textContent = '';
  const pw = $('unlockPassword').value;
  const id = $('identitySelect').value;
  if (!pw) {
    $('unlockErr').textContent = '请输入主密码';
    return;
  }
  $('btnUnlock').disabled = true;
  $('btnUnlock').textContent = '离线解包根密钥中…';
  try {
    await sendBg({ type: 'POPUP_UNLOCK', identityId: id, masterPassword: pw });
    $('unlockPassword').value = '';
    await refreshState();
  } catch (e) {
    $('unlockErr').textContent = e.message === 'auth_failed' ? '主密码错误，无法解包根密钥' : `解锁失败：${e.message}`;
  } finally {
    $('btnUnlock').disabled = false;
    $('btnUnlock').textContent = '离线解锁保险库';
  }
});

$('unlockPassword').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') $('btnUnlock').click();
});

$('btnShowCreate').addEventListener('click', () => {
  $('unlockFormCard').classList.add('hidden');
  $('createFormCard').classList.remove('hidden');
});

$('btnBackUnlock').addEventListener('click', () => {
  $('createFormCard').classList.add('hidden');
  $('unlockFormCard').classList.remove('hidden');
});

$('btnCreateIdentity').addEventListener('click', async () => {
  $('createErr').textContent = '';
  const name = $('createName').value.trim();
  const pw = $('createPassword').value;
  const cf = $('createPasswordConfirm').value;
  if (!name || !pw) {
    $('createErr').textContent = '请填写身份名称与主密码';
    return;
  }
  if (pw !== cf) {
    $('createErr').textContent = '两次输入的主密码不一致';
    return;
  }
  $('btnCreateIdentity').disabled = true;
  try {
    const res = await sendBg({ type: 'POPUP_CREATE_IDENTITY', displayName: name, glyph: 'user', masterPassword: pw });
    $('createPassword').value = '';
    $('createPasswordConfirm').value = '';
    if (res.emergencyKit) {
      $('createFormCard').classList.add('hidden');
      $('kitCode').textContent = res.emergencyKit;
      $('kitCard').classList.remove('hidden');
    } else {
      await refreshState();
    }
  } catch (e) {
    $('createErr').textContent = `创建失败：${e.message}`;
  } finally {
    $('btnCreateIdentity').disabled = false;
  }
});

$('btnKitDone').addEventListener('click', async () => {
  $('kitCard').classList.add('hidden');
  await refreshState();
});

const doLock = async () => {
  await sendBg({ type: 'POPUP_LOCK' });
  closeSheet();
  showToast('✓ 已锁定并清零内存密钥');
  await refreshState();
};
$('btnLockTop').addEventListener('click', doLock);
$('btnLockNow').addEventListener('click', doLock);

$('btnAddTop').addEventListener('click', () => openEditor());
$('btnNewForSite').addEventListener('click', () =>
  openEditor({
    domain: appState?.activeSite?.domain || '',
    title: appState?.activeSite?.domain || ''
  })
);
$('btnCloseSheet').addEventListener('click', closeSheet);
$('btnEditMode').addEventListener('click', () => {
  if (detailItem) openEditor(detailItem);
});

$('btnEdGen').addEventListener('click', async () => {
  const res = await sendBg({ type: 'POPUP_GENERATE_PASSWORD', mode: 'random', length: 22, includeSymbols: true });
  $('edPassword').value = res.password;
});

$('btnEdSave').addEventListener('click', async () => {
  $('edErr').textContent = '';
  try {
    await sendBg({
      type: 'POPUP_SAVE_ITEM',
      existingId: editingItemId || undefined,
      title: $('edTitle').value.trim(),
      domain: $('edDomain').value.trim(),
      username: $('edUsername').value.trim(),
      password: $('edPassword').value,
      totpSecret: $('edTotp').value.trim(),
      notes: $('edNotes').value.trim()
    });
    closeSheet();
    showToast('✓ 已加密保存至保险库');
    await refreshState();
  } catch (e) {
    $('edErr').textContent = `保存失败：${e.message}`;
  }
});

$('vaultSearch').addEventListener('input', loadVaultItems);

$('genModeRandom').addEventListener('click', () => {
  genMode = 'random';
  $('genModeRandom').classList.add('active');
  $('genModePhrase').classList.remove('active');
  $('genRandomOpts').classList.remove('hidden');
  $('genPhraseOpts').classList.add('hidden');
  runGenerator();
});
$('genModePhrase').addEventListener('click', () => {
  genMode = 'passphrase';
  $('genModePhrase').classList.add('active');
  $('genModeRandom').classList.remove('active');
  $('genPhraseOpts').classList.remove('hidden');
  $('genRandomOpts').classList.add('hidden');
  runGenerator();
});
$('genLenRange').addEventListener('input', () => {
  $('genLenVal').textContent = $('genLenRange').value;
  runGenerator();
});
$('genSymbols').addEventListener('change', runGenerator);
$('genWordsRange').addEventListener('input', () => {
  $('genWordsVal').textContent = $('genWordsRange').value;
  runGenerator();
});
$('btnRegenerate').addEventListener('click', runGenerator);
$('btnCopyGen').addEventListener('click', () => copySecret($('genPreview').textContent, '生成的密码'));

$('btnReconnectNative').addEventListener('click', async () => {
  const res = await sendBg({ type: 'POPUP_RECONNECT_NATIVE' });
  showToast(res.connected ? `✓ Native Host 隧道已建立 (SAS ${res.sasCode})` : '未检测到本地 Native Host，继续使用本地加密模式');
  await refreshState();
});

$('btnCopyInstallCmd').addEventListener('click', () => copySecret($('installCmdBox').textContent, '安装命令'));

$('autoLockSelect').addEventListener('change', async () => {
  await sendBg({ type: 'POPUP_SET_AUTO_LOCK', minutes: Number($('autoLockSelect').value) });
  showToast(`✓ 自动锁定已设为 ${$('autoLockSelect').value} 分钟`);
});

refreshState();
