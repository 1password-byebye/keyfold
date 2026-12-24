//! Admin session authentication (HttpOnly cookie + constant-time CSRF token)
//! and self-contained Indigo 21 Synology DSM Web Management Console.
//!
//! Security invariants:
//! - Zero external CDN, fonts, scripts, or images.
//! - Admin console NEVER exposes vault plaintext, master passwords, or Secret Keys.
//! - One-time issued device tokens (`kfd_...`) are shown only once at creation time.
//! - Revoking hub access displays an explicit honest security boundary notice.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::security::{ct_eq_str, now_unix_secs, random_hex};

const SESSION_TTL_SECS: u64 = 4 * 3600;
const MAX_ACTIVE_SESSIONS: usize = 16;

#[derive(Clone, Debug)]
pub struct AdminSession {
    pub csrf_token: String,
    pub expires_at_unix: u64,
}

#[derive(Debug, Default)]
pub struct AdminSessionStore {
    sessions: Mutex<HashMap<String, AdminSession>>,
}

impl AdminSessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create(&self) -> Option<(String, String)> {
        let session_id = random_hex::<32>().ok()?;
        let csrf_token = random_hex::<24>().ok()?;
        let expires_at_unix = now_unix_secs().saturating_add(SESSION_TTL_SECS);

        let Ok(mut guard) = self.sessions.lock() else {
            return None;
        };
        let now = now_unix_secs();
        guard.retain(|_, s| s.expires_at_unix > now);
        if guard.len() >= MAX_ACTIVE_SESSIONS {
            // Evict oldest session deterministically.
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.expires_at_unix)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            session_id.clone(),
            AdminSession {
                csrf_token: csrf_token.clone(),
                expires_at_unix,
            },
        );
        Some((session_id, csrf_token))
    }

    pub fn validate(&self, cookie_header: Option<&str>, csrf_header: Option<&str>, require_csrf: bool) -> Option<AdminSession> {
        let sid = extract_cookie(cookie_header?, "kf_admin_sid")?;
        if sid.len() != 64 {
            return None;
        }
        let Ok(mut guard) = self.sessions.lock() else {
            return None;
        };
        let now = now_unix_secs();
        let matched = guard
            .iter()
            .find(|(k, v)| v.expires_at_unix > now && ct_eq_str(k, sid))
            .map(|(k, v)| (k.clone(), v.clone()));

        let Some((_key, session)) = matched else {
            guard.retain(|_, v| v.expires_at_unix > now);
            return None;
        };

        if require_csrf {
            let provided = csrf_header?;
            if !ct_eq_str(provided, &session.csrf_token) {
                return None;
            }
        }
        Some(session)
    }

    pub fn revoke(&self, cookie_header: Option<&str>) {
        let Some(sid) = cookie_header.and_then(|c| extract_cookie(c, "kf_admin_sid")) else {
            return;
        };
        if let Ok(mut guard) = self.sessions.lock() {
            guard.retain(|k, _| !ct_eq_str(k, sid));
        }
    }
}

fn extract_cookie<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    for part in header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == name
        {
            return Some(v.trim());
        }
    }
    None
}

// Console glyphs, referenced with <use href="#i-…">.
const ICON_SPRITE: &str = r#"<svg style="display:none" aria-hidden="true">
<symbol id="i-shieldCheck" viewBox="0 0 24 24"><path d="M12 3 19.25 5.9v5.35c0 4.5-3 8.1-7.25 9.75-4.25-1.65-7.25-5.25-7.25-9.75V5.9z"/><path d="M8.75 12.1 11 14.35l4.25-4.5"/></symbol>
<symbol id="i-lockShield" viewBox="0 0 24 24"><path d="M12 3 19.25 5.9v5.35c0 4.5-3 8.1-7.25 9.75-4.25-1.65-7.25-5.25-7.25-9.75V5.9z"/><circle cx="12" cy="10.6" r="1.65" fill="currentColor" stroke="none"/><path d="M12 11.5v3.25"/></symbol>
<symbol id="i-lock" viewBox="0 0 24 24"><rect x="4.75" y="10.5" width="14.5" height="10.25" rx="2.75"/><path d="M8.25 10.5V7.75a3.75 3.75 0 0 1 7.5 0v2.75"/></symbol>
<symbol id="i-warning" viewBox="0 0 24 24"><path d="M10.27 4.75a2 2 0 0 1 3.46 0l7 12.25A2 2 0 0 1 19 20H5a2 2 0 0 1-1.73-3zM12 9.25v4.25"/><circle cx="12" cy="16.6" r="1.1" fill="currentColor" stroke="none"/></symbol>
<symbol id="i-checkCircle" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.75"/><path d="M8.25 12.25 10.9 14.9l5-5.4"/></symbol>
<symbol id="i-laptop" viewBox="0 0 24 24"><rect x="4.5" y="5" width="15" height="10.5" rx="2"/><path d="M2.5 19h19"/></symbol>
<symbol id="i-cylinder" viewBox="0 0 24 24"><ellipse cx="12" cy="6.25" rx="7" ry="2.75"/><path d="M5 6.25v11.5c0 1.52 3.13 2.75 7 2.75s7-1.23 7-2.75V6.25M5 12c0 1.52 3.13 2.75 7 2.75s7-1.23 7-2.75"/></symbol>
<symbol id="i-squareStack" viewBox="0 0 24 24"><path d="M12.9 3.7a2 2 0 0 0-1.8 0L4.2 7.15a.95.95 0 0 0 0 1.7l6.9 3.45a2 2 0 0 0 1.8 0l6.9-3.45a.95.95 0 0 0 0-1.7zM3.75 12.25l7.35 3.7a2 2 0 0 0 1.8 0l7.35-3.7M3.75 16.25l7.35 3.7a2 2 0 0 0 1.8 0l7.35-3.7"/></symbol>
<symbol id="i-lockDoc" viewBox="0 0 24 24"><path d="M13.75 3H7.5A2.5 2.5 0 0 0 5 5.5v13A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5V8.25zM13.75 3v3.75a1.5 1.5 0 0 0 1.5 1.5H19"/><rect x="9" y="14" width="6" height="4.75" rx="1.25" fill="currentColor" stroke="none"/><path d="M10.25 14v-1.25a1.75 1.75 0 0 1 3.5 0V14"/></symbol>
<symbol id="i-search" viewBox="0 0 24 24"><circle cx="10.75" cy="10.75" r="6.75"/><path d="M15.65 15.65 20.5 20.5"/></symbol>
<symbol id="i-key" viewBox="0 0 24 24"><circle cx="8.25" cy="15.75" r="4.6"/><path d="M11.5 12.5 19.5 4.5M16.75 7.25l2.75 2.75M13.75 10.25l2.25 2.25"/></symbol>
<symbol id="i-download" viewBox="0 0 24 24"><path d="M12 3.75v10.5M7.75 10 12 14.25 16.25 10M3.75 14.75v3A2.75 2.75 0 0 0 6.5 20.5h11a2.75 2.75 0 0 0 2.75-2.75v-3"/></symbol>
<symbol id="i-copy" viewBox="0 0 24 24"><rect x="8.75" y="8.75" width="12.25" height="12.25" rx="2.75"/><path d="M15.25 8.75v-3A2.75 2.75 0 0 0 12.5 3H5.75A2.75 2.75 0 0 0 3 5.75v6.75a2.75 2.75 0 0 0 2.75 2.75h3"/></symbol>
</svg>"#;

/// Renders the self-contained 21 号靛蓝 (Indigo 21) Synology DSM Sync Center Console.
pub fn render_dsm_console_html(admin_enabled: bool, is_private_client: bool) -> String {
    let exposure_banner = if is_private_client {
        r##"<div class="alert ok"><svg class="ico" aria-hidden="true"><use href="#i-lockShield"/></svg><strong>网络边界安全：</strong>当前请求来自本机回环 / 私有局域网或 VPN 网段。建议继续配合 DSM 反向代理启用 HTTPS TLS 1.3。</div>"##
    } else {
        r##"<div class="alert danger"><svg class="ico" aria-hidden="true"><use href="#i-warning"/></svg><strong>公网暴露提醒：</strong>检测到来自非内网 IP 的访问。强烈建议仅通过家庭局域网、WireGuard 或 Tailscale 访问群晖同步中心，避免直接暴露端口至公网。</div>"##
    };

    let brand_icon = include_str!("keyfold.svg");
    let admin_flag = if admin_enabled { "true" } else { "false" };

    format!(
        r##"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Keyfold Sync · 群晖零明文数据同步中心</title>
<style>
:root {{
  --brand:#3E5176; --brand-dark:#324260; --brand-mid:#B2C2DF; --brand-pale:#DBE1EC;
  --bg:#F4F5F8; --card:#FFFFFD; --wash:#E9ECF1; --line:#E1E3E7;
  --ink:#222C3D; --sub:#5B5F5F; --muted:#636767;
  --ok:#087567; --ok-bg:#E0F5EF; --warn:#A45908; --warn-bg:#FFF0D9; --danger:#C32B41; --danger-bg:#FFEAED;
}}
*{{box-sizing:border-box}}
body{{margin:0;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Noto Sans SC",sans-serif;background:var(--bg);color:var(--ink);line-height:1.5}}
.top{{background:linear-gradient(135deg,#3E5176 0%,#2E3E5C 100%);color:#fff;padding:20px 24px}}
.top-inner{{max-width:1040px;margin:0 auto;display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}}
.brand{{display:flex;align-items:center;gap:12px}}
.brand h1{{margin:0;font-size:20px;font-weight:700}}
.brand small{{display:block;color:var(--brand-pale);font-size:12px}}
.badge{{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600}}
.badge.ok{{background:var(--ok-bg);color:var(--ok)}}
.badge.warn{{background:var(--warn-bg);color:var(--warn)}}
.badge.danger{{background:var(--danger-bg);color:var(--danger)}}
.badge.neutral{{background:var(--wash);color:var(--brand)}}
.zk-bar{{background:#E9ECF1;border-bottom:1px solid var(--line);padding:10px 24px;font-size:12.5px;color:var(--ink)}}
.zk-bar-inner{{max-width:1040px;margin:0 auto;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}}
.wrap{{max-width:1040px;margin:22px auto 48px;padding:0 20px}}
.alert{{border-radius:14px;padding:13px 16px;font-size:13px;margin-bottom:16px}}
.alert.ok{{background:var(--ok-bg);color:var(--ok)}}
.alert.warn{{background:var(--warn-bg);color:var(--warn)}}
.alert.danger{{background:var(--danger-bg);color:var(--danger)}}
.tabs{{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap}}
.tab-btn{{border:1px solid var(--line);background:var(--card);color:var(--sub);padding:9px 16px;border-radius:999px;font-size:13.5px;font-weight:600;cursor:pointer}}
.tab-btn.active{{background:var(--brand);color:#fff;border-color:var(--brand)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin-bottom:16px}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:18px 20px;margin-bottom:16px;box-shadow:0 4px 18px rgba(34,44,61,.04)}}
.card h2{{margin:0 0 10px;font-size:16px;color:var(--ink);display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}}
.kpi small{{display:block;color:var(--muted);font-size:12px;font-weight:600}}
.kpi strong{{display:block;font-size:24px;color:var(--brand);margin:6px 0 2px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}
.kpi span{{font-size:12px;color:var(--sub)}}
.bar{{height:7px;background:var(--wash);border-radius:99px;overflow:hidden;margin:8px 0}}
.bar>i{{display:block;height:100%;background:var(--brand);border-radius:99px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:10px 8px;border-bottom:1px solid var(--line);vertical-align:middle}}
th{{color:var(--muted);font-size:11.5px;text-transform:uppercase}}
code,.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}}
.btn{{border:none;border-radius:12px;padding:9px 15px;font-size:13px;font-weight:600;cursor:pointer}}
.btn.primary{{background:var(--brand);color:#fff}}
.btn.primary:hover{{background:var(--brand-dark)}}
.btn.secondary{{background:var(--wash);color:var(--brand)}}
.btn.danger{{background:var(--danger-bg);color:var(--danger)}}
input,select{{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:12px;font-size:13.5px;background:#fff;color:var(--ink)}}
.form-row{{display:grid;grid-template-columns:1.2fr 1.2fr auto;gap:10px;align-items:end}}
@media(max-width:720px){{.form-row{{grid-template-columns:1fr}}}}
.ico{{width:16px;height:16px;flex:none;vertical-align:-3px;margin-right:6px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}}
.badge .ico{{width:14px;height:14px;margin-right:0}}
.hidden{{display:none !important}}
.modal-bg{{position:fixed;inset:0;background:rgba(20,23,29,.55);display:flex;align-items:center;justify-content:center;padding:20px;z-index:99}}
.modal{{max-width:520px;width:100%;background:#fff;border-radius:20px;padding:22px 24px;box-shadow:0 24px 60px rgba(0,0,0,.3)}}
.token-box{{background:#14171D;color:#E9ECF0;padding:14px;border-radius:12px;word-break:break-all;font-family:ui-monospace,monospace;font-size:13px;margin:12px 0}}
.log-box{{background:#14171D;color:#C8D3E6;padding:14px;border-radius:14px;font-family:ui-monospace,monospace;font-size:12px;max-height:300px;overflow:auto;line-height:1.7}}
</style>
</head>
<body>
{ICON_SPRITE}
<header class="top">
  <div class="top-inner">
    <div class="brand">
      {brand_icon}
      <div>
        <h1>Keyfold Sync · 群晖盲密文同步中心</h1>
        <small>Synology DSM 7.x 原生套件 · Protocol v0 · Rust 零 unsafe 架构</small>
      </div>
    </div>
    <div style="display:flex;gap:10px;align-items:center">
      <span class="badge ok"><svg class="ico" aria-hidden="true"><use href="#i-shieldCheck"/></svg>Append-Only 零明文模式</span>
      <button id="logoutBtn" class="btn secondary hidden" onclick="doLogout()"><svg class="ico" aria-hidden="true"><use href="#i-lock"/></svg>退出管理会话</button>
    </div>
  </div>
</header>

<div class="zk-bar">
  <div class="zk-bar-inner">
    <span><svg class="ico" aria-hidden="true"><use href="#i-lockShield"/></svg><strong>绝对安全边界声明：</strong>本套件仅存储经过客户端 AES-256-GCM 认证加密的不可变密文（<code>KFR1</code> / <code>KFW1</code>），<strong>无法查看任何密码、无法重置主密码、无法伪造保险库成员资格</strong>。</span>
    <span>无清空/覆写 API · 独立低权限账户运行</span>
  </div>
</div>

<main class="wrap">
  {exposure_banner}

  <!-- Admin Login Gate -->
  <section id="loginCard" class="card">
    <h2>管理员控制面鉴权 <span class="badge neutral">HttpOnly 会话 + CSRF 保护</span></h2>
    <p id="loginHint" style="color:var(--sub);font-size:13.5px;margin:0 0 14px">
      请输入套件初始化时自动生成的 256-bit 管理台密钥（位于群晖 <code>/var/packages/keyfold-sync/var/admin.secret</code>，或通过 <code>KEYFOLD_ADMIN_SECRET</code> 配置）。严禁使用保险库主密码。
    </p>
    <div style="display:flex;gap:10px;max-width:560px">
      <input id="adminSecretInput" type="password" placeholder="输入 256-bit 管理台密钥…" onkeydown="if(event.key==='Enter')doLogin()" />
      <button class="btn primary" style="white-space:nowrap" onclick="doLogin()">进入管理台</button>
    </div>
    <p id="loginErr" style="color:var(--danger);font-size:13px;margin:10px 0 0"></p>
  </section>

  <!-- Main Authenticated Dashboard -->
  <div id="dashboard" class="hidden">
    <nav class="tabs">
      <button class="tab-btn active" data-tab="overview" onclick="switchTab('overview')"><svg class="ico" aria-hidden="true"><use href="#i-shieldCheck"/></svg>概览与完整性巡检</button>
      <button class="tab-btn" data-tab="devices" onclick="switchTab('devices')"><svg class="ico" aria-hidden="true"><use href="#i-laptop"/></svg>设备接入审批与令牌 <span id="pendingCountBadge"></span></button>
      <button class="tab-btn" data-tab="storage" onclick="switchTab('storage')"><svg class="ico" aria-hidden="true"><use href="#i-cylinder"/></svg>盲密文空间、备份与审计</button>
    </nav>

    <!-- Tab 1: Overview -->
    <section id="tab-overview">
      <div class="grid">
        <div class="card kpi"><small><svg class="ico" aria-hidden="true"><use href="#i-squareStack"/></svg>匿名保险库空间</small><strong id="kpiSpaces">0</strong><span>仅可见随机 sp_32位十六进制编号</span></div>
        <div class="card kpi"><small><svg class="ico" aria-hidden="true"><use href="#i-lockDoc"/></svg>不可变密文对象 (.kfobj)</small><strong id="kpiObjects">0</strong><span>强制 KFR1 魔数 + SHA-256 校验</span></div>
        <div class="card kpi"><small><svg class="ico" aria-hidden="true"><use href="#i-cylinder"/></svg>密文存储用量</small><strong id="kpiBytes">0 B</strong><div class="bar"><i id="quotaBar" style="width:2%"></i></div><span id="kpiQuota">单空间限额 256 MiB</span></div>
        <div class="card kpi"><small><svg class="ico" aria-hidden="true"><use href="#i-laptop"/></svg>已授权接入设备</small><strong id="kpiDevices">0</strong><span id="kpiPending">0 台待审批</span></div>
      </div>

      <div class="card">
        <h2>
          <span>磁盘密文防篡改巡检（SHA-256 + KFR1/KFW1）</span>
          <button class="btn primary" onclick="runIntegrityScrub()"><svg class="ico" aria-hidden="true"><use href="#i-search"/></svg>立即全盘巡检</button>
        </h2>
        <p style="color:var(--sub);font-size:13.5px;margin:0 0 10px">
          在不接触任何解密密钥的前提下，离线重新计算 NAS 上所有不可变密文对象的 SHA-256 摘要并核验信封头，第一时间发现磁盘静默损坏或篡改。
        </p>
        <div id="scrubResult" class="alert ok hidden"></div>
      </div>

      <div class="card">
        <h2>客户端接入说明（iOS / macOS / Android / Windows）</h2>
        <p style="color:var(--sub);font-size:13.5px;margin:0">
          1. 在「设备接入审批与令牌」为每台设备签发独立的 256-bit <code>kfd_...</code> 接入令牌（或由客户端提交待审请求后在此批准）。<br/>
          2. 在客户端「同步 → 群晖或自建同步中心」填入群晖 HTTPS 反代地址（推荐局域网 / WireGuard / Tailscale）与该设备独立令牌。<br/>
          3. <strong>支持锁定时自动盲密文同步：</strong>客户端即使处于锁定状态，也可通过 <code>/v0/spaces/{{space}}/summary</code> 快速比对密文摘要并收发 <code>KFR1</code> 密文；服务端强制校验每个对象头的 <code>vault_id</code> 与空间绑定，所有解密与版本冲突核验均在客户端解锁后本地完成。<br/>
          4. 客户端经群晖同步后仍会诚实显示「未独立核验」，建议定期在两台可信设备间执行局域网直连核对检查点。
        </p>
      </div>
    </section>

    <!-- Tab 2: Devices -->
    <section id="tab-devices" class="hidden">
      <div class="card">
        <h2>签发新设备独立接入令牌（推荐） <span class="badge neutral">仅存 SHA-256 哈希 · 一次性展示</span></h2>
        <div class="form-row">
          <div>
            <label style="font-size:12px;color:var(--muted)">设备备注名称</label>
            <input id="newDevName" placeholder="例如：iPhone 16 Pro / Pixel 9 / MacBook" />
          </div>
          <div>
            <label style="font-size:12px;color:var(--muted)">空间隔离范围（留空或 * 表示全部空间，或填 sp_...）</label>
            <input id="newDevScope" placeholder="* 或 sp_0123456789abcdef0123456789abcdef" />
          </div>
          <button class="btn primary" onclick="issueDevice()"><svg class="ico" aria-hidden="true"><use href="#i-key"/></svg>生成独立令牌</button>
        </div>
      </div>

      <div class="card">
        <h2>待审批的设备接入请求 <span class="badge warn">批准仅授予密文传输权，非解密权</span></h2>
        <table>
          <thead><tr><th>设备名称</th><th>来源 IP / 指纹</th><th>空间范围</th><th>操作</th></tr></thead>
          <tbody id="pendingDevicesBody"><tr><td colspan="4" style="color:var(--muted)">暂无待审批设备</td></tr></tbody>
        </table>
      </div>

      <div class="card">
        <h2>已授权与已吊销设备</h2>
        <table>
          <thead><tr><th>设备</th><th>状态</th><th>空间范围</th><th>已上传对象</th><th>操作</th></tr></thead>
          <tbody id="activeDevicesBody"><tr><td colspan="5" style="color:var(--muted)">尚未签发独立设备令牌</td></tr></tbody>
        </table>
      </div>
    </section>

    <!-- Tab 3: Storage, Backup & Audit -->
    <section id="tab-storage" class="hidden">
      <div class="card">
        <h2>
          <span>匿名盲密文空间清单</span>
          <button class="btn primary" onclick="downloadBackup()"><svg class="ico" aria-hidden="true"><use href="#i-download"/></svg>导出盲密文归档 (.tar)</button>
        </h2>
        <p style="color:var(--sub);font-size:13px;margin:0 0 12px">
          网页备份上限为 128 MiB，包含所有空间的密文对象、根密钥包和清单。较大备份请停服或使用只读快照，通过 <code>keyfold-syncd --export-backup</code> 导出。保留上次成功的备份，另行保存对应的主密码和应急卡，定期在新目录试恢复。
        </p>
        <table>
          <thead><tr><th>匿名空间 ID</th><th>根密钥信封 (KFW1)</th><th>不可变密文对象</th><th>空间密文摘要</th><th>占用容量</th></tr></thead>
          <tbody id="spacesBody"><tr><td colspan="5" style="color:var(--muted)">尚无同步空间</td></tr></tbody>
        </table>
      </div>

      <div class="card">
        <h2>安全审计日志（严格脱敏） <span class="badge ok">绝不记录令牌与请求体</span></h2>
        <div id="auditLogBox" class="log-box">加载中…</div>
      </div>
    </section>
  </div>
</main>

<!-- One-time Token Modal -->
<div id="tokenModal" class="modal-bg hidden">
  <div class="modal">
    <h3 style="margin:0 0 8px;color:var(--brand)"><svg class="ico" aria-hidden="true"><use href="#i-checkCircle"/></svg>已签发设备独立接入令牌</h3>
    <p style="margin:0;font-size:13px;color:var(--sub)">
      服务端仅持久化此令牌的 <strong>SHA-256 哈希</strong>。关闭此弹窗后将<strong>无法再次查看原文</strong>，请立即粘贴到目标设备的 Keyfold 群晖同步设置中：
    </p>
    <div id="issuedTokenText" class="token-box"></div>
    <div style="display:flex;justify-content:flex-end;gap:10px">
      <button class="btn secondary" onclick="copyIssuedToken()"><svg class="ico" aria-hidden="true"><use href="#i-copy"/></svg>复制令牌</button>
      <button class="btn primary" onclick="closeTokenModal()">我已保存，关闭</button>
    </div>
  </div>
</div>

<!-- Revoke Honest Security Boundary Modal -->
<div id="revokeModal" class="modal-bg hidden">
  <div class="modal">
    <h3 style="margin:0 0 8px;color:var(--danger)"><svg class="ico" aria-hidden="true"><use href="#i-warning"/></svg>确认取消「<span id="revokeDevName"></span>」的中心访问？</h3>
    <p style="font-size:13px;color:var(--sub)">取消后该设备的 <code>kfd_...</code> 令牌将立即失效，无法再经由本群晖中心拉取或上传密文。</p>
    <div class="alert warn">
      <strong>重要安全边界：</strong>设备是否有权解密由客户端决定。<strong>移除群晖访问令牌不等于撤销该设备本地已持有的 Secret Key 或保险库根密钥。</strong>若该设备已遗失或被盗，请在其他可信客户端中撤销成员并轮换密钥代次。
    </div>
    <div style="display:flex;justify-content:flex-end;gap:10px">
      <button class="btn secondary" onclick="closeRevokeModal()">取消</button>
      <button class="btn danger" onclick="confirmRevoke()">已知晓边界，立即吊销中心访问</button>
    </div>
  </div>
</div>

<script>
const ADMIN_ENABLED = {admin_flag};
let csrfToken = '';
let pendingRevokeId = null;

function esc(s){{return String(s??'').replace(/[&<>"']/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]))}}
function fmtBytes(b){{if(b<1024)return b+' B';if(b<1048576)return (b/1024).toFixed(1)+' KiB';return (b/1048576).toFixed(2)+' MiB'}}

async function api(path, opts={{}}){{
  const headers = Object.assign({{'Content-Type':'application/json'}}, opts.headers||{{}});
  if(csrfToken) headers['X-Keyfold-CSRF'] = csrfToken;
  const res = await fetch(path, Object.assign({{credentials:'same-origin', headers}}, opts));
  if(res.status === 401){{ showLoggedOut(); throw new Error('unauthorized'); }}
  return res;
}}

function showLoggedOut(){{
  document.getElementById('dashboard').classList.add('hidden');
  document.getElementById('logoutBtn').classList.add('hidden');
  document.getElementById('loginCard').classList.remove('hidden');
}}

function showLoggedIn(){{
  document.getElementById('loginCard').classList.add('hidden');
  document.getElementById('dashboard').classList.remove('hidden');
  document.getElementById('logoutBtn').classList.remove('hidden');
  refreshAll();
}}

async function doLogin(){{
  const secret = document.getElementById('adminSecretInput').value.trim();
  const errEl = document.getElementById('loginErr');
  errEl.textContent = '';
  if(!secret){{ errEl.textContent='请输入管理台密钥'; return; }}
  try{{
    const res = await fetch('/admin/api/login', {{
      method:'POST', credentials:'same-origin',
      headers:{{'Content-Type':'application/json'}},
      body: JSON.stringify({{secret}})
    }});
    const data = await res.json();
    if(!res.ok){{ errEl.textContent = res.status===429 ? '认证失败过多，已触发防爆破冷却（429）' : '管理台密钥校验失败'; return; }}
    csrfToken = data.csrf_token || '';
    document.getElementById('adminSecretInput').value = '';
    showLoggedIn();
  }}catch(e){{ errEl.textContent='连接管理台失败'; }}
}}

async function doLogout(){{
  try{{ await api('/admin/api/logout', {{method:'POST', body:'{{}}'}}); }}catch(_){{}}
  csrfToken = '';
  showLoggedOut();
}}

function switchTab(name){{
  document.querySelectorAll('.tab-btn').forEach(b=>b.classList.toggle('active', b.dataset.tab===name));
  ['overview','devices','storage'].forEach(t=>document.getElementById('tab-'+t).classList.toggle('hidden', t!==name));
}}

async function refreshAll(){{
  try{{
    const ov = await (await api('/admin/api/overview')).json();
    document.getElementById('kpiSpaces').textContent = ov.space_count;
    document.getElementById('kpiObjects').textContent = ov.total_objects;
    document.getElementById('kpiBytes').textContent = fmtBytes(ov.total_bytes);
    document.getElementById('kpiQuota').textContent = '单空间配额上限 ' + fmtBytes(ov.max_space_bytes);
    const pct = Math.min(100, Math.max(2, Math.round((ov.total_bytes / Math.max(1, ov.max_space_bytes)) * 100)));
    document.getElementById('quotaBar').style.width = pct + '%';
    document.getElementById('kpiDevices').textContent = ov.active_devices;
    document.getElementById('kpiPending').textContent = ov.pending_devices + ' 台待审批';
    document.getElementById('pendingCountBadge').textContent = ov.pending_devices > 0 ? ' ('+ov.pending_devices+')' : '';

    const sb = document.getElementById('spacesBody');
    if(!ov.spaces.length){{
      sb.innerHTML = '<tr><td colspan="5" style="color:var(--muted)">尚无已同步的匿名空间</td></tr>';
    }}else{{
      sb.innerHTML = ov.spaces.map(s=>`<tr><td><code>${{esc(s.space_id)}}</code></td><td>${{s.has_root_wrap?'<span class="badge ok">已存 KFW1</span>':'<span class="badge neutral">无</span>'}}</td><td>${{s.object_count}} 个</td><td><code>${{esc((s.object_digest||'').slice(0,12))}}…</code></td><td>${{fmtBytes(s.bytes)}}</td></tr>`).join('');
    }}

    const devs = await (await api('/admin/api/devices')).json();
    const pending = devs.devices.filter(d=>d.status==='pending');
    const others = devs.devices.filter(d=>d.status!=='pending');
    const pb = document.getElementById('pendingDevicesBody');
    pb.innerHTML = pending.length ? pending.map(d=>`<tr><td><strong>${{esc(d.name)}}</strong></td><td><code>${{esc(d.source_ip)}}</code><br/><small>${{esc(d.pubkey_fingerprint)}}</small></td><td><code>${{esc(d.space_scope)}}</code></td><td style="display:flex;gap:6px"><button class="btn primary" onclick="approveDev('${{esc(d.id)}}')">批准</button><button class="btn danger" onclick="rejectDev('${{esc(d.id)}}')">拒绝</button></td></tr>`).join('') : '<tr><td colspan="4" style="color:var(--muted)">暂无待审批设备</td></tr>';

    const ab = document.getElementById('activeDevicesBody');
    ab.innerHTML = others.length ? others.map(d=>`<tr><td><strong>${{esc(d.name)}}</strong><br/><small class="mono">${{esc(d.id)}}</small></td><td>${{d.status==='active'?'<span class="badge ok">活跃</span>':'<span class="badge danger">已吊销</span>'}}</td><td><code>${{esc(d.space_scope)}}</code></td><td>${{d.uploaded_objects}}</td><td>${{d.status==='active'?`<button class="btn danger" onclick="openRevoke('${{esc(d.id)}}','${{esc(d.name)}}')">取消中心访问</button>`:'-'}}</td></tr>`).join('') : '<tr><td colspan="5" style="color:var(--muted)">尚未签发独立设备令牌</td></tr>';

    const audit = await (await api('/admin/api/audit')).json();
    const lb = document.getElementById('auditLogBox');
    lb.textContent = audit.entries.length ? audit.entries.map(e=>`[${{new Date(e.ts_unix*1000).toLocaleString()}}] ip=${{e.client_ip}} ${{e.method}} ${{e.action}} -> ${{e.status}} actor=${{e.actor}} ${{e.detail}}`).join('\n') : '暂无审计记录';
  }}catch(_){{}}
}}

async function issueDevice(){{
  const name = document.getElementById('newDevName').value.trim();
  const space_scope = document.getElementById('newDevScope').value.trim() || '*';
  if(!name){{ alert('请填写设备备注名称'); return; }}
  const res = await api('/admin/api/devices/issue', {{method:'POST', body:JSON.stringify({{name, space_scope}})}});
  const data = await res.json();
  if(!res.ok){{ alert('签发失败：' + (data.error||res.status)); return; }}
  document.getElementById('newDevName').value = '';
  document.getElementById('issuedTokenText').textContent = data.token;
  document.getElementById('tokenModal').classList.remove('hidden');
  refreshAll();
}}

function copyIssuedToken(){{
  navigator.clipboard.writeText(document.getElementById('issuedTokenText').textContent);
}}
function closeTokenModal(){{
  document.getElementById('issuedTokenText').textContent = '';
  document.getElementById('tokenModal').classList.add('hidden');
}}

async function approveDev(id){{
  await api('/admin/api/devices/'+id+'/approve', {{method:'POST', body:'{{}}'}});
  refreshAll();
}}
async function rejectDev(id){{
  await api('/admin/api/devices/'+id+'/reject', {{method:'POST', body:'{{}}'}});
  refreshAll();
}}
function openRevoke(id, name){{
  pendingRevokeId = id;
  document.getElementById('revokeDevName').textContent = name;
  document.getElementById('revokeModal').classList.remove('hidden');
}}
function closeRevokeModal(){{
  pendingRevokeId = null;
  document.getElementById('revokeModal').classList.add('hidden');
}}
async function confirmRevoke(){{
  if(!pendingRevokeId) return;
  await api('/admin/api/devices/'+pendingRevokeId+'/revoke', {{method:'POST', body:'{{}}'}});
  closeRevokeModal();
  refreshAll();
}}

async function runIntegrityScrub(){{
  const el = document.getElementById('scrubResult');
  el.classList.remove('hidden','ok','danger');
  el.classList.add('warn');
  el.textContent = '正在全盘校验 SHA-256 摘要与 KFR1/KFW1 信封头…';
  const r = await (await api('/admin/api/verify', {{method:'POST', body:'{{}}'}})).json();
  el.classList.remove('warn');
  if(r.healthy){{
    el.classList.add('ok');
    el.innerHTML = `<svg class="ico" aria-hidden="true"><use href="#i-checkCircle"/></svg>密文结构检查通过，共巡检 ${{r.spaces_checked}} 个空间、${{r.objects_checked}} 个密文对象、${{r.root_wraps_checked}} 个根密钥信封。请在可信设备上解密并核对最新版本。`;
  }}else{{
    el.classList.add('danger');
    el.innerHTML = `<svg class="ico" aria-hidden="true"><use href="#i-warning"/></svg>发现 ${{r.corrupted.length}} 个异常位置，需核对 ${{esc(r.corrupted.join(', '))}}`;
  }}
}}

function downloadBackup(){{
  window.location.href = '/admin/api/backup.tar';
}}

(async function init(){{
  if(!ADMIN_ENABLED){{
    document.getElementById('loginCard').innerHTML = '<h2>同步数据面（纯 Protocol v0 模式）</h2><p style="color:var(--sub);font-size:13.5px;margin:0">当前监听端口仅开放密文同步接口（<code>/v0/*</code>），管理控制台已在独立内网管理端口运行或未开启。</p>';
    return;
  }}
  try{{
    const res = await fetch('/admin/api/session', {{credentials:'same-origin'}});
    if(res.ok){{
      const data = await res.json();
      csrfToken = data.csrf_token || '';
      showLoggedIn();
    }}
  }}catch(_){{}}
}})();
</script>
</body>
</html>"##
    )
}
