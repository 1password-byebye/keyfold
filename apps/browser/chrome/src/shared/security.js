/**
 * Keyfold Chrome Extension — Origin Security, Homograph Defense, Base64,
 * Unbiased Web Crypto CSPRNG Generator & RFC 6238 TOTP.
 */

const EXACT_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * Validates both top-level tab URL and sender frame URL from Chrome's trusted sender metadata.
 *
 * Security invariants:
 * - Enforces HTTPS (permits HTTP strictly on `localhost` / `127.0.0.1` for local dev).
 * - Blocks cross-origin iframes (prevents invisible third-party iframe credential harvesting).
 * - Excludes Punycode and non-ASCII domains from password matching.
 * - Returns exact lowercase ASCII hostname only (zero fuzzy or wildcard matching).
 */
export function validateOriginAndDomain(tabUrl, frameUrl, senderOrigin = undefined, purpose = 'password') {
  if (!tabUrl || typeof tabUrl !== 'string') {
    return { ok: false, reason: 'no_active_url', message: '当前标签页无有效网页地址' };
  }
  let top;
  try {
    top = new URL(tabUrl);
  } catch {
    return { ok: false, reason: 'invalid_url', message: '无法解析当前页面 URL' };
  }

  const host = top.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1';
  if (top.protocol !== 'https:' && !(top.protocol === 'http:' && isLoopback)) {
    return {
      ok: false,
      reason: 'insecure_scheme',
      domain: host,
      message: '已禁止在非 HTTPS 明文连接上自动填充密码'
    };
  }

  if (frameUrl && typeof frameUrl === 'string') {
    try {
      const frame = new URL(frameUrl);
      if (frame.origin !== top.origin) {
        return {
          ok: false,
          reason: 'cross_origin_iframe',
          domain: host,
          message: '已阻断跨源 iframe 自动填充请求'
        };
      }
    } catch {
      return { ok: false, reason: 'invalid_frame_url', message: '无效的 iframe 来源' };
    }
  }

  // Enforce browser-reported security origin when called from a content script so
  // CSP-sandboxed documents with opaque `sender.origin === "null"` are strictly rejected (`F272`).
  if (senderOrigin !== undefined) {
    if (typeof senderOrigin !== 'string' || !senderOrigin || senderOrigin === 'null' || senderOrigin !== top.origin) {
      return {
        ok: false,
        reason: 'opaque_or_mismatched_origin',
        domain: host,
        message: '已阻断不透明源或来源不匹配的文档请求'
      };
    }
  }

  // WebAuthn forwards the browser's exact ASCII host, including A-labels and
  // a possible DNS root dot. The desktop core validates the RP against it.
  const passkey = purpose === 'passkey';
  const domainCheck = checkAsciiHost(passkey && host.endsWith('.') ? host.slice(0, -1) : host, passkey);
  if (!domainCheck.ok) {
    return domainCheck;
  }

  return {
    ok: true,
    domain: host,
    origin: top.origin,
    isLoopback
  };
}

export function normalizeExactDomain(input) {
  return checkAsciiHost(String(input || '').trim().toLowerCase(), false);
}

function checkAsciiHost(clean, passkey) {
  if (!clean || clean.length > 253) {
    return { ok: false, reason: 'invalid_domain', message: '无效域名格式' };
  }
  for (let i = 0; i < clean.length; i++) {
    if (clean.charCodeAt(i) > 127) {
      return {
        ok: false,
        reason: 'homograph_non_ascii',
        domain: clean,
        message: '检测到非 ASCII 同形字钓鱼域名，已阻断自动填充'
      };
    }
  }
  if (clean === 'localhost' || isIPv4(clean)) {
    return { ok: true, domain: clean };
  }
  const labels = clean.split('.');
  if (!passkey && labels.length < 2) {
    return { ok: false, reason: 'invalid_domain', domain: clean, message: '需为完整域名（如 github.com）' };
  }
  for (const label of labels) {
    if (!passkey && label.startsWith('xn--')) {
      return {
        ok: false,
        reason: 'homograph_punycode',
        domain: clean,
        message: '检测到 Punycode (xn--) 国际化同形字域名，已阻止自动填充'
      };
    }
    if (!EXACT_LABEL_RE.test(label)) {
      return { ok: false, reason: 'invalid_domain', domain: clean, message: '域名包含非法字符' };
    }
  }
  return { ok: true, domain: clean };
}

const PUBLIC_SUFFIX_3 = new Set([
  's3.amazonaws.com',
  'cloudapp.azure.com',
  'obs.myhuaweicloud.com'
]);

const PUBLIC_SUFFIX_2 = new Set([
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn', 'mil.cn',
  'bj.cn', 'sh.cn', 'gd.cn', 'zj.cn', 'js.cn', 'sc.cn', 'hk.cn', 'mo.cn', 'tw.cn',
  'com.hk', 'org.hk', 'edu.hk', 'gov.hk', 'net.hk', 'idv.hk',
  'com.tw', 'org.tw', 'edu.tw', 'gov.tw', 'net.tw', 'idv.tw',
  'com.mo', 'gov.mo',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'ltd.uk', 'plc.uk',
  'com.pl', 'net.pl', 'org.pl', 'com.ru', 'org.ru', 'net.ru', 'com.ua', 'org.ua',
  'com.tr', 'org.tr', 'gov.tr', 'edu.tr', 'eu.org',
  'co.jp', 'ne.jp', 'or.jp', 'go.jp', 'ac.jp', 'ed.jp', 'gr.jp', 'lg.jp',
  'co.kr', 'or.kr', 'ne.kr', 'go.kr', 'ac.kr', 're.kr', 'pe.kr',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'asn.au', 'id.au',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz', 'ac.nz',
  'com.sg', 'org.sg', 'edu.sg', 'gov.sg',
  'com.my', 'org.my', 'edu.my', 'gov.my',
  'co.th', 'or.th', 'ac.th', 'go.th',
  'co.id', 'or.id', 'ac.id', 'go.id',
  'com.vn', 'org.vn', 'edu.vn', 'gov.vn',
  'com.ph', 'org.ph', 'edu.ph', 'gov.ph',
  'co.in', 'net.in', 'org.in', 'ac.in', 'gov.in', 'res.in',
  'com.br', 'org.br', 'net.br', 'gov.br', 'edu.br',
  'com.mx', 'org.mx', 'gob.mx', 'edu.mx',
  'com.ar', 'org.ar', 'gov.ar',
  'com.co', 'co.za', 'org.za', 'gov.za', 'ac.za',
  'co.il', 'org.il', 'ac.il', 'gov.il',
  'github.io', 'gitlab.io', 'bitbucket.io',
  'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app',
  'web.app', 'firebaseapp.com', 'appspot.com',
  'herokuapp.com', 'fly.dev', 'onrender.com', 'railway.app',
  'azurewebsites.net', 'cloudfront.net', 'amazonaws.com',
  'aliyuncs.com', 'myqcloud.com',
  'blogspot.com', 'wordpress.com', 'tumblr.com', 'substack.com', 'medium.com',
  'notion.site', 'myshopify.com', 'squarespace.com', 'wixsite.com', 'webflow.io',
  'pythonanywhere.com', 'replit.app', 'repl.co', 'glitch.me', 'surge.sh',
  'ddns.net', 'duckdns.org', 'synology.me', 'quickconnect.to'
]);

const INTERNAL_TLDS = new Set([
  'localhost', 'local', 'lan', 'internal', 'home', 'arpa', 'localdomain', 'corp', 'intranet'
]);

const GENERIC_SUBDOMAINS = new Set([
  'www', 'm', 'wap', 'mobile', 'login', 'signin', 'sign-in', 'auth', 'sso', 'oauth',
  'id', 'ids', 'account', 'accounts', 'passport', 'my', 'app', 'apps', 'portal',
  'console', 'dash', 'dashboard', 'admin', 'manage', 'mail', 'webmail', 'web',
  'secure', 'connect', 'member', 'user', 'users', 'cloud', 'home', 'open', 'api'
]);

const UPPERCASE_ACRONYMS = new Set([
  'nas', 'vpn', 'ssh', 'api', 'erp', 'crm', 'oa', 'hr', 'dns', 'sso', 'cdn',
  'aws', 'gcp', 'ibm', 'qq', 'jd', 'wps', 'icbc', 'ccb', 'abc', 'boc', 'cmb',
  'psbc', 'cms', 'ci', 'cd', 'k8s', 'db', 'sql', 'ai', 'ml', 'ui', 'ux', 'id'
]);

const HOST_PLATFORM_ENTRIES = [
  ['aws.amazon.com', 'AWS', 'AWS', 'AWS'],
  ['console.aws.amazon.com', 'AWS', 'AWS', 'AWS'],
  ['signin.aws.amazon.com', 'AWS', 'AWS', 'AWS'],
  ['cloud.tencent.com', 'Tencent Cloud', '腾讯云', '騰訊雲'],
  ['mp.weixin.qq.com', 'WeChat', '微信公众平台', '微信公眾平台'],
  ['wx.qq.com', 'WeChat', '微信', '微信'],
  ['work.weixin.qq.com', 'WeCom', '企业微信', '企業微信'],
  ['pay.weixin.qq.com', 'WeChat Pay', '微信支付', '微信支付'],
  ['exmail.qq.com', 'Tencent Exmail', '腾讯企业邮', '騰訊企業郵'],
  ['mail.qq.com', 'QQ Mail', 'QQ 邮箱', 'QQ 郵箱'],
  ['mail.google.com', 'Gmail', 'Gmail', 'Gmail'],
  ['cloud.google.com', 'Google Cloud', 'Google Cloud', 'Google Cloud'],
  ['music.163.com', 'NetEase Cloud Music', '网易云音乐', '網易雲音樂'],
  ['mail.163.com', 'NetEase Mail', '网易邮箱', '網易郵箱'],
  ['portal.azure.com', 'Microsoft Azure', 'Microsoft Azure', 'Microsoft Azure']
];

const REGISTRABLE_PLATFORM_MAP = new Map([
  ['apple.com', ['Apple', 'Apple', 'Apple']],
  ['icloud.com', ['Apple', 'Apple', 'Apple']],
  ['me.com', ['Apple', 'Apple', 'Apple']],
  ['github.com', ['GitHub', 'GitHub', 'GitHub']],
  ['gitlab.com', ['GitLab', 'GitLab', 'GitLab']],
  ['bitbucket.org', ['Bitbucket', 'Bitbucket', 'Bitbucket']],
  ['google.com', ['Google', 'Google', 'Google']],
  ['gmail.com', ['Google', 'Google', 'Google']],
  ['youtube.com', ['YouTube', 'YouTube', 'YouTube']],
  ['microsoft.com', ['Microsoft', 'Microsoft', 'Microsoft']],
  ['live.com', ['Microsoft', 'Microsoft', 'Microsoft']],
  ['outlook.com', ['Microsoft', 'Microsoft', 'Microsoft']],
  ['office.com', ['Microsoft', 'Microsoft', 'Microsoft']],
  ['microsoftonline.com', ['Microsoft', 'Microsoft', 'Microsoft']],
  ['azure.com', ['Microsoft Azure', 'Microsoft Azure', 'Microsoft Azure']],
  ['amazon.com', ['Amazon', 'Amazon', 'Amazon']],
  ['amazon.cn', ['Amazon', '亚马逊', '亞馬遜']],
  ['amazon.co.jp', ['Amazon', 'Amazon', 'Amazon']],
  ['cloudflare.com', ['Cloudflare', 'Cloudflare', 'Cloudflare']],
  ['openai.com', ['OpenAI', 'OpenAI', 'OpenAI']],
  ['chatgpt.com', ['ChatGPT', 'ChatGPT', 'ChatGPT']],
  ['anthropic.com', ['Anthropic', 'Anthropic', 'Anthropic']],
  ['claude.ai', ['Claude', 'Claude', 'Claude']],
  ['deepseek.com', ['DeepSeek', 'DeepSeek', 'DeepSeek']],
  ['huggingface.co', ['Hugging Face', 'Hugging Face', 'Hugging Face']],
  ['cursor.com', ['Cursor', 'Cursor', 'Cursor']],
  ['figma.com', ['Figma', 'Figma', 'Figma']],
  ['notion.so', ['Notion', 'Notion', 'Notion']],
  ['notion.com', ['Notion', 'Notion', 'Notion']],
  ['dropbox.com', ['Dropbox', 'Dropbox', 'Dropbox']],
  ['slack.com', ['Slack', 'Slack', 'Slack']],
  ['discord.com', ['Discord', 'Discord', 'Discord']],
  ['linear.app', ['Linear', 'Linear', 'Linear']],
  ['vercel.com', ['Vercel', 'Vercel', 'Vercel']],
  ['netlify.com', ['Netlify', 'Netlify', 'Netlify']],
  ['supabase.com', ['Supabase', 'Supabase', 'Supabase']],
  ['stripe.com', ['Stripe', 'Stripe', 'Stripe']],
  ['paypal.com', ['PayPal', 'PayPal', 'PayPal']],
  ['x.com', ['X', 'X', 'X']],
  ['twitter.com', ['X', 'X', 'X']],
  ['facebook.com', ['Facebook', 'Facebook', 'Facebook']],
  ['instagram.com', ['Instagram', 'Instagram', 'Instagram']],
  ['linkedin.com', ['LinkedIn', 'LinkedIn', 'LinkedIn']],
  ['reddit.com', ['Reddit', 'Reddit', 'Reddit']],
  ['steampowered.com', ['Steam', 'Steam', 'Steam']],
  ['steamcommunity.com', ['Steam', 'Steam', 'Steam']],
  ['spotify.com', ['Spotify', 'Spotify', 'Spotify']],
  ['netflix.com', ['Netflix', 'Netflix', 'Netflix']],
  ['zoom.us', ['Zoom', 'Zoom', 'Zoom']],
  ['atlassian.com', ['Atlassian', 'Atlassian', 'Atlassian']],
  ['docker.com', ['Docker', 'Docker', 'Docker']],
  ['npmjs.com', ['npm', 'npm', 'npm']],
  ['pypi.org', ['PyPI', 'PyPI', 'PyPI']],
  ['crates.io', ['crates.io', 'crates.io', 'crates.io']],
  ['digitalocean.com', ['DigitalOcean', 'DigitalOcean', 'DigitalOcean']],
  ['hetzner.com', ['Hetzner', 'Hetzner', 'Hetzner']],
  ['linode.com', ['Linode', 'Linode', 'Linode']],
  ['vultr.com', ['Vultr', 'Vultr', 'Vultr']],
  ['oracle.com', ['Oracle', 'Oracle', 'Oracle']],
  ['ibm.com', ['IBM', 'IBM', 'IBM']],
  ['salesforce.com', ['Salesforce', 'Salesforce', 'Salesforce']],
  ['shopify.com', ['Shopify', 'Shopify', 'Shopify']],
  ['twilio.com', ['Twilio', 'Twilio', 'Twilio']],
  ['sentry.io', ['Sentry', 'Sentry', 'Sentry']],
  ['datadoghq.com', ['Datadog', 'Datadog', 'Datadog']],
  ['tailscale.com', ['Tailscale', 'Tailscale', 'Tailscale']],
  ['synology.com', ['Synology', '群晖 Synology', '群暉 Synology']],
  ['1password.com', ['1Password', '1Password', '1Password']],
  ['bitwarden.com', ['Bitwarden', 'Bitwarden', 'Bitwarden']],
  ['proton.me', ['Proton', 'Proton', 'Proton']],
  ['protonmail.com', ['Proton', 'Proton', 'Proton']],
  ['fastmail.com', ['Fastmail', 'Fastmail', 'Fastmail']],
  ['namecheap.com', ['Namecheap', 'Namecheap', 'Namecheap']],
  ['godaddy.com', ['GoDaddy', 'GoDaddy', 'GoDaddy']],
  ['porkbun.com', ['Porkbun', 'Porkbun', 'Porkbun']],
  ['jetbrains.com', ['JetBrains', 'JetBrains', 'JetBrains']],
  ['adobe.com', ['Adobe', 'Adobe', 'Adobe']],
  ['canva.com', ['Canva', 'Canva', 'Canva']],
  ['miro.com', ['Miro', 'Miro', 'Miro']],
  ['airtable.com', ['Airtable', 'Airtable', 'Airtable']],
  ['trello.com', ['Trello', 'Trello', 'Trello']],
  ['playstation.com', ['PlayStation', 'PlayStation', 'PlayStation']],
  ['nintendo.com', ['Nintendo', 'Nintendo', 'Nintendo']],
  ['xbox.com', ['Xbox', 'Xbox', 'Xbox']],
  ['epicgames.com', ['Epic Games', 'Epic Games', 'Epic Games']],
  ['twitch.tv', ['Twitch', 'Twitch', 'Twitch']],
  ['tiktok.com', ['TikTok', 'TikTok', 'TikTok']],
  ['airbnb.com', ['Airbnb', 'Airbnb', 'Airbnb']],
  ['uber.com', ['Uber', 'Uber', 'Uber']],
  ['ebay.com', ['eBay', 'eBay', 'eBay']],
  ['wikipedia.org', ['Wikipedia', '维基百科', '維基百科']],
  ['telegram.org', ['Telegram', 'Telegram', 'Telegram']],
  ['whatsapp.com', ['WhatsApp', 'WhatsApp', 'WhatsApp']],
  ['line.me', ['LINE', 'LINE', 'LINE']],
  ['rakuten.co.jp', ['Rakuten', '乐天 Rakuten', '樂天 Rakuten']],
  ['yahoo.com', ['Yahoo', 'Yahoo', 'Yahoo']],
  ['yahoo.co.jp', ['Yahoo! JAPAN', 'Yahoo! JAPAN', 'Yahoo! JAPAN']],
  ['yandex.ru', ['Yandex', 'Yandex', 'Yandex']],
  ['vk.com', ['VK', 'VK', 'VK']],
  ['stackoverflow.com', ['Stack Overflow', 'Stack Overflow', 'Stack Overflow']],
  ['leetcode.com', ['LeetCode', 'LeetCode', 'LeetCode']],
  ['aliyun.com', ['Alibaba Cloud', '阿里云', '阿里雲']],
  ['alibabacloud.com', ['Alibaba Cloud', '阿里云', '阿里雲']],
  ['alibaba.com', ['Alibaba', '阿里巴巴', '阿里巴巴']],
  ['1688.com', ['1688', '1688', '1688']],
  ['taobao.com', ['Taobao', '淘宝', '淘寶']],
  ['tmall.com', ['Tmall', '天猫', '天貓']],
  ['alipay.com', ['Alipay', '支付宝', '支付寶']],
  ['dingtalk.com', ['DingTalk', '钉钉', '釘釘']],
  ['yuque.com', ['Yuque', '语雀', '語雀']],
  ['qq.com', ['QQ', 'QQ', 'QQ']],
  ['tencent.com', ['Tencent', '腾讯', '騰訊']],
  ['wechat.com', ['WeChat', '微信', '微信']],
  ['jd.com', ['JD.com', '京东', '京東']],
  ['pinduoduo.com', ['Pinduoduo', '拼多多', '拼多多']],
  ['baidu.com', ['Baidu', '百度', '百度']],
  ['zhihu.com', ['Zhihu', '知乎', '知乎']],
  ['bilibili.com', ['Bilibili', '哔哩哔哩', '嗶哩嗶哩']],
  ['xiaohongshu.com', ['Xiaohongshu', '小红书', '小紅書']],
  ['douyin.com', ['Douyin', '抖音', '抖音']],
  ['weibo.com', ['Weibo', '微博', '微博']],
  ['douban.com', ['Douban', '豆瓣', '豆瓣']],
  ['163.com', ['NetEase', '网易', '網易']],
  ['126.com', ['NetEase', '网易', '網易']],
  ['feishu.cn', ['Feishu', '飞书', '飛書']],
  ['larksuite.com', ['Lark', 'Lark 飞书', 'Lark 飛書']],
  ['volcengine.com', ['Volcengine', '火山引擎', '火山引擎']],
  ['huaweicloud.com', ['Huawei Cloud', '华为云', '華為雲']],
  ['huawei.com', ['Huawei', '华为', '華為']],
  ['mi.com', ['Xiaomi', '小米', '小米']],
  ['xiaomi.com', ['Xiaomi', '小米', '小米']],
  ['meituan.com', ['Meituan', '美团', '美團']],
  ['ctrip.com', ['Trip.com', '携程', '攜程']],
  ['trip.com', ['Trip.com', '携程', '攜程']],
  ['wps.cn', ['WPS', 'WPS', 'WPS']],
  ['kdocs.cn', ['WPS Docs', '金山文档', '金山文件']],
  ['juejin.cn', ['Juejin', '掘金', '掘金']],
  ['leetcode.cn', ['LeetCode', '力扣', '力扣']],
  ['gitee.com', ['Gitee', 'Gitee', 'Gitee']],
  ['csdn.net', ['CSDN', 'CSDN', 'CSDN']],
  ['v2ex.com', ['V2EX', 'V2EX', 'V2EX']],
  ['12306.cn', ['12306', '铁路 12306', '鐵路 12306']],
  ['boc.cn', ['Bank of China', '中国银行', '中國銀行']],
  ['icbc.com.cn', ['ICBC', '工商银行', '工商銀行']],
  ['cmbchina.com', ['CMB', '招商银行', '招商銀行']],
  ['ccb.com', ['CCB', '建设银行', '建設銀行']],
  ['abchina.com', ['ABC', '农业银行', '農業銀行']],
  ['bankcomm.com', ['BoCom', '交通银行', '交通銀行']],
  ['sf-express.com', ['SF Express', '顺丰速运', '順豐速運']],
  ['amap.com', ['Amap', '高德地图', '高德地圖']],
  ['qiniu.com', ['Qiniu Cloud', '七牛云', '七牛雲']],
  ['upyun.com', ['Upyun', '又拍云', '又拍雲']],
  ['dnspod.cn', ['DNSPod', 'DNSPod', 'DNSPod']],
  ['cnb.cool', ['CNB', 'CNB', 'CNB']]
]);

export function isIPv4(host) {
  const parts = String(host || '').split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

export function isInternalHost(host) {
  if (host === 'localhost') return true;
  const idx = host.lastIndexOf('.');
  return idx >= 0 && INTERNAL_TLDS.has(host.slice(idx + 1));
}

export function extractHostRaw(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  const schemeIdx = trimmed.indexOf('://');
  const withoutScheme = schemeIdx >= 0 ? trimmed.slice(schemeIdx + 3) : trimmed;
  const authority = withoutScheme.split(/[/?#]/)[0].trim();
  const atIdx = authority.lastIndexOf('@');
  const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
  const host = hostPort.startsWith('[')
    ? hostPort.slice(1).split(']')[0]
    : hostPort.split(':')[0];
  return host.trim().replace(/\.+$/, '').toLowerCase();
}

export function normalizeDomainInput(raw) {
  const host = extractHostRaw(raw);
  const check = normalizeExactDomain(host);
  return check.ok ? check.domain : null;
}

export function normalizeDomains(rawList) {
  const out = [];
  const seen = new Set();
  for (const entry of (Array.isArray(rawList) ? rawList : [rawList])) {
    for (const token of String(entry || '').split(/[,;\n\r]/)) {
      const trimmed = token.trim();
      if (!trimmed) continue;
      const norm = normalizeDomainInput(trimmed);
      if (!norm) return null;
      if (!seen.has(norm)) {
        seen.add(norm);
        out.push(norm);
      }
    }
  }
  return out;
}

export function normalizeDomainsLossy(rawList) {
  const out = [];
  const seen = new Set();
  for (const entry of (Array.isArray(rawList) ? rawList : [rawList])) {
    for (const token of String(entry || '').split(/[,;\n\r]/)) {
      const trimmed = token.trim();
      if (!trimmed) continue;
      const norm = normalizeDomainInput(trimmed);
      if (norm && !seen.has(norm)) {
        seen.add(norm);
        out.push(norm);
      }
    }
  }
  return out;
}

function publicSuffixLength(labels) {
  const n = labels.length;
  if (n >= 3 && PUBLIC_SUFFIX_3.has(`${labels[n - 3]}.${labels[n - 2]}.${labels[n - 1]}`)) return 3;
  if (n >= 2 && PUBLIC_SUFFIX_2.has(`${labels[n - 2]}.${labels[n - 1]}`)) return 2;
  return 1;
}

export function isBarePublicSuffix(host) {
  if (host === 'localhost' || isIPv4(host) || isInternalHost(host)) return false;
  const labels = host.split('.');
  return labels.length <= publicSuffixLength(labels);
}

export function registrableDomain(host) {
  const clean = extractHostRaw(host);
  if (!clean || clean === 'localhost' || isIPv4(clean) || isInternalHost(clean)) return clean;
  const labels = clean.split('.');
  const take = publicSuffixLength(labels) + 1;
  if (labels.length <= take) return clean;
  return labels.slice(-take).join('.');
}

export function domainMatchRank(savedDomain, targetHost) {
  const saved = normalizeDomainInput(savedDomain);
  const target = normalizeDomainInput(targetHost);
  if (!saved || !target) return null;
  if (saved === target) return 3;
  if (saved === 'localhost' || target === 'localhost' || isIPv4(saved) || isIPv4(target)) return null;
  if (isBarePublicSuffix(saved)) return null;
  if (target.endsWith(`.${saved}`)) return 2;
  if (!isInternalHost(target) && !isBarePublicSuffix(target) && saved.endsWith(`.${target}`)) return 2;
  if (!isInternalHost(saved) && !isInternalHost(target)) {
    const regSaved = registrableDomain(saved);
    const regTarget = registrableDomain(target);
    if (!isBarePublicSuffix(regSaved) && regSaved === regTarget) return 1;
  }
  return null;
}

export function domainsMatchRank(savedDomains, targetHost) {
  let best = null;
  for (const d of (Array.isArray(savedDomains) ? savedDomains : (savedDomains ? [savedDomains] : []))) {
    const r = domainMatchRank(d, targetHost);
    if (r !== null && (best === null || r > best)) best = r;
  }
  return best;
}

export function suggestPlatformName(rawDomainOrList, localeCode = '') {
  const list = Array.isArray(rawDomainOrList) ? rawDomainOrList : [rawDomainOrList];
  let host = null;
  for (const item of list) {
    for (const tok of String(item || '').split(/[,;\n\r]/)) {
      const n = normalizeDomainInput(tok);
      if (n) { host = n; break; }
    }
    if (host) break;
  }
  if (!host) return null;
  if (host === 'localhost' || isIPv4(host)) return host;

  const rawLocale = String(
    localeCode ||
    (typeof chrome !== 'undefined' && chrome.i18n?.getUILanguage?.()) ||
    (typeof navigator !== 'undefined' && navigator.language) ||
    'en'
  ).toLowerCase();
  const preferZh = rawLocale.startsWith('zh');
  const tradZh = rawLocale.includes('hant') || rawLocale.includes('tw') || rawLocale.includes('hk') || rawLocale.includes('mo');
  const pick = (en, zhHans, zhHant) => (!preferZh ? en : (tradZh ? zhHant : zhHans));

  for (const [dom, en, zhHans, zhHant] of HOST_PLATFORM_ENTRIES) {
    if (host === dom || host.endsWith(`.${dom}`)) return pick(en, zhHans, zhHant);
  }
  const reg = registrableDomain(host);
  const hit = REGISTRABLE_PLATFORM_MAP.get(reg);
  if (hit) return pick(hit[0], hit[1], hit[2]);

  const labels = host.split('.');
  let candidate;
  if (isInternalHost(host)) {
    candidate = labels.slice(0, -1).find((l) => !GENERIC_SUBDOMAINS.has(l)) || labels[0] || host;
  } else {
    const regLabels = reg.split('.');
    const suffixLen = publicSuffixLength(regLabels);
    candidate = regLabels.length > suffixLen ? regLabels[regLabels.length - suffixLen - 1] : (regLabels[0] || host);
  }
  const formatted = candidate
    .split(/[-_]/)
    .filter(Boolean)
    .map((part) => (UPPERCASE_ACRONYMS.has(part) ? part.toUpperCase() : part[0].toUpperCase() + part.slice(1)))
    .join(' ');
  return formatted || null;
}

export function bytesToBase64(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < u8.length; i++) {
    bin += String.fromCharCode(u8[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function randomBytes(n) {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

function uniformInt(maxExclusive) {
  if (maxExclusive <= 1) return 0;
  const range = 0x100000000;
  const limit = range - (range % maxExclusive);
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % maxExclusive;
  }
}

const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '23456789';
const SYMBOLS = '!@#$%^&*-_=+?';

const WORDLIST = [
  'amber', 'anchor', 'apple', 'atlas', 'aurora', 'bamboo', 'beacon', 'breeze',
  'canyon', 'cedar', 'cinder', 'cipher', 'cobalt', 'compass', 'coral', 'crest',
  'delta', 'drift', 'ember', 'falcon', 'fjord', 'flint', 'forest', 'glacier',
  'granite', 'harbor', 'hazel', 'horizon', 'indigo', 'ivory', 'jasper', 'juniper',
  'kayak', 'lantern', 'laurel', 'linden', 'lotus', 'marble', 'meadow', 'meteor',
  'mistral', 'mosaic', 'nebula', 'nectar', 'oasis', 'obsidian', 'olive', 'opal',
  'orbit', 'orchid', 'osprey', 'pebble', 'phoenix', 'pine', 'prism', 'quartz',
  'quill', 'raven', 'redwood', 'ridge', 'river', 'saffron', 'sierra', 'silver',
  'solstice', 'spruce', 'summit', 'timber', 'topaz', 'trident', 'tundra', 'velvet',
  'verbena', 'voyager', 'walnut', 'willow', 'zenith', 'zephyr'
];

export function generateWebCryptoPassword({ mode = 'random', length = 22, includeSymbols = true, wordCount = 4 } = {}) {
  if (mode === 'passphrase') {
    const count = Math.min(10, Math.max(4, Number(wordCount) || 4));
    const parts = [];
    for (let i = 0; i < count; i++) {
      parts.push(WORDLIST[uniformInt(WORDLIST.length)]);
    }
    let digits = '';
    for (let i = 0; i < 4; i++) digits += String(uniformInt(10));
    const sym = SYMBOLS[uniformInt(SYMBOLS.length)];
    parts.push(digits + sym);
    return parts.join('-');
  }

  const len = Math.min(64, Math.max(12, Number(length) || 22));
  const pool = UPPER + LOWER + DIGITS + (includeSymbols ? SYMBOLS : '');
  const chars = [
    UPPER[uniformInt(UPPER.length)],
    LOWER[uniformInt(LOWER.length)],
    DIGITS[uniformInt(DIGITS.length)]
  ];
  if (includeSymbols) chars.push(SYMBOLS[uniformInt(SYMBOLS.length)]);
  while (chars.length < len) {
    chars.push(pool[uniformInt(pool.length)]);
  }
  // Fisher-Yates shuffle with unbiased CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = uniformInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

export function decodeBase32(input) {
  const cleaned = String(input || '').toUpperCase().replace(/[\s=-]/g, '');
  if (!cleaned) return null;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const out = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < cleaned.length; i++) {
    const val = alphabet.indexOf(cleaned[i]);
    if (val === -1) return null;
    buffer = (buffer << 5) | val;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >>> bits) & 0xff);
    }
  }
  if (out.length < 10 || out.length > 128) return null;
  return new Uint8Array(out);
}

export function encodeBase32(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (u8.length < 10 || u8.length > 128) return null;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < u8.length; i++) {
    buffer = (buffer << 8) | u8[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += alphabet[(buffer >>> bits) & 31];
    }
  }
  if (bits > 0) {
    out += alphabet[(buffer << (5 - bits)) & 31];
  }
  return out;
}

function readPbVarint(data, state) {
  let result = 0;
  let shift = 0;
  while (shift < 35 && state.pos < data.length) {
    const b = data[state.pos++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return result >>> 0;
    shift += 7;
  }
  return null;
}

function readPbBytes(data, state) {
  const len = readPbVarint(data, state);
  if (len === null || state.pos + len > data.length) return null;
  const slice = data.subarray(state.pos, state.pos + len);
  state.pos += len;
  return slice;
}

function splitOtpLabel(label) {
  const clean = String(label || '').trim();
  if (!clean) return { issuer: null, account: null };
  const idx = clean.indexOf(':');
  if (idx >= 0) {
    const iss = clean.slice(0, idx).trim();
    const acc = clean.slice(idx + 1).trim();
    return { issuer: iss || null, account: acc || null };
  }
  return { issuer: null, account: clean };
}

function parseGoogleMigrationUri(uri) {
  let url;
  try {
    url = new URL(uri);
  } catch {
    return null;
  }
  const dataParam = url.searchParams.get('data');
  if (!dataParam) return null;
  let payload;
  try {
    const norm = dataParam.replace(/-/g, '+').replace(/_/g, '/').replace(/\s/g, '');
    payload = base64ToBytes(norm);
  } catch {
    return null;
  }
  const st = { pos: 0 };
  while (st.pos < payload.length) {
    const tag = readPbVarint(payload, st);
    if (tag === null) break;
    const field = tag >>> 3;
    const wire = tag & 7;
    if (field === 1 && wire === 2) {
      const entry = readPbBytes(payload, st);
      if (!entry) break;
      const est = { pos: 0 };
      let secretRaw = null;
      let name = null;
      let issuer = null;
      let algorithm = 'SHA1';
      let digits = 6;
      let otpType = 2;
      while (est.pos < entry.length) {
        const etag = readPbVarint(entry, est);
        if (etag === null) break;
        const ef = etag >>> 3;
        const ew = etag & 7;
        if (ef === 1 && ew === 2) secretRaw = readPbBytes(entry, est);
        else if (ef === 2 && ew === 2) {
          const b = readPbBytes(entry, est);
          if (b) name = new TextDecoder().decode(b).trim() || null;
        } else if (ef === 3 && ew === 2) {
          const b = readPbBytes(entry, est);
          if (b) issuer = new TextDecoder().decode(b).trim() || null;
        } else if (ef === 4 && ew === 0) {
          const v = readPbVarint(entry, est);
          if (v === 2) algorithm = 'SHA256';
          else if (v !== 0 && v !== 1) return null;
        } else if (ef === 5 && ew === 0) {
          const v = readPbVarint(entry, est);
          if (v === 2) digits = 8;
        } else if (ef === 6 && ew === 0) {
          otpType = readPbVarint(entry, est) ?? 2;
        } else if (ew === 0) {
          readPbVarint(entry, est);
        } else if (ew === 2) {
          readPbBytes(entry, est);
        } else if (ew === 1) {
          est.pos += 8;
        } else if (ew === 5) {
          est.pos += 4;
        } else {
          break;
        }
      }
      if (otpType !== 1 && secretRaw) {
        const secret = encodeBase32(secretRaw);
        if (secret) {
          const lbl = splitOtpLabel(name);
          return { secret, issuer: issuer || lbl.issuer, account: lbl.account, algorithm, period: 30, digits };
        }
      }
    } else if (wire === 0) {
      readPbVarint(payload, st);
    } else if (wire === 2) {
      readPbBytes(payload, st);
    } else if (wire === 1) {
      st.pos += 8;
    } else if (wire === 5) {
      st.pos += 4;
    } else {
      break;
    }
  }
  return null;
}

/**
 * Parses an OTP secret from:
 * - `otpauth://totp/...` URI (standalone or embedded inside pasted text)
 * - `otpauth-migration://offline?data=...` (Google Authenticator export QR)
 * - Raw RFC 4648 Base32 secret (case-insensitive, spaces/hyphens allowed)
 */
export function parseOtpInput(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed || trimmed.length > 4096) return null;

  const otpauthMatch = trimmed.match(/otpauth:\/\/[^\s"'<>)\]]+/i);
  if (otpauthMatch) {
    const uri = otpauthMatch[0];
    if (!uri.toLowerCase().startsWith('otpauth://totp/')) return null;
    let parsed;
    try {
      parsed = new URL(uri);
    } catch {
      return null;
    }
    const rawSecret = parsed.searchParams.get('secret') || '';
    if (!decodeBase32(rawSecret)) return null;
    const secret = rawSecret.toUpperCase().replace(/[\s=-]/g, '');
    const algRaw = (parsed.searchParams.get('algorithm') || 'SHA1').toUpperCase();
    if (algRaw !== 'SHA1' && algRaw !== 'SHA-1' && algRaw !== 'SHA256' && algRaw !== 'SHA-256') return null;
    const algorithm = algRaw.includes('256') ? 'SHA256' : 'SHA1';
    const period = Number(parsed.searchParams.get('period') || 30);
    if (!Number.isInteger(period) || period < 1 || period > 300) return null;
    const digits = Number(parsed.searchParams.get('digits') || 6);
    if (digits !== 6 && digits !== 8) return null;

    const labelDecoded = decodeURIComponent(parsed.pathname.replace(/^\/+/, ''));
    const lbl = splitOtpLabel(labelDecoded);
    const qIssuer = (parsed.searchParams.get('issuer') || '').trim() || null;
    return { secret, issuer: qIssuer || lbl.issuer, account: lbl.account, algorithm, period, digits };
  }

  const migMatch = trimmed.match(/otpauth-migration:\/\/[^\s"'<>)\]]+/i);
  if (migMatch) {
    return parseGoogleMigrationUri(migMatch[0]);
  }

  if (!decodeBase32(trimmed)) return null;
  const secret = trimmed.toUpperCase().replace(/[\s=-]/g, '');
  return { secret, issuer: null, account: null, algorithm: 'SHA1', period: 30, digits: 6 };
}

export async function computeWebCryptoTotp(secretOrUri, nowUnixSecs = Math.floor(Date.now() / 1000), period = 30) {
  const parsed = parseOtpInput(secretOrUri);
  if (!parsed) return null;
  const keyBytes = decodeBase32(parsed.secret);
  if (!keyBytes) return null;
  const effPeriod = parsed.period || period;
  const hashName = parsed.algorithm === 'SHA256' ? 'SHA-256' : 'SHA-1';
  const counter = Math.floor(nowUnixSecs / effPeriod);
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);

  const hmacKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: hashName },
    false,
    ['sign']
  );
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, counterBuf));
  const offset = sig[sig.length - 1] & 0x0f;
  const binary =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  const mod = parsed.digits === 8 ? 100_000_000 : 1_000_000;
  const digits = String(binary % mod).padStart(parsed.digits || 6, '0');
  const remaining = effPeriod - (nowUnixSecs % effPeriod);
  return { digits, remaining };
}

function defaultDbPort(engine) {
  const lower = String(engine || '').trim().toLowerCase();
  if (lower.includes('mysql') || lower.includes('maria')) return '3306';
  if (lower.includes('redis')) return '6379';
  if (lower.includes('mongo')) return '27017';
  return '5432';
}

function splitHostPort(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return { host: '', port: '' };
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx > 0) {
      const h = trimmed.slice(1, closeIdx);
      const after = trimmed.slice(closeIdx + 1);
      if (after.startsWith(':')) {
        const p = after.slice(1);
        if (/^\d{1,5}$/.test(p)) return { host: h, port: p };
      }
      return { host: h, port: '' };
    }
  }
  const colons = trimmed.split(':').length - 1;
  if (colons === 1) {
    const idx = trimmed.lastIndexOf(':');
    const h = trimmed.slice(0, idx).trim();
    const p = trimmed.slice(idx + 1).trim();
    if (/^\d{1,5}$/.test(p)) return { host: h, port: p };
  }
  return { host: trimmed, port: '' };
}

function safePercentDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export function formatServerAddress(meta = {}, resolvedEndpoint = null) {
  if (resolvedEndpoint) {
    const h = String(resolvedEndpoint.host || '').trim();
    if (!h) return '';
    const p = String(resolvedEndpoint.port || '').trim();
    if (!p || p === '22') return h;
    const uriHost = String(resolvedEndpoint.uriHost || h).trim();
    return `${uriHost}:${p}`;
  }
  const h = String(meta?.host || '').trim();
  if (!h) return '';
  const p = String(meta?.port || '').trim();
  if (!p || p === '22') return h;
  return h.includes(':') && !h.startsWith('[') ? `[${h}]:${p}` : `${h}:${p}`;
}

export function parseServerAddress(baseMeta = {}, raw = '', currentUsername = '') {
  let resolvedUser = String(currentUsername || '').trim();
  let s = String(raw || '').trim();
  if (s.toLowerCase().startsWith('ssh://')) s = s.slice(6);
  const slashIdx = s.indexOf('/');
  if (slashIdx >= 0) s = s.slice(0, slashIdx);
  const atIdx = s.lastIndexOf('@');
  if (atIdx >= 0) {
    const u = s.slice(0, atIdx).trim();
    if (!resolvedUser && u) resolvedUser = u;
    s = s.slice(atIdx + 1);
  }
  const { host, port } = splitHostPort(s);
  return {
    meta: { ...baseMeta, host, port: host ? (port || '22') : '' },
    username: resolvedUser
  };
}

export function formatDatabaseAddress(meta = {}, resolvedEndpoint = null) {
  const db = String(
    resolvedEndpoint && resolvedEndpoint.databaseName !== undefined
      ? resolvedEndpoint.databaseName
      : (meta?.databaseName || '')
  ).trim();
  if (resolvedEndpoint) {
    const uriHost = String(resolvedEndpoint.uriHost || resolvedEndpoint.host || '').trim();
    if (!uriHost) return '';
    const p = String(resolvedEndpoint.port || '').trim();
    const hostPart = p ? `${uriHost}:${p}` : uriHost;
    return db ? `${hostPart}/${db}` : hostPart;
  }
  const h = String(meta?.host || '').trim();
  if (!h) return '';
  const p = String(meta?.port || '').trim();
  const hostPart = p ? (h.includes(':') && !h.startsWith('[') ? `[${h}]:${p}` : `${h}:${p}`) : h;
  return db ? `${hostPart}/${db}` : hostPart;
}

export function parseDatabaseAddress(
  baseMeta = {},
  raw = '',
  selectedEngine = '',
  currentUsername = '',
  currentPassword = ''
) {
  const meta = { ...baseMeta };
  let engine = String(selectedEngine || '').trim() || String(meta.dbEngine || '').trim();
  let resolvedUser = String(currentUsername || '').trim();
  let resolvedPass = String(currentPassword || '');
  let s = String(raw || '').trim();

  const schemeIdx = s.indexOf('://');
  if (schemeIdx >= 0) {
    const scheme = s.slice(0, schemeIdx).toLowerCase();
    if (scheme.startsWith('postgres')) engine = 'PostgreSQL';
    else if (scheme.startsWith('mysql') || scheme.startsWith('maria')) engine = 'MySQL';
    else if (scheme.startsWith('redis')) {
      engine = 'Redis';
      if (scheme === 'rediss' && !meta.sslMode) meta.sslMode = 'require';
    } else if (scheme.startsWith('mongo')) engine = 'MongoDB';
    s = s.slice(schemeIdx + 3);
  }

  const qIdx = s.indexOf('?');
  if (qIdx >= 0) {
    const query = s.slice(qIdx + 1);
    s = s.slice(0, qIdx);
    for (const pair of query.split('&')) {
      const eq = pair.indexOf('=');
      if (eq <= 0) continue;
      const k = pair.slice(0, eq).toLowerCase();
      const v = safePercentDecode(pair.slice(eq + 1));
      if (k === 'sslmode' && v) meta.sslMode = v;
      else if ((k === 'ssl' || k === 'tls') && (v.toLowerCase() === 'true' || v === '1') && !meta.sslMode) {
        meta.sslMode = 'require';
      }
    }
  }

  let dbName = '';
  const slashIdx = s.indexOf('/');
  if (slashIdx >= 0) {
    dbName = s.slice(slashIdx + 1).trim().replace(/^\/+|\/+$/g, '');
    s = s.slice(0, slashIdx);
  }

  const atIdx = s.lastIndexOf('@');
  if (atIdx >= 0) {
    const userInfo = s.slice(0, atIdx);
    s = s.slice(atIdx + 1);
    const colonIdx = userInfo.indexOf(':');
    if (colonIdx >= 0) {
      const u = safePercentDecode(userInfo.slice(0, colonIdx));
      const pw = safePercentDecode(userInfo.slice(colonIdx + 1));
      if (!resolvedUser && u) resolvedUser = u;
      if (!resolvedPass && pw) resolvedPass = pw;
    } else {
      const u = safePercentDecode(userInfo);
      if (!resolvedUser && u) resolvedUser = u;
    }
  }

  const { host, port } = splitHostPort(s);
  if (!engine) {
    if (port === '3306') engine = 'MySQL';
    else if (port === '6379') engine = 'Redis';
    else if (port === '27017') engine = 'MongoDB';
    else if (port === '5432') engine = 'PostgreSQL';
  }
  meta.dbEngine = engine;
  meta.host = host;
  meta.port = !host ? '' : (port || (engine ? defaultDbPort(engine) : ''));
  meta.databaseName = dbName;
  return { meta, username: resolvedUser, password: resolvedPass };
}

// A passkey belongs to the independent WebAuthn picker. Older desktop versions
// may omit hasPassword, so keep their existing login choices available.
export function accountsForFill(accounts, otpOnly) {
  return (accounts || []).filter(account => otpOnly ? account.hasTotp : account.hasPassword !== false);
}
