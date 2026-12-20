//! Shared offline domain normalization, safe subdomain/eTLD+1 matching, and platform name inference.
//!
//! Security invariants:
//! - 100% offline: never makes network requests or leaks user domains.
//! - Rejects non-ASCII homographs, Punycode (`xn--`), and malformed labels.
//! - Matches exact domains (rank 3), direct parent/subdomains (rank 2), and same registrable
//!   domain (`eTLD+1`, rank 1) while strictly isolating:
//!   - multi-tenant public suffixes (`github.io`, `vercel.app`, `pages.dev`, `amazonaws.com`, ...)
//!   - country-code 2nd-level suffixes (`com.cn`, `co.uk`, `co.jp`, ...)
//!   - IPv4 addresses and `localhost` (exact match only)
//!   - internal/LAN suffixes (`.local`, `.lan`, `.internal`, `.arpa`, ...) against sibling leaks

/// Public suffixes of length 3 (`a.b.c`) where each customer owns `tenant.a.b.c`.
const PUBLIC_SUFFIX_3: &[&str] = &[
    "s3.amazonaws.com",
    "cloudapp.azure.com",
    "obs.myhuaweicloud.com",
];

/// Common 2-label public suffixes (ccSLDs + multi-tenant cloud/hosting platforms).
const PUBLIC_SUFFIX_2: &[&str] = &[
    // China / HK / TW / MO
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
    "bj.cn", "sh.cn", "gd.cn", "zj.cn", "js.cn", "sc.cn", "hk.cn", "mo.cn", "tw.cn",
    "com.hk", "org.hk", "edu.hk", "gov.hk", "net.hk", "idv.hk",
    "com.tw", "org.tw", "edu.tw", "gov.tw", "net.tw", "idv.tw",
    "com.mo", "gov.mo",
    // UK / Europe
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "com.pl", "net.pl", "org.pl", "com.ru", "org.ru", "net.ru", "com.ua", "org.ua",
    "com.tr", "org.tr", "gov.tr", "edu.tr", "eu.org",
    // Japan / Korea / Asia-Pacific
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp", "lg.jp",
    "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr", "re.kr", "pe.kr",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    "com.sg", "org.sg", "edu.sg", "gov.sg",
    "com.my", "org.my", "edu.my", "gov.my",
    "co.th", "or.th", "ac.th", "go.th",
    "co.id", "or.id", "ac.id", "go.id",
    "com.vn", "org.vn", "edu.vn", "gov.vn",
    "com.ph", "org.ph", "edu.ph", "gov.ph",
    "co.in", "net.in", "org.in", "ac.in", "gov.in", "res.in",
    // Americas / Middle East / Africa
    "com.br", "org.br", "net.br", "gov.br", "edu.br",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "com.ar", "org.ar", "gov.ar",
    "com.co", "co.za", "org.za", "gov.za", "ac.za",
    "co.il", "org.il", "ac.il", "gov.il",
    // Multi-tenant hosting / cloud / SaaS (must never cross-match tenants)
    "github.io", "gitlab.io", "bitbucket.io",
    "pages.dev", "workers.dev", "vercel.app", "netlify.app",
    "web.app", "firebaseapp.com", "appspot.com",
    "herokuapp.com", "fly.dev", "onrender.com", "railway.app",
    "azurewebsites.net", "cloudfront.net", "amazonaws.com",
    "aliyuncs.com", "myqcloud.com",
    "blogspot.com", "wordpress.com", "tumblr.com", "substack.com", "medium.com",
    "notion.site", "myshopify.com", "squarespace.com", "wixsite.com", "webflow.io",
    "pythonanywhere.com", "replit.app", "repl.co", "glitch.me", "surge.sh",
    "ddns.net", "duckdns.org", "synology.me", "quickconnect.to",
];

const INTERNAL_TLDS: &[&str] = &[
    "localhost", "local", "lan", "internal", "home", "arpa", "localdomain", "corp", "intranet",
];

const GENERIC_SUBDOMAINS: &[&str] = &[
    "www", "m", "wap", "mobile", "login", "signin", "sign-in", "auth", "sso", "oauth",
    "id", "ids", "account", "accounts", "passport", "my", "app", "apps", "portal",
    "console", "dash", "dashboard", "admin", "manage", "mail", "webmail", "web",
    "secure", "connect", "member", "user", "users", "cloud", "home", "open", "api",
];

const UPPERCASE_ACRONYMS: &[&str] = &[
    "nas", "vpn", "ssh", "api", "erp", "crm", "oa", "hr", "dns", "sso", "cdn",
    "aws", "gcp", "ibm", "qq", "jd", "wps", "icbc", "ccb", "abc", "boc", "cmb",
    "psbc", "cms", "ci", "cd", "k8s", "db", "sql", "ai", "ml", "ui", "ux", "id",
];

struct PlatformEntry {
    domain: &'static str,
    en: &'static str,
    zh_hans: &'static str,
    zh_hant: &'static str,
}

/// Specific host/subdomain overrides checked before registrable domain lookup.
const HOST_PLATFORM_ENTRIES: &[PlatformEntry] = &[
    PlatformEntry { domain: "aws.amazon.com", en: "AWS", zh_hans: "AWS", zh_hant: "AWS" },
    PlatformEntry { domain: "console.aws.amazon.com", en: "AWS", zh_hans: "AWS", zh_hant: "AWS" },
    PlatformEntry { domain: "signin.aws.amazon.com", en: "AWS", zh_hans: "AWS", zh_hant: "AWS" },
    PlatformEntry { domain: "cloud.tencent.com", en: "Tencent Cloud", zh_hans: "腾讯云", zh_hant: "騰訊雲" },
    PlatformEntry { domain: "mp.weixin.qq.com", en: "WeChat", zh_hans: "微信公众平台", zh_hant: "微信公眾平台" },
    PlatformEntry { domain: "wx.qq.com", en: "WeChat", zh_hans: "微信", zh_hant: "微信" },
    PlatformEntry { domain: "work.weixin.qq.com", en: "WeCom", zh_hans: "企业微信", zh_hant: "企業微信" },
    PlatformEntry { domain: "pay.weixin.qq.com", en: "WeChat Pay", zh_hans: "微信支付", zh_hant: "微信支付" },
    PlatformEntry { domain: "exmail.qq.com", en: "Tencent Exmail", zh_hans: "腾讯企业邮", zh_hant: "騰訊企業郵" },
    PlatformEntry { domain: "mail.qq.com", en: "QQ Mail", zh_hans: "QQ 邮箱", zh_hant: "QQ 郵箱" },
    PlatformEntry { domain: "mail.google.com", en: "Gmail", zh_hans: "Gmail", zh_hant: "Gmail" },
    PlatformEntry { domain: "cloud.google.com", en: "Google Cloud", zh_hans: "Google Cloud", zh_hant: "Google Cloud" },
    PlatformEntry { domain: "music.163.com", en: "NetEase Cloud Music", zh_hans: "网易云音乐", zh_hant: "網易雲音樂" },
    PlatformEntry { domain: "mail.163.com", en: "NetEase Mail", zh_hans: "网易邮箱", zh_hant: "網易郵箱" },
    PlatformEntry { domain: "portal.azure.com", en: "Microsoft Azure", zh_hans: "Microsoft Azure", zh_hant: "Microsoft Azure" },
];

/// Registrable-domain platform dictionary (100% offline).
const REGISTRABLE_PLATFORM_ENTRIES: &[PlatformEntry] = &[
    // Global tech & developer
    PlatformEntry { domain: "apple.com", en: "Apple", zh_hans: "Apple", zh_hant: "Apple" },
    PlatformEntry { domain: "icloud.com", en: "Apple", zh_hans: "Apple", zh_hant: "Apple" },
    PlatformEntry { domain: "me.com", en: "Apple", zh_hans: "Apple", zh_hant: "Apple" },
    PlatformEntry { domain: "github.com", en: "GitHub", zh_hans: "GitHub", zh_hant: "GitHub" },
    PlatformEntry { domain: "gitlab.com", en: "GitLab", zh_hans: "GitLab", zh_hant: "GitLab" },
    PlatformEntry { domain: "bitbucket.org", en: "Bitbucket", zh_hans: "Bitbucket", zh_hant: "Bitbucket" },
    PlatformEntry { domain: "google.com", en: "Google", zh_hans: "Google", zh_hant: "Google" },
    PlatformEntry { domain: "gmail.com", en: "Google", zh_hans: "Google", zh_hant: "Google" },
    PlatformEntry { domain: "youtube.com", en: "YouTube", zh_hans: "YouTube", zh_hant: "YouTube" },
    PlatformEntry { domain: "microsoft.com", en: "Microsoft", zh_hans: "Microsoft", zh_hant: "Microsoft" },
    PlatformEntry { domain: "live.com", en: "Microsoft", zh_hans: "Microsoft", zh_hant: "Microsoft" },
    PlatformEntry { domain: "outlook.com", en: "Microsoft", zh_hans: "Microsoft", zh_hant: "Microsoft" },
    PlatformEntry { domain: "office.com", en: "Microsoft", zh_hans: "Microsoft", zh_hant: "Microsoft" },
    PlatformEntry { domain: "microsoftonline.com", en: "Microsoft", zh_hans: "Microsoft", zh_hant: "Microsoft" },
    PlatformEntry { domain: "azure.com", en: "Microsoft Azure", zh_hans: "Microsoft Azure", zh_hant: "Microsoft Azure" },
    PlatformEntry { domain: "amazon.com", en: "Amazon", zh_hans: "Amazon", zh_hant: "Amazon" },
    PlatformEntry { domain: "amazon.cn", en: "Amazon", zh_hans: "亚马逊", zh_hant: "亞馬遜" },
    PlatformEntry { domain: "amazon.co.jp", en: "Amazon", zh_hans: "Amazon", zh_hant: "Amazon" },
    PlatformEntry { domain: "cloudflare.com", en: "Cloudflare", zh_hans: "Cloudflare", zh_hant: "Cloudflare" },
    PlatformEntry { domain: "openai.com", en: "OpenAI", zh_hans: "OpenAI", zh_hant: "OpenAI" },
    PlatformEntry { domain: "chatgpt.com", en: "ChatGPT", zh_hans: "ChatGPT", zh_hant: "ChatGPT" },
    PlatformEntry { domain: "anthropic.com", en: "Anthropic", zh_hans: "Anthropic", zh_hant: "Anthropic" },
    PlatformEntry { domain: "claude.ai", en: "Claude", zh_hans: "Claude", zh_hant: "Claude" },
    PlatformEntry { domain: "deepseek.com", en: "DeepSeek", zh_hans: "DeepSeek", zh_hant: "DeepSeek" },
    PlatformEntry { domain: "huggingface.co", en: "Hugging Face", zh_hans: "Hugging Face", zh_hant: "Hugging Face" },
    PlatformEntry { domain: "cursor.com", en: "Cursor", zh_hans: "Cursor", zh_hant: "Cursor" },
    PlatformEntry { domain: "figma.com", en: "Figma", zh_hans: "Figma", zh_hant: "Figma" },
    PlatformEntry { domain: "notion.so", en: "Notion", zh_hans: "Notion", zh_hant: "Notion" },
    PlatformEntry { domain: "notion.com", en: "Notion", zh_hans: "Notion", zh_hant: "Notion" },
    PlatformEntry { domain: "dropbox.com", en: "Dropbox", zh_hans: "Dropbox", zh_hant: "Dropbox" },
    PlatformEntry { domain: "slack.com", en: "Slack", zh_hans: "Slack", zh_hant: "Slack" },
    PlatformEntry { domain: "discord.com", en: "Discord", zh_hans: "Discord", zh_hant: "Discord" },
    PlatformEntry { domain: "linear.app", en: "Linear", zh_hans: "Linear", zh_hant: "Linear" },
    PlatformEntry { domain: "vercel.com", en: "Vercel", zh_hans: "Vercel", zh_hant: "Vercel" },
    PlatformEntry { domain: "netlify.com", en: "Netlify", zh_hans: "Netlify", zh_hant: "Netlify" },
    PlatformEntry { domain: "supabase.com", en: "Supabase", zh_hans: "Supabase", zh_hant: "Supabase" },
    PlatformEntry { domain: "stripe.com", en: "Stripe", zh_hans: "Stripe", zh_hant: "Stripe" },
    PlatformEntry { domain: "paypal.com", en: "PayPal", zh_hans: "PayPal", zh_hant: "PayPal" },
    PlatformEntry { domain: "x.com", en: "X", zh_hans: "X", zh_hant: "X" },
    PlatformEntry { domain: "twitter.com", en: "X", zh_hans: "X", zh_hant: "X" },
    PlatformEntry { domain: "facebook.com", en: "Facebook", zh_hans: "Facebook", zh_hant: "Facebook" },
    PlatformEntry { domain: "instagram.com", en: "Instagram", zh_hans: "Instagram", zh_hant: "Instagram" },
    PlatformEntry { domain: "linkedin.com", en: "LinkedIn", zh_hans: "LinkedIn", zh_hant: "LinkedIn" },
    PlatformEntry { domain: "reddit.com", en: "Reddit", zh_hans: "Reddit", zh_hant: "Reddit" },
    PlatformEntry { domain: "steampowered.com", en: "Steam", zh_hans: "Steam", zh_hant: "Steam" },
    PlatformEntry { domain: "steamcommunity.com", en: "Steam", zh_hans: "Steam", zh_hant: "Steam" },
    PlatformEntry { domain: "spotify.com", en: "Spotify", zh_hans: "Spotify", zh_hant: "Spotify" },
    PlatformEntry { domain: "netflix.com", en: "Netflix", zh_hans: "Netflix", zh_hant: "Netflix" },
    PlatformEntry { domain: "zoom.us", en: "Zoom", zh_hans: "Zoom", zh_hant: "Zoom" },
    PlatformEntry { domain: "atlassian.com", en: "Atlassian", zh_hans: "Atlassian", zh_hant: "Atlassian" },
    PlatformEntry { domain: "docker.com", en: "Docker", zh_hans: "Docker", zh_hant: "Docker" },
    PlatformEntry { domain: "npmjs.com", en: "npm", zh_hans: "npm", zh_hant: "npm" },
    PlatformEntry { domain: "pypi.org", en: "PyPI", zh_hans: "PyPI", zh_hant: "PyPI" },
    PlatformEntry { domain: "crates.io", en: "crates.io", zh_hans: "crates.io", zh_hant: "crates.io" },
    PlatformEntry { domain: "digitalocean.com", en: "DigitalOcean", zh_hans: "DigitalOcean", zh_hant: "DigitalOcean" },
    PlatformEntry { domain: "hetzner.com", en: "Hetzner", zh_hans: "Hetzner", zh_hant: "Hetzner" },
    PlatformEntry { domain: "linode.com", en: "Linode", zh_hans: "Linode", zh_hant: "Linode" },
    PlatformEntry { domain: "vultr.com", en: "Vultr", zh_hans: "Vultr", zh_hant: "Vultr" },
    PlatformEntry { domain: "oracle.com", en: "Oracle", zh_hans: "Oracle", zh_hant: "Oracle" },
    PlatformEntry { domain: "ibm.com", en: "IBM", zh_hans: "IBM", zh_hant: "IBM" },
    PlatformEntry { domain: "salesforce.com", en: "Salesforce", zh_hans: "Salesforce", zh_hant: "Salesforce" },
    PlatformEntry { domain: "shopify.com", en: "Shopify", zh_hans: "Shopify", zh_hant: "Shopify" },
    PlatformEntry { domain: "twilio.com", en: "Twilio", zh_hans: "Twilio", zh_hant: "Twilio" },
    PlatformEntry { domain: "sentry.io", en: "Sentry", zh_hans: "Sentry", zh_hant: "Sentry" },
    PlatformEntry { domain: "datadoghq.com", en: "Datadog", zh_hans: "Datadog", zh_hant: "Datadog" },
    PlatformEntry { domain: "tailscale.com", en: "Tailscale", zh_hans: "Tailscale", zh_hant: "Tailscale" },
    PlatformEntry { domain: "synology.com", en: "Synology", zh_hans: "群晖 Synology", zh_hant: "群暉 Synology" },
    PlatformEntry { domain: "1password.com", en: "1Password", zh_hans: "1Password", zh_hant: "1Password" },
    PlatformEntry { domain: "bitwarden.com", en: "Bitwarden", zh_hans: "Bitwarden", zh_hant: "Bitwarden" },
    PlatformEntry { domain: "proton.me", en: "Proton", zh_hans: "Proton", zh_hant: "Proton" },
    PlatformEntry { domain: "protonmail.com", en: "Proton", zh_hans: "Proton", zh_hant: "Proton" },
    PlatformEntry { domain: "fastmail.com", en: "Fastmail", zh_hans: "Fastmail", zh_hant: "Fastmail" },
    PlatformEntry { domain: "namecheap.com", en: "Namecheap", zh_hans: "Namecheap", zh_hant: "Namecheap" },
    PlatformEntry { domain: "godaddy.com", en: "GoDaddy", zh_hans: "GoDaddy", zh_hant: "GoDaddy" },
    PlatformEntry { domain: "porkbun.com", en: "Porkbun", zh_hans: "Porkbun", zh_hant: "Porkbun" },
    PlatformEntry { domain: "jetbrains.com", en: "JetBrains", zh_hans: "JetBrains", zh_hant: "JetBrains" },
    PlatformEntry { domain: "adobe.com", en: "Adobe", zh_hans: "Adobe", zh_hant: "Adobe" },
    PlatformEntry { domain: "canva.com", en: "Canva", zh_hans: "Canva", zh_hant: "Canva" },
    PlatformEntry { domain: "miro.com", en: "Miro", zh_hans: "Miro", zh_hant: "Miro" },
    PlatformEntry { domain: "airtable.com", en: "Airtable", zh_hans: "Airtable", zh_hant: "Airtable" },
    PlatformEntry { domain: "trello.com", en: "Trello", zh_hans: "Trello", zh_hant: "Trello" },
    PlatformEntry { domain: "playstation.com", en: "PlayStation", zh_hans: "PlayStation", zh_hant: "PlayStation" },
    PlatformEntry { domain: "nintendo.com", en: "Nintendo", zh_hans: "Nintendo", zh_hant: "Nintendo" },
    PlatformEntry { domain: "xbox.com", en: "Xbox", zh_hans: "Xbox", zh_hant: "Xbox" },
    PlatformEntry { domain: "epicgames.com", en: "Epic Games", zh_hans: "Epic Games", zh_hant: "Epic Games" },
    PlatformEntry { domain: "twitch.tv", en: "Twitch", zh_hans: "Twitch", zh_hant: "Twitch" },
    PlatformEntry { domain: "tiktok.com", en: "TikTok", zh_hans: "TikTok", zh_hant: "TikTok" },
    PlatformEntry { domain: "airbnb.com", en: "Airbnb", zh_hans: "Airbnb", zh_hant: "Airbnb" },
    PlatformEntry { domain: "uber.com", en: "Uber", zh_hans: "Uber", zh_hant: "Uber" },
    PlatformEntry { domain: "ebay.com", en: "eBay", zh_hans: "eBay", zh_hant: "eBay" },
    PlatformEntry { domain: "wikipedia.org", en: "Wikipedia", zh_hans: "维基百科", zh_hant: "維基百科" },
    PlatformEntry { domain: "telegram.org", en: "Telegram", zh_hans: "Telegram", zh_hant: "Telegram" },
    PlatformEntry { domain: "whatsapp.com", en: "WhatsApp", zh_hans: "WhatsApp", zh_hant: "WhatsApp" },
    PlatformEntry { domain: "line.me", en: "LINE", zh_hans: "LINE", zh_hant: "LINE" },
    PlatformEntry { domain: "rakuten.co.jp", en: "Rakuten", zh_hans: "乐天 Rakuten", zh_hant: "樂天 Rakuten" },
    PlatformEntry { domain: "yahoo.com", en: "Yahoo", zh_hans: "Yahoo", zh_hant: "Yahoo" },
    PlatformEntry { domain: "yahoo.co.jp", en: "Yahoo! JAPAN", zh_hans: "Yahoo! JAPAN", zh_hant: "Yahoo! JAPAN" },
    PlatformEntry { domain: "yandex.ru", en: "Yandex", zh_hans: "Yandex", zh_hant: "Yandex" },
    PlatformEntry { domain: "vk.com", en: "VK", zh_hans: "VK", zh_hant: "VK" },
    PlatformEntry { domain: "stackoverflow.com", en: "Stack Overflow", zh_hans: "Stack Overflow", zh_hant: "Stack Overflow" },
    PlatformEntry { domain: "leetcode.com", en: "LeetCode", zh_hans: "LeetCode", zh_hant: "LeetCode" },
    // Chinese platforms & cloud/dev
    PlatformEntry { domain: "aliyun.com", en: "Alibaba Cloud", zh_hans: "阿里云", zh_hant: "阿里雲" },
    PlatformEntry { domain: "alibabacloud.com", en: "Alibaba Cloud", zh_hans: "阿里云", zh_hant: "阿里雲" },
    PlatformEntry { domain: "alibaba.com", en: "Alibaba", zh_hans: "阿里巴巴", zh_hant: "阿里巴巴" },
    PlatformEntry { domain: "1688.com", en: "1688", zh_hans: "1688", zh_hant: "1688" },
    PlatformEntry { domain: "taobao.com", en: "Taobao", zh_hans: "淘宝", zh_hant: "淘寶" },
    PlatformEntry { domain: "tmall.com", en: "Tmall", zh_hans: "天猫", zh_hant: "天貓" },
    PlatformEntry { domain: "alipay.com", en: "Alipay", zh_hans: "支付宝", zh_hant: "支付寶" },
    PlatformEntry { domain: "dingtalk.com", en: "DingTalk", zh_hans: "钉钉", zh_hant: "釘釘" },
    PlatformEntry { domain: "yuque.com", en: "Yuque", zh_hans: "语雀", zh_hant: "語雀" },
    PlatformEntry { domain: "qq.com", en: "QQ", zh_hans: "QQ", zh_hant: "QQ" },
    PlatformEntry { domain: "tencent.com", en: "Tencent", zh_hans: "腾讯", zh_hant: "騰訊" },
    PlatformEntry { domain: "wechat.com", en: "WeChat", zh_hans: "微信", zh_hant: "微信" },
    PlatformEntry { domain: "jd.com", en: "JD.com", zh_hans: "京东", zh_hant: "京東" },
    PlatformEntry { domain: "pinduoduo.com", en: "Pinduoduo", zh_hans: "拼多多", zh_hant: "拼多多" },
    PlatformEntry { domain: "baidu.com", en: "Baidu", zh_hans: "百度", zh_hant: "百度" },
    PlatformEntry { domain: "zhihu.com", en: "Zhihu", zh_hans: "知乎", zh_hant: "知乎" },
    PlatformEntry { domain: "bilibili.com", en: "Bilibili", zh_hans: "哔哩哔哩", zh_hant: "嗶哩嗶哩" },
    PlatformEntry { domain: "xiaohongshu.com", en: "Xiaohongshu", zh_hans: "小红书", zh_hant: "小紅書" },
    PlatformEntry { domain: "douyin.com", en: "Douyin", zh_hans: "抖音", zh_hant: "抖音" },
    PlatformEntry { domain: "weibo.com", en: "Weibo", zh_hans: "微博", zh_hant: "微博" },
    PlatformEntry { domain: "douban.com", en: "Douban", zh_hans: "豆瓣", zh_hant: "豆瓣" },
    PlatformEntry { domain: "163.com", en: "NetEase", zh_hans: "网易", zh_hant: "網易" },
    PlatformEntry { domain: "126.com", en: "NetEase", zh_hans: "网易", zh_hant: "網易" },
    PlatformEntry { domain: "feishu.cn", en: "Feishu", zh_hans: "飞书", zh_hant: "飛書" },
    PlatformEntry { domain: "larksuite.com", en: "Lark", zh_hans: "Lark 飞书", zh_hant: "Lark 飛書" },
    PlatformEntry { domain: "volcengine.com", en: "Volcengine", zh_hans: "火山引擎", zh_hant: "火山引擎" },
    PlatformEntry { domain: "huaweicloud.com", en: "Huawei Cloud", zh_hans: "华为云", zh_hant: "華為雲" },
    PlatformEntry { domain: "huawei.com", en: "Huawei", zh_hans: "华为", zh_hant: "華為" },
    PlatformEntry { domain: "mi.com", en: "Xiaomi", zh_hans: "小米", zh_hant: "小米" },
    PlatformEntry { domain: "xiaomi.com", en: "Xiaomi", zh_hans: "小米", zh_hant: "小米" },
    PlatformEntry { domain: "meituan.com", en: "Meituan", zh_hans: "美团", zh_hant: "美團" },
    PlatformEntry { domain: "ctrip.com", en: "Trip.com", zh_hans: "携程", zh_hant: "攜程" },
    PlatformEntry { domain: "trip.com", en: "Trip.com", zh_hans: "携程", zh_hant: "攜程" },
    PlatformEntry { domain: "wps.cn", en: "WPS", zh_hans: "WPS", zh_hant: "WPS" },
    PlatformEntry { domain: "kdocs.cn", en: "WPS Docs", zh_hans: "金山文档", zh_hant: "金山文件" },
    PlatformEntry { domain: "juejin.cn", en: "Juejin", zh_hans: "掘金", zh_hant: "掘金" },
    PlatformEntry { domain: "leetcode.cn", en: "LeetCode", zh_hans: "力扣", zh_hant: "力扣" },
    PlatformEntry { domain: "gitee.com", en: "Gitee", zh_hans: "Gitee", zh_hant: "Gitee" },
    PlatformEntry { domain: "csdn.net", en: "CSDN", zh_hans: "CSDN", zh_hant: "CSDN" },
    PlatformEntry { domain: "v2ex.com", en: "V2EX", zh_hans: "V2EX", zh_hant: "V2EX" },
    PlatformEntry { domain: "12306.cn", en: "12306", zh_hans: "铁路 12306", zh_hant: "鐵路 12306" },
    PlatformEntry { domain: "boc.cn", en: "Bank of China", zh_hans: "中国银行", zh_hant: "中國銀行" },
    PlatformEntry { domain: "icbc.com.cn", en: "ICBC", zh_hans: "工商银行", zh_hant: "工商銀行" },
    PlatformEntry { domain: "cmbchina.com", en: "CMB", zh_hans: "招商银行", zh_hant: "招商銀行" },
    PlatformEntry { domain: "ccb.com", en: "CCB", zh_hans: "建设银行", zh_hant: "建設銀行" },
    PlatformEntry { domain: "abchina.com", en: "ABC", zh_hans: "农业银行", zh_hant: "農業銀行" },
    PlatformEntry { domain: "bankcomm.com", en: "BoCom", zh_hans: "交通银行", zh_hant: "交通銀行" },
    PlatformEntry { domain: "sf-express.com", en: "SF Express", zh_hans: "顺丰速运", zh_hant: "順豐速運" },
    PlatformEntry { domain: "amap.com", en: "Amap", zh_hans: "高德地图", zh_hant: "高德地圖" },
    PlatformEntry { domain: "qiniu.com", en: "Qiniu Cloud", zh_hans: "七牛云", zh_hant: "七牛雲" },
    PlatformEntry { domain: "upyun.com", en: "Upyun", zh_hans: "又拍云", zh_hant: "又拍雲" },
    PlatformEntry { domain: "dnspod.cn", en: "DNSPod", zh_hans: "DNSPod", zh_hant: "DNSPod" },
    PlatformEntry { domain: "cnb.cool", en: "CNB", zh_hans: "CNB", zh_hant: "CNB" },
];

/// Returns `true` when `s` is a valid RFC 3986 URL scheme (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`).
fn is_valid_rfc3986_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Non-host / pseudo-URL schemes that MUST NEVER be normalized into an autofillable web domain (`F396`).
const REJECTED_NON_HOST_SCHEMES: &[&str] = &[
    "javascript",
    "data",
    "vbscript",
    "about",
    "file",
    "blob",
    "mailto",
    "tel",
    "urn",
    "android",
];

pub(crate) fn is_rejected_non_host_scheme(scheme: &str) -> bool {
    REJECTED_NON_HOST_SCHEMES
        .iter()
        .any(|s| s.eq_ignore_ascii_case(scheme))
}

/// Extracts a bare lowercase hostname from a URL or host string (without validating labels).
/// Only recognizes `scheme://` when a valid RFC 3986 scheme appears at the START of the string,
/// never matching `://` inside a path or query parameter (`F396`).
pub fn extract_host_raw(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let (has_scheme, without_scheme) = if let Some(idx) = trimmed.find("://") {
        let prefix = trimmed.get(..idx).unwrap_or("");
        if is_valid_rfc3986_scheme(prefix) {
            (true, trimmed.get(idx + 3..).unwrap_or(""))
        } else {
            (false, trimmed)
        }
    } else {
        (false, trimmed)
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let host_port = if has_scheme {
        authority.rsplit('@').next().unwrap_or(authority)
    } else {
        authority
    };
    let host = if host_port.starts_with('[') {
        host_port
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("")
    } else if host_port.parse::<std::net::Ipv6Addr>().is_ok() {
        host_port
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Strictly validates and normalizes a domain or URL scope into a safe lowercase ASCII host (`F396`).
///
/// Accepts:
/// - Full URLs (`https://account.apple.com:443/sign-in` -> `account.apple.com`)
/// - Bare hostnames (`apple.com`, `sub.apple.com`, `nas.home.arpa`) or bare host+path (`login.example.com/start`)
/// - `localhost` and valid IPv4 addresses (`127.0.0.1`, `192.168.1.10`)
///
/// Rejects:
/// - Non-ASCII homographs (`githuЬ.com`) and Punycode labels (`xn--...`)
/// - Embedded schemes in malformed/ambiguous scopes, non-host schemes (`javascript://`, `mailto:`, `android://`),
///   empty authorities (`https:///foo`, `//foo`), backslashes, whitespace, invalid ports, and userinfo without scheme.
pub fn normalize_domain_input(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid_domain");
    }
    let (has_scheme, without_scheme) = if let Some(idx) = trimmed.find("://") {
        let prefix = trimmed.get(..idx).unwrap_or("");
        if !prefix.contains(['/', '?', '#', '\\']) {
            if !is_valid_rfc3986_scheme(prefix) {
                return Err("invalid_domain");
            }
            let scheme_low = prefix.to_ascii_lowercase();
            if REJECTED_NON_HOST_SCHEMES.contains(&scheme_low.as_str()) {
                return Err("invalid_domain");
            }
            (true, trimmed.get(idx + 3..).unwrap_or(""))
        } else {
            // `://` appeared inside a path/query/fragment of a scheme-less URL; do NOT strip it (`F396`).
            (false, trimmed)
        }
    } else {
        (false, trimmed)
    };

    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty()
        || authority.contains('\\')
        || authority.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err("invalid_domain");
    }

    let host_port = if has_scheme {
        authority.rsplit('@').next().unwrap_or(authority)
    } else {
        if authority.contains('@') {
            return Err("invalid_domain");
        }
        authority
    };
    if host_port.is_empty() || host_port.starts_with('[') {
        return Err("invalid_domain");
    }

    let host_raw = if let Some((h, port_str)) = host_port.split_once(':') {
        if port_str.is_empty()
            || port_str.len() > 5
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.parse::<u16>().ok().filter(|&p| p >= 1).is_none()
        {
            return Err("invalid_domain");
        }
        h
    } else {
        host_port
    };
    if host_raw.ends_with("..") {
        return Err("invalid_domain");
    }
    let clean = host_raw.trim_end_matches('.').to_ascii_lowercase();
    validate_normalized_host(&clean)?;
    Ok(clean)
}

/// A passkey keeps its RP ID even when that ID is not a permissible password
/// autofill host. Only an eligible bare host may also be added to login domains.
pub fn passkey_autofill_domain(rp_id: &str) -> Option<String> {
    let host = keyfold_crypto::normalize_rp_id(rp_id).ok()?;
    validate_normalized_host(&host).ok()?;
    Some(host)
}

/// Strictly validates a bare lowercase ASCII hostname (no URL stripping).
pub fn validate_normalized_host(clean: &str) -> Result<(), &'static str> {
    if clean.split('.').any(|label| label.starts_with("xn--")) {
        return Err("punycode_or_invalid_domain_blocked");
    }
    validate_ascii_hostname(clean)
}

/// A manually specified service can use its literal ASCII DNS name. It
/// does not become an eligible password site by passing this syntax check.
pub(crate) fn validate_ascii_hostname(clean: &str) -> Result<(), &'static str> {
    if clean.is_empty() || clean.len() > 253 || !clean.is_ascii() {
        return Err("invalid_or_non_ascii_domain");
    }
    if clean == "localhost" {
        return Ok(());
    }
    if is_ipv4(clean) {
        return Ok(());
    }
    let labels: Vec<&str> = clean.split('.').collect();
    if labels.len() < 2 {
        return Err("invalid_domain");
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err("punycode_or_invalid_domain_blocked");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("invalid_domain");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("invalid_domain");
        }
    }
    Ok(())
}

/// Splits a multi-domain input string (supporting comma, semicolon, newline) and normalizes
/// into a deduplicated, order-preserving list. Rejects any non-empty invalid token.
pub fn normalize_domains(raw_entries: &[String]) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    for entry in raw_entries {
        for token in entry.split([',', ';', '\n', '\r']) {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = normalize_domain_input(trimmed)?;
            if !out.contains(&normalized) {
                out.push(normalized);
            }
        }
    }
    Ok(out)
}

/// Lossy multi-domain extraction used by migration importers (skips invalid URLs instead of failing).
pub fn extract_domains_lossy(raw_entries: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for entry in raw_entries {
        for token in entry.split([',', ';', '\n', '\r']) {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(normalized) = normalize_domain_input(trimmed)
                && !out.contains(&normalized)
            {
                out.push(normalized);
            }
        }
    }
    out
}

pub fn is_ipv4(host: &str) -> bool {
    let mut count = 0usize;
    for part in host.split('.') {
        count += 1;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if part.parse::<u8>().is_err() {
            return false;
        }
    }
    count == 4
}

pub fn is_internal_host(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    let Some(tld) = host.rsplit('.').next() else {
        return false;
    };
    INTERNAL_TLDS.contains(&tld)
}

fn public_suffix_len(host: &str, labels: &[&str]) -> usize {
    let psl_len = keyfold_crypto::public_suffix_label_count(host);
    let n = labels.len();
    let mut best = psl_len.max(1);
    if n >= 3
        && let (Some(a), Some(b), Some(c)) = (labels.get(n - 3), labels.get(n - 2), labels.get(n - 1))
    {
        let tail3 = format!("{a}.{b}.{c}");
        if PUBLIC_SUFFIX_3.contains(&tail3.as_str()) {
            best = best.max(3);
        }
    }
    if n >= 2
        && let (Some(b), Some(c)) = (labels.get(n - 2), labels.get(n - 1))
    {
        let tail2 = format!("{b}.{c}");
        if PUBLIC_SUFFIX_2.contains(&tail2.as_str()) {
            best = best.max(2);
        }
    }
    best
}

pub fn is_bare_public_suffix(host: &str) -> bool {
    if host == "localhost" || is_ipv4(host) || is_internal_host(host) {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() <= public_suffix_len(host, &labels)
}

/// Computes the registrable site domain (`eTLD+1`) for grouping and same-site matching.
///
/// - `idmsa.apple.com` -> `apple.com`
/// - `ram.console.aliyun.com` -> `aliyun.com`
/// - `login.bank.com.cn` -> `bank.com.cn`
/// - `a.github.io` -> `a.github.io` (multi-tenant isolation)
/// - `gitlab.corp.internal` -> `gitlab.corp.internal` (internal host isolation)
/// - `127.0.0.1` / `localhost` -> unchanged
pub fn registrable_domain(host: &str) -> String {
    let clean = extract_host_raw(host);
    if clean.is_empty() || clean == "localhost" || is_ipv4(&clean) || is_internal_host(&clean) {
        return clean;
    }
    let labels: Vec<&str> = clean.split('.').collect();
    let suffix_len = public_suffix_len(&clean, &labels);
    let take = suffix_len + 1;
    if labels.len() <= take {
        return clean;
    }
    labels
        .get(labels.len() - take..)
        .map(|slice| slice.join("."))
        .unwrap_or(clean)
}

/// Evaluates whether a saved domain matches a target site host, returning specificity rank:
/// - `Some(3)`: exact host match (`apple.com` == `apple.com`)
/// - `Some(2)`: direct subdomain/parent match (`apple.com` <-> `account.apple.com`)
/// - `Some(1)`: same registrable site (`idmsa.apple.com` <-> `developer.apple.com`)
/// - `None`: no match / blocked (phishing, homograph, multi-tenant, internal sibling, IP mismatch)
pub fn domain_match_rank(saved_domain: &str, target_host: &str) -> Option<u8> {
    let saved = normalize_domain_input(saved_domain).ok()?;
    let target = normalize_domain_input(target_host).ok()?;
    if saved == target {
        return Some(3);
    }
    if saved == "localhost" || target == "localhost" || is_ipv4(&saved) || is_ipv4(&target) {
        return None;
    }
    if is_bare_public_suffix(&saved) {
        return None;
    }
    if target.len() > saved.len() + 1
        && target.ends_with(&saved)
        && target.as_bytes().get(target.len() - saved.len() - 1) == Some(&b'.')
    {
        return Some(2);
    }
    if !is_internal_host(&target)
        && !is_bare_public_suffix(&target)
        && saved.len() > target.len() + 1
        && saved.ends_with(&target)
        && saved.as_bytes().get(saved.len() - target.len() - 1) == Some(&b'.')
    {
        return Some(2);
    }
    if !is_internal_host(&saved) && !is_internal_host(&target) {
        let reg_saved = registrable_domain(&saved);
        let reg_target = registrable_domain(&target);
        if !is_bare_public_suffix(&reg_saved) && reg_saved == reg_target {
            return Some(1);
        }
    }
    None
}

/// Evaluates the highest specificity rank across all domains of a login item.
pub fn domains_match_rank(saved_domains: &[String], target_host: &str) -> Option<u8> {
    saved_domains
        .iter()
        .filter_map(|d| domain_match_rank(d, target_host))
        .max()
}

/// Among the already matched accounts for a submitted username, prefer an
/// unchanged password, then an existing password. Preserve site order on ties.
pub fn password_capture_rank(has_password: bool, matches_submitted: bool) -> u8 {
    if matches_submitted { 2 } else { u8::from(has_password) }
}

/// Offline platform name recognition from a domain or URL.
pub fn suggest_platform_name(raw_domain: &str, prefer_zh: bool, traditional_zh: bool) -> Option<String> {
    let host = normalize_domain_input(raw_domain).ok()?;
    if host == "localhost" || is_ipv4(&host) {
        return Some(host);
    }

    let pick = |entry: &PlatformEntry| -> String {
        if prefer_zh {
            if traditional_zh {
                entry.zh_hant.to_string()
            } else {
                entry.zh_hans.to_string()
            }
        } else {
            entry.en.to_string()
        }
    };

    for entry in HOST_PLATFORM_ENTRIES {
        if host == entry.domain || host.ends_with(&format!(".{}", entry.domain)) {
            return Some(pick(entry));
        }
    }

    let reg = registrable_domain(&host);
    for entry in REGISTRABLE_PLATFORM_ENTRIES {
        if reg == entry.domain {
            return Some(pick(entry));
        }
    }

    // Fallback: extract meaningful label from registrable domain (or internal host)
    let labels: Vec<&str> = host.split('.').collect();
    let candidate = if is_internal_host(&host) {
        // Pick first non-generic label from left (excluding TLD)
        let meaningful = labels
            .get(..labels.len().saturating_sub(1))
            .unwrap_or(&[])
            .iter()
            .copied()
            .find(|lbl| !GENERIC_SUBDOMAINS.contains(lbl));
        meaningful
            .or_else(|| labels.first().copied())
            .unwrap_or(host.as_str())
    } else {
        let reg_labels: Vec<&str> = reg.split('.').collect();
        let suffix_len = public_suffix_len(&reg, &reg_labels);
        if reg_labels.len() > suffix_len {
            let main_idx = reg_labels.len() - suffix_len - 1;
            reg_labels.get(main_idx).copied().unwrap_or(host.as_str())
        } else {
            reg_labels.first().copied().unwrap_or(host.as_str())
        }
    };

    let formatted = format_domain_label(candidate);
    if formatted.is_empty() {
        None
    } else {
        Some(formatted)
    }
}

fn format_domain_label(label: &str) -> String {
    let parts: Vec<String> = label
        .split(['-', '_'])
        .filter(|p| !p.is_empty())
        .map(|part| {
            if UPPERCASE_ACRONYMS.contains(&part) {
                part.to_ascii_uppercase()
            } else {
                let mut chars = part.chars();
                match chars.next() {
                    Some(first) => {
                        let mut s = first.to_uppercase().to_string();
                        s.push_str(chars.as_str());
                        s
                    }
                    None => String::new(),
                }
            }
        })
        .collect();
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_and_rejects_homographs() {
        assert_eq!(
            normalize_domain_input("https://Account.Apple.com:443/sign-in?foo=1"),
            Ok("account.apple.com".to_string())
        );
        assert_eq!(normalize_domain_input("localhost"), Ok("localhost".to_string()));
        assert_eq!(normalize_domain_input("127.0.0.1"), Ok("127.0.0.1".to_string()));
        assert!(normalize_domain_input("xn--githb-9ua.com").is_err());
        assert!(normalize_domain_input("githu\u{042c}.com").is_err());
        assert!(normalize_domain_input("notadomain").is_err());
    }

    #[test]
    fn password_capture_prefers_an_exact_password_over_an_update_or_passwordless_login() {
        let passwordless = password_capture_rank(false, false);
        let update = password_capture_rank(true, false);
        let unchanged = password_capture_rank(true, true);
        assert!(passwordless < update && update < unchanged);
    }

    #[test]
    fn matches_subdomains_and_blocks_phishing_and_multitenant() {
        assert_eq!(domain_match_rank("apple.com", "apple.com"), Some(3));
        assert_eq!(domain_match_rank("apple.com", "account.apple.com"), Some(2));
        assert_eq!(domain_match_rank("account.apple.com", "apple.com"), Some(2));
        assert_eq!(domain_match_rank("idmsa.apple.com", "developer.apple.com"), Some(1));
        assert_eq!(domain_match_rank("github.com", "gist.github.com"), Some(2));

        // Security blocks
        assert_eq!(domain_match_rank("github.com", "github.com.evil.net"), None);
        assert_eq!(domain_match_rank("github.com", "evil-github.com"), None);
        assert_eq!(domain_match_rank("myblog.github.io", "evil.github.io"), None);
        assert_eq!(domain_match_rank("github.io", "evil.github.io"), None);
        assert_eq!(domain_match_rank("bank.com.cn", "evil.com.cn"), None);
        assert_eq!(domain_match_rank("bank.com.cn", "login.bank.com.cn"), Some(2));
        assert_eq!(domain_match_rank("127.0.0.1", "localhost"), None);
        assert_eq!(domain_match_rank("gitlab.corp.internal", "jira.corp.internal"), None);
        assert_eq!(domain_match_rank("corp.internal", "sso.corp.internal"), Some(2));
        assert_eq!(domain_match_rank("my-nas.synology.me", "other.synology.me"), None);
    }

    #[test]
    fn suggests_platform_names_offline() {
        assert_eq!(suggest_platform_name("https://idmsa.apple.com/auth", true, false), Some("Apple".into()));
        assert_eq!(suggest_platform_name("icloud.com", true, false), Some("Apple".into()));
        assert_eq!(suggest_platform_name("ram.console.aliyun.com", true, false), Some("阿里云".into()));
        assert_eq!(suggest_platform_name("ram.console.aliyun.com", true, true), Some("阿里雲".into()));
        assert_eq!(suggest_platform_name("ram.console.aliyun.com", false, false), Some("Alibaba Cloud".into()));
        assert_eq!(suggest_platform_name("aws.amazon.com", true, false), Some("AWS".into()));
        assert_eq!(suggest_platform_name("cloud.tencent.com", true, false), Some("腾讯云".into()));
        assert_eq!(suggest_platform_name("login.my-service.co.uk", true, false), Some("My Service".into()));
        assert_eq!(suggest_platform_name("nas.home.arpa", true, false), Some("NAS".into()));
    }
}
