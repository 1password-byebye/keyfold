import Foundation

/// Offline domain normalization, safe subdomain / eTLD+1 matching, and platform name inference.
///
/// Mirrors `core/migration/src/domain.rs` across Apple, Android, Windows, and Chrome extension:
/// - 100% offline (zero network requests).
/// - Rejects Punycode (`xn--`), non-ASCII homographs, and malformed hostnames.
/// - Supports multiple domains per login item and matches exact hosts (rank 3), direct
///   parent/subdomains (rank 2), and same registrable site `eTLD+1` (rank 1) while strictly
///   isolating multi-tenant hosting suffixes, ccSLDs, IPv4, `localhost`, and internal hosts.
public enum DomainDirectory {
    private static let publicSuffix3: Set<String> = [
        "s3.amazonaws.com",
        "cloudapp.azure.com",
        "obs.myhuaweicloud.com"
    ]

    private static let publicSuffix2: Set<String> = [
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
        // Multi-tenant hosting / cloud / SaaS
        "github.io", "gitlab.io", "bitbucket.io",
        "pages.dev", "workers.dev", "vercel.app", "netlify.app",
        "web.app", "firebaseapp.com", "appspot.com",
        "herokuapp.com", "fly.dev", "onrender.com", "railway.app",
        "azurewebsites.net", "cloudfront.net", "amazonaws.com",
        "aliyuncs.com", "myqcloud.com",
        "blogspot.com", "wordpress.com", "tumblr.com", "substack.com", "medium.com",
        "notion.site", "myshopify.com", "squarespace.com", "wixsite.com", "webflow.io",
        "pythonanywhere.com", "replit.app", "repl.co", "glitch.me", "surge.sh",
        "ddns.net", "duckdns.org", "synology.me", "quickconnect.to"
    ]

    private static let internalTLDs: Set<String> = [
        "localhost", "local", "lan", "internal", "home", "arpa", "localdomain", "corp", "intranet"
    ]

    private static let genericSubdomains: Set<String> = [
        "www", "m", "wap", "mobile", "login", "signin", "sign-in", "auth", "sso", "oauth",
        "id", "ids", "account", "accounts", "passport", "my", "app", "apps", "portal",
        "console", "dash", "dashboard", "admin", "manage", "mail", "webmail", "web",
        "secure", "connect", "member", "user", "users", "cloud", "home", "open", "api"
    ]

    private static let uppercaseAcronyms: Set<String> = [
        "nas", "vpn", "ssh", "api", "erp", "crm", "oa", "hr", "dns", "sso", "cdn",
        "aws", "gcp", "ibm", "qq", "jd", "wps", "icbc", "ccb", "abc", "boc", "cmb",
        "psbc", "cms", "ci", "cd", "k8s", "db", "sql", "ai", "ml", "ui", "ux", "id"
    ]

    private struct PlatformEntry {
        let domain: String
        let en: String
        let zhHans: String
        let zhHant: String
    }

    private static let hostEntries: [PlatformEntry] = [
        .init(domain: "aws.amazon.com", en: "AWS", zhHans: "AWS", zhHant: "AWS"),
        .init(domain: "console.aws.amazon.com", en: "AWS", zhHans: "AWS", zhHant: "AWS"),
        .init(domain: "signin.aws.amazon.com", en: "AWS", zhHans: "AWS", zhHant: "AWS"),
        .init(domain: "cloud.tencent.com", en: "Tencent Cloud", zhHans: "腾讯云", zhHant: "騰訊雲"),
        .init(domain: "mp.weixin.qq.com", en: "WeChat", zhHans: "微信公众平台", zhHant: "微信公眾平台"),
        .init(domain: "wx.qq.com", en: "WeChat", zhHans: "微信", zhHant: "微信"),
        .init(domain: "work.weixin.qq.com", en: "WeCom", zhHans: "企业微信", zhHant: "企業微信"),
        .init(domain: "pay.weixin.qq.com", en: "WeChat Pay", zhHans: "微信支付", zhHant: "微信支付"),
        .init(domain: "exmail.qq.com", en: "Tencent Exmail", zhHans: "腾讯企业邮", zhHant: "騰訊企業郵"),
        .init(domain: "mail.qq.com", en: "QQ Mail", zhHans: "QQ 邮箱", zhHant: "QQ 郵箱"),
        .init(domain: "mail.google.com", en: "Gmail", zhHans: "Gmail", zhHant: "Gmail"),
        .init(domain: "cloud.google.com", en: "Google Cloud", zhHans: "Google Cloud", zhHant: "Google Cloud"),
        .init(domain: "music.163.com", en: "NetEase Cloud Music", zhHans: "网易云音乐", zhHant: "網易雲音樂"),
        .init(domain: "mail.163.com", en: "NetEase Mail", zhHans: "网易邮箱", zhHant: "網易郵箱"),
        .init(domain: "portal.azure.com", en: "Microsoft Azure", zhHans: "Microsoft Azure", zhHant: "Microsoft Azure")
    ]

    private static let registrableEntries: [String: PlatformEntry] = {
        let list: [PlatformEntry] = [
            .init(domain: "apple.com", en: "Apple", zhHans: "Apple", zhHant: "Apple"),
            .init(domain: "icloud.com", en: "Apple", zhHans: "Apple", zhHant: "Apple"),
            .init(domain: "me.com", en: "Apple", zhHans: "Apple", zhHant: "Apple"),
            .init(domain: "github.com", en: "GitHub", zhHans: "GitHub", zhHant: "GitHub"),
            .init(domain: "gitlab.com", en: "GitLab", zhHans: "GitLab", zhHant: "GitLab"),
            .init(domain: "bitbucket.org", en: "Bitbucket", zhHans: "Bitbucket", zhHant: "Bitbucket"),
            .init(domain: "google.com", en: "Google", zhHans: "Google", zhHant: "Google"),
            .init(domain: "gmail.com", en: "Google", zhHans: "Google", zhHant: "Google"),
            .init(domain: "youtube.com", en: "YouTube", zhHans: "YouTube", zhHant: "YouTube"),
            .init(domain: "microsoft.com", en: "Microsoft", zhHans: "Microsoft", zhHant: "Microsoft"),
            .init(domain: "live.com", en: "Microsoft", zhHans: "Microsoft", zhHant: "Microsoft"),
            .init(domain: "outlook.com", en: "Microsoft", zhHans: "Microsoft", zhHant: "Microsoft"),
            .init(domain: "office.com", en: "Microsoft", zhHans: "Microsoft", zhHant: "Microsoft"),
            .init(domain: "microsoftonline.com", en: "Microsoft", zhHans: "Microsoft", zhHant: "Microsoft"),
            .init(domain: "azure.com", en: "Microsoft Azure", zhHans: "Microsoft Azure", zhHant: "Microsoft Azure"),
            .init(domain: "amazon.com", en: "Amazon", zhHans: "Amazon", zhHant: "Amazon"),
            .init(domain: "amazon.cn", en: "Amazon", zhHans: "亚马逊", zhHant: "亞馬遜"),
            .init(domain: "amazon.co.jp", en: "Amazon", zhHans: "Amazon", zhHant: "Amazon"),
            .init(domain: "cloudflare.com", en: "Cloudflare", zhHans: "Cloudflare", zhHant: "Cloudflare"),
            .init(domain: "openai.com", en: "OpenAI", zhHans: "OpenAI", zhHant: "OpenAI"),
            .init(domain: "chatgpt.com", en: "ChatGPT", zhHans: "ChatGPT", zhHant: "ChatGPT"),
            .init(domain: "anthropic.com", en: "Anthropic", zhHans: "Anthropic", zhHant: "Anthropic"),
            .init(domain: "claude.ai", en: "Claude", zhHans: "Claude", zhHant: "Claude"),
            .init(domain: "deepseek.com", en: "DeepSeek", zhHans: "DeepSeek", zhHant: "DeepSeek"),
            .init(domain: "huggingface.co", en: "Hugging Face", zhHans: "Hugging Face", zhHant: "Hugging Face"),
            .init(domain: "cursor.com", en: "Cursor", zhHans: "Cursor", zhHant: "Cursor"),
            .init(domain: "figma.com", en: "Figma", zhHans: "Figma", zhHant: "Figma"),
            .init(domain: "notion.so", en: "Notion", zhHans: "Notion", zhHant: "Notion"),
            .init(domain: "notion.com", en: "Notion", zhHans: "Notion", zhHant: "Notion"),
            .init(domain: "dropbox.com", en: "Dropbox", zhHans: "Dropbox", zhHant: "Dropbox"),
            .init(domain: "slack.com", en: "Slack", zhHans: "Slack", zhHant: "Slack"),
            .init(domain: "discord.com", en: "Discord", zhHans: "Discord", zhHant: "Discord"),
            .init(domain: "linear.app", en: "Linear", zhHans: "Linear", zhHant: "Linear"),
            .init(domain: "vercel.com", en: "Vercel", zhHans: "Vercel", zhHant: "Vercel"),
            .init(domain: "netlify.com", en: "Netlify", zhHans: "Netlify", zhHant: "Netlify"),
            .init(domain: "supabase.com", en: "Supabase", zhHans: "Supabase", zhHant: "Supabase"),
            .init(domain: "stripe.com", en: "Stripe", zhHans: "Stripe", zhHant: "Stripe"),
            .init(domain: "paypal.com", en: "PayPal", zhHans: "PayPal", zhHant: "PayPal"),
            .init(domain: "x.com", en: "X", zhHans: "X", zhHant: "X"),
            .init(domain: "twitter.com", en: "X", zhHans: "X", zhHant: "X"),
            .init(domain: "facebook.com", en: "Facebook", zhHans: "Facebook", zhHant: "Facebook"),
            .init(domain: "instagram.com", en: "Instagram", zhHans: "Instagram", zhHant: "Instagram"),
            .init(domain: "linkedin.com", en: "LinkedIn", zhHans: "LinkedIn", zhHant: "LinkedIn"),
            .init(domain: "reddit.com", en: "Reddit", zhHans: "Reddit", zhHant: "Reddit"),
            .init(domain: "steampowered.com", en: "Steam", zhHans: "Steam", zhHant: "Steam"),
            .init(domain: "steamcommunity.com", en: "Steam", zhHans: "Steam", zhHant: "Steam"),
            .init(domain: "spotify.com", en: "Spotify", zhHans: "Spotify", zhHant: "Spotify"),
            .init(domain: "netflix.com", en: "Netflix", zhHans: "Netflix", zhHant: "Netflix"),
            .init(domain: "zoom.us", en: "Zoom", zhHans: "Zoom", zhHant: "Zoom"),
            .init(domain: "atlassian.com", en: "Atlassian", zhHans: "Atlassian", zhHant: "Atlassian"),
            .init(domain: "docker.com", en: "Docker", zhHans: "Docker", zhHant: "Docker"),
            .init(domain: "npmjs.com", en: "npm", zhHans: "npm", zhHant: "npm"),
            .init(domain: "pypi.org", en: "PyPI", zhHans: "PyPI", zhHant: "PyPI"),
            .init(domain: "crates.io", en: "crates.io", zhHans: "crates.io", zhHant: "crates.io"),
            .init(domain: "digitalocean.com", en: "DigitalOcean", zhHans: "DigitalOcean", zhHant: "DigitalOcean"),
            .init(domain: "hetzner.com", en: "Hetzner", zhHans: "Hetzner", zhHant: "Hetzner"),
            .init(domain: "linode.com", en: "Linode", zhHans: "Linode", zhHant: "Linode"),
            .init(domain: "vultr.com", en: "Vultr", zhHans: "Vultr", zhHant: "Vultr"),
            .init(domain: "oracle.com", en: "Oracle", zhHans: "Oracle", zhHant: "Oracle"),
            .init(domain: "ibm.com", en: "IBM", zhHans: "IBM", zhHant: "IBM"),
            .init(domain: "salesforce.com", en: "Salesforce", zhHans: "Salesforce", zhHant: "Salesforce"),
            .init(domain: "shopify.com", en: "Shopify", zhHans: "Shopify", zhHant: "Shopify"),
            .init(domain: "twilio.com", en: "Twilio", zhHans: "Twilio", zhHant: "Twilio"),
            .init(domain: "sentry.io", en: "Sentry", zhHans: "Sentry", zhHant: "Sentry"),
            .init(domain: "datadoghq.com", en: "Datadog", zhHans: "Datadog", zhHant: "Datadog"),
            .init(domain: "tailscale.com", en: "Tailscale", zhHans: "Tailscale", zhHant: "Tailscale"),
            .init(domain: "synology.com", en: "Synology", zhHans: "群晖 Synology", zhHant: "群暉 Synology"),
            .init(domain: "1password.com", en: "1Password", zhHans: "1Password", zhHant: "1Password"),
            .init(domain: "bitwarden.com", en: "Bitwarden", zhHans: "Bitwarden", zhHant: "Bitwarden"),
            .init(domain: "proton.me", en: "Proton", zhHans: "Proton", zhHant: "Proton"),
            .init(domain: "protonmail.com", en: "Proton", zhHans: "Proton", zhHant: "Proton"),
            .init(domain: "fastmail.com", en: "Fastmail", zhHans: "Fastmail", zhHant: "Fastmail"),
            .init(domain: "namecheap.com", en: "Namecheap", zhHans: "Namecheap", zhHant: "Namecheap"),
            .init(domain: "godaddy.com", en: "GoDaddy", zhHans: "GoDaddy", zhHant: "GoDaddy"),
            .init(domain: "porkbun.com", en: "Porkbun", zhHans: "Porkbun", zhHant: "Porkbun"),
            .init(domain: "jetbrains.com", en: "JetBrains", zhHans: "JetBrains", zhHant: "JetBrains"),
            .init(domain: "adobe.com", en: "Adobe", zhHans: "Adobe", zhHant: "Adobe"),
            .init(domain: "canva.com", en: "Canva", zhHans: "Canva", zhHant: "Canva"),
            .init(domain: "miro.com", en: "Miro", zhHans: "Miro", zhHant: "Miro"),
            .init(domain: "airtable.com", en: "Airtable", zhHans: "Airtable", zhHant: "Airtable"),
            .init(domain: "trello.com", en: "Trello", zhHans: "Trello", zhHant: "Trello"),
            .init(domain: "playstation.com", en: "PlayStation", zhHans: "PlayStation", zhHant: "PlayStation"),
            .init(domain: "nintendo.com", en: "Nintendo", zhHans: "Nintendo", zhHant: "Nintendo"),
            .init(domain: "xbox.com", en: "Xbox", zhHans: "Xbox", zhHant: "Xbox"),
            .init(domain: "epicgames.com", en: "Epic Games", zhHans: "Epic Games", zhHant: "Epic Games"),
            .init(domain: "twitch.tv", en: "Twitch", zhHans: "Twitch", zhHant: "Twitch"),
            .init(domain: "tiktok.com", en: "TikTok", zhHans: "TikTok", zhHant: "TikTok"),
            .init(domain: "airbnb.com", en: "Airbnb", zhHans: "Airbnb", zhHant: "Airbnb"),
            .init(domain: "uber.com", en: "Uber", zhHans: "Uber", zhHant: "Uber"),
            .init(domain: "ebay.com", en: "eBay", zhHans: "eBay", zhHant: "eBay"),
            .init(domain: "wikipedia.org", en: "Wikipedia", zhHans: "维基百科", zhHant: "維基百科"),
            .init(domain: "telegram.org", en: "Telegram", zhHans: "Telegram", zhHant: "Telegram"),
            .init(domain: "whatsapp.com", en: "WhatsApp", zhHans: "WhatsApp", zhHant: "WhatsApp"),
            .init(domain: "line.me", en: "LINE", zhHans: "LINE", zhHant: "LINE"),
            .init(domain: "rakuten.co.jp", en: "Rakuten", zhHans: "乐天 Rakuten", zhHant: "樂天 Rakuten"),
            .init(domain: "yahoo.com", en: "Yahoo", zhHans: "Yahoo", zhHant: "Yahoo"),
            .init(domain: "yahoo.co.jp", en: "Yahoo! JAPAN", zhHans: "Yahoo! JAPAN", zhHant: "Yahoo! JAPAN"),
            .init(domain: "yandex.ru", en: "Yandex", zhHans: "Yandex", zhHant: "Yandex"),
            .init(domain: "vk.com", en: "VK", zhHans: "VK", zhHant: "VK"),
            .init(domain: "stackoverflow.com", en: "Stack Overflow", zhHans: "Stack Overflow", zhHant: "Stack Overflow"),
            .init(domain: "leetcode.com", en: "LeetCode", zhHans: "LeetCode", zhHant: "LeetCode"),
            // Chinese platforms & cloud/dev
            .init(domain: "aliyun.com", en: "Alibaba Cloud", zhHans: "阿里云", zhHant: "阿里雲"),
            .init(domain: "alibabacloud.com", en: "Alibaba Cloud", zhHans: "阿里云", zhHant: "阿里雲"),
            .init(domain: "alibaba.com", en: "Alibaba", zhHans: "阿里巴巴", zhHant: "阿里巴巴"),
            .init(domain: "1688.com", en: "1688", zhHans: "1688", zhHant: "1688"),
            .init(domain: "taobao.com", en: "Taobao", zhHans: "淘宝", zhHant: "淘寶"),
            .init(domain: "tmall.com", en: "Tmall", zhHans: "天猫", zhHant: "天貓"),
            .init(domain: "alipay.com", en: "Alipay", zhHans: "支付宝", zhHant: "支付寶"),
            .init(domain: "dingtalk.com", en: "DingTalk", zhHans: "钉钉", zhHant: "釘釘"),
            .init(domain: "yuque.com", en: "Yuque", zhHans: "语雀", zhHant: "語雀"),
            .init(domain: "qq.com", en: "QQ", zhHans: "QQ", zhHant: "QQ"),
            .init(domain: "tencent.com", en: "Tencent", zhHans: "腾讯", zhHant: "騰訊"),
            .init(domain: "wechat.com", en: "WeChat", zhHans: "微信", zhHant: "微信"),
            .init(domain: "jd.com", en: "JD.com", zhHans: "京东", zhHant: "京東"),
            .init(domain: "pinduoduo.com", en: "Pinduoduo", zhHans: "拼多多", zhHant: "拼多多"),
            .init(domain: "baidu.com", en: "Baidu", zhHans: "百度", zhHant: "百度"),
            .init(domain: "zhihu.com", en: "Zhihu", zhHans: "知乎", zhHant: "知乎"),
            .init(domain: "bilibili.com", en: "Bilibili", zhHans: "哔哩哔哩", zhHant: "嗶哩嗶哩"),
            .init(domain: "xiaohongshu.com", en: "Xiaohongshu", zhHans: "小红书", zhHant: "小紅書"),
            .init(domain: "douyin.com", en: "Douyin", zhHans: "抖音", zhHant: "抖音"),
            .init(domain: "weibo.com", en: "Weibo", zhHans: "微博", zhHant: "微博"),
            .init(domain: "douban.com", en: "Douban", zhHans: "豆瓣", zhHant: "豆瓣"),
            .init(domain: "163.com", en: "NetEase", zhHans: "网易", zhHant: "網易"),
            .init(domain: "126.com", en: "NetEase", zhHans: "网易", zhHant: "網易"),
            .init(domain: "feishu.cn", en: "Feishu", zhHans: "飞书", zhHant: "飛書"),
            .init(domain: "larksuite.com", en: "Lark", zhHans: "Lark 飞书", zhHant: "Lark 飛書"),
            .init(domain: "volcengine.com", en: "Volcengine", zhHans: "火山引擎", zhHant: "火山引擎"),
            .init(domain: "huaweicloud.com", en: "Huawei Cloud", zhHans: "华为云", zhHant: "華為雲"),
            .init(domain: "huawei.com", en: "Huawei", zhHans: "华为", zhHant: "華為"),
            .init(domain: "mi.com", en: "Xiaomi", zhHans: "小米", zhHant: "小米"),
            .init(domain: "xiaomi.com", en: "Xiaomi", zhHans: "小米", zhHant: "小米"),
            .init(domain: "meituan.com", en: "Meituan", zhHans: "美团", zhHant: "美團"),
            .init(domain: "ctrip.com", en: "Trip.com", zhHans: "携程", zhHant: "攜程"),
            .init(domain: "trip.com", en: "Trip.com", zhHans: "携程", zhHant: "攜程"),
            .init(domain: "wps.cn", en: "WPS", zhHans: "WPS", zhHant: "WPS"),
            .init(domain: "kdocs.cn", en: "WPS Docs", zhHans: "金山文档", zhHant: "金山文件"),
            .init(domain: "juejin.cn", en: "Juejin", zhHans: "掘金", zhHant: "掘金"),
            .init(domain: "leetcode.cn", en: "LeetCode", zhHans: "力扣", zhHant: "力扣"),
            .init(domain: "gitee.com", en: "Gitee", zhHans: "Gitee", zhHant: "Gitee"),
            .init(domain: "csdn.net", en: "CSDN", zhHans: "CSDN", zhHant: "CSDN"),
            .init(domain: "v2ex.com", en: "V2EX", zhHans: "V2EX", zhHant: "V2EX"),
            .init(domain: "12306.cn", en: "12306", zhHans: "铁路 12306", zhHant: "鐵路 12306"),
            .init(domain: "boc.cn", en: "Bank of China", zhHans: "中国银行", zhHant: "中國銀行"),
            .init(domain: "icbc.com.cn", en: "ICBC", zhHans: "工商银行", zhHant: "工商銀行"),
            .init(domain: "cmbchina.com", en: "CMB", zhHans: "招商银行", zhHant: "招商銀行"),
            .init(domain: "ccb.com", en: "CCB", zhHans: "建设银行", zhHant: "建設銀行"),
            .init(domain: "abchina.com", en: "ABC", zhHans: "农业银行", zhHant: "農業銀行"),
            .init(domain: "bankcomm.com", en: "BoCom", zhHans: "交通银行", zhHant: "交通銀行"),
            .init(domain: "sf-express.com", en: "SF Express", zhHans: "顺丰速运", zhHant: "順豐速運"),
            .init(domain: "amap.com", en: "Amap", zhHans: "高德地图", zhHant: "高德地圖"),
            .init(domain: "qiniu.com", en: "Qiniu Cloud", zhHans: "七牛云", zhHant: "七牛雲"),
            .init(domain: "upyun.com", en: "Upyun", zhHans: "又拍云", zhHant: "又拍雲"),
            .init(domain: "dnspod.cn", en: "DNSPod", zhHans: "DNSPod", zhHant: "DNSPod"),
            .init(domain: "cnb.cool", en: "CNB", zhHans: "CNB", zhHant: "CNB")
        ]
        var dict: [String: PlatformEntry] = [:]
        dict.reserveCapacity(list.count)
        for item in list {
            dict[item.domain] = item
        }
        return dict
    }()

    /// Extracts a bare lowercase hostname from a URL or host string without full validation.
    public static func extractHostRaw(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let withoutScheme: Substring
        if let range = trimmed.range(of: "://") {
            withoutScheme = trimmed[range.upperBound...]
        } else {
            withoutScheme = Substring(trimmed)
        }
        let authority = withoutScheme.split(whereSeparator: { $0 == "/" || $0 == "?" || $0 == "#" }).first ?? ""
        let trimmedAuth = authority.trimmingCharacters(in: .whitespacesAndNewlines)
        let hostPort: Substring
        if let atIdx = trimmedAuth.lastIndex(of: "@") {
            hostPort = trimmedAuth[trimmedAuth.index(after: atIdx)...]
        } else {
            hostPort = Substring(trimmedAuth)
        }
        let host: Substring
        if hostPort.hasPrefix("[") {
            host = hostPort.dropFirst().split(separator: "]").first ?? ""
        } else {
            host = hostPort.split(separator: ":").first ?? hostPort
        }
        var clean = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while clean.hasSuffix(".") {
            clean.removeLast()
        }
        return clean
    }

    /// Validates a bare lowercase ASCII hostname (rejects non-ASCII homographs and `xn--` Punycode).
    public static func isValidNormalizedHost(_ clean: String) -> Bool {
        guard !clean.isEmpty, clean.count <= 253 else { return false }
        guard clean.unicodeScalars.allSatisfy({ $0.isASCII }) else { return false }
        if clean == "localhost" || isIPv4(clean) { return true }
        let labels = clean.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        for label in labels {
            guard !label.isEmpty, label.count <= 63 else { return false }
            if label.hasPrefix("xn--") { return false }
            if label.hasPrefix("-") || label.hasSuffix("-") { return false }
            for scalar in label.unicodeScalars {
                let v = scalar.value
                let ok = (v >= 97 && v <= 122) || (v >= 48 && v <= 57) || v == 45
                if !ok { return false }
            }
        }
        return true
    }

    /// Normalizes a user-entered domain or URL into a validated lowercase ASCII host.
    public static func normalizeDomainInput(_ raw: String) -> String? {
        let clean = extractHostRaw(raw)
        return isValidNormalizedHost(clean) ? clean : nil
    }

    /// Splits & normalizes a list of raw domain/URL inputs into a deduplicated, order-preserving array.
    /// Returns `nil` if any non-empty token is invalid.
    public static func normalizeDomains(_ rawEntries: [String]) -> [String]? {
        var out: [String] = []
        var seen: Set<String> = []
        let sepSet = CharacterSet(charactersIn: ",;\n\r")
        for entry in rawEntries {
            for token in entry.components(separatedBy: sepSet) {
                let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty { continue }
                guard let normalized = normalizeDomainInput(trimmed) else { return nil }
                if seen.insert(normalized).inserted {
                    out.append(normalized)
                }
            }
        }
        return out
    }

    /// Lossy normalization for display / live hints while typing (skips invalid tokens).
    public static func normalizeDomainsLossy(_ rawEntries: [String]) -> [String] {
        var out: [String] = []
        var seen: Set<String> = []
        let sepSet = CharacterSet(charactersIn: ",;\n\r")
        for entry in rawEntries {
            for token in entry.components(separatedBy: sepSet) {
                let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty { continue }
                if let normalized = normalizeDomainInput(trimmed), seen.insert(normalized).inserted {
                    out.append(normalized)
                }
            }
        }
        return out
    }

    public static func isIPv4(_ host: String) -> Bool {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        for part in parts {
            guard !part.isEmpty, part.count <= 3,
                  part.unicodeScalars.allSatisfy({ $0.value >= 48 && $0.value <= 57 }),
                  UInt8(part) != nil else {
                return false
            }
        }
        return true
    }

    public static func isInternalHost(_ host: String) -> Bool {
        if host == "localhost" { return true }
        guard let tld = host.split(separator: ".").last else { return false }
        return internalTLDs.contains(String(tld))
    }

    private static func publicSuffixLength(_ labels: [Substring]) -> Int {
        let n = labels.count
        if n >= 3 {
            let tail3 = "\(labels[n - 3]).\(labels[n - 2]).\(labels[n - 1])"
            if publicSuffix3.contains(tail3) { return 3 }
        }
        if n >= 2 {
            let tail2 = "\(labels[n - 2]).\(labels[n - 1])"
            if publicSuffix2.contains(tail2) { return 2 }
        }
        return 1
    }

    public static func isBarePublicSuffix(_ host: String) -> Bool {
        if host == "localhost" || isIPv4(host) || isInternalHost(host) { return false }
        let labels = host.split(separator: ".")
        return labels.count <= publicSuffixLength(labels)
    }

    /// Computes registrable site domain (`eTLD+1`) for grouping and same-site matching.
    public static func registrableDomain(for host: String) -> String {
        let clean = extractHostRaw(host)
        if clean.isEmpty || clean == "localhost" || isIPv4(clean) || isInternalHost(clean) {
            return clean
        }
        let labels = clean.split(separator: ".")
        let take = publicSuffixLength(labels) + 1
        if labels.count <= take { return clean }
        return labels.suffix(take).joined(separator: ".")
    }

    /// Specificity rank of `savedDomain` matching `targetHost`:
    /// - `3`: exact match (`apple.com` == `apple.com`)
    /// - `2`: direct parent/subdomain (`apple.com` <-> `account.apple.com`)
    /// - `1`: same registrable site (`idmsa.apple.com` <-> `developer.apple.com`)
    /// - `nil`: no match / blocked
    public static func matchRank(savedDomain: String, targetHost: String) -> Int? {
        guard let saved = normalizeDomainInput(savedDomain),
              let target = normalizeDomainInput(targetHost) else {
            return nil
        }
        if saved == target { return 3 }
        if saved == "localhost" || target == "localhost" || isIPv4(saved) || isIPv4(target) {
            return nil
        }
        if isBarePublicSuffix(saved) { return nil }
        if target.hasSuffix("." + saved) { return 2 }
        if !isInternalHost(target) && !isBarePublicSuffix(target) && saved.hasSuffix("." + target) {
            return 2
        }
        if !isInternalHost(saved) && !isInternalHost(target) {
            let regSaved = registrableDomain(for: saved)
            let regTarget = registrableDomain(for: target)
            if !isBarePublicSuffix(regSaved) && regSaved == regTarget {
                return 1
            }
        }
        return nil
    }

    /// Highest specificity rank across all domains of an item.
    public static func matchRank(savedDomains: [String], targetHost: String) -> Int? {
        savedDomains.compactMap { matchRank(savedDomain: $0, targetHost: targetHost) }.max()
    }

    /// Offline platform name suggestion from a domain or URL, honoring current UI locale.
    public static func suggestPlatformName(for rawDomain: String, localeCode: String? = nil) -> String? {
        guard let host = normalizeDomainInput(rawDomain) else { return nil }
        if host == "localhost" || isIPv4(host) { return host }

        let code = localeCode ?? KeyfoldLocaleBox.shared.effectiveLprojCode()
        let preferZh = code.hasPrefix("zh")
        let traditionalZh = code == "zh-Hant"

        func pick(_ entry: PlatformEntry) -> String {
            if preferZh {
                return traditionalZh ? entry.zhHant : entry.zhHans
            }
            return entry.en
        }

        for entry in hostEntries {
            if host == entry.domain || host.hasSuffix("." + entry.domain) {
                return pick(entry)
            }
        }

        let reg = registrableDomain(for: host)
        if let entry = registrableEntries[reg] {
            return pick(entry)
        }

        let labels = host.split(separator: ".").map(String.init)
        let candidate: String
        if isInternalHost(host) {
            let prefix = labels.dropLast()
            candidate = prefix.first(where: { !genericSubdomains.contains($0) }) ?? labels.first ?? host
        } else {
            let regLabels = reg.split(separator: ".")
            let suffixLen = publicSuffixLength(regLabels)
            if regLabels.count > suffixLen {
                candidate = String(regLabels[regLabels.count - suffixLen - 1])
            } else {
                candidate = regLabels.first.map(String.init) ?? host
            }
        }

        let formatted = formatLabel(candidate)
        return formatted.isEmpty ? nil : formatted
    }

    /// Suggests a platform name from the first recognizable domain in a list.
    public static func suggestPlatformName(forDomains rawDomains: [String], localeCode: String? = nil) -> String? {
        for raw in rawDomains {
            for token in raw.components(separatedBy: CharacterSet(charactersIn: ",;\n\r")) {
                if let name = suggestPlatformName(for: token, localeCode: localeCode) {
                    return name
                }
            }
        }
        return nil
    }

    private static func formatLabel(_ label: String) -> String {
        let parts = label.split(whereSeparator: { $0 == "-" || $0 == "_" }).map(String.init).filter { !$0.isEmpty }
        return parts.map { part in
            if uppercaseAcronyms.contains(part) {
                return part.uppercased()
            }
            guard let first = part.first else { return "" }
            return first.uppercased() + part.dropFirst()
        }.joined(separator: " ")
    }
}
