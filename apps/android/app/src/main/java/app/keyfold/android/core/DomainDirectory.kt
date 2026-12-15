package app.keyfold.android.core

import java.util.Locale

/**
 * Offline domain normalization, safe subdomain / eTLD+1 matching, and platform name inference.
 *
 * Mirrors `core/migration/src/domain.rs` and Apple `DomainDirectory.swift` 1-to-1:
 * - 100% offline (zero network requests).
 * - Rejects Punycode (`xn--`), non-ASCII homographs, and malformed hostnames.
 * - Matches exact hosts (rank 3), direct parent/subdomains (rank 2), and same registrable site
 *   `eTLD+1` (rank 1) while isolating multi-tenant suffixes, ccSLDs, IPv4, `localhost`, and
 *   internal hosts.
 */
object DomainDirectory {
    private val publicSuffix3 = setOf(
        "s3.amazonaws.com",
        "cloudapp.azure.com",
        "obs.myhuaweicloud.com"
    )

    private val publicSuffix2 = setOf(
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
    )

    private val internalTlds = setOf(
        "localhost", "local", "lan", "internal", "home", "arpa", "localdomain", "corp", "intranet"
    )

    private val genericSubdomains = setOf(
        "www", "m", "wap", "mobile", "login", "signin", "sign-in", "auth", "sso", "oauth",
        "id", "ids", "account", "accounts", "passport", "my", "app", "apps", "portal",
        "console", "dash", "dashboard", "admin", "manage", "mail", "webmail", "web",
        "secure", "connect", "member", "user", "users", "cloud", "home", "open", "api"
    )

    private val uppercaseAcronyms = setOf(
        "nas", "vpn", "ssh", "api", "erp", "crm", "oa", "hr", "dns", "sso", "cdn",
        "aws", "gcp", "ibm", "qq", "jd", "wps", "icbc", "ccb", "abc", "boc", "cmb",
        "psbc", "cms", "ci", "cd", "k8s", "db", "sql", "ai", "ml", "ui", "ux", "id"
    )

    private data class PlatformEntry(
        val domain: String,
        val en: String,
        val zhHans: String,
        val zhHant: String
    )

    private val hostEntries = listOf(
        PlatformEntry("aws.amazon.com", "AWS", "AWS", "AWS"),
        PlatformEntry("console.aws.amazon.com", "AWS", "AWS", "AWS"),
        PlatformEntry("signin.aws.amazon.com", "AWS", "AWS", "AWS"),
        PlatformEntry("cloud.tencent.com", "Tencent Cloud", "腾讯云", "騰訊雲"),
        PlatformEntry("mp.weixin.qq.com", "WeChat", "微信公众平台", "微信公眾平台"),
        PlatformEntry("wx.qq.com", "WeChat", "微信", "微信"),
        PlatformEntry("work.weixin.qq.com", "WeCom", "企业微信", "企業微信"),
        PlatformEntry("pay.weixin.qq.com", "WeChat Pay", "微信支付", "微信支付"),
        PlatformEntry("exmail.qq.com", "Tencent Exmail", "腾讯企业邮", "騰訊企業郵"),
        PlatformEntry("mail.qq.com", "QQ Mail", "QQ 邮箱", "QQ 郵箱"),
        PlatformEntry("mail.google.com", "Gmail", "Gmail", "Gmail"),
        PlatformEntry("cloud.google.com", "Google Cloud", "Google Cloud", "Google Cloud"),
        PlatformEntry("music.163.com", "NetEase Cloud Music", "网易云音乐", "網易雲音樂"),
        PlatformEntry("mail.163.com", "NetEase Mail", "网易邮箱", "網易郵箱"),
        PlatformEntry("portal.azure.com", "Microsoft Azure", "Microsoft Azure", "Microsoft Azure")
    )

    private val registrableEntries: Map<String, PlatformEntry> = listOf(
        PlatformEntry("apple.com", "Apple", "Apple", "Apple"),
        PlatformEntry("icloud.com", "Apple", "Apple", "Apple"),
        PlatformEntry("me.com", "Apple", "Apple", "Apple"),
        PlatformEntry("github.com", "GitHub", "GitHub", "GitHub"),
        PlatformEntry("gitlab.com", "GitLab", "GitLab", "GitLab"),
        PlatformEntry("bitbucket.org", "Bitbucket", "Bitbucket", "Bitbucket"),
        PlatformEntry("google.com", "Google", "Google", "Google"),
        PlatformEntry("gmail.com", "Google", "Google", "Google"),
        PlatformEntry("youtube.com", "YouTube", "YouTube", "YouTube"),
        PlatformEntry("microsoft.com", "Microsoft", "Microsoft", "Microsoft"),
        PlatformEntry("live.com", "Microsoft", "Microsoft", "Microsoft"),
        PlatformEntry("outlook.com", "Microsoft", "Microsoft", "Microsoft"),
        PlatformEntry("office.com", "Microsoft", "Microsoft", "Microsoft"),
        PlatformEntry("microsoftonline.com", "Microsoft", "Microsoft", "Microsoft"),
        PlatformEntry("azure.com", "Microsoft Azure", "Microsoft Azure", "Microsoft Azure"),
        PlatformEntry("amazon.com", "Amazon", "Amazon", "Amazon"),
        PlatformEntry("amazon.cn", "Amazon", "亚马逊", "亞馬遜"),
        PlatformEntry("amazon.co.jp", "Amazon", "Amazon", "Amazon"),
        PlatformEntry("cloudflare.com", "Cloudflare", "Cloudflare", "Cloudflare"),
        PlatformEntry("openai.com", "OpenAI", "OpenAI", "OpenAI"),
        PlatformEntry("chatgpt.com", "ChatGPT", "ChatGPT", "ChatGPT"),
        PlatformEntry("anthropic.com", "Anthropic", "Anthropic", "Anthropic"),
        PlatformEntry("claude.ai", "Claude", "Claude", "Claude"),
        PlatformEntry("deepseek.com", "DeepSeek", "DeepSeek", "DeepSeek"),
        PlatformEntry("huggingface.co", "Hugging Face", "Hugging Face", "Hugging Face"),
        PlatformEntry("cursor.com", "Cursor", "Cursor", "Cursor"),
        PlatformEntry("figma.com", "Figma", "Figma", "Figma"),
        PlatformEntry("notion.so", "Notion", "Notion", "Notion"),
        PlatformEntry("notion.com", "Notion", "Notion", "Notion"),
        PlatformEntry("dropbox.com", "Dropbox", "Dropbox", "Dropbox"),
        PlatformEntry("slack.com", "Slack", "Slack", "Slack"),
        PlatformEntry("discord.com", "Discord", "Discord", "Discord"),
        PlatformEntry("linear.app", "Linear", "Linear", "Linear"),
        PlatformEntry("vercel.com", "Vercel", "Vercel", "Vercel"),
        PlatformEntry("netlify.com", "Netlify", "Netlify", "Netlify"),
        PlatformEntry("supabase.com", "Supabase", "Supabase", "Supabase"),
        PlatformEntry("stripe.com", "Stripe", "Stripe", "Stripe"),
        PlatformEntry("paypal.com", "PayPal", "PayPal", "PayPal"),
        PlatformEntry("x.com", "X", "X", "X"),
        PlatformEntry("twitter.com", "X", "X", "X"),
        PlatformEntry("facebook.com", "Facebook", "Facebook", "Facebook"),
        PlatformEntry("instagram.com", "Instagram", "Instagram", "Instagram"),
        PlatformEntry("linkedin.com", "LinkedIn", "LinkedIn", "LinkedIn"),
        PlatformEntry("reddit.com", "Reddit", "Reddit", "Reddit"),
        PlatformEntry("steampowered.com", "Steam", "Steam", "Steam"),
        PlatformEntry("steamcommunity.com", "Steam", "Steam", "Steam"),
        PlatformEntry("spotify.com", "Spotify", "Spotify", "Spotify"),
        PlatformEntry("netflix.com", "Netflix", "Netflix", "Netflix"),
        PlatformEntry("zoom.us", "Zoom", "Zoom", "Zoom"),
        PlatformEntry("atlassian.com", "Atlassian", "Atlassian", "Atlassian"),
        PlatformEntry("docker.com", "Docker", "Docker", "Docker"),
        PlatformEntry("npmjs.com", "npm", "npm", "npm"),
        PlatformEntry("pypi.org", "PyPI", "PyPI", "PyPI"),
        PlatformEntry("crates.io", "crates.io", "crates.io", "crates.io"),
        PlatformEntry("digitalocean.com", "DigitalOcean", "DigitalOcean", "DigitalOcean"),
        PlatformEntry("hetzner.com", "Hetzner", "Hetzner", "Hetzner"),
        PlatformEntry("linode.com", "Linode", "Linode", "Linode"),
        PlatformEntry("vultr.com", "Vultr", "Vultr", "Vultr"),
        PlatformEntry("oracle.com", "Oracle", "Oracle", "Oracle"),
        PlatformEntry("ibm.com", "IBM", "IBM", "IBM"),
        PlatformEntry("salesforce.com", "Salesforce", "Salesforce", "Salesforce"),
        PlatformEntry("shopify.com", "Shopify", "Shopify", "Shopify"),
        PlatformEntry("twilio.com", "Twilio", "Twilio", "Twilio"),
        PlatformEntry("sentry.io", "Sentry", "Sentry", "Sentry"),
        PlatformEntry("datadoghq.com", "Datadog", "Datadog", "Datadog"),
        PlatformEntry("tailscale.com", "Tailscale", "Tailscale", "Tailscale"),
        PlatformEntry("synology.com", "Synology", "群晖 Synology", "群暉 Synology"),
        PlatformEntry("1password.com", "1Password", "1Password", "1Password"),
        PlatformEntry("bitwarden.com", "Bitwarden", "Bitwarden", "Bitwarden"),
        PlatformEntry("proton.me", "Proton", "Proton", "Proton"),
        PlatformEntry("protonmail.com", "Proton", "Proton", "Proton"),
        PlatformEntry("fastmail.com", "Fastmail", "Fastmail", "Fastmail"),
        PlatformEntry("namecheap.com", "Namecheap", "Namecheap", "Namecheap"),
        PlatformEntry("godaddy.com", "GoDaddy", "GoDaddy", "GoDaddy"),
        PlatformEntry("porkbun.com", "Porkbun", "Porkbun", "Porkbun"),
        PlatformEntry("jetbrains.com", "JetBrains", "JetBrains", "JetBrains"),
        PlatformEntry("adobe.com", "Adobe", "Adobe", "Adobe"),
        PlatformEntry("canva.com", "Canva", "Canva", "Canva"),
        PlatformEntry("miro.com", "Miro", "Miro", "Miro"),
        PlatformEntry("airtable.com", "Airtable", "Airtable", "Airtable"),
        PlatformEntry("trello.com", "Trello", "Trello", "Trello"),
        PlatformEntry("playstation.com", "PlayStation", "PlayStation", "PlayStation"),
        PlatformEntry("nintendo.com", "Nintendo", "Nintendo", "Nintendo"),
        PlatformEntry("xbox.com", "Xbox", "Xbox", "Xbox"),
        PlatformEntry("epicgames.com", "Epic Games", "Epic Games", "Epic Games"),
        PlatformEntry("twitch.tv", "Twitch", "Twitch", "Twitch"),
        PlatformEntry("tiktok.com", "TikTok", "TikTok", "TikTok"),
        PlatformEntry("airbnb.com", "Airbnb", "Airbnb", "Airbnb"),
        PlatformEntry("uber.com", "Uber", "Uber", "Uber"),
        PlatformEntry("ebay.com", "eBay", "eBay", "eBay"),
        PlatformEntry("wikipedia.org", "Wikipedia", "维基百科", "維基百科"),
        PlatformEntry("telegram.org", "Telegram", "Telegram", "Telegram"),
        PlatformEntry("whatsapp.com", "WhatsApp", "WhatsApp", "WhatsApp"),
        PlatformEntry("line.me", "LINE", "LINE", "LINE"),
        PlatformEntry("rakuten.co.jp", "Rakuten", "乐天 Rakuten", "樂天 Rakuten"),
        PlatformEntry("yahoo.com", "Yahoo", "Yahoo", "Yahoo"),
        PlatformEntry("yahoo.co.jp", "Yahoo! JAPAN", "Yahoo! JAPAN", "Yahoo! JAPAN"),
        PlatformEntry("yandex.ru", "Yandex", "Yandex", "Yandex"),
        PlatformEntry("vk.com", "VK", "VK", "VK"),
        PlatformEntry("stackoverflow.com", "Stack Overflow", "Stack Overflow", "Stack Overflow"),
        PlatformEntry("leetcode.com", "LeetCode", "LeetCode", "LeetCode"),
        // Chinese platforms & cloud/dev
        PlatformEntry("aliyun.com", "Alibaba Cloud", "阿里云", "阿里雲"),
        PlatformEntry("alibabacloud.com", "Alibaba Cloud", "阿里云", "阿里雲"),
        PlatformEntry("alibaba.com", "Alibaba", "阿里巴巴", "阿里巴巴"),
        PlatformEntry("1688.com", "1688", "1688", "1688"),
        PlatformEntry("taobao.com", "Taobao", "淘宝", "淘寶"),
        PlatformEntry("tmall.com", "Tmall", "天猫", "天貓"),
        PlatformEntry("alipay.com", "Alipay", "支付宝", "支付寶"),
        PlatformEntry("dingtalk.com", "DingTalk", "钉钉", "釘釘"),
        PlatformEntry("yuque.com", "Yuque", "语雀", "語雀"),
        PlatformEntry("qq.com", "QQ", "QQ", "QQ"),
        PlatformEntry("tencent.com", "Tencent", "腾讯", "騰訊"),
        PlatformEntry("wechat.com", "WeChat", "微信", "微信"),
        PlatformEntry("jd.com", "JD.com", "京东", "京東"),
        PlatformEntry("pinduoduo.com", "Pinduoduo", "拼多多", "拼多多"),
        PlatformEntry("baidu.com", "Baidu", "百度", "百度"),
        PlatformEntry("zhihu.com", "Zhihu", "知乎", "知乎"),
        PlatformEntry("bilibili.com", "Bilibili", "哔哩哔哩", "嗶哩嗶哩"),
        PlatformEntry("xiaohongshu.com", "Xiaohongshu", "小红书", "小紅書"),
        PlatformEntry("douyin.com", "Douyin", "抖音", "抖音"),
        PlatformEntry("weibo.com", "Weibo", "微博", "微博"),
        PlatformEntry("douban.com", "Douban", "豆瓣", "豆瓣"),
        PlatformEntry("163.com", "NetEase", "网易", "網易"),
        PlatformEntry("126.com", "NetEase", "网易", "網易"),
        PlatformEntry("feishu.cn", "Feishu", "飞书", "飛書"),
        PlatformEntry("larksuite.com", "Lark", "Lark 飞书", "Lark 飛書"),
        PlatformEntry("volcengine.com", "Volcengine", "火山引擎", "火山引擎"),
        PlatformEntry("huaweicloud.com", "Huawei Cloud", "华为云", "華為雲"),
        PlatformEntry("huawei.com", "Huawei", "华为", "華為"),
        PlatformEntry("mi.com", "Xiaomi", "小米", "小米"),
        PlatformEntry("xiaomi.com", "Xiaomi", "小米", "小米"),
        PlatformEntry("meituan.com", "Meituan", "美团", "美團"),
        PlatformEntry("ctrip.com", "Trip.com", "携程", "攜程"),
        PlatformEntry("trip.com", "Trip.com", "携程", "攜程"),
        PlatformEntry("wps.cn", "WPS", "WPS", "WPS"),
        PlatformEntry("kdocs.cn", "WPS Docs", "金山文档", "金山文件"),
        PlatformEntry("juejin.cn", "Juejin", "掘金", "掘金"),
        PlatformEntry("leetcode.cn", "LeetCode", "力扣", "力扣"),
        PlatformEntry("gitee.com", "Gitee", "Gitee", "Gitee"),
        PlatformEntry("csdn.net", "CSDN", "CSDN", "CSDN"),
        PlatformEntry("v2ex.com", "V2EX", "V2EX", "V2EX"),
        PlatformEntry("12306.cn", "12306", "铁路 12306", "鐵路 12306"),
        PlatformEntry("boc.cn", "Bank of China", "中国银行", "中國銀行"),
        PlatformEntry("icbc.com.cn", "ICBC", "工商银行", "工商銀行"),
        PlatformEntry("cmbchina.com", "CMB", "招商银行", "招商銀行"),
        PlatformEntry("ccb.com", "CCB", "建设银行", "建設銀行"),
        PlatformEntry("abchina.com", "ABC", "农业银行", "農業銀行"),
        PlatformEntry("bankcomm.com", "BoCom", "交通银行", "交通銀行"),
        PlatformEntry("sf-express.com", "SF Express", "顺丰速运", "順豐速運"),
        PlatformEntry("amap.com", "Amap", "高德地图", "高德地圖"),
        PlatformEntry("qiniu.com", "Qiniu Cloud", "七牛云", "七牛雲"),
        PlatformEntry("upyun.com", "Upyun", "又拍云", "又拍雲"),
        PlatformEntry("dnspod.cn", "DNSPod", "DNSPod", "DNSPod"),
        PlatformEntry("cnb.cool", "CNB", "CNB", "CNB")
    ).associateBy { it.domain }

    fun extractHostRaw(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        val schemeIdx = trimmed.indexOf("://")
        val withoutScheme = if (schemeIdx >= 0) trimmed.substring(schemeIdx + 3) else trimmed
        val authority = withoutScheme.split('/', '?', '#').firstOrNull()?.trim() ?: ""
        val atIdx = authority.lastIndexOf('@')
        val hostPort = if (atIdx >= 0) authority.substring(atIdx + 1) else authority
        val host = if (hostPort.startsWith("[")) {
            hostPort.removePrefix("[").substringBefore("]")
        } else {
            hostPort.substringBefore(":")
        }
        return host.trim().trimEnd('.').lowercase(Locale.ROOT)
    }

    fun isValidNormalizedHost(clean: String): Boolean {
        if (clean.isEmpty() || clean.length > 253) return false
        if (clean.any { it.code > 127 }) return false
        if (clean == "localhost" || isIPv4(clean)) return true
        val labels = clean.split('.')
        if (labels.size < 2) return false
        for (label in labels) {
            if (label.isEmpty() || label.length > 63 || label.startsWith("xn--")) return false
            if (label.startsWith('-') || label.endsWith('-')) return false
            if (!label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }) return false
        }
        return true
    }

    fun normalizeDomainInput(raw: String): String? {
        val clean = extractHostRaw(raw)
        return if (isValidNormalizedHost(clean)) clean else null
    }

    fun normalizeDomains(rawEntries: List<String>): List<String>? {
        val out = mutableListOf<String>()
        val seen = mutableSetOf<String>()
        for (entry in rawEntries) {
            for (token in entry.split(',', ';', '\n', '\r')) {
                val trimmed = token.trim()
                if (trimmed.isEmpty()) continue
                val normalized = normalizeDomainInput(trimmed) ?: return null
                if (seen.add(normalized)) out.add(normalized)
            }
        }
        return out
    }

    fun normalizeDomainsLossy(rawEntries: List<String>): List<String> {
        val out = mutableListOf<String>()
        val seen = mutableSetOf<String>()
        for (entry in rawEntries) {
            for (token in entry.split(',', ';', '\n', '\r')) {
                val trimmed = token.trim()
                if (trimmed.isEmpty()) continue
                val normalized = normalizeDomainInput(trimmed) ?: continue
                if (seen.add(normalized)) out.add(normalized)
            }
        }
        return out
    }

    fun isIPv4(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() && part.length <= 3 && part.all { it in '0'..'9' } &&
                (part.toIntOrNull()?.let { it in 0..255 } == true)
        }
    }

    fun isInternalHost(host: String): Boolean {
        if (host == "localhost") return true
        val tld = host.substringAfterLast('.', "")
        return tld in internalTlds
    }

    private fun publicSuffixLength(labels: List<String>): Int {
        val n = labels.size
        if (n >= 3) {
            val tail3 = "${labels[n - 3]}.${labels[n - 2]}.${labels[n - 1]}"
            if (tail3 in publicSuffix3) return 3
        }
        if (n >= 2) {
            val tail2 = "${labels[n - 2]}.${labels[n - 1]}"
            if (tail2 in publicSuffix2) return 2
        }
        return 1
    }

    fun isBarePublicSuffix(host: String): Boolean {
        if (host == "localhost" || isIPv4(host) || isInternalHost(host)) return false
        val labels = host.split('.')
        return labels.size <= publicSuffixLength(labels)
    }

    fun registrableDomain(host: String): String {
        val clean = extractHostRaw(host)
        if (clean.isEmpty() || clean == "localhost" || isIPv4(clean) || isInternalHost(clean)) return clean
        val labels = clean.split('.')
        val take = publicSuffixLength(labels) + 1
        if (labels.size <= take) return clean
        return labels.takeLast(take).joinToString(".")
    }

    fun matchRank(savedDomain: String, targetHost: String): Int? {
        val saved = normalizeDomainInput(savedDomain) ?: return null
        val target = normalizeDomainInput(targetHost) ?: return null
        if (saved == target) return 3
        if (saved == "localhost" || target == "localhost" || isIPv4(saved) || isIPv4(target)) return null
        if (isBarePublicSuffix(saved)) return null
        if (target.endsWith(".$saved")) return 2
        if (!isInternalHost(target) && !isBarePublicSuffix(target) && saved.endsWith(".$target")) return 2
        if (!isInternalHost(saved) && !isInternalHost(target)) {
            val regSaved = registrableDomain(saved)
            val regTarget = registrableDomain(target)
            if (!isBarePublicSuffix(regSaved) && regSaved == regTarget) return 1
        }
        return null
    }

    fun matchRank(savedDomains: List<String>, targetHost: String): Int? =
        savedDomains.mapNotNull { matchRank(it, targetHost) }.maxOrNull()

    private fun resolveLocaleTag(overrideTag: String?): String {
        if (!overrideTag.isNullOrBlank()) return overrideTag
        return when (val cur = KeyfoldI18n.currentLocale.value) {
            KeyfoldLocale.ZH_HANS -> "zh-Hans"
            KeyfoldLocale.ZH_HANT -> "zh-Hant"
            KeyfoldLocale.EN -> "en"
            KeyfoldLocale.JA -> "ja"
            KeyfoldLocale.RU -> "ru"
            KeyfoldLocale.SYSTEM -> {
                val sys = Locale.getDefault()
                val lang = sys.language.lowercase(Locale.ROOT)
                if (lang == "zh") {
                    val script = sys.script.lowercase(Locale.ROOT)
                    val country = sys.country.lowercase(Locale.ROOT)
                    if (script == "hant" || country in setOf("tw", "hk", "mo")) "zh-Hant" else "zh-Hans"
                } else {
                    lang
                }
            }
        }
    }

    fun suggestPlatformName(rawDomain: String, localeTag: String? = null): String? {
        val host = normalizeDomainInput(rawDomain) ?: return null
        if (host == "localhost" || isIPv4(host)) return host

        val tag = resolveLocaleTag(localeTag)
        val preferZh = tag.startsWith("zh", ignoreCase = true)
        val traditionalZh = tag.equals("zh-Hant", ignoreCase = true)

        fun pick(entry: PlatformEntry): String = when {
            !preferZh -> entry.en
            traditionalZh -> entry.zhHant
            else -> entry.zhHans
        }

        for (entry in hostEntries) {
            if (host == entry.domain || host.endsWith(".${entry.domain}")) return pick(entry)
        }

        val reg = registrableDomain(host)
        registrableEntries[reg]?.let { return pick(it) }

        val labels = host.split('.')
        val candidate = if (isInternalHost(host)) {
            labels.dropLast(1).firstOrNull { it !in genericSubdomains } ?: labels.firstOrNull() ?: host
        } else {
            val regLabels = reg.split('.')
            val suffixLen = publicSuffixLength(regLabels)
            if (regLabels.size > suffixLen) regLabels[regLabels.size - suffixLen - 1]
            else regLabels.firstOrNull() ?: host
        }
        return formatLabel(candidate).ifEmpty { null }
    }

    fun suggestPlatformName(rawDomains: List<String>, localeTag: String? = null): String? {
        for (raw in rawDomains) {
            for (token in raw.split(',', ';', '\n', '\r')) {
                suggestPlatformName(token, localeTag)?.let { return it }
            }
        }
        return null
    }

    private fun formatLabel(label: String): String =
        label.split('-', '_')
            .filter { it.isNotEmpty() }
            .joinToString(" ") { part ->
                if (part in uppercaseAcronyms) part.uppercase(Locale.ROOT)
                else part.replaceFirstChar { it.titlecase(Locale.ROOT) }
            }
}
