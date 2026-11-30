/**
 * BotGuard 2 for Vercel - stops crawlers, scrapers, scanners and bot floods before they reach your site.
 *
 * INSTALL: put this file in the ROOT of your project (next to package.json) and set BOT_GUARD_SECRET
 * (Vercel -> Settings -> Environment Variables) to a long random string. No packages needed.
 *   - Plain HTML / Vite / others: name it middleware.js and add "type": "module" to package.json
 *   - Next.js 15 or older: middleware.js next to app/ or pages/ (inside src/ if you use src/)
 *   - Next.js 16 or newer: proxy.js, same place
 * Optional, recommended for busy sites: connect Upstash Redis or Vercel KV (Vercel -> Storage). This file then reads
 * UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN (or KV_REST_API_URL / KV_REST_API_TOKEN) and shares bans, rate
 * limits and used answers across all Vercel servers. Without it the same protection runs per server.
 *
 * LAYERS, in order:
 *   1. Your own IP allow / block lists (CIDR ranges too) and country rules (Vercel's x-vercel-ip-country).
 *   2. Bans: an IP that hit a scanner trap, failed the check 3 times or flooded the site is refused for BAN_MINUTES.
 *   3. Scanner traps: /wp-login.php, /.env, /.git/, /phpmyadmin ... (they do not exist on your site, so only scanners
 *      ask for them) and a hidden trap link on the check page that only link-following crawlers see -> instant ban.
 *   4. Known crawlers and tools: search engines and link previews (refused unless allowed), AI scrapers, SEO crawlers,
 *      HTTP libraries (curl, python-requests, Go, axios ...), headless browsers, empty user agents.
 *   5. Browser headers: a "Chrome" or "Firefox" without the Accept / Sec-Fetch / Sec-CH-UA headers every real copy sends.
 *   6. The browser check: a blank page for about half a second runs BrowserGuard - 20+ signals (webdriver and
 *      automation traces, engine / version / platform lies, headless traits) and a proof-of-work whose difficulty
 *      rises for IPs that ask for many checks. Answers are signed, expire after 3 minutes and work only once.
 *   7. A real browser gets a signed pass cookie (bound to its browser and network) for PASS_MINUTES.
 *   8. Rate limits on check pages and on pages for passed visitors; heavy flooding gets the IP banned.
 *   Files (images, CSS, JS, fonts, PDFs) are only served to passed visitors. robots.txt stays public.
 */

// ===================================== SETTINGS =====================================
const SETTINGS = {
    PASS_MINUTES: 30,               // how long a verified visitor is trusted
    PASS_BINDING: 'subnet',         // pass cookie bound to: 'ip' (exact IP), 'subnet' (same /24 or /48 network), 'none'
    PASS_VERSION: 1,                // change this number to sign everyone out (everyone is checked again)

    // Everyone must pass: search engines and link previews are refused (the site is not indexed, shared links show
    // no preview). Set to true to let them in again (identified by user agent).
    ALLOW_SEARCH_ENGINES: false,    // Googlebot, Bingbot, DuckDuckBot, Applebot, YandexBot ...
    ALLOW_LINK_PREVIEWS: false,     // WhatsApp, Facebook, X/Twitter, LinkedIn, Slack, Telegram, Discord, Pinterest
    BLOCK_AI_CRAWLERS: true,        // GPTBot, ClaudeBot, CCBot, Bytespider, PerplexityBot, Amazonbot, ...
    BLOCK_SEO_CRAWLERS: true,       // AhrefsBot, SemrushBot, MJ12bot, DotBot, DataForSeoBot, ...
    PROTECT_FILES: true,            // images, CSS, JS, fonts, PDFs only for visitors who passed
    HEADER_CHECKS: true,            // browsers must send the headers real browsers send (on HTTPS)

    MAX_PAGES_PER_MINUTE: 90,       // per IP for passed visitors (0 = off); 5x this = ban
    MAX_CHECKS_PER_MINUTE: 20,      // per IP for check pages and answers (0 = off)
    ADAPTIVE_DIFFICULTY: true,      // the more checks an IP asks for, the harder (slower) its puzzle
    BAN_AFTER_FAILS: 3,             // failed checks per IP within 10 minutes before a ban (0 = never)
    BAN_MINUTES: 60,

    ALLOW_IPS: [],                  // never checked, e.g. ['203.0.113.7', '198.51.100.0/24'] (your office, monitoring)
    BLOCK_IPS: [],                  // always refused, IPs or CIDR ranges (IPv4 and IPv6)
    ALLOW_COUNTRIES: [],            // if not empty, only these countries get in, e.g. ['IN', 'US']
    BLOCK_COUNTRIES: [],            // refused countries, e.g. ['CN', 'RU']

    // Never checked (prefix match): webhooks that other services call, health checks.
    ALLOW_PATHS: ['/robots.txt', '/.well-known/', '/api/webhook'],
    // Only scanners ask for these on a site that does not have them: one request = ban. Remove any your site uses.
    TRAP_PATHS: ['/wp-admin', '/wp-login.php', '/wp-content/', '/wp-includes/', '/xmlrpc.php', '/.env', '/.git/',
        '/.aws/', '/.ssh/', '/.DS_Store', '/phpmyadmin', '/pma/', '/myadmin', '/vendor/phpunit', '/cgi-bin/',
        '/server-status', '/actuator', '/boaform', '/HNAP1', '/config.json', '/backup.zip', '/__botguard/trap'],

    PAGE_TITLE: 'Loading…',
    LOG: true,                      // write refusals to the Vercel log (one JSON line each)
};
// ====================================================================================

export const config = {
    // Every path (pages and files) except Vercel's own internal routes.
    matcher: ['/((?!_vercel).*)'],
};

const VERIFY_PATH = '/__botguard';
const COOKIE = 'bg_pass';
const TOKEN_TTL = 180;
const FILE_RE = /\.(?:css|js|mjs|map|json|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|pdf|txt|xml|zip|webmanifest)$/i;

const SEARCH_ENGINES = /Googlebot|Google-InspectionTool|GoogleOther|Storebot-Google|bingbot|BingPreview|DuckDuckBot|Applebot(?!-Extended)|YandexBot|Baiduspider|Qwantify|SeznamBot|Yeti\//i;
const LINK_PREVIEWS = /facebookexternalhit|Facebot|Twitterbot|LinkedInBot|Slackbot|WhatsApp|TelegramBot|Discordbot|Pinterestbot|redditbot|SkypeUriPreview|vkShare|Embedly|Iframely/i;
const AI_CRAWLERS = /GPTBot|ChatGPT-User|OAI-SearchBot|CCBot|ClaudeBot|Claude-Web|anthropic-ai|Bytespider|PerplexityBot|Perplexity-User|Amazonbot|meta-externalagent|meta-externalfetcher|FacebookBot|Diffbot|cohere-ai|ImagesiftBot|Omgilibot|omgili|YouBot|Timpibot|AI2Bot|Ai2Bot-Dolma|PetalBot|Scrapy|img2dataset|Kangaroo Bot|webzio|ICC-Crawler|Sidetrade|FriendlyCrawler|DuckAssistBot/i;
const SEO_CRAWLERS = /AhrefsBot|AhrefsSiteAudit|SemrushBot|SiteAuditBot|MJ12bot|DotBot|DataForSeoBot|BLEXBot|SerpstatBot|serpstatbot|Barkrowler|MegaIndex|SEOkicks|seokicks|Screaming Frog|rogerbot|linkdexbot|spbot|BacklinksExtendedBot|ZoominfoBot|SeekportBot/i;
const TOOLS = /^\s*$|curl\/|Wget|python-requests|python-urllib|Python\/|aiohttp|httpx|Go-http-client|Java\/|okhttp|Apache-HttpClient|axios\/|node-fetch|undici|got \(|libwww-perl|LWP::|HTTrack|Nutch|Heritrix|PhantomJS|HeadlessChrome|Puppeteer|Playwright|Selenium|Cypress|jsdom|Postman|insomnia|httpie|Ruby|Faraday|Guzzle|PHP\/|WinHttp|Synapse|masscan|zgrab|nmap|Nikto|sqlmap|Nuclei|Expanse|CensysInspect|Shodan|Bytedance|\bbot\b|[a-z]bot\/\d|crawler|spider/i;   // generic "XyzBot/1.0"; not phone models like "Cubot"

// The browser side (BrowserGuard), shipped inline in the check page.
const BROWSER_GUARD_JS = "/*!\n * BrowserGuard 1.0 - is this a real browser, driven by a real person?\n * No dependencies, no cookies, no network requests, works in every modern browser (and IE-free ES5).\n *\n * It collects evidence that automation tools find hard to fake all at once, and solves a small proof-of-work:\n *   - automation markers: navigator.webdriver (also inside a fresh iframe, where stealth patches usually do not reach),\n *     Selenium / ChromeDriver / PhantomJS / Nightmare / Playwright / Puppeteer / Cypress / Node globals\n *   - tampering: a webdriver flag hidden by redefining it, or a user agent faked in the page only\n *   - lies about the browser: the JavaScript engine (V8 / SpiderMonkey / JavaScriptCore, from its own error messages),\n *     the operating system and - in Chromium browsers - the built-in brand version and platform (navigator.userAgentData)\n *     must match what the user agent claims\n *   - headless traits: \"HeadlessChrome\" brand, zero-size window, the default 800x600 headless screen, a screen without\n *     taskbar/dock, software-only graphics, the notification-permission contradiction, missing window.chrome / PDF\n *     plugins in desktop Chrome, a DevTools-protocol listener\n *\n * The DECISION must be made on your server (browser-guard.php / Shorty's includes/browser_guard.php): a bot can\n * always skip JavaScript, so never put the protected address in the page. BrowserGuard.verdict() mirrors the\n * server rules for pages that only want a client-side hint.\n *\n * API\n *   BrowserGuard.whenVisible(cb)            run cb once the page is really shown (not prerendered, not a hidden tab)\n *   BrowserGuard.collect(cb)                cb(signals)  - about 300 ms at most\n *   BrowserGuard.solve(token, prefix, cb)   cb(n): sha256(token + n) starts with prefix; cb(-1) if not found\n *   BrowserGuard.verdict(signals[, ua])     { bot: bool, reason: string|null, score: number, flags: [] }\n *   BrowserGuard.check(cb)                  whenVisible + collect + verdict, cb(result, signals)\n */\n(function (root) {\n    'use strict';\n    var doc = root.document, nav = root.navigator || {}, loadedAt = Date.now(), interactions = 0;\n\n    // Count real input while the page is open (recorded for statistics, never required: links open without a click).\n    ['mousemove', 'pointerdown', 'touchstart', 'keydown', 'scroll', 'wheel'].forEach(function (t) {\n        try { root.addEventListener(t, function (e) { if (e.isTrusted !== false) interactions++; }, { passive: true, capture: true }); } catch (e) { /* old browser */ }\n    });\n\n    var AUTOMATION_GLOBALS = [\n        '_phantom', 'callPhantom', '__phantomas', '__nightmare', 'domAutomation', 'domAutomationController',\n        '_selenium', '_Selenium_IDE_Recorder', 'calledSelenium', '__webdriver_evaluate', '__selenium_evaluate',\n        '__webdriver_script_function', '__webdriver_script_func', '__webdriver_script_fn', '__fxdriver_evaluate',\n        '__driver_unwrapped', '__webdriver_unwrapped', '__driver_evaluate', '__selenium_unwrapped', '__fxdriver_unwrapped',\n        '__lastWatirAlert', '__lastWatirConfirm', '__lastWatirPrompt', '_WEBDRIVER_ELEM_CACHE', 'webdriver',\n        '__playwright__binding__', '__pwInitScripts', '__puppeteer_evaluation_script__', '_cypress', 'Cypress',\n        'fmget_targets', 'geb', 'awesomium', 'external_ok'\n        // Not listed on purpose: require / process / Buffer / global. Normal sites define them (RequireJS, bundler\n        // polyfills), so they would block real visitors. Node-based fakes (jsdom) are caught by their user agent instead.\n    ];\n\n    function safe(fn, fallback) { try { var v = fn(); return v === undefined ? fallback : v; } catch (e) { return fallback; } }\n    function isNative(fn) { return typeof fn === 'function' && /\\{\\s*\\[native code\\]\\s*\\}\\s*$/.test(Function.prototype.toString.call(fn)); }\n\n    /** Which JavaScript engine is really running, told by the wording of its own error messages. */\n    function engine() {\n        try { null.f(); } catch (e) {\n            var m = String((e && e.message) || '');\n            if (/Cannot read prop/i.test(m)) return 'v8';\n            if (/null has no properties|is null/i.test(m)) return 'gecko';\n            if (/null is not an object/i.test(m)) return 'webkit';\n        }\n        return '?';\n    }\n\n    function automationGlobals() {\n        var found = [];\n        for (var i = 0; i < AUTOMATION_GLOBALS.length && found.length < 6; i++) {\n            if (safe(function () { return AUTOMATION_GLOBALS[i] in root && root[AUTOMATION_GLOBALS[i]] != null; }, false)) found.push(AUTOMATION_GLOBALS[i]);\n        }\n        var attrs = ['webdriver', 'selenium', 'driver'];\n        for (var j = 0; j < attrs.length; j++) {\n            if (safe(function () { return doc.documentElement.getAttribute(attrs[j]) !== null; }, false)) found.push('@' + attrs[j]);\n        }\n        return found;\n    }\n\n    /** ChromeDriver leaves cdc_ / $wdc_ keys on document or window. */\n    function driverKeys() {\n        return safe(function () {\n            var re = /^\\$?cdc_|^\\$wdc_|^\\$chrome_asyncScriptInfo|^__\\$webdriverAsyncExecutor/;\n            for (var k in doc) { if (re.test(k)) return true; }\n            var keys = Object.keys(root);\n            for (var i = 0; i < keys.length; i++) { if (re.test(keys[i])) return true; }\n            return false;\n        }, false);\n    }\n\n    /** navigator.webdriver hidden by redefining it (stealth plugins) instead of being a genuine false. */\n    function webdriverPatched() {\n        return safe(function () {\n            if (Object.getOwnPropertyDescriptor(nav, 'webdriver')) return true;          // real browsers keep it on the prototype\n            var d = root.Navigator && Object.getOwnPropertyDescriptor(root.Navigator.prototype, 'webdriver');\n            if (d && d.get && !isNative(d.get)) return true;\n            var u = root.Navigator && Object.getOwnPropertyDescriptor(root.Navigator.prototype, 'userAgent');\n            if (u && u.get && !isNative(u.get)) return true;\n            return false;\n        }, false);\n    }\n\n    /** A brand-new iframe gets an untouched navigator: patches made only to the main page show up as differences. */\n    function iframeProbe() {\n        return safe(function () {\n            var f = doc.createElement('iframe');\n            f.style.cssText = 'display:none;width:0;height:0;border:0';\n            f.setAttribute('aria-hidden', 'true');\n            f.tabIndex = -1;\n            (doc.body || doc.documentElement).appendChild(f);\n            var w = f.contentWindow, n = w && w.navigator;\n            var r = { wd: !!(n && n.webdriver), ua: n ? String(n.userAgent || '') : null };\n            f.parentNode.removeChild(f);\n            return r;\n        }, { wd: false, ua: null });\n    }\n\n    function webglRenderer() {\n        return safe(function () {\n            var c = doc.createElement('canvas'), gl = c.getContext('webgl') || c.getContext('experimental-webgl');\n            if (!gl) return 'none';\n            var ext = gl.getExtension('WEBGL_debug_renderer_info');\n            var r = String((ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER)) || '');\n            var lose = gl.getExtension('WEBGL_lose_context');\n            if (lose) lose.loseContext();\n            return r.slice(0, 120);\n        }, '');\n    }\n\n    /** True when a DevTools-protocol client (Puppeteer, Playwright, CDP bots) is listening to the console. */\n    function devtoolsProtocol() {\n        var hit = false;\n        try {\n            var e = new Error('bg');\n            Object.defineProperty(e, 'stack', { configurable: true, get: function () { hit = true; return ''; } });\n            if (root.console && root.console.debug) root.console.debug(e);\n        } catch (x) { /* ignore */ }\n        return hit;\n    }\n\n    /** Headless Chrome reports notifications \"denied\" while the permission API says \"prompt\". */\n    function permissionContradiction(cb) {\n        var done = false;\n        function finish(v) { if (!done) { done = true; cb(v); } }\n        setTimeout(function () { finish(null); }, 300);\n        try {\n            if (!nav.permissions || !nav.permissions.query || !root.Notification) return finish(null);\n            nav.permissions.query({ name: 'notifications' }).then(function (p) {\n                finish(root.Notification.permission === 'denied' && p.state === 'prompt');\n            }, function () { finish(null); });\n        } catch (e) { finish(null); }\n    }\n\n    function whenVisible(cb) {\n        if (doc.prerendering) {\n            doc.addEventListener('prerenderingchange', function () { whenVisible(cb); }, { once: true });\n            return;\n        }\n        if (doc.visibilityState === 'hidden') {\n            var h = function () {\n                if (doc.visibilityState !== 'hidden') { doc.removeEventListener('visibilitychange', h); cb(); }\n            };\n            doc.addEventListener('visibilitychange', h);\n            return;\n        }\n        cb();\n    }\n\n    function collect(cb) {\n        var started = Date.now(), s = root.screen || {}, uad = nav.userAgentData;\n        var brands = safe(function () { return (uad && uad.brands || []).map(function (b) { return b.brand; }).join(','); }, '');\n        // Major version of the Chromium engine according to the browser itself (a faked user agent rarely matches it).\n        var brandVersion = safe(function () {\n            var list = (uad && uad.brands) || [], pick = null;\n            for (var i = 0; i < list.length; i++) {\n                if (/^Chromium$/i.test(list[i].brand)) { pick = list[i]; break; }\n                if (!pick && /Chrome|Edge|Opera|Brave|Samsung|WebView|Yandex/i.test(list[i].brand)) pick = list[i];\n            }\n            return pick ? parseInt(pick.version, 10) || null : null;\n        }, null);\n        var frame = iframeProbe();\n        var signals = {\n            v: 1,\n            wd: !!safe(function () { return nav.webdriver; }, false),\n            wdp: webdriverPatched(),\n            au: automationGlobals(),\n            cdc: driverKeys(),\n            hd: /HeadlessChrome/i.test(brands) || /HeadlessChrome|PhantomJS|SlimerJS|jsdom|Electron\\/.*HeadlessChrome/i.test(String(nav.userAgent || '')),\n            ua: String(nav.userAgent || '').slice(0, 1000),\n            pf: String(safe(function () { return nav.platform; }, '') || '').slice(0, 40),\n            mob: safe(function () { return uad ? !!uad.mobile : null; }, null),\n            uv: brandVersion,\n            up: safe(function () { return uad ? String(uad.platform || '') : null; }, null),\n            en: engine(),\n            ifw: frame.wd,\n            ifu: frame.ua !== null && frame.ua !== String(nav.userAgent || ''),\n            pl: safe(function () { return nav.plugins ? nav.plugins.length : -1; }, -1),\n            ch: !!root.chrome,\n            ow: root.outerWidth || 0, oh: root.outerHeight || 0, iw: root.innerWidth || 0, ih: root.innerHeight || 0,\n            sw: s.width || 0, sh: s.height || 0, aw: s.availWidth || 0, ah: s.availHeight || 0,\n            mt: safe(function () { return nav.maxTouchPoints || 0; }, 0),\n            lang: (nav.languages && nav.languages.length) || (nav.language ? 1 : 0),\n            tz: safe(function () { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; }, ''),\n            hc: nav.hardwareConcurrency || 0,\n            gl: webglRenderer(),\n            cdp: devtoolsProtocol(),\n            vis: doc.visibilityState || '',\n            ev: interactions,\n            age: Date.now() - loadedAt\n        };\n        permissionContradiction(function (pm) {\n            signals.pm = pm;\n            signals.t = Date.now() - started;\n            cb(signals);\n        });\n    }\n\n    // ---- SHA-256 proof-of-work (synchronous chunks: fast on old phones and in Firefox, no crypto.subtle needed) ----\n    function sha256(str) {\n        var K = [], H = [1779033703, -1150833019, 1013904242, -1521486534, 1359893119, 2600822924, 528734635, 1541459225], i, j;\n        for (i = 0, j = 2; i < 64; j++) { var p = true; for (var k = 2; k * k <= j; k++) if (j % k === 0) { p = false; break; } if (p) { K[i++] = (Math.pow(j, 1 / 3) % 1 * 4294967296) | 0; } }\n        var bytes = unescape(encodeURIComponent(str)), l = bytes.length, words = [];\n        for (i = 0; i < l; i++) words[i >> 2] |= bytes.charCodeAt(i) << (24 - (i % 4) * 8);\n        words[l >> 2] |= 0x80 << (24 - (l % 4) * 8);\n        words[(((l + 8) >> 6) << 4) + 15] = l * 8;\n        var W = new Array(64);\n        for (var off = 0; off < words.length; off += 16) {\n            var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];\n            for (i = 0; i < 64; i++) {\n                if (i < 16) W[i] = words[off + i] | 0;\n                else { var g0 = W[i - 15], g1 = W[i - 2];\n                    W[i] = (W[i - 16] + (((g0 >>> 7) | (g0 << 25)) ^ ((g0 >>> 18) | (g0 << 14)) ^ (g0 >>> 3)) + W[i - 7] + (((g1 >>> 17) | (g1 << 15)) ^ ((g1 >>> 19) | (g1 << 13)) ^ (g1 >>> 10))) | 0; }\n                var t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;\n                var t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;\n                h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;\n            }\n            H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;\n            H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;\n        }\n        var out = '';\n        for (i = 0; i < 8; i++) out += ('00000000' + (H[i] >>> 0).toString(16)).slice(-8);\n        return out;\n    }\n\n    function solve(token, prefix, cb) {\n        var n = 0;\n        (function chunk() {\n            var stop = n + 4000;\n            for (; n < stop; n++) { if (sha256(token + n).indexOf(prefix) === 0) { cb(n); return; } }\n            if (n > 2000000) { cb(-1); return; }\n            setTimeout(chunk, 0);\n        })();\n    }\n\n    // ---- Scoring. KEEP IN SYNC with browser_guard_verdict() in PHP (the server's copy is the one that counts) ----\n    function expectedEngine(ua) {\n        if (/iPhone|iPad|iPod|CriOS|FxiOS|EdgiOS/.test(ua)) return 'webkit';\n        if (/Macintosh/.test(ua) && /Version\\/[\\d.]+.*Safari/.test(ua) && !/Chrome|Chromium|Firefox|Edg/.test(ua)) return 'webkit';\n        if (/Firefox\\//.test(ua) && !/Seamonkey/i.test(ua)) return 'gecko';\n        if (/Chrome\\/|Chromium\\/|Edg\\/|OPR\\/|SamsungBrowser/.test(ua)) return 'v8';\n        return '';\n    }\n    function platformMismatch(ua, pf) {\n        if (!pf) return false;\n        if (/Windows NT/.test(ua)) return !/^Win/i.test(pf);\n        if (/iPhone|iPod/.test(ua)) return !/iPhone|iPod/i.test(pf);\n        if (/iPad/.test(ua)) return !/iPad|Mac/i.test(pf);\n        if (/Macintosh/.test(ua)) return !/Mac|iPad|iPhone/i.test(pf);\n        if (/Android/.test(ua)) return !/Linux|Android|arm|aarch|null/i.test(pf);\n        if (/CrOS|X11|Linux/.test(ua)) return !/Linux|X11|CrOS/i.test(pf);\n        return false;\n    }\n    function uaPlatformMismatch(ua, up) {\n        if (!up) return false;\n        var map = { 'Windows': /Windows NT/, 'macOS': /Macintosh/, 'Android': /Android|X11; Linux|Linux x86_64/, 'Linux': /X11|Linux/, 'Chrome OS': /CrOS/, 'ChromeOS': /CrOS/ };\n        return map[up] ? !map[up].test(ua) : false;\n    }\n    function verdict(s, headerUa) {\n        var flags = [], score = 0, ua = String(s.ua || '');\n        function add(flag, pts) { flags.push(flag); score += pts; }\n        if (s.wd || s.ifw) return { bot: true, reason: 'webdriver', score: 99, flags: ['webdriver'] };\n        if ((s.au && s.au.length) || s.cdc) return { bot: true, reason: 'automation', score: 99, flags: ['automation:' + (s.au || []).join('+')] };\n        if (s.hd) return { bot: true, reason: 'headless', score: 99, flags: ['headless'] };\n        if (s.wdp) return { bot: true, reason: 'tampered', score: 99, flags: ['tampered'] };\n        if (!(s.sw > 0) || !(s.sh > 0) || !(s.lang > 0)) return { bot: true, reason: 'challenge_failed', score: 99, flags: ['no_screen_or_language'] };\n        var mobile = /Mobi|Android|iPhone|iPad|iPod/.test(ua), desktopChrome = /Chrome\\//.test(ua) && !mobile && !/CriOS/.test(ua);\n        if (headerUa !== undefined && headerUa !== null && String(headerUa) !== ua) add('ua_header_mismatch', 3);\n        var exp = expectedEngine(ua);\n        if (exp && s.en && s.en !== '?' && s.en !== exp) add('engine_' + s.en + '_not_' + exp, 3);\n        if (s.ifu) add('iframe_ua_differs', 3);\n        var uaMajor = (ua.match(/(?:Chrome|Chromium)\\/(\\d+)/) || [])[1];\n        if (s.uv && uaMajor && !/CriOS/.test(ua) && Math.abs(parseInt(uaMajor, 10) - s.uv) > 0) add('ua_version_mismatch', 3);\n        if (uaPlatformMismatch(ua, s.up)) add('ua_platform_mismatch', 2);\n        if (platformMismatch(ua, s.pf)) add('platform_mismatch', 2);\n        if (!mobile && s.ow === 0 && s.oh === 0) add('zero_window', 2);\n        if (!mobile && s.sw === 800 && s.sh === 600) add('default_headless_screen', 2);\n        if (!mobile && s.aw && s.ah && s.aw === s.sw && s.ah === s.sh) add('no_taskbar', 1);\n        if (s.pm === true) add('permission_contradiction', 2);\n        if (desktopChrome && !s.ch) add('no_window_chrome', 1);\n        if (desktopChrome && s.pl === 0) add('no_plugins', 1);\n        if (/SwiftShader|llvmpipe|Mesa OffScreen|softpipe|Basic Render Driver/i.test(String(s.gl || ''))) add('software_graphics', 1);\n        if (s.cdp) add('devtools_protocol', 1);\n        if (s.sw < 200 || s.sh < 200) add('tiny_screen', 1);\n        if (/iPhone|Android.*Mobile/.test(ua) && s.mt === 0) add('mobile_without_touch', 1);\n        return { bot: score >= 3, reason: score >= 3 ? 'fake_browser' : null, score: score, flags: flags };\n    }\n\n    function check(cb) {\n        whenVisible(function () { collect(function (s) { cb(verdict(s), s); }); });\n    }\n\n    root.BrowserGuard = { version: '1.0', whenVisible: whenVisible, collect: collect, solve: solve, sha256: sha256, verdict: verdict, check: check };\n})(window);\n";

// ================================================================ helpers
const enc = new TextEncoder();
let keyPromise = null;
let warnedNoSecret = false;
function env(name) { return (typeof process !== 'undefined' && process.env && process.env[name]) || ''; }
function secret() { return env('BOT_GUARD_SECRET'); }
function hmacKey() { return keyPromise ??= crypto.subtle.importKey('raw', enc.encode(secret()), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); }
function hex(buf) { return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join(''); }
async function sign(data) { return hex(await crypto.subtle.sign('HMAC', await hmacKey(), enc.encode(data))).slice(0, 32); }
async function sha256(data) { return hex(await crypto.subtle.digest('SHA-256', enc.encode(data))); }
function safeEqual(a, b) { a = String(a); b = String(b); if (a.length !== b.length) return false; let x = 0; for (let i = 0; i < a.length; i++) x |= a.charCodeAt(i) ^ b.charCodeAt(i); return x === 0; }
function clientIp(req) {
    // Vercel overwrites x-forwarded-for / x-real-ip with the real client address, so visitors cannot spoof them.
    return (req.headers.get('x-real-ip') || (req.headers.get('x-forwarded-for') || '').split(',')[0] || '').trim();
}
function cookie(req, name) {
    const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
    return m ? decodeURIComponent(m[1]) : '';
}
function deny(status, text, extra = {}) {
    return new Response(text, { status, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'x-robots-tag': 'noindex, nofollow', ...extra } });
}
function log(event, data) {
    if (SETTINGS.LOG) console.warn(JSON.stringify({ botguard: event, ...data }));
}

// ---- IP addresses and CIDR ranges (IPv4 and IPv6) ----
function ipToBig(ip) {
    ip = String(ip).trim();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
        const p = ip.split('.').map(Number);
        if (p.some((n) => n > 255)) return null;
        return { v: BigInt(((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]), bits: 32 };
    }
    if (ip.includes(':')) {
        ip = ip.replace(/^\[|\]$/g, '').split('%')[0];
        const v4 = ip.match(/(\d{1,3}(?:\.\d{1,3}){3})$/);      // ::ffff:1.2.3.4
        if (v4) { const b = ipToBig(v4[1]); if (!b) return null; ip = ip.slice(0, -v4[1].length) + ((b.v >> 16n).toString(16)) + ':' + ((b.v & 0xffffn).toString(16)); }
        const halves = ip.split('::');
        if (halves.length > 2) return null;
        const head = halves[0] ? halves[0].split(':') : [], tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
        const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
        const groups = [...head, ...Array(Math.max(0, fill)).fill('0'), ...tail];
        if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
        return { v: groups.reduce((acc, g) => (acc << 16n) + BigInt(parseInt(g, 16)), 0n), bits: 128 };
    }
    return null;
}
function ipMatches(ip, rule) {
    const [net, len] = String(rule).split('/');
    const a = ipToBig(ip), b = ipToBig(net);
    if (!a || !b || a.bits !== b.bits) return false;
    const n = len === undefined ? a.bits : Math.max(0, Math.min(a.bits, parseInt(len, 10)));
    if (n === 0) return true;
    const shift = BigInt(a.bits - n);
    return (a.v >> shift) === (b.v >> shift);
}
function inList(ip, list) { return !!ip && list.some((r) => ipMatches(ip, r)); }
function networkOf(ip) {
    const a = ipToBig(ip);
    if (!a) return ip;
    return a.bits === 32 ? (a.v >> 8n).toString(16) + '/24' : (a.v >> 80n).toString(16) + '/48';
}

// ---- Shared memory: Upstash Redis / Vercel KV when configured, otherwise this server's memory ----
const REDIS_URL = (env('UPSTASH_REDIS_REST_URL') || env('KV_REST_API_URL')).replace(/\/$/, '');
const REDIS_TOKEN = env('UPSTASH_REDIS_REST_TOKEN') || env('KV_REST_API_TOKEN');
const mem = new Map();
function memSweep() { if (mem.size > 50000) { const now = Date.now(); for (const [k, v] of mem) if (v.exp < now) mem.delete(k); } }
async function redis(commands) {
    try {
        const r = await fetch(REDIS_URL + '/pipeline', {
            method: 'POST',
            headers: { authorization: 'Bearer ' + REDIS_TOKEN, 'content-type': 'application/json' },
            body: JSON.stringify(commands),
            signal: AbortSignal.timeout(800),
        });
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return (await r.json()).map((x) => x.result);
    } catch (e) {
        log('store_error', { error: String(e && e.message || e) });
        return null; // fall back to local memory: never break the site because the store is down
    }
}
const store = {
    /** Count an event in a window; returns the new count. */
    async incr(key, ttl) {
        if (REDIS_URL && REDIS_TOKEN) {
            const r = await redis([['SET', 'bg:' + key, '0', 'EX', String(ttl), 'NX'], ['INCR', 'bg:' + key]]);
            if (r) return Number(r[1]) || 0;
        }
        memSweep();
        const now = Date.now(); let e = mem.get(key);
        if (!e || e.exp < now) { e = { v: 0, exp: now + ttl * 1000 }; mem.set(key, e); }
        return ++e.v;
    },
    /** Set only if absent; true when it was newly set. */
    async add(key, ttl) {
        if (REDIS_URL && REDIS_TOKEN) {
            const r = await redis([['SET', 'bg:' + key, '1', 'EX', String(ttl), 'NX']]);
            if (r) return r[0] === 'OK';
        }
        memSweep();
        const now = Date.now(), e = mem.get(key);
        if (e && e.exp >= now) return false;
        mem.set(key, { v: 1, exp: now + ttl * 1000 });
        return true;
    },
    async has(key) {
        if (REDIS_URL && REDIS_TOKEN) {
            const r = await redis([['GET', 'bg:' + key]]);
            if (r) return r[0] !== null && r[0] !== undefined;
        }
        const e = mem.get(key);
        return !!e && e.exp >= Date.now();
    },
    async put(key, ttl) {
        if (REDIS_URL && REDIS_TOKEN) {
            const r = await redis([['SET', 'bg:' + key, '1', 'EX', String(ttl)]]);
            if (r) return;
        }
        mem.set(key, { v: 1, exp: Date.now() + ttl * 1000 });
    },
};

async function ban(ip, reason, info = {}) {
    if (!ip || inList(ip, SETTINGS.ALLOW_IPS)) return;
    await store.put('ban:' + ip, SETTINGS.BAN_MINUTES * 60);
    log('ban', { ip, reason, minutes: SETTINGS.BAN_MINUTES, ...info });
}
async function countFailure(ip, reason, info = {}) {
    log('refused', { ip, reason, ...info });
    if (SETTINGS.BAN_AFTER_FAILS > 0 && (await store.incr('fail:' + ip, 600)) >= SETTINGS.BAN_AFTER_FAILS) {
        await ban(ip, 'repeated_failures', { last: reason });
    }
}

// ================================================================ the rules (same as BrowserGuard.verdict)
function expectedEngine(ua) {
    if (/iPhone|iPad|iPod|CriOS|FxiOS|EdgiOS/.test(ua)) return 'webkit';
    if (/Macintosh/.test(ua) && /Version\/[\d.]+.*Safari/.test(ua) && !/Chrome|Chromium|Firefox|Edg/.test(ua)) return 'webkit';
    if (/Firefox\//.test(ua) && !/Seamonkey/i.test(ua)) return 'gecko';
    if (/Chrome\/|Chromium\/|Edg\/|OPR\/|SamsungBrowser/.test(ua)) return 'v8';
    return '';
}
function platformMismatch(ua, pf) {
    if (!pf) return false;
    if (/Windows NT/.test(ua)) return !/^Win/i.test(pf);
    if (/iPhone|iPod/.test(ua)) return !/iPhone|iPod/i.test(pf);
    if (/iPad/.test(ua)) return !/iPad|Mac/i.test(pf);
    if (/Macintosh/.test(ua)) return !/Mac|iPad|iPhone/i.test(pf);
    if (/Android/.test(ua)) return !/Linux|Android|arm|aarch|null/i.test(pf);
    if (/CrOS|X11|Linux/.test(ua)) return !/Linux|X11|CrOS/i.test(pf);
    return false;
}
function uaPlatformMismatch(ua, up) {
    if (!up) return false;
    var map = { 'Windows': /Windows NT/, 'macOS': /Macintosh/, 'Android': /Android|X11; Linux|Linux x86_64/, 'Linux': /X11|Linux/, 'Chrome OS': /CrOS/, 'ChromeOS': /CrOS/ };
    return map[up] ? !map[up].test(ua) : false;
}
function verdict(s, headerUa) {
    var flags = [], score = 0, ua = String(s.ua || '');
    function add(flag, pts) { flags.push(flag); score += pts; }
    if (s.wd || s.ifw) return { bot: true, reason: 'webdriver', score: 99, flags: ['webdriver'] };
    if ((s.au && s.au.length) || s.cdc) return { bot: true, reason: 'automation', score: 99, flags: ['automation:' + (s.au || []).join('+')] };
    if (s.hd) return { bot: true, reason: 'headless', score: 99, flags: ['headless'] };
    if (s.wdp) return { bot: true, reason: 'tampered', score: 99, flags: ['tampered'] };
    if (!(s.sw > 0) || !(s.sh > 0) || !(s.lang > 0)) return { bot: true, reason: 'challenge_failed', score: 99, flags: ['no_screen_or_language'] };
    var mobile = /Mobi|Android|iPhone|iPad|iPod/.test(ua), desktopChrome = /Chrome\//.test(ua) && !mobile && !/CriOS/.test(ua);
    if (headerUa !== undefined && headerUa !== null && String(headerUa) !== ua) add('ua_header_mismatch', 3);
    var exp = expectedEngine(ua);
    if (exp && s.en && s.en !== '?' && s.en !== exp) add('engine_' + s.en + '_not_' + exp, 3);
    if (s.ifu) add('iframe_ua_differs', 3);
    var uaMajor = (ua.match(/(?:Chrome|Chromium)\/(\d+)/) || [])[1];
    if (s.uv && uaMajor && !/CriOS/.test(ua) && Math.abs(parseInt(uaMajor, 10) - s.uv) > 0) add('ua_version_mismatch', 3);
    if (uaPlatformMismatch(ua, s.up)) add('ua_platform_mismatch', 2);
    if (platformMismatch(ua, s.pf)) add('platform_mismatch', 2);
    if (!mobile && s.ow === 0 && s.oh === 0) add('zero_window', 2);
    if (!mobile && s.sw === 800 && s.sh === 600) add('default_headless_screen', 2);
    if (!mobile && s.aw && s.ah && s.aw === s.sw && s.ah === s.sh) add('no_taskbar', 1);
    if (s.pm === true) add('permission_contradiction', 2);
    if (desktopChrome && !s.ch) add('no_window_chrome', 1);
    if (desktopChrome && s.pl === 0) add('no_plugins', 1);
    if (/SwiftShader|llvmpipe|Mesa OffScreen|softpipe|Basic Render Driver/i.test(String(s.gl || ''))) add('software_graphics', 1);
    if (s.cdp) add('devtools_protocol', 1);
    if (s.sw < 200 || s.sh < 200) add('tiny_screen', 1);
    if (/iPhone|Android.*Mobile/.test(ua) && s.mt === 0) add('mobile_without_touch', 1);
    return { bot: score >= 3, reason: score >= 3 ? 'fake_browser' : null, score: score, flags: flags };
}

// ================================================================ browser headers
/** Real browsers send these on every page load; scripts that only copy a user-agent string usually do not. */
function headerProblem(req, ua, isPageLoad = true) {
    if (!SETTINGS.HEADER_CHECKS) return null;
    const h = (n) => req.headers.get(n) || '';
    // Browsers send real language codes; "*" is what HTTP libraries (Node fetch / undici) fill in by default.
    if (!h('accept') || !/[a-z]{2}/i.test(h('accept-language'))) return 'no_accept_headers';
    // A page opened in a browser is a navigation; fetch()/XHR-style requests for a page without a pass are scripts.
    const mode = h('sec-fetch-mode');
    if (isPageLoad && mode && mode !== 'navigate') return 'not_a_page_load';
    const https = new URL(req.url).protocol === 'https:' || h('x-forwarded-proto') === 'https';
    const m = ua.match(/(?:Chrome|CriOS|Firefox|FxiOS|Edg)\/(\d+)/);
    if (https && m && Number(m[1]) >= 95) {
        if (!h('sec-fetch-mode')) return 'missing_sec_fetch';
        const chromium = /Chrome\//.test(ua) && !/CriOS|Firefox|; wv\)/.test(ua);
        if (chromium && !h('sec-ch-ua')) return 'missing_client_hints';
        if (chromium && /HeadlessChrome/i.test(h('sec-ch-ua'))) return 'headless';
    }
    return null;
}

// ================================================================ pass cookie and tokens
function passBinding(req) {
    const ip = clientIp(req), mode = SETTINGS.PASS_BINDING;
    return (mode === 'ip' ? ip : mode === 'subnet' ? networkOf(ip) : '') + '|' + (req.headers.get('user-agent') || '') + '|v' + SETTINGS.PASS_VERSION;
}
async function hasPass(req) {
    const m = cookie(req, COOKIE).match(/^(\d{10})\.([a-f0-9]{32})$/);
    if (!m || Number(m[1]) < Date.now() / 1000) return false;
    return safeEqual(await sign('pass|' + m[1] + '|' + await sha256(passBinding(req))), m[2]);
}
async function passCookie(req) {
    const exp = String(Math.floor(Date.now() / 1000) + SETTINGS.PASS_MINUTES * 60);
    const value = exp + '.' + await sign('pass|' + exp + '|' + await sha256(passBinding(req)));
    const secure = new URL(req.url).protocol === 'https:' ? '; Secure' : '';
    return `${COOKIE}=${value}; Path=/; Max-Age=${SETTINGS.PASS_MINUTES * 60}; HttpOnly; SameSite=Lax${secure}`;
}
async function tokenBinding(req) { return sha256(clientIp(req) + '|' + (req.headers.get('user-agent') || '')); }
/** Token = time . nonce . difficulty . signature (bound to this IP and browser). */
async function newToken(req, difficulty) {
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = hex(crypto.getRandomValues(new Uint8Array(6)));
    return `${ts}.${nonce}.${difficulty}.` + await sign(`tok|${ts}|${nonce}|${difficulty}|` + await tokenBinding(req));
}
async function readToken(req, token) {
    const m = String(token).match(/^(\d{10})\.([a-f0-9]{12})\.([2-5])\.([a-f0-9]{32})$/);
    if (!m) return null;
    const age = Date.now() / 1000 - Number(m[1]);
    if (age > TOKEN_TTL || age < -30) return null;
    if (!safeEqual(await sign(`tok|${m[1]}|${m[2]}|${m[3]}|` + await tokenBinding(req)), m[4])) return null;
    return { difficulty: Number(m[3]) };
}
function safeReturnPath(p) {
    p = String(p || '/');
    return /^\/(?![/\\])[^\s]*$/.test(p) && !p.startsWith(VERIFY_PATH) ? p : '/';
}

// ================================================================ the check page
function checkPage(token, difficulty, returnTo) {
    const nonce = hex(crypto.getRandomValues(new Uint8Array(16)));
    const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const prefix = '0'.repeat(difficulty);
    const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex, nofollow"><title>${esc(SETTINGS.PAGE_TITLE)}</title>
<style>html,body{margin:0;background:#fff;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#64748b}@media (prefers-color-scheme:dark){html,body{background:#0f172a;color:#94a3b8}}#m{display:none;position:fixed;inset:0;align-items:center;justify-content:center;text-align:center;padding:24px;font-size:.95rem}#m.s{display:flex}.t{position:absolute;left:-9999px;top:-9999px}noscript p{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;margin:0;padding:24px;text-align:center}</style></head>
<body><p id="m"></p><a class="t" href="/__botguard/trap" rel="nofollow" tabindex="-1" aria-hidden="true">.</a>
<noscript><p><b>JavaScript is required to view this site.</b>&nbsp;Please enable it and reload.</p></noscript>
<form method="post" action="${VERIFY_PATH}" id="f" hidden><input type="hidden" name="bg_ch" value="${esc(token)}"><input type="hidden" name="bg_pw" value=""><input type="hidden" name="bg_fp" value=""><input type="hidden" name="bg_to" value="${esc(returnTo)}"></form>
<script nonce="${nonce}">${BROWSER_GUARD_JS}
(function () {
    var f = document.getElementById('f'), loaded = Date.now();
    function msg(t) { var m = document.getElementById('m'); m.textContent = t; m.className = 's'; }
    try {
        BrowserGuard.whenVisible(function () {
            if (Date.now() - loaded > ${(TOKEN_TTL - 30) * 1000}) { location.reload(); return; }
            BrowserGuard.collect(function (signals) {
                BrowserGuard.solve(f.bg_ch.value, ${JSON.stringify(prefix)}, function (n) {
                    if (n < 0) { msg('The check could not be completed. Please reload the page.'); return; }
                    f.bg_pw.value = String(n); f.bg_fp.value = JSON.stringify(signals); f.submit();
                });
            });
        });
    } catch (e) { msg('Your browser could not complete the check. Please try another browser.'); }
    setTimeout(function () { var m = document.getElementById('m'); if (!m.textContent) msg('Just a moment…'); }, 3000);
})();
</script></body></html>`;
    return new Response(html, {
        status: 200,
        headers: {
            'content-type': 'text/html; charset=utf-8',
            'cache-control': 'no-store, private',
            'x-robots-tag': 'noindex, nofollow',
            'x-frame-options': 'DENY',
            'referrer-policy': 'no-referrer',
            'content-security-policy': `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
        },
    });
}

// ================================================================ verify the answer
async function verify(req, ip, ua) {
    if (SETTINGS.MAX_CHECKS_PER_MINUTE && (await store.incr('chk:' + ip, 60)) > SETTINGS.MAX_CHECKS_PER_MINUTE) {
        return deny(429, 'Too many requests. Try again in a minute.', { 'retry-after': '60' });
    }
    const hp = headerProblem(req, ua, true);   // the check page's form submit is a navigation too
    if (hp) { await countFailure(ip, hp, { ua: ua.slice(0, 150) }); return deny(403, 'Access denied.'); }
    let form;
    try { form = await req.formData(); } catch { return deny(400, 'Bad request.'); }
    const token = String(form.get('bg_ch') || ''), pow = String(form.get('bg_pw') || ''), raw = String(form.get('bg_fp') || '');
    const to = safeReturnPath(form.get('bg_to'));
    const t = await readToken(req, token);
    if (!t) {
        // Expired (tab left open) or from another IP / browser: a fresh check instead of a block.
        return new Response(null, { status: 303, headers: { location: to, 'cache-control': 'no-store' } });
    }
    if (!/^\d{1,9}$/.test(pow) || !(await sha256(token + pow)).startsWith('0'.repeat(t.difficulty))) {
        await countFailure(ip, 'no_proof'); return deny(403, 'Access denied.');
    }
    if (!(await store.add('tok:' + (await sha256(token)).slice(0, 40), TOKEN_TTL + 60))) {
        await countFailure(ip, 'replayed_answer'); return deny(403, 'Access denied.');
    }
    let signals = null;
    try { signals = raw.length <= 8000 ? JSON.parse(raw) : null; } catch { signals = null; }
    if (!signals || typeof signals !== 'object' || Array.isArray(signals)) { await countFailure(ip, 'no_signals'); return deny(403, 'Access denied.'); }
    const v = verdict(signals, ua);
    if (v.bot) {
        await countFailure(ip, v.reason, { score: v.score, flags: v.flags, ua: ua.slice(0, 150) });
        return deny(403, 'Access denied.');
    }
    return new Response(null, { status: 303, headers: { location: to, 'cache-control': 'no-store', 'set-cookie': await passCookie(req) } });
}

// ================================================================ entry point
export default async function botGuard(request) {
    if (!secret()) {
        if (!warnedNoSecret) { warnedNoSecret = true; console.error('[botguard] BOT_GUARD_SECRET is not set: protection is OFF. Add it in Vercel -> Settings -> Environment Variables.'); }
        return; // fail open: never take the site down because of a missing setting
    }
    const url = new URL(request.url);
    const path = url.pathname;
    const ua = request.headers.get('user-agent') || '';
    const ip = clientIp(request);
    const country = (request.headers.get('x-vercel-ip-country') || '').toUpperCase();

    // 1. Your lists
    if (inList(ip, SETTINGS.ALLOW_IPS)) return;
    if (inList(ip, SETTINGS.BLOCK_IPS)) { log('refused', { ip, reason: 'blocked_ip' }); return deny(403, 'Access denied.'); }
    if (country && ((SETTINGS.ALLOW_COUNTRIES.length && !SETTINGS.ALLOW_COUNTRIES.includes(country)) || SETTINGS.BLOCK_COUNTRIES.includes(country))) {
        log('refused', { ip, reason: 'country', country }); return deny(403, 'Access denied.');
    }

    // 2. Banned?
    if (ip && (await store.has('ban:' + ip))) return deny(403, 'Access denied.', { 'retry-after': String(SETTINGS.BAN_MINUTES * 60) });

    // 3. Scanner traps (answer like a missing page, then ban)
    const lower = path.toLowerCase();
    if (SETTINGS.TRAP_PATHS.some((p) => { const q = p.toLowerCase().replace(/\/+$/, ''); return lower === q || lower.startsWith(q + '/'); })) {
        await ban(ip, 'trap', { path, ua: ua.slice(0, 150) });
        return deny(404, 'Not found.');
    }

    if (path === VERIFY_PATH) return request.method === 'POST' ? verify(request, ip, ua) : new Response(null, { status: 303, headers: { location: '/' } });
    if (SETTINGS.ALLOW_PATHS.some((p) => path.startsWith(p))) return;

    const isFile = FILE_RE.test(path) || path.startsWith('/_next/');
    if (isFile && !SETTINGS.PROTECT_FILES) return;

    // 4. Known crawlers and tools
    if (SEARCH_ENGINES.test(ua)) { if (SETTINGS.ALLOW_SEARCH_ENGINES) return; log('refused', { ip, reason: 'search_engine', ua: ua.slice(0, 150) }); return deny(403, 'Access denied.'); }
    if (LINK_PREVIEWS.test(ua)) { if (SETTINGS.ALLOW_LINK_PREVIEWS) return; log('refused', { ip, reason: 'link_preview', ua: ua.slice(0, 150) }); return deny(403, 'Access denied.'); }
    if (SETTINGS.BLOCK_AI_CRAWLERS && AI_CRAWLERS.test(ua)) { log('refused', { ip, reason: 'ai_crawler', ua: ua.slice(0, 150) }); return deny(403, 'Access denied.'); }
    if (SETTINGS.BLOCK_SEO_CRAWLERS && SEO_CRAWLERS.test(ua)) { log('refused', { ip, reason: 'seo_crawler', ua: ua.slice(0, 150) }); return deny(403, 'Access denied.'); }
    if (TOOLS.test(ua)) { log('refused', { ip, reason: 'tool', ua: ua.slice(0, 150) }); return deny(403, 'Access denied.'); }

    // 7/8. Passed visitors: rate limit, flooding = ban
    if (await hasPass(request)) {
        if (SETTINGS.MAX_PAGES_PER_MINUTE && !isFile) {
            const n = await store.incr('pg:' + ip, 60);
            if (n > SETTINGS.MAX_PAGES_PER_MINUTE * 5) { await ban(ip, 'flood', { perMinute: n }); return deny(403, 'Access denied.'); }
            if (n > SETTINGS.MAX_PAGES_PER_MINUTE) return deny(429, 'Too many requests. Try again in a minute.', { 'retry-after': '60' });
        }
        return; // verified: continue to your page / file
    }

    // Not verified: only page loads get the check; files, API calls and form posts need the pass.
    if (request.method !== 'GET' && request.method !== 'HEAD') return deny(403, 'Access denied.');
    if (isFile) return deny(403, 'Access denied.');

    // 5. Browser headers
    const hp = headerProblem(request, ua);
    if (hp) { await countFailure(ip, hp, { ua: ua.slice(0, 150) }); return deny(403, 'Access denied.'); }

    // 6. The check page; the puzzle gets harder for IPs that keep asking for checks
    let n = 0;
    if (SETTINGS.MAX_CHECKS_PER_MINUTE || SETTINGS.ADAPTIVE_DIFFICULTY) n = await store.incr('chk:' + ip, 60);
    if (SETTINGS.MAX_CHECKS_PER_MINUTE && n > SETTINGS.MAX_CHECKS_PER_MINUTE) return deny(429, 'Too many requests. Try again in a minute.', { 'retry-after': '60' });
    const difficulty = !SETTINGS.ADAPTIVE_DIFFICULTY ? 2 : n <= 5 ? 2 : n <= 10 ? 3 : 4;
    return checkPage(await newToken(request, difficulty), difficulty, path + url.search);
}

// Next.js looks for a named export too (middleware for Next 12-15, proxy for Next 16+).
export { botGuard as middleware, botGuard as proxy };
