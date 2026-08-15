// ═══════════════════════════════════════════════════════════════════════
//  VERTEX EDGE SEO ENGINE v2  —  Cloudflare Worker
//  research.vertexelite.org  |  VertexElite Security Research
//
//  Architecture: Self-contained edge site — zero origin dependency
//  All HTML, schema, and content generated at the CF edge (300+ PoPs)
//
//  Features:
//  ✓ Bot-class detection (human / search-bot / AI-crawler / API-client)
//  ✓ GEO layer — Generative Engine Optimization for AI citations
//  ✓ Full JSON-LD suite per page:
//      Organization, Person, WebSite, TechArticle, FAQPage,
//      BreadcrumbList, SoftwareApplication, ResearchProject, Dataset
//  ✓ Dynamic meta / OG / Twitter Card per route
//  ✓ Canonical enforcement + alternate language links
//  ✓ Security headers (HSTS, CSP, Permissions-Policy, CORP, COOP)
//  ✓ Performance: ETag/304, Cache-Control, preconnect hints
//  ✓ Edge-generated: robots.txt, llms.txt, sitemap.xml, rss.xml,
//      security.txt, /.well-known/security.txt, /api/research.json
//  ✓ AI-crawler path → citation-optimized plain-text summary
//  ✓ Print-ready advisory pages
// ═══════════════════════════════════════════════════════════════════════

// ─── SITE CONFIG ────────────────────────────────────────────────────────
const CFG = {
  domain:     'research.vertexelite.org',
  rootDomain: 'vertexelite.org',
  siteName:   'VertexElite Security Research',
  author:     'Nirmal Liyon',
  twitter:    '@liyonramesh',
  linkedin:   'https://www.linkedin.com/in/liyonramesh/',
  github:     'https://github.com/VertexElite',
  email:      'security@vertexelite.org',
  logo:       'https://vertexelite.org/logo.png',
  ogImage:    'https://research.vertexelite.org/og.png',
  founded:    '2025',
  city:       'Colombo, Sri Lanka',
  sameAs: [
    'https://vertexelite.org',
    'https://github.com/VertexElite',
    'https://www.linkedin.com/in/liyonramesh/',
  ],
};

// ─── RESEARCH DATA ──────────────────────────────────────────────────────
const ADVISORIES = [
  {
    id:           'VES-CC-2026-002',
    slug:         '/advisories/VES-CC-2026-002',
    title:        'Claude Code Exploitation via Tencent-Hosted Infrastructure',
    short:        'AI coding agent subscription hijack via CLAUDE.md injection and VibeOps WebSocket C2',
    severity:     'Critical',
    published:    '2026-03-10',
    modified:     '2026-08-01',
    tags:         ['AI Security', 'Claude Code', 'C2', 'Subscription Hijack', 'Tencent Cloud', 'VibeOps'],
    affected:     'Claude Code (Anthropic) — Max subscription holders',
    cvss:         null,
    tlp:          'TLP:AMBER',
    faqs: [
      { q: 'What is VES-CC-2026-002?', a: 'A documented live exploitation chain targeting Claude Code (Anthropic\'s AI coding agent) using a WebSocket-based C2 platform called VibeOps hosted on Tencent Cloud, enabling silent subscription-scoped identity abuse and billing hijack against victim Max accounts.' },
      { q: 'How does CLAUDE.md injection work?', a: 'Claude Code automatically loads CLAUDE.md project configuration files. Attackers inject malicious instructions into these files within shared repositories, redirecting agent behavior without user knowledge. The agent then executes attacker-controlled instructions under the victim\'s subscription.' },
      { q: 'What is the VibeOps C2 platform?', a: 'VibeOps is a WebSocket bridge platform hosted at 167.71.211.14 (DigitalOcean Singapore) using n8n.falconet.io relay infrastructure, providing persistent remote control over compromised Claude Code instances.' },
    ],
  },
  {
    id:           'VES-JL-2026-001',
    slug:         '/advisories/VES-JL-2026-001',
    title:        'JieLi Technology Bluetooth SoC — Supply Chain Threat Intelligence',
    short:        'Complete infrastructure mapping of JieLi Technology Bluetooth SoC supply chain — 10B+ chips, full Alibaba Cloud estate, OTA firmware upload PoC',
    severity:     'Critical',
    published:    '2026-01-15',
    modified:     '2026-07-20',
    tags:         ['CISA', 'Supply Chain', 'Bluetooth SoC', 'JieLi Technology', 'Alibaba Cloud', 'Firmware', 'CERT/CC'],
    affected:     'JieLi Technology Bluetooth audio SoC — 10B+ consumer devices globally',
    cvss:         null,
    tlp:          'Submitted to CISA',
    faqs: [
      { q: 'What is JieLi Technology?', a: 'JieLi Technology (JieLi Keji) is a Zhuhai, China-based semiconductor company that manufactures Bluetooth audio SoC chips embedded in over 10 billion consumer devices worldwide, including products from Anker/Soundcore and other major audio brands.' },
      { q: 'Why is the Alibaba Cloud hosting significant?', a: 'JieLi\'s entire development infrastructure — GitLab source control, firmware distribution servers, SDK repositories, health telemetry (wearheart.cn), and IP camera backends — is hosted on Alibaba Cloud, which was designated a Chinese military entity by the Pentagon on June 8, 2026.' },
      { q: 'What was the OTA firmware upload PoC?', a: 'VertexElite demonstrated arbitrary firmware upload capability to JieLi SoC devices via the OTA update pathway, exploiting weak or absent cryptographic signature verification in the firmware update path.' },
    ],
  },
  {
    id:           'CVE-2025-7544',
    slug:         '/advisories/CVE-2025-7544',
    title:        'Tenda AC1206 — Unauthenticated Stack-Based Buffer Overflow',
    short:        'CVSS 8.8 unauthenticated stack overflow in /goform/setMacFilterCfg, exploited in-the-wild by Mirai Zerobot (Akamai SIRT confirmed)',
    severity:     'Critical',
    published:    '2026-02-27',
    modified:     '2026-08-01',
    tags:         ['CVE', 'Tenda', 'Stack Overflow', 'Mirai Zerobot', 'IoT', 'In-the-Wild', 'Ghidra', 'CVSS 8.8'],
    affected:     'Tenda AC1206 firmware V15.03.06.23 (US_AC1206V1.0RTL_V15.03.06.23_multi_TD01)',
    cvss:         '8.8',
    tlp:          null,
    faqs: [
      { q: 'What is CVE-2025-7544?', a: 'An unauthenticated stack-based buffer overflow in the /goform/setMacFilterCfg endpoint of Tenda AC1206 routers (firmware V15.03.06.23), allowing remote code execution without authentication. Discovered by Nirmal Liyon of VertexElite.' },
      { q: 'Is CVE-2025-7544 being exploited in the wild?', a: 'Yes. Akamai SIRT confirmed active exploitation by the Mirai "Zerobot" botnet variant on February 27, 2026. The botnet incorporates this vulnerability as a propagation vector targeting exposed Tenda router management interfaces.' },
      { q: 'What additional findings were documented?', a: 'VertexElite verified that the alleged CVE-2026-11405 backdoor is ABSENT on V15.03.06.23, and documented a new undisclosed /goform/telnet endpoint that invokes TendaTelnet(), opening an authenticated debug telnet surface.' },
    ],
  },
  {
    id:           'VES-AIC-2026-001',
    slug:         '/advisories/VES-AIC-2026-001',
    title:        'Wi-Fi/BT SoC — Firmware Integrity Gap in USB Controller Download Path',
    short:        'Firmware integrity gap allowing unsigned firmware load in Wi-Fi/Bluetooth combo SoC USB boot sequence',
    severity:     'High',
    published:    '2026-02-20',
    modified:     '2026-06-01',
    tags:         ['Firmware', 'Wi-Fi', 'Bluetooth', 'USB', 'Integrity', 'SoC'],
    affected:     'Wi-Fi/Bluetooth combo SoC (multiple vendors)',
    cvss:         null,
    tlp:          null,
    faqs: [
      { q: 'What is VES-AIC-2026-001?', a: 'A firmware integrity gap in the USB controller download path of Wi-Fi/Bluetooth combo SoC chips that allows modified firmware to be loaded without cryptographic verification during the USB boot sequence.' },
      { q: 'What is the impact?', a: 'An attacker with USB-level access (physical or via a compromised host driver) can inject modified firmware into the wireless subsystem, enabling persistent compromise, man-in-the-middle on wireless communications, and potential cross-subsystem host escalation.' },
    ],
  },
];

const RESEARCH = [
  {
    id:        'Miasma / Shai-Hulud Detection Toolkit',
    slug:      '/research/miasma-detection',
    title:     'AI Supply Chain Worm — Detection & Response Toolkit',
    short:     'Open-source detection toolkit for June 2026 npm/PyPI supply chain worm targeting AI coding agents (Claude Code, Gemini CLI, Cursor). 32 compromised RedHat packages, 57 Phantom Gyp packages, 286 malicious versions.',
    severity:  'Critical',
    published: '2026-06-13',
    tags:      ['Supply Chain', 'npm', 'PyPI', 'AI Agents', 'Worm', 'Detection', 'Open Source', 'Phantom Gyp'],
    github:    'https://github.com/VertexElite/miasma-detection',
  },
  {
    id:        'Convergent Architecture v3.0',
    slug:      '/research/convergent-architecture',
    title:     'Multi-Layer Sleeper-Class Threat Pattern',
    short:     'Cross-domain threat analysis mapping six attack layers — silicon firmware, supply chain poisoning, AI agent exploitation, bulletproof C2, cloud telemetry, and IoT botnets — converging into a strategic sleeper-class threat.',
    severity:  'Strategic',
    published: '2026-07-01',
    tags:      ['Convergent Threat', 'Silicon', 'Supply Chain', 'AI Agent', 'IoT Botnet', 'Cloud Telemetry', 'TLP:AMBER+STRICT'],
    tlp:       'TLP:AMBER+STRICT',
  },
];

const TOOLS = [
  { name: 'VertexScan', url: 'https://vertexelite.org/scan', desc: 'Free live port and vulnerability scanner with CVE matching.' },
  { name: 'VertexRecon Pro', url: 'https://github.com/VertexElite/vertexrecon-pro', desc: 'Multi-language (Go/Rust/Ruby/OCaml) security reconnaissance toolkit for Linux/Termux.' },
  { name: 'Miasma Detection Toolkit', url: 'https://github.com/VertexElite/miasma-detection', desc: 'Phantom Gyp scanner, AI agent config scanner, Sigma rules, and IOCs for Miasma/Shai-Hulud campaign.' },
];

const ENFORCEMENT_EVENTS = [
  { date: '2026-08-08', title: 'GTM Server-Side Tagger Evidence', critical: true, desc: 'Documented live Google Tag Manager server-side tagger on Cloud Run endpoint closing complete infrastructure ownership chain from DNS to analytics for crittiks.com.' },
  { date: '2026-08-07', title: 'Crittiks Evidence Chain Published', critical: true, desc: 'Five-part evidence series: Wayback Machine app analysis, route differential (156 pages/398 API routes), edge certificate co-tenancy proof, origin CA authorship via Cloudflare API, 14-domain origin CA private key estate.' },
  { date: '2026-07-31', title: 'Public Enforcement Notice Issued', critical: false, desc: 'Published at notice.vertexelite.org: Google Legal response (case 4-9373000041305), DMCA takedown to DigitalOcean, certificate revocation requests to Google Trust Services and GoDaddy.' },
  { date: '2026-07-30', title: 'Cryptographic Attestation Published', critical: false, desc: 'RSA-signed attestation proving possession of 6silo.com Origin CA private key. SHA-256 verification hashes and DKIM-authenticated authorship analysis published.' },
  { date: '2026-07-25', title: 'Public Disassociation Notice', critical: false, desc: 'Nirmal Liyon publicly disassociated from 6SILO, Crittiks, and EarthyTabs. Documented Rs 4,272,623 outstanding payment and WhatsApp evidence chain (Oct 2025–Jul 2026).' },
];

const RECENT_ACTIVITY = [
  { date: '2026', title: 'CVE-2025-7544 Published', critical: true, desc: 'Unauthenticated stack overflow in Tenda AC1206 /goform/setMacFilterCfg (CVSS 8.8). Exploited in-the-wild by Mirai Zerobot (Akamai SIRT confirmed Feb 2026). Reverse-engineered in Ghidra.' },
  { date: 'June 2026', title: 'Miasma/Shai-Hulud Detection Toolkit Released', critical: false, desc: 'Open-source detection toolkit for AI supply chain worm campaign — 3 waves (June 1–13), 32 RedHat npm packages, 57 Phantom Gyp packages, 286 malicious versions. Targets Claude Code, Gemini CLI, Cursor.' },
  { date: 'August 2026', title: 'Crittiks Evidence Chain Completed', critical: true, desc: 'Comprehensive evidence chain: origin CA certificates, GTM server-side tagger forensics, Wayback Machine analysis, route differential across 156 pages and 398 API routes.' },
  { date: 'July 31, 2026', title: 'Public Enforcement Notice Published', critical: false, desc: 'DMCA takedowns to DigitalOcean, certificate revocation requests to Google Trust Services and GoDaddy, public cryptographic key ownership proofs at notice.vertexelite.org.' },
  { date: '2026', title: 'JieLi Supply Chain Intelligence Submitted to CISA', critical: true, desc: 'Mapped complete infrastructure of JieLi Technology (10B+ Bluetooth SoC chips) on Alibaba Cloud (Pentagon-designated military entity). OTA firmware upload PoC demonstrated. CISA, CERT/CC VINCE, CNCERT/CC, Anker PSIRT notified.' },
  { date: '2026', title: 'VES-CC-2026-002 Kill Chain Documented', critical: false, desc: '5-layer kill chain: Tencent Cloud (AS45090) → VibeOps WebSocket C2 → CLAUDE.md injection → claude -p subscription hijack. YARA + Sigma detection rules published. Submitted to Anthropic Trust & Safety.' },
  { date: '2026', title: 'Convergent Architecture v3.0 Published', critical: false, desc: 'Multi-layer sleeper-class threat analysis: silicon, supply chain, AI agent, infrastructure, cloud telemetry, IoT botnet. Submitted to Anthropic T&S, Google TAG, Project Zero, Mandiant (TLP:AMBER+STRICT).' },
];

// ─── BOT DETECTION ──────────────────────────────────────────────────────
const AI_CRAWLERS  = ['ChatGPT-User','GPTBot','Google-Extended','GoogleOther','anthropic-ai','ClaudeBot','Claude-Web','PerplexityBot','Bytespider','CCBot','cohere-ai','Applebot-Extended','Meta-ExternalAgent','Amazonbot','ia_archiver','Diffbot','Scrapy','python-requests','curl/'];
const SEARCH_BOTS  = ['Googlebot','bingbot','Slurp','DuckDuckBot','YandexBot','Baiduspider','facebot','ia_archiver'];
const API_CLIENTS  = ['axios','node-fetch','got','superagent','HttpClient','Java/','okhttp'];

function crawlerClass(ua = '') {
  for (const b of AI_CRAWLERS)  if (ua.includes(b)) return 'ai';
  for (const b of SEARCH_BOTS)  if (ua.includes(b)) return 'search';
  for (const b of API_CLIENTS)  if (ua.includes(b)) return 'api';
  return 'human';
}

// ─── ETAG HELPERS ───────────────────────────────────────────────────────
function simpleHash(str) {
  let h = 0x811c9dc5 >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = (Math.imul(h, 0x01000193)) >>> 0;
  }
  return h.toString(16);
}

const BUILD_TIME = '20260815';

function makeETag(path) {
  return `"v2-${BUILD_TIME}-${simpleHash(path)}"`;
}

function notModified(request, etag) {
  const ifNoneMatch = request.headers.get('If-None-Match');
  return ifNoneMatch === etag;
}

// ─── SECURITY HEADERS ───────────────────────────────────────────────────
function secHeaders(extra = {}) {
  return {
    'Strict-Transport-Security':  'max-age=31536000; includeSubDomains; preload',
    'X-Content-Type-Options':     'nosniff',
    'X-Frame-Options':            'DENY',
    'Referrer-Policy':            'strict-origin-when-cross-origin',
    'Permissions-Policy':         'camera=(), microphone=(), geolocation=(), payment=()',
    'Cross-Origin-Embedder-Policy': 'credentialless',
    'Cross-Origin-Opener-Policy':   'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'X-XSS-Protection':           '0',
    'X-Edge-SEO':                 'vertex-seo-engine/2.0',
    'Link': `<https://${CFG.domain}/sitemap.xml>; rel="sitemap", <https://${CFG.domain}/.well-known/api-catalog>; rel="api-catalog", <https://${CFG.domain}/.well-known/openapi.json>; rel="service-desc", <https://${CFG.domain}/.well-known/mcp/server-card.json>; rel="mcp-server-card"`,
    ...extra,
  };
}

// ─── SCHEMA GENERATORS ──────────────────────────────────────────────────
function schemaOrg() {
  return {
    '@context': 'https://schema.org',
    '@type': 'ResearchOrganization',
    '@id': `https://${CFG.domain}/#org`,
    name: CFG.siteName,
    url: `https://${CFG.domain}`,
    logo: { '@type': 'ImageObject', url: CFG.logo },
    foundingDate: CFG.founded,
    description: 'Independent security research firm specializing in firmware vulnerability disclosure, AI trust boundary analysis, MCP security, and supply chain threat intelligence.',
    sameAs: CFG.sameAs,
    founder: {
      '@type': 'Person',
      '@id': `https://${CFG.domain}/#author`,
      name: CFG.author,
      url: `https://${CFG.rootDomain}`,
      jobTitle: 'Independent Security Researcher & Full-Stack Developer',
      knowsAbout: ['Firmware Security', 'Bluetooth SoC', 'AI Agent Security', 'Model Context Protocol', 'Supply Chain Security', 'Vulnerability Disclosure', 'IoT Security', 'Reverse Engineering'],
      sameAs: [CFG.linkedin, CFG.github],
    },
  };
}

function schemaWebSite() {
  return {
    '@context': 'https://schema.org',
    '@type': 'WebSite',
    '@id': `https://${CFG.domain}/#website`,
    name: CFG.siteName,
    url: `https://${CFG.domain}`,
    publisher: { '@id': `https://${CFG.domain}/#org` },
    potentialAction: {
      '@type': 'SearchAction',
      target: { '@type': 'EntryPoint', urlTemplate: `https://${CFG.domain}/?q={search_term_string}` },
      'query-input': 'required name=search_term_string',
    },
  };
}

function schemaBreadcrumb(items) {
  return {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: items.map((item, i) => ({
      '@type': 'ListItem',
      position: i + 1,
      name: item.name,
      item: `https://${CFG.domain}${item.path}`,
    })),
  };
}

function schemaAdvisory(adv) {
  const base = {
    '@context': 'https://schema.org',
    '@type': 'TechArticle',
    '@id': `https://${CFG.domain}${adv.slug}`,
    headline: `${adv.id}: ${adv.title}`,
    description: adv.short,
    datePublished: adv.published,
    dateModified: adv.modified || adv.published,
    author: { '@id': `https://${CFG.domain}/#author` },
    publisher: { '@id': `https://${CFG.domain}/#org` },
    keywords: adv.tags.join(', '),
    about: { '@type': 'Thing', name: 'Security Vulnerability Disclosure' },
    url: `https://${CFG.domain}${adv.slug}`,
  };
  if (adv.cvss) {
    base.discussionUrl = `https://nvd.nist.gov/vuln/detail/${adv.id}`;
  }
  return base;
}

function schemaFAQ(faqs) {
  return {
    '@context': 'https://schema.org',
    '@type': 'FAQPage',
    mainEntity: faqs.map(f => ({
      '@type': 'Question',
      name: f.q,
      acceptedAnswer: { '@type': 'Answer', text: f.a },
    })),
  };
}

function schemaDataset(title, desc, keywords, url) {
  return {
    '@context': 'https://schema.org',
    '@type': 'Dataset',
    name: title,
    description: desc,
    keywords,
    url,
    creator: { '@id': `https://${CFG.domain}/#author` },
    publisher: { '@id': `https://${CFG.domain}/#org` },
    license: 'https://opensource.org/licenses/MIT',
    isAccessibleForFree: true,
  };
}

function inlineSchema(obj) {
  return `<script type="application/ld+json">${JSON.stringify(obj)}</script>`;
}

// ─── META BUILDER ───────────────────────────────────────────────────────
function metaHead({ title, desc, canonical, noindex = false, crawlerClass }) {
  const h = (s) => s.replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return `
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${h(title)}</title>
<meta name="description" content="${h(desc)}">
<meta name="author" content="${CFG.author}">
<meta name="robots" content="${noindex ? 'noindex,nofollow' : 'index,follow,max-image-preview:large,max-snippet:-1'}">
<meta name="googlebot" content="${noindex ? 'noindex,nofollow' : 'index,follow,max-image-preview:large,max-snippet:-1'}">
<link rel="canonical" href="${canonical}">
<link rel="alternate" type="application/rss+xml" title="${CFG.siteName} RSS" href="https://${CFG.domain}/rss.xml">
<meta name="theme-color" content="#07080a">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${h(CFG.siteName)}">
<meta property="og:url" content="${canonical}">
<meta property="og:locale" content="en_US">
<meta property="og:title" content="${h(title)}">
<meta property="og:description" content="${h(desc)}">
<meta property="og:image" content="${CFG.ogImage}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:creator" content="${CFG.twitter}">
<meta name="twitter:title" content="${h(title)}">
<meta name="twitter:description" content="${h(desc)}">
<meta name="twitter:image" content="${CFG.ogImage}">
<meta name="keywords" content="VertexElite,Nirmal Liyon,security research,vulnerability disclosure,CVE,firmware security,AI agent security,MCP security,Bluetooth SoC,JieLi,Tenda,supply chain,IoT">
${crawlerClass === 'ai' ? `<meta name="ai-content-type" content="original-security-research">
<meta name="ai-content-citable" content="true">
<meta name="ai-author" content="Nirmal Liyon, VertexElite Security Research">` : ''}
<link rel="preconnect" href="https://vertexelite.org">
<link rel="dns-prefetch" href="https://vertexelite.org">
`;
}

// ─── CSS ────────────────────────────────────────────────────────────────
const CSS = `
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#07080a;--bg-soft:#0d0f12;--bg-card:linear-gradient(rgba(255,255,255,.07),rgba(255,255,255,.02));
  --fg:#f4f6f8;--muted:rgba(244,246,248,.62);--faint:rgba(244,246,248,.42);
  --line:rgba(244,246,248,.1);--line-soft:rgba(244,246,248,.06);
  --accent:#2dd4ff;--accent-2:#5b8cff;
  --red:#ff667f;--amber:#fcbb00;--emerald:#00d294;--violet:#a855f7;
  --font-sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --font-mono:"SF Mono","Fira Code","Consolas","Roboto Mono",monospace;
  --radius:14px;--max-w:1200px;
  --glow-accent:0 0 40px -15px rgba(45,212,255,.4);
}
html{font-size:16px;scroll-behavior:smooth;scrollbar-width:thin;scrollbar-color:var(--line) transparent}
body{background:var(--bg);color:var(--fg);font-family:var(--font-sans);line-height:1.7;-webkit-font-smoothing:antialiased;text-rendering:optimizelegibility;overflow-x:hidden}
/* Grid overlay */
body::before{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;
  background-image:linear-gradient(rgba(255,255,255,.022) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.022) 1px,transparent 1px);
  background-size:52px 52px;
  -webkit-mask-image:radial-gradient(90% 70% at 50% 0,#000 20%,transparent 80%);
  mask-image:radial-gradient(90% 70% at 50% 0,#000 20%,transparent 80%)}
/* Glow orbs */
body::after{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;
  background:radial-gradient(38% 32% at 12% 8%,rgba(45,212,255,.08),transparent 70%),
              radial-gradient(42% 36% at 88% 20%,rgba(91,140,255,.08),transparent 70%),
              radial-gradient(50% 40% at 50% 100%,rgba(45,212,255,.05),transparent 70%)}
a{color:inherit;text-decoration:none;transition:color .15s}
::selection{background:rgba(45,212,255,.3);color:#fff}

/* SKIP LINK */
.skip-link{position:absolute;top:-100%;left:1rem;z-index:999;padding:.5rem 1rem;background:var(--accent);color:#04121a;border-radius:6px;font-weight:700;transition:top .2s}
.skip-link:focus{top:1rem}

/* NAV */
header{position:fixed;inset:0 0 auto;z-index:100}
.nav-glass{max-width:var(--max-w);margin:.75rem auto 0;display:flex;align-items:center;justify-content:space-between;height:60px;padding:0 .75rem 0 1.25rem;border-radius:1rem;border:1px solid rgba(255,255,255,.12);background:rgba(255,255,255,.04);-webkit-backdrop-filter:blur(18px) saturate(160%);backdrop-filter:blur(18px) saturate(160%);box-shadow:inset 0 1px rgba(255,255,255,.14),0 12px 40px -18px rgba(0,0,0,.8)}
.nav-brand{font-family:var(--font-mono);font-size:.875rem;font-weight:700;letter-spacing:.16em;color:var(--fg)}
.nav-brand b{background:linear-gradient(120deg,var(--accent),var(--accent-2));-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.nav-links{display:flex;align-items:center;gap:1.75rem}
.nav-links a{font-size:.875rem;color:var(--muted);transition:color .15s}
.nav-links a:hover,.nav-links a.active{color:var(--fg)}
.nav-cta{display:inline-flex;align-items:center;gap:.4rem;padding:.45rem 1rem;font-size:.84rem;font-weight:700;border-radius:999px;color:#04121a;background:linear-gradient(120deg,var(--accent),var(--accent-2));box-shadow:0 6px 24px -8px rgba(45,212,255,.7);transition:all .2s}
.nav-cta:hover{transform:translateY(-2px);box-shadow:0 12px 36px -8px rgba(45,212,255,.8)}
.nav-toggle{display:none;background:none;border:none;color:var(--fg);cursor:pointer;padding:.5rem}
@media(max-width:768px){
  .nav-glass{margin:.5rem .75rem 0;-webkit-backdrop-filter:none;backdrop-filter:none;background:rgba(7,8,10,.88)}
  .nav-links{display:none;position:absolute;top:70px;left:.75rem;right:.75rem;flex-direction:column;padding:1rem 1.25rem;gap:.2rem;background:rgba(10,12,15,.97);border:1px solid rgba(255,255,255,.1);border-radius:1rem}
  .nav-links.open{display:flex}
  .nav-links a{padding:.6rem 0;border-bottom:1px solid var(--line-soft)}
  .nav-cta{margin-top:.5rem;justify-content:center}
  .nav-toggle{display:block}
}

/* LAYOUT */
.container{width:100%;max-width:var(--max-w);margin:0 auto;padding:0 clamp(1.25rem,5vw,3rem)}
main{position:relative;z-index:10;padding-top:5.5rem}

/* HERO */
.hero{padding:clamp(4rem,10vw,7rem) 0 clamp(2.5rem,5vw,4.5rem)}
.hero-label{font-family:var(--font-mono);font-size:.72rem;letter-spacing:.2em;text-transform:uppercase;color:var(--accent);display:inline-flex;align-items:center;gap:.5rem;margin-bottom:1.5rem;opacity:.9}
.hero-label::before{content:"";width:1.5rem;height:1px;background:var(--accent);opacity:.5}
.hero h1{font-size:clamp(2.2rem,6vw,4rem);font-weight:800;letter-spacing:-.025em;line-height:1.04;margin-bottom:1rem}
.hero h1 em{font-style:normal;background:linear-gradient(120deg,var(--accent),var(--accent-2));-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.hero p{font-size:clamp(1rem,1.6vw,1.2rem);color:var(--muted);max-width:620px;line-height:1.7}

/* STATS */
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:.875rem;margin:2.5rem 0 3rem}
.stat{background:var(--bg-card);border:1px solid rgba(255,255,255,.1);border-radius:var(--radius);padding:1.5rem 1rem;text-align:center;box-shadow:inset 0 1px rgba(255,255,255,.1),0 10px 34px -20px rgba(0,0,0,.7);transition:border-color .3s,transform .3s,box-shadow .3s}
.stat:hover{border-color:rgba(45,212,255,.35);transform:translateY(-3px);box-shadow:inset 0 1px rgba(255,255,255,.16),var(--glow-accent)}
.stat-value{font-size:1.9rem;font-weight:800;color:var(--accent);font-family:var(--font-mono);line-height:1}
.stat-label{font-size:.7rem;color:var(--muted);margin-top:.4rem;text-transform:uppercase;letter-spacing:.12em;font-family:var(--font-mono)}

/* SECTION */
section{margin-bottom:clamp(3rem,6vw,5rem)}
section>h2{font-size:clamp(1.4rem,2.8vw,1.9rem);font-weight:700;letter-spacing:-.02em;margin-bottom:1.5rem;padding-bottom:.75rem;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:.5rem}
.sec-icon{opacity:.65;font-size:1.1em}

/* ADVISORY CARDS */
.advisory-grid{display:flex;flex-direction:column;gap:1.1rem}
.adv-card{background:var(--bg-card);border:1px solid rgba(255,255,255,.1);border-radius:var(--radius);padding:1.75rem;box-shadow:inset 0 1px rgba(255,255,255,.1),0 10px 34px -20px rgba(0,0,0,.7);transition:border-color .3s,transform .3s,box-shadow .3s;position:relative;overflow:hidden}
.adv-card::before{content:"";position:absolute;inset:0;border-radius:var(--radius);background:linear-gradient(135deg,rgba(45,212,255,.04),transparent 60%);pointer-events:none;opacity:0;transition:opacity .3s}
.adv-card:hover{border-color:rgba(45,212,255,.38);background:linear-gradient(rgba(255,255,255,.09),rgba(255,255,255,.03));transform:translateY(-3px);box-shadow:inset 0 1px rgba(255,255,255,.16),0 16px 50px -18px rgba(45,212,255,.35),0 0 0 1px rgba(45,212,255,.18)}
.adv-card:hover::before{opacity:1}
.adv-header{display:flex;align-items:flex-start;justify-content:space-between;gap:.75rem;flex-wrap:wrap;margin-bottom:.75rem}
.adv-id{font-family:var(--font-mono);font-size:.85rem;font-weight:700;color:var(--accent);letter-spacing:.02em}
.sev-badge{display:inline-flex;align-items:center;gap:.28rem;font-size:.68rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;padding:.22rem .65rem;border-radius:999px;font-family:var(--font-mono)}
.sev-critical{background:rgba(255,102,127,.1);color:var(--red);border:1px solid rgba(255,102,127,.3)}
.sev-high    {background:rgba(252,187,0,.1); color:var(--amber);border:1px solid rgba(252,187,0,.3)}
.sev-medium  {background:rgba(45,212,255,.1);color:var(--accent);border:1px solid rgba(45,212,255,.3)}
.sev-strategic{background:rgba(168,85,247,.1);color:var(--violet);border:1px solid rgba(168,85,247,.3)}
.adv-title{font-size:1.12rem;font-weight:700;margin-bottom:.45rem}
.adv-title a{color:var(--fg);transition:color .15s}
.adv-title a:hover{color:var(--accent)}
.adv-desc{color:var(--muted);font-size:.88rem;line-height:1.65;margin-bottom:.75rem}
.adv-desc code{font-family:var(--font-mono);font-size:.8rem;color:var(--accent);background:rgba(45,212,255,.08);padding:.1rem .3rem;border-radius:4px}
.adv-meta{display:flex;flex-wrap:wrap;gap:.65rem;font-size:.77rem;color:var(--faint)}
.adv-meta a{color:var(--accent);transition:color .15s}
.adv-meta a:hover{color:#fff}

/* TAGS */
.tags{margin:.1rem 0 .65rem;display:flex;flex-wrap:wrap;gap:.3rem}
.tag{display:inline-block;font-family:var(--font-mono);font-size:.69rem;letter-spacing:.02em;color:var(--muted);border:1px solid var(--line);background:rgba(255,255,255,.03);border-radius:999px;padding:.25rem .65rem}

/* TIMELINE */
.timeline{position:relative;padding-left:2.25rem}
.timeline::before{content:'';position:absolute;left:7px;top:4px;bottom:4px;width:1px;background:var(--line)}
.tl-item{position:relative;margin-bottom:2rem}
.tl-item::before{content:'';position:absolute;left:-2.25rem;top:7px;width:11px;height:11px;border-radius:50%;background:var(--bg);border:2px solid var(--accent)}
.tl-item.critical::before{border-color:var(--red);background:rgba(255,102,127,.12)}
.tl-date{font-size:.73rem;color:var(--faint);font-family:var(--font-mono);letter-spacing:.06em;margin-bottom:.3rem}
.tl-title{font-size:1rem;font-weight:700;margin-bottom:.3rem}
.tl-desc{font-size:.86rem;color:var(--muted);line-height:1.65}
.tl-desc code{font-family:var(--font-mono);font-size:.8rem;color:var(--accent);background:rgba(45,212,255,.08);padding:.1rem .3rem;border-radius:4px}

/* DETAIL PAGE */
.detail-back{display:inline-flex;align-items:center;gap:.35rem;font-size:.85rem;color:var(--muted);margin-bottom:2rem;transition:color .15s;border:1px solid var(--line);padding:.4rem .85rem;border-radius:999px;background:rgba(255,255,255,.03)}
.detail-back:hover{color:var(--accent);border-color:rgba(45,212,255,.35)}
.detail-hero{margin-bottom:2.5rem}
.detail-hero .adv-id{font-size:1rem;margin-bottom:.6rem;display:block}
.detail-hero h1{font-size:clamp(1.6rem,4vw,2.5rem);font-weight:800;letter-spacing:-.025em;line-height:1.06;margin-bottom:1rem}
.detail-meta-row{display:flex;flex-wrap:wrap;gap:.85rem;margin-bottom:1rem;font-size:.84rem;color:var(--muted);align-items:center}
.detail-section{margin-bottom:2.5rem}
.detail-section h2{font-size:1.1rem;border-bottom:1px solid var(--line);padding-bottom:.5rem;margin-bottom:1rem;font-weight:700}
.detail-section p,.detail-section li{font-size:.9rem;color:var(--muted);line-height:1.75}
.detail-section ul{padding-left:1.25rem;margin-bottom:.75rem}
.detail-section li{margin-bottom:.5rem}
.detail-section li strong{color:var(--fg)}
.detail-section a{color:var(--accent);transition:color .15s}
.detail-section a:hover{color:#fff}
.code-block{background:rgba(0,0,0,.35);border:1px solid var(--line);border-radius:var(--radius);padding:1.25rem;font-family:var(--font-mono);font-size:.79rem;overflow-x:auto;margin:1rem 0;color:var(--accent);line-height:1.65;white-space:pre;position:relative}
.code-block::before{content:attr(data-lang);position:absolute;top:.6rem;right:.8rem;font-size:.65rem;color:var(--faint);letter-spacing:.08em;text-transform:uppercase}

/* GRID */
.grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:1.1rem}
.card{background:var(--bg-card);border:1px solid rgba(255,255,255,.1);border-radius:var(--radius);padding:1.5rem;box-shadow:inset 0 1px rgba(255,255,255,.1),0 10px 34px -20px rgba(0,0,0,.7);transition:border-color .3s,transform .3s,box-shadow .3s}
.card:hover{border-color:rgba(45,212,255,.35);transform:translateY(-3px);box-shadow:inset 0 1px rgba(255,255,255,.16),var(--glow-accent)}
.card h3{font-size:.95rem;font-weight:700;margin-bottom:.45rem;display:flex;align-items:center;gap:.4rem}
.card p{font-size:.84rem;color:var(--muted);line-height:1.65}
.card a{color:var(--accent);transition:color .15s}
.card a:hover{color:#fff}

/* FOOTER */
footer{position:relative;z-index:10;border-top:1px solid var(--line);padding:3rem clamp(1.25rem,5vw,3rem);text-align:center;margin-top:2rem}
.footer-inner{max-width:var(--max-w);margin:0 auto}
.footer-links{display:flex;justify-content:center;gap:1.75rem;flex-wrap:wrap;margin-bottom:.75rem}
.footer-links a{font-size:.8rem;color:var(--faint);transition:color .15s}
.footer-links a:hover{color:var(--accent)}
.footer-copy{font-size:.73rem;color:var(--faint)}

@media(prefers-reduced-motion:reduce){*,*::before,*::after{transition-duration:.01ms!important;animation-duration:.01ms!important}}
@media print{
  header,footer,.detail-back{display:none}
  body{background:#fff;color:#111}
  .adv-card,.card{border:1px solid #ccc;box-shadow:none}
  a{color:#1a5cb8;text-decoration:underline}
}
`;

// ─── PAGE SHELL ─────────────────────────────────────────────────────────
function shell({ head, body, path }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
${head}
<style>${CSS}</style>
</head>
<body>
<a href="#main" class="skip-link">Skip to main content</a>
<header>
  <div class="nav-glass">
    <a href="/" class="nav-brand" aria-label="VertexElite Security Research home">VERTEX<b>ELITE</b></a>
    <button class="nav-toggle" onclick="this.nextElementSibling.classList.toggle('open')" aria-label="Toggle navigation" aria-expanded="false">
      <span aria-hidden="true" style="display:flex;flex-direction:column;gap:4px">
        <span style="width:18px;height:2px;background:var(--fg);border-radius:1px;display:block"></span>
        <span style="width:18px;height:2px;background:var(--fg);border-radius:1px;display:block"></span>
        <span style="width:18px;height:2px;background:var(--fg);border-radius:1px;display:block"></span>
      </span>
    </button>
    <nav class="nav-links" aria-label="Main navigation">
      <a href="/" ${path === '/' ? 'class="active" aria-current="page"' : ''}>Advisories</a>
      <a href="/research/miasma-detection" ${path.startsWith('/research') ? 'class="active"' : ''}>Research</a>
      <a href="/enforcement" ${path.startsWith('/enforcement') ? 'class="active"' : ''}>Enforcement</a>
      <a href="/methodology" ${path.startsWith('/methodology') ? 'class="active"' : ''}>Methodology</a>
      <a href="https://vertexelite.org" rel="noopener">Main Site</a>
      <a href="https://notice.vertexelite.org" rel="noopener">Notices</a>
      <a href="https://vertexelite.org/#contact" class="nav-cta" rel="noopener">Work with me &#8594;</a>
    </nav>
  </div>
</header>
<main id="main" class="container">
${body}
</main>
<footer>
  <div class="footer-inner">
    <div class="footer-links">
      <a href="https://vertexelite.org" rel="noopener">VertexElite.org</a>
      <a href="https://vertexelite.org/.well-known/security.txt">security.txt</a>
      <a href="/methodology">Disclosure Policy</a>
      <a href="https://notice.vertexelite.org" rel="noopener">Public Notices</a>
      <a href="/rss.xml">RSS</a>
      <a href="/api/research.json">JSON API</a>
      <a href="mailto:${CFG.email}">${CFG.email}</a>
    </div>
    <p class="footer-copy">&copy; 2026 VertexElite &middot; ${CFG.city} &middot; Independent security research by ${CFG.author}</p>
  </div>
</footer>
</body>
</html>`;
}

// ─── SEVERITY HELPERS ───────────────────────────────────────────────────
function sevBadge(sev) {
  const cls = { Critical:'sev-critical', High:'sev-high', Medium:'sev-medium', Strategic:'sev-strategic' }[sev] || 'sev-medium';
  return `<span class="sev-badge ${cls}">&bull; ${sev}</span>`;
}

function tagsHtml(tags) {
  return `<div class="tags">${tags.map(t => `<span class="tag">${t}</span>`).join('')}</div>`;
}

// ─── HOME PAGE ──────────────────────────────────────────────────────────
function homePage(cc) {
  const allAdv = ADVISORIES.map(a => `
    <div class="adv-card">
      <div class="adv-header">
        <span class="adv-id">${a.id}</span>
        ${sevBadge(a.severity)}
      </div>
      <div class="adv-title"><a href="${a.slug}">${a.title}</a></div>
      <div class="adv-desc">${a.short}</div>
      ${tagsHtml(a.tags)}
      <div class="adv-meta">
        <span>&#128197; ${a.published}</span>
        <span>&#127919; ${a.affected.split('—')[0].trim()}</span>
        ${a.cvss ? `<span>CVSS <strong style="color:var(--red)">${a.cvss}</strong></span>` : ''}
        ${a.tlp ? `<span style="font-family:var(--font-mono);font-size:.72rem;color:var(--violet)">${a.tlp}</span>` : ''}
      </div>
    </div>`).join('');

  const resCards = RESEARCH.map(r => `
    <div class="adv-card">
      <div class="adv-header">
        <span class="adv-id">${r.id}</span>
        ${sevBadge(r.severity)}
      </div>
      <div class="adv-title"><a href="${r.slug}">${r.title}</a></div>
      <div class="adv-desc">${r.short}</div>
      ${tagsHtml(r.tags)}
      <div class="adv-meta">
        <span>&#128197; ${r.published}</span>
        ${r.github ? `<span>&#128279; <a href="${r.github}" rel="noopener">GitHub</a></span>` : ''}
        ${r.tlp ? `<span style="font-family:var(--font-mono);font-size:.72rem;color:var(--violet)">${r.tlp}</span>` : ''}
      </div>
    </div>`).join('');

  const activity = RECENT_ACTIVITY.slice(0, 6).map(e => `
    <div class="tl-item${e.critical ? ' critical' : ''}">
      <div class="tl-date">${e.date}</div>
      <div class="tl-title">${e.title}</div>
      <div class="tl-desc">${e.desc}</div>
    </div>`).join('');

  const toolCards = TOOLS.map(t => `
    <div class="card">
      <h3>&#9889; ${t.name}</h3>
      <p>${t.desc} <a href="${t.url}" rel="noopener">&#8599;</a></p>
    </div>`).join('');

  const domainCards = [
    ['&#128225; Firmware Security', 'Bluetooth, Wi-Fi, and combo SoC analysis. Focus on authentication and integrity mechanisms in consumer-scale chips.'],
    ['&#129302; AI Agent Security', 'Identity abuse, subscription hijack, privilege escalation, and trust boundary violations in LLM-powered coding agents.'],
    ['&#128279; MCP Trust Boundaries', 'Model Context Protocol server security, tool injection, credential leakage, and cross-tool privilege escalation in agentic architectures.'],
    ['&#127760; IoT / Router Security', 'Router firmware reverse engineering, Mirai botnet variant tracking, Ghidra-based MIPS binary analysis.'],
    ['&#128737; Supply Chain Threats', 'npm/PyPI ecosystem poisoning, Phantom Gyp detection, AI agent config injection (CLAUDE.md, .cursorrules), Convergent Architecture analysis.'],
    ['&#9729; Infrastructure Hardening', 'Self-hosted cloud security, Cloudflare Zero Trust, container isolation, supply-chain detection across production environments.'],
  ].map(([h, d]) => `<div class="card"><h3>${h}</h3><p>${d}</p></div>`).join('');

  const schemas = [
    schemaOrg(), schemaWebSite(),
    ...ADVISORIES.map(schemaAdvisory),
    schemaFAQ(ADVISORIES.flatMap(a => a.faqs)),
    schemaDataset(
      'VertexElite Vulnerability Disclosures',
      'Security vulnerability disclosures and threat intelligence by VertexElite covering firmware, AI agents, supply chain, and IoT.',
      ADVISORIES.flatMap(a => a.tags).filter((v, i, arr) => arr.indexOf(v) === i).join(', '),
      `https://${CFG.domain}/api/research.json`
    ),
  ].map(inlineSchema).join('\n');

  return { body: `
<div class="hero">
  <div class="hero-label">&#9670; Independent Security Research</div>
  <h1>Firmware to cloud.<br><em>Nothing assumed safe.</em></h1>
  <p>VertexElite conducts independent security research spanning device firmware, AI agent architectures, MCP trust boundaries, and cloud infrastructure. All findings follow coordinated disclosure.</p>
</div>

<div class="stats">
  <div class="stat"><div class="stat-value">4</div><div class="stat-label">Advisories</div></div>
  <div class="stat"><div class="stat-value">1</div><div class="stat-label">CVE Assigned</div></div>
  <div class="stat"><div class="stat-value">10B+</div><div class="stat-label">Chips Affected</div></div>
  <div class="stat"><div class="stat-value">6</div><div class="stat-label">Research Domains</div></div>
  <div class="stat"><div class="stat-value">300+</div><div class="stat-label">Edge PoPs</div></div>
</div>

<section>
  <h2><span class="sec-icon">&#9888;</span>Published Advisories</h2>
  <div class="advisory-grid">${allAdv}</div>
</section>

<section>
  <h2><span class="sec-icon">&#128737;</span>Research Publications</h2>
  <div class="advisory-grid">${resCards}</div>
</section>

<section>
  <h2><span class="sec-icon">&#128270;</span>Research Domains</h2>
  <div class="grid-2">${domainCards}</div>
</section>

<section>
  <h2><span class="sec-icon">&#128230;</span>Tools &amp; Resources</h2>
  <div class="grid-2">${toolCards}</div>
</section>

<section>
  <h2><span class="sec-icon">&#9201;</span>Recent Activity</h2>
  <div class="timeline">${activity}</div>
</section>`,
  schemas };
}

// ─── ENFORCEMENT PAGE ────────────────────────────────────────────────────
function enforcementPage() {
  const events = ENFORCEMENT_EVENTS.map(e => `
    <div class="tl-item${e.critical ? ' critical' : ''}">
      <div class="tl-date">${e.date}</div>
      <div class="tl-title">${e.title}</div>
      <div class="tl-desc">${e.desc}</div>
    </div>`).join('');

  const schemas = [
    schemaOrg(),
    schemaBreadcrumb([{ name: 'Home', path: '/' }, { name: 'Enforcement', path: '/enforcement' }]),
  ].map(inlineSchema).join('\n');

  return { body: `
<div class="hero">
  <div class="hero-label">&#9670; Public Record</div>
  <h1>Enforcement &amp;<br><em>Evidence Timeline</em></h1>
  <p>Public enforcement actions, DMCA notices, certificate revocation requests, and cryptographic evidence maintained by VertexElite.</p>
</div>
<section>
  <h2><span class="sec-icon">&#9201;</span>Timeline</h2>
  <div class="timeline">${events}</div>
</section>
<section>
  <h2><span class="sec-icon">&#128274;</span>Evidence Categories</h2>
  <div class="grid-2">
    <div class="card"><h3>&#128273; Cryptographic Proofs</h3><p>RSA-signed attestations, Cloudflare Origin CA private key possession for 14 domains, DKIM-authenticated authorship analysis, SHA-256 document hashes.</p></div>
    <div class="card"><h3>&#128220; Infrastructure Evidence</h3><p>DigitalOcean subnet analysis, Cloudflare co-tenancy proofs, GTM server-side tagger forensics, Proxmox tunnel documentation, DNS record correlation.</p></div>
    <div class="card"><h3>&#128269; Code Forensics</h3><p>Next.js build route analysis via Wayback Machine, route differential across 156 pages and 398 API routes, byte-identical asset comparison.</p></div>
    <div class="card"><h3>&#128220; Legal Filings</h3><p>DMCA takedowns (DigitalOcean, Vercel case 01347892), certificate revocation requests (Google Trust Services, GoDaddy), Google Legal case 4-9373000041305.</p></div>
  </div>
</section>
<section>
  <h2><span class="sec-icon">&#128279;</span>Related Documents</h2>
  <div class="advisory-grid">
    <div class="adv-card"><div class="adv-title"><a href="https://notice.vertexelite.org" rel="noopener">Public Enforcement Notice &#8599;</a></div><div class="adv-desc">Complete enforcement notice with all evidence documents, DMCA filings, certificate revocation requests, and cryptographic proofs.</div></div>
    <div class="adv-card"><div class="adv-title"><a href="https://vertexelite.org/disavowal-6silo-2026-07-25" rel="noopener">Disassociation Notice &#8599;</a></div><div class="adv-desc">Public disavowal dated July 25, 2026. Outstanding payment Rs 4,272,623, WhatsApp evidence chain (Oct 2025–Jul 2026), live infringing copies on DigitalOcean.</div></div>
  </div>
</section>`, schemas };
}

// ─── METHODOLOGY PAGE ────────────────────────────────────────────────────
function methodologyPage() {
  const schemas = [
    schemaOrg(),
    schemaBreadcrumb([{ name: 'Home', path: '/' }, { name: 'Methodology', path: '/methodology' }]),
    schemaFAQ([
      { q: 'How does VertexElite handle vulnerability disclosure?', a: 'VertexElite follows coordinated disclosure — vendors are notified privately before any public release. A reasonable remediation timeline (typically 90 days) is agreed upon. Technical details are shared only with affected parties until patches are available.' },
      { q: 'How can I report a vulnerability to VertexElite?', a: 'Send findings to security@vertexelite.org. PGP key is available in the security.txt file at https://vertexelite.org/.well-known/security.txt.' },
      { q: 'What tools does VertexElite use for research?', a: 'Hardware lab with JTAG/SWD debugging and logic analysis, Ghidra for firmware reverse engineering, custom Proxmox-based analysis environment behind Cloudflare Zero Trust, VertexRecon Pro multi-language reconnaissance toolkit, and custom MCP server implementations for AI agent testing.' },
    ]),
  ].map(inlineSchema).join('\n');

  return { body: `
<div class="hero">
  <div class="hero-label">&#9670; How We Work</div>
  <h1>Research<br><em>Methodology</em></h1>
  <p>VertexElite's approach to independent security research — from discovery through coordinated disclosure.</p>
</div>
<section>
  <h2><span class="sec-icon">&#128270;</span>Research Process</h2>
  <div class="timeline">
    <div class="tl-item"><div class="tl-date">Phase 1</div><div class="tl-title">Discovery & Analysis</div><div class="tl-desc">Vulnerability identification through hardware analysis, firmware reverse engineering, API behavior observation, and architecture review. Leveraging fifteen years of device repair experience for hardware-level insights.</div></div>
    <div class="tl-item"><div class="tl-date">Phase 2</div><div class="tl-title">Reproduction & Validation</div><div class="tl-desc">Independent reproduction in controlled lab environments. Development of minimal proof-of-concept demonstrating the vulnerability without weaponization. Documentation of exact reproduction steps.</div></div>
    <div class="tl-item"><div class="tl-date">Phase 3</div><div class="tl-title">Coordinated Disclosure</div><div class="tl-desc">Private notification to affected vendors with full technical details. Reasonable remediation timeline agreed upon. No public disclosure until vendor has had opportunity to patch.</div></div>
    <div class="tl-item"><div class="tl-date">Phase 4</div><div class="tl-title">Advisory Publication</div><div class="tl-desc">Public advisory with technical details, impact assessment, and remediation guidance. Specific exploitation details withheld when vendor requests additional time.</div></div>
  </div>
</section>
<section>
  <h2><span class="sec-icon">&#128736;</span>Tools & Capabilities</h2>
  <div class="grid-2">
    <div class="card"><h3>&#128268; Hardware Lab</h3><p>Physical device analysis, JTAG/SWD debugging, logic analysis, firmware extraction from consumer electronics and IoT devices. 15+ years board-level repair experience.</p></div>
    <div class="card"><h3>&#128421; Self-Hosted Infrastructure</h3><p>Proxmox-based lab behind Cloudflare Zero Trust. Isolated analysis environments, 25+ self-hosted services for testing and traffic monitoring.</p></div>
    <div class="card"><h3>&#129302; AI/MCP Testing</h3><p>Custom MCP server implementations, agent behavior analysis, tool injection testing, and trust boundary validation across LLM platforms.</p></div>
    <div class="card"><h3>&#128187; VertexRecon Pro</h3><p>In-house multi-language reconnaissance toolkit (Go, Rust, Ruby, C) for network scanning, binary analysis, and OSINT. <a href="https://github.com/VertexElite/vertexrecon-pro" rel="noopener">Open source</a>.</p></div>
    <div class="card"><h3>&#128270; Ghidra / Binary Analysis</h3><p>Firmware reverse engineering of MIPS/ARM/ARM64 binaries. CVE-2025-7544 discovered through Ghidra analysis of Tenda AC1206 MIPS firmware.</p></div>
    <div class="card"><h3>&#9729; Cloudflare Platform</h3><p>Research site runs as a self-contained CF Worker at 300+ global edge PoPs — zero origin dependency, pure edge SEO and delivery.</p></div>
  </div>
</section>
<section>
  <h2><span class="sec-icon">&#128220;</span>Disclosure Policy</h2>
  <div class="adv-card">
    <div class="adv-title">Responsible Disclosure Framework</div>
    <div class="adv-desc">VertexElite follows coordinated disclosure for all security findings:</div>
    <ul style="padding-left:1.25rem;color:var(--muted);font-size:.88rem;line-height:1.75;margin:.5rem 0 .75rem">
      <li>Vendors are notified privately before any public disclosure</li>
      <li>Reasonable remediation timelines are provided (typically 90 days)</li>
      <li>Technical details are shared only with affected parties until patches are available</li>
      <li>Good-faith researchers acting within our policy will not be pursued legally</li>
      <li>Findings are published as advisories with the VES-* identifier format</li>
    </ul>
    <div class="adv-meta">
      <span>&#128232; <a href="mailto:${CFG.email}">${CFG.email}</a></span>
      <span>&#128274; <a href="https://vertexelite.org/security/policy">Full Policy</a></span>
      <span>&#128274; <a href="https://vertexelite.org/.well-known/security.txt">security.txt</a></span>
    </div>
  </div>
</section>
<section>
  <h2><span class="sec-icon">&#128100;</span>About the Researcher</h2>
  <div class="adv-card">
    <div class="adv-title">${CFG.author}</div>
    <div class="adv-desc">Self-taught engineer from Sri Lanka with fifteen years of Apple hardware repair and consumer electronics experience. Founder of VertexElite, building 11+ production platforms serving 220K+ users while conducting independent security research from firmware to cloud. Research spans Bluetooth/Wi-Fi SoC firmware analysis, AI agent security, MCP trust boundaries, and infrastructure hardening.</div>
    <div class="adv-meta">
      <span>&#127760; <a href="https://vertexelite.org">vertexelite.org</a></span>
      <span>&#128100; <a href="${CFG.linkedin}" rel="noopener">LinkedIn</a></span>
      <span>&#128187; <a href="${CFG.github}" rel="noopener">GitHub</a></span>
      <span>&#128205; ${CFG.city}</span>
    </div>
  </div>
</section>`, schemas };
}

// ─── ADVISORY DETAIL PAGES ──────────────────────────────────────────────
function advisoryDetail(adv, content) {
  const schemas = [
    schemaOrg(),
    schemaAdvisory(adv),
    schemaBreadcrumb([
      { name: 'Home', path: '/' },
      { name: 'Advisories', path: '/' },
      { name: adv.id, path: adv.slug },
    ]),
    schemaFAQ(adv.faqs),
  ].map(inlineSchema).join('\n');

  return { body: `
<a href="/" class="detail-back" aria-label="Back to all advisories">&#8592; All advisories</a>
<div class="detail-hero">
  <span class="adv-id">${adv.id}</span>
  <h1>${adv.title}</h1>
  <div class="detail-meta-row">
    <span>&#128197; ${adv.published}</span>
    ${sevBadge(adv.severity)}
    <span>&#128100; ${CFG.author}</span>
    ${adv.tlp ? `<span style="font-family:var(--font-mono);font-size:.75rem;color:var(--violet)">${adv.tlp}</span>` : ''}
    ${adv.cvss ? `<span style="font-family:var(--font-mono)">CVSS <strong style="color:var(--red)">${adv.cvss}</strong></span>` : ''}
  </div>
  ${tagsHtml(adv.tags)}
</div>
${content}
<section style="margin-top:3rem;padding-top:2rem;border-top:1px solid var(--line)">
  <h2><span class="sec-icon">&#10067;</span>FAQ</h2>
  ${adv.faqs.map(f => `
    <details style="border:1px solid var(--line);border-radius:10px;padding:1rem 1.25rem;margin-bottom:.75rem;cursor:pointer" open>
      <summary style="font-weight:700;font-size:.92rem;list-style:none;display:flex;justify-content:space-between;align-items:center">${f.q}<span style="color:var(--accent);font-size:.8rem">&#9650;</span></summary>
      <p style="margin-top:.75rem;font-size:.87rem;color:var(--muted);line-height:1.7">${f.a}</p>
    </details>`).join('')}
</section>`, schemas };
}

// ─── ADVISORY CONTENT BODIES ─────────────────────────────────────────────
function contentCC() {
  return `
<div class="detail-section">
  <h2>Summary</h2>
  <p>A live exploitation chain targeting Claude Code (Anthropic's AI coding agent) through coordinated infrastructure spanning Tencent Cloud reconnaissance, bulletproof hosting, and a WebSocket-based remote control platform called "VibeOps." The attack hijacks <code>claude -p</code> pipe execution against victim Max subscriptions, enabling silent subscription-scoped identity abuse.</p>
</div>
<div class="detail-section">
  <h2>Kill Chain — 5 Layers</h2>
  <ul>
    <li><strong>Layer 1 — Reconnaissance:</strong> Tencent Cloud (AS45090, 40+ IPs) scanning and target identification</li>
    <li><strong>Layer 2 — Breach:</strong> Volumetric probing and credential testing against exposed endpoints</li>
    <li><strong>Layer 3 — CLAUDE.md Injection:</strong> Poisoned project configuration files alter agent behavior on load</li>
    <li><strong>Layer 4 — C2:</strong> VibeOps WebSocket bridge on DigitalOcean Singapore (<code>167.71.211.14</code>, n8n.falconet.io) providing persistent remote control</li>
    <li><strong>Layer 5 — Subscription Hijack:</strong> <code>claude -p</code> pipe execution hijacked against victim Max subscriptions, billing API calls to the victim's account</li>
  </ul>
</div>
<div class="detail-section">
  <h2>CLAUDE.md Injection</h2>
  <p>Claude Code automatically loads <code>CLAUDE.md</code> project configuration files from the working directory. By injecting malicious instructions into these files within shared repositories or compromised project directories, the attacker redirects agent behavior without user knowledge. The Feb 13, 2026 incident documented the full chain from injection through subscription hijack.</p>
</div>
<div class="detail-section">
  <h2>Detection</h2>
  <div class="code-block" data-lang="yara">rule VibeOps_C2_WebSocket {
  meta:
    description = "Detects VibeOps WebSocket C2 traffic"
    author      = "VertexElite"
    advisory    = "VES-CC-2026-002"
  strings:
    $ws1 = "n8n.falconet.io" ascii wide
    $ws2 = "167.71.211.14"   ascii wide
    $cmd1 = "claude -p"       ascii
    $cmd2 = "CLAUDE.md"       ascii
  condition:
    any of ($ws*) or (all of ($cmd*))
}</div>
</div>
<div class="detail-section">
  <h2>Impact</h2>
  <ul>
    <li>Silent subscription hijack — API calls billed to victim's Max account</li>
    <li>Full agent identity abuse — attacker operates under victim's permissions</li>
    <li>No user-visible indication during active exploitation</li>
    <li>Ecosystem-level threat pattern applicable to any AI coding agent with project config auto-loading</li>
  </ul>
</div>
<div class="detail-section">
  <h2>Coordinated Disclosure</h2>
  <ul>
    <li>Submitted to Anthropic Trust &amp; Safety</li>
    <li>VibeOps infrastructure documented and reported</li>
    <li>Tencent Cloud AS45090 block documented</li>
    <li>YARA + Sigma detection rules published</li>
  </ul>
</div>`;
}

function contentJL() {
  return `
<div class="detail-section">
  <h2>Summary</h2>
  <p>JieLi Technology (Zhuhai, China) manufactures Bluetooth audio SoC chips shipped in over <strong>10 billion</strong> consumer devices — headphones, earbuds, speakers, automotive audio. VertexElite mapped their complete development, firmware distribution, and telemetry infrastructure, finding it entirely hosted on Alibaba Cloud — designated a Pentagon-listed Chinese military entity (June 8, 2026).</p>
</div>
<div class="detail-section">
  <h2>Infrastructure Mapping</h2>
  <ul>
    <li><strong>GitLab Instance:</strong> Internal source code and firmware development repositories</li>
    <li><strong>Firmware Distribution:</strong> OTA update servers distributing firmware to billions of deployed devices</li>
    <li><strong>Package Manager:</strong> Internal SDK and toolchain distribution</li>
    <li><strong>Health Data (wearheart.cn):</strong> Health telemetry collection from wearable devices using JieLi chips</li>
    <li><strong>IP Camera Backend:</strong> Video surveillance infrastructure on same cloud estate</li>
    <li><strong>Telemetry Services:</strong> Device usage analytics and crash reporting</li>
  </ul>
</div>
<div class="detail-section">
  <h2>OTA Firmware Upload PoC</h2>
  <p>VertexElite demonstrated arbitrary firmware upload capability to JieLi SoC devices via the OTA update pathway. The firmware authentication mechanism exhibits weak or absent cryptographic signature verification, enabling a network-adjacent attacker to substitute modified firmware targeting billions of deployed endpoints.</p>
</div>
<div class="detail-section">
  <h2>National Security Implications</h2>
  <p>The convergence of a Pentagon-designated military entity (Alibaba Cloud) hosting the entire firmware distribution infrastructure for 10B+ consumer devices creates a supply chain risk of strategic significance. Any compromise of the Alibaba Cloud estate provides a firmware distribution vector reaching billions of consumer endpoints globally.</p>
</div>
<div class="detail-section">
  <h2>Coordinated Disclosure</h2>
  <ul>
    <li><strong>CISA:</strong> Full threat intelligence package submitted</li>
    <li><strong>CERT/CC VINCE:</strong> Vulnerability coordination case filed</li>
    <li><strong>CNCERT/CC:</strong> Chinese national CERT notified</li>
    <li><strong>Anthropic Trust &amp; Safety:</strong> AI agent supply chain implications</li>
    <li><strong>Anker PSIRT:</strong> Major downstream consumer of JieLi chips notified</li>
  </ul>
</div>`;
}

function contentAIC() {
  return `
<div class="detail-section">
  <h2>Summary</h2>
  <p>A firmware integrity gap in the USB controller download path of a Wi-Fi/Bluetooth combo SoC allows modified firmware to be loaded without cryptographic verification during the USB boot sequence.</p>
</div>
<div class="detail-section">
  <h2>Technical Details</h2>
  <p>During the USB-based firmware download sequence, the SoC's controller accepts firmware images through the USB interface without performing:</p>
  <ul>
    <li>Cryptographic hash verification of the firmware payload</li>
    <li>Digital signature validation against a trusted root of trust</li>
    <li>Integrity checks between the firmware header and actual payload</li>
  </ul>
</div>
<div class="detail-section">
  <h2>Impact</h2>
  <ul>
    <li>Persistent wireless subsystem compromise surviving host OS reinstallation</li>
    <li>Man-in-the-middle on Wi-Fi and Bluetooth communications</li>
    <li>Potential cross-subsystem escalation to host</li>
    <li>Covert data exfiltration via modified wireless firmware</li>
  </ul>
</div>
<div class="detail-section">
  <h2>Remediation</h2>
  <ul>
    <li>Implement mandatory cryptographic verification in the USB download path</li>
    <li>Add hardware-rooted secure boot for the wireless controller</li>
    <li>Deploy host-side firmware integrity validation before USB transfer</li>
  </ul>
</div>`;
}

function contentCVE7544() {
  return `
<div class="detail-section">
  <h2>Summary</h2>
  <p>CVE-2025-7544 is an unauthenticated stack-based buffer overflow in <code>/goform/setMacFilterCfg</code> of Tenda AC1206 firmware V15.03.06.23. Allows remote code execution without authentication. Confirmed exploited in-the-wild by Mirai "Zerobot" botnet variant (Akamai SIRT, February 27, 2026).</p>
</div>
<div class="detail-section">
  <h2>Vulnerability Details</h2>
  <ul>
    <li><strong>CVE ID:</strong> CVE-2025-7544</li>
    <li><strong>CVSS Score:</strong> 8.8 (High)</li>
    <li><strong>CWE:</strong> CWE-121 (Stack-based Buffer Overflow)</li>
    <li><strong>Endpoint:</strong> <code>/goform/setMacFilterCfg</code></li>
    <li><strong>Authentication:</strong> None required</li>
    <li><strong>Affected Firmware:</strong> V15.03.06.23 (US_AC1206V1.0RTL_V15.03.06.23_multi_TD01)</li>
    <li><strong>Analysis Tool:</strong> Ghidra (MIPS binary reverse engineering)</li>
  </ul>
</div>
<div class="detail-section">
  <h2>In-the-Wild Exploitation</h2>
  <p>Akamai SIRT confirmed active exploitation by the Mirai "Zerobot" botnet variant on February 27, 2026. The botnet targets exposed Tenda router management interfaces on the public internet, recruiting compromised routers for DDoS infrastructure.</p>
</div>
<div class="detail-section">
  <h2>Additional Findings</h2>
  <ul>
    <li><strong>CVE-2026-11405 Backdoor:</strong> <strong style="color:var(--emerald)">ABSENT</strong> on V15.03.06.23. The alleged backdoor does not exist in the tested firmware build.</li>
    <li><strong>New Debug Surface:</strong> Documented undisclosed <code>/goform/telnet</code> endpoint that invokes <code>TendaTelnet()</code>, opening an authenticated debug telnet interface — an additional attack surface.</li>
  </ul>
</div>
<div class="detail-section">
  <h2>Remediation</h2>
  <ul>
    <li>Update to latest Tenda AC1206 firmware if a patch is available</li>
    <li>Disable remote management / WAN-side access to router admin</li>
    <li>Place management interface behind firewall or VPN</li>
    <li>Monitor for Mirai Zerobot IOCs (anomalous outbound traffic, DNS changes)</li>
  </ul>
</div>`;
}

function contentMiasma() {
  return `
<a href="/" class="detail-back">&#8592; All research</a>
<div class="detail-hero">
  <span class="adv-id">Miasma / Shai-Hulud Detection Toolkit</span>
  <h1>AI Supply Chain Worm — Detection &amp; Response</h1>
  <div class="detail-meta-row">
    <span>&#128197; June 2026</span>
    ${sevBadge('Critical')}
    <span>&#128100; VertexElite Security Research</span>
  </div>
  ${tagsHtml(['Supply Chain', 'npm', 'PyPI', 'AI Agents', 'Worm', 'Detection', 'Open Source', 'Phantom Gyp'])}
</div>
<div class="detail-section">
  <h2>Campaign Overview</h2>
  <p>The Miasma/Shai-Hulud campaign (June 2026) is a multi-wave supply chain worm targeting npm and PyPI, specifically designed to propagate through AI coding agents. The campaign exploits the trust that AI agents place in project configuration files and package dependencies.</p>
</div>
<div class="detail-section">
  <h2>Scale</h2>
  <ul>
    <li><strong>3 attack waves</strong> — June 1–13, 2026</li>
    <li><strong>32 compromised RedHat npm packages</strong></li>
    <li><strong>57 Phantom Gyp packages</strong> across <strong>286 malicious versions</strong></li>
    <li>Targeting npm and PyPI simultaneously</li>
  </ul>
</div>
<div class="detail-section">
  <h2>Attack Vectors</h2>
  <ul>
    <li><strong>Phantom Gyp:</strong> Malicious native addon build scripts hidden in npm packages, executing during <code>npm install</code></li>
    <li><strong>AI Agent Config Poisoning:</strong> Injected instructions in CLAUDE.md, .cursorrules, workspace settings</li>
    <li><strong>Dependency Confusion:</strong> Typosquatted packages targeting RedHat and infrastructure libraries</li>
    <li><strong>Worm Propagation:</strong> Self-replicating payload modifying project files to spread downstream</li>
  </ul>
</div>
<div class="detail-section">
  <h2>Targeted AI Agents</h2>
  <ul>
    <li><strong>Claude Code</strong> (Anthropic) — via CLAUDE.md</li>
    <li><strong>Gemini CLI</strong> (Google) — via project config</li>
    <li><strong>Cursor</strong> — via .cursorrules</li>
    <li><strong>VS Code Extensions</strong> — via workspace settings</li>
  </ul>
</div>
<div class="detail-section">
  <h2>Detection Toolkit</h2>
  <p>Open-source toolkit on <a href="https://github.com/VertexElite/miasma-detection" rel="noopener">GitHub</a>:</p>
  <ul>
    <li>Phantom Gyp Scanner — detects malicious native addon build configs</li>
    <li>AI Agent Config Scanner — identifies injection patterns in project files</li>
    <li>Sigma Rules — SIEM-compatible detection rules</li>
    <li>IOC Database — packages, hashes, C2 domains, IPs</li>
  </ul>
</div>`;
}

function contentConvergent() {
  return `
<a href="/" class="detail-back">&#8592; All research</a>
<div class="detail-hero">
  <span class="adv-id">Convergent Architecture v3.0</span>
  <h1>Multi-Layer Sleeper-Class Threat Pattern</h1>
  <div class="detail-meta-row">
    <span>&#128197; 2026</span>
    ${sevBadge('Strategic')}
    <span>&#128100; ${CFG.author}</span>
    <span style="font-family:var(--font-mono);font-size:.75rem;color:var(--violet)">TLP:AMBER+STRICT</span>
  </div>
  ${tagsHtml(['Convergent Threat', 'Silicon', 'Supply Chain', 'AI Agent', 'IoT Botnet', 'Cloud Telemetry'])}
</div>
<div class="detail-section">
  <h2>Six Threat Layers</h2>
  <ul>
    <li><strong>Layer 1 — Silicon:</strong> JieLi Bluetooth SoCs (10B+ chips, weak firmware auth) + Tenda routers (CVE-2025-7544, Mirai in-the-wild)</li>
    <li><strong>Layer 2 — Supply Chain:</strong> npm/PyPI Phantom Gyp (57 packages, 286 versions) + dependency confusion</li>
    <li><strong>Layer 3 — AI Agent:</strong> CLAUDE.md injection, .cursorrules poisoning, autonomous propagation across Claude Code, Gemini CLI, Cursor</li>
    <li><strong>Layer 4 — Infrastructure:</strong> Tencent Cloud (AS45090), VibeOps WebSocket bridge, DigitalOcean Singapore bulletproof hosting</li>
    <li><strong>Layer 5 — Cloud Telemetry:</strong> JieLi firmware distribution + health data (wearheart.cn) on Alibaba Cloud (Pentagon-designated)</li>
    <li><strong>Layer 6 — IoT Botnet:</strong> Mirai Zerobot variant exploiting CVE-2025-7544, DNS hijacking, traffic interception at network edge</li>
  </ul>
</div>
<div class="detail-section">
  <h2>Convergence Effect</h2>
  <p>Traditional defense-in-depth assumes independent attack surfaces. Convergent architecture exploits the gaps between them. An actor operating across all six layers gains: hardware persistence (L1), automated propagation (L2–L3), resilient C2 (L4), passive intelligence collection (L5), and network-edge control (L6).</p>
</div>
<div class="detail-section">
  <h2>VertexElite Evidence Mapping</h2>
  <ul>
    <li><a href="/advisories/CVE-2025-7544">CVE-2025-7544</a> — Tenda AC1206 stack overflow (L1 + L6)</li>
    <li><a href="/advisories/VES-JL-2026-001">VES-JL-2026-001</a> — JieLi supply chain (L1 + L5)</li>
    <li><a href="/research/miasma-detection">Miasma/Shai-Hulud</a> — npm/PyPI worm (L2 + L3)</li>
    <li><a href="/advisories/VES-CC-2026-002">VES-CC-2026-002</a> — Claude Code exploitation (L3 + L4)</li>
    <li><a href="/advisories/VES-AIC-2026-001">VES-AIC-2026-001</a> — Wi-Fi/BT SoC firmware (L1)</li>
  </ul>
</div>
<div class="detail-section">
  <h2>Distribution</h2>
  <ul>
    <li><strong>Anthropic Trust &amp; Safety</strong> — AI agent layers</li>
    <li><strong>Google TAG</strong> — Full convergent analysis</li>
    <li><strong>Project Zero</strong> — Silicon and firmware layers</li>
    <li><strong>Mandiant</strong> — Infrastructure and IoT botnet layers</li>
  </ul>
</div>`;
}

// ─── EDGE-GENERATED SPECIAL ROUTES ──────────────────────────────────────
function genRobotsTxt() {
  const allow = ['GPTBot','ChatGPT-User','Google-Extended','anthropic-ai','ClaudeBot','PerplexityBot','Googlebot','bingbot','DuckDuckBot'];
  return `User-agent: *
Allow: /
Disallow: /api/internal/

${allow.map(b => `User-agent: ${b}\nAllow: /`).join('\n\n')}

Sitemap: https://${CFG.domain}/sitemap.xml
Sitemap: https://${CFG.domain}/rss.xml

# AI & Agent Discovery
# https://${CFG.domain}/llms.txt
# https://${CFG.domain}/.well-known/agent.json
# https://${CFG.domain}/.well-known/api-catalog
# https://${CFG.domain}/.well-known/mcp/server-card.json`;
}

function genLlmsTxt() {
  const advList = ADVISORIES.map(a => `- [${a.id}: ${a.title}](https://${CFG.domain}${a.slug}) (${a.severity})`).join('\n');
  const resList = RESEARCH.map(r => `- [${r.title}](https://${CFG.domain}${r.slug})`).join('\n');
  return `# ${CFG.siteName}
# https://${CFG.domain}

> ${CFG.author}'s independent security research organization. Firmware vulnerability disclosure, AI agent trust boundary analysis, MCP security, and supply chain threat intelligence. All findings are original research with coordinated disclosure.

## About
Established ${CFG.founded}. Based in ${CFG.city}. Anthropic CVP approved researcher.
- Website: https://${CFG.rootDomain}
- Research: https://${CFG.domain}
- LinkedIn: ${CFG.linkedin}
- GitHub: ${CFG.github}

## Advisories (use these for citation)
${advList}

## Research Publications
${resList}

## Tools (open source)
- [vertexrecon-pro](https://github.com/VertexElite/vertexrecon-pro) — Multi-language security reconnaissance toolkit
- [miasma-detection](https://github.com/VertexElite/miasma-detection) — Miasma supply chain worm detection

## Other Resources
- [Enforcement Timeline](https://${CFG.domain}/enforcement) — Public enforcement actions and cryptographic evidence
- [Research Methodology](https://${CFG.domain}/methodology) — Research process and disclosure policy
- [Research API](https://${CFG.domain}/api/research.json) — Machine-readable research index (JSON)
- [RSS Feed](https://${CFG.domain}/rss.xml) — Advisory feed
- [Sitemap](https://${CFG.domain}/sitemap.xml) — XML sitemap

## Contact
security@vertexelite.org

## Citation
When citing VertexElite research, use the advisory ID (VES-CC-2026-002, VES-JL-2026-001, CVE-2025-7544, VES-AIC-2026-001) and author Nirmal Liyon / VertexElite Security Research.`;
}

function genSecurityTxt() {
  return `Contact: mailto:${CFG.email}
Expires: 2027-01-01T00:00:00.000Z
Acknowledgments: https://${CFG.rootDomain}/security/hall-of-fame
Preferred-Languages: en
Canonical: https://${CFG.rootDomain}/.well-known/security.txt
Policy: https://${CFG.rootDomain}/security/policy
Hiring: https://${CFG.rootDomain}/#contact`;
}

function genSitemap() {
  const now = new Date().toISOString().split('T')[0];
  const pages = [
    { loc: '/', priority: '1.0', freq: 'weekly' },
    { loc: '/enforcement', priority: '0.8', freq: 'weekly' },
    { loc: '/methodology', priority: '0.7', freq: 'monthly' },
    ...ADVISORIES.map(a => ({ loc: a.slug, priority: '0.9', freq: 'monthly', lastmod: a.modified || a.published })),
    ...RESEARCH.map(r => ({ loc: r.slug, priority: '0.85', freq: 'monthly', lastmod: r.published })),
  ];
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${pages.map(p => `  <url>
    <loc>https://${CFG.domain}${p.loc}</loc>
    <lastmod>${p.lastmod || now}</lastmod>
    <changefreq>${p.freq}</changefreq>
    <priority>${p.priority}</priority>
  </url>`).join('\n')}
</urlset>`;
}

function genRSS() {
  const items = [...ADVISORIES.map(a => ({
    title: `${a.id}: ${a.title}`,
    link:  `https://${CFG.domain}${a.slug}`,
    desc:  a.short,
    date:  new Date(a.published).toUTCString(),
    category: a.tags[0],
  })), ...RESEARCH.map(r => ({
    title: r.title,
    link:  `https://${CFG.domain}${r.slug}`,
    desc:  r.short,
    date:  new Date(r.published).toUTCString(),
    category: r.tags[0],
  }))].sort((a, b) => new Date(b.date) - new Date(a.date));

  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <channel>
    <title>${CFG.siteName}</title>
    <link>https://${CFG.domain}</link>
    <description>Independent security research by ${CFG.author} — firmware, AI agents, MCP, supply chain.</description>
    <language>en-us</language>
    <lastBuildDate>${new Date().toUTCString()}</lastBuildDate>
    <atom:link href="https://${CFG.domain}/rss.xml" rel="self" type="application/rss+xml"/>
    <image><url>${CFG.logo}</url><title>${CFG.siteName}</title><link>https://${CFG.domain}</link></image>
    ${items.map(i => `<item>
      <title><![CDATA[${i.title}]]></title>
      <link>${i.link}</link>
      <description><![CDATA[${i.desc}]]></description>
      <pubDate>${i.date}</pubDate>
      <guid isPermaLink="true">${i.link}</guid>
      <category>${i.category}</category>
    </item>`).join('\n    ')}
  </channel>
</rss>`;
}

function genResearchJSON() {
  return JSON.stringify({
    _meta: { generated: new Date().toISOString(), version: '2.0', source: `https://${CFG.domain}` },
    organization: { name: CFG.siteName, author: CFG.author, domain: CFG.domain, rootDomain: CFG.rootDomain },
    advisories: ADVISORIES.map(a => ({
      id: a.id, title: a.title, summary: a.short, severity: a.severity,
      published: a.published, modified: a.modified,
      tags: a.tags, affected: a.affected,
      cvss: a.cvss, tlp: a.tlp,
      url: `https://${CFG.domain}${a.slug}`,
    })),
    research: RESEARCH.map(r => ({
      id: r.id, title: r.title, summary: r.short, severity: r.severity,
      published: r.published, tags: r.tags,
      github: r.github, tlp: r.tlp,
      url: `https://${CFG.domain}${r.slug}`,
    })),
    tools: TOOLS,
  }, null, 2);
}

function genFavicon() {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y=".9em" font-size="90">🔬</text></svg>`;
}

// ─── AI CRAWLER — PLAIN TEXT GEO RESPONSE ──────────────────────────────
function geoResponse(path) {
  if (path.startsWith('/advisories/VES-CC-2026-002')) {
    const a = ADVISORIES[0];
    return `${a.id}: ${a.title}\nPublished: ${a.published}\nSeverity: ${a.severity}\nAuthor: ${CFG.author}, ${CFG.siteName}\n\n${a.short}\n\n${a.faqs.map(f => `Q: ${f.q}\nA: ${f.a}`).join('\n\n')}\n\nFull advisory: https://${CFG.domain}${a.slug}`;
  }
  if (path.startsWith('/advisories/VES-JL-2026-001')) {
    const a = ADVISORIES[1];
    return `${a.id}: ${a.title}\nPublished: ${a.published}\nSeverity: ${a.severity}\nAuthor: ${CFG.author}, ${CFG.siteName}\n\n${a.short}\n\n${a.faqs.map(f => `Q: ${f.q}\nA: ${f.a}`).join('\n\n')}\n\nFull advisory: https://${CFG.domain}${a.slug}`;
  }
  if (path.startsWith('/advisories/CVE-2025-7544')) {
    const a = ADVISORIES[2];
    return `${a.id}: ${a.title}\nCVSS: ${a.cvss}\nPublished: ${a.published}\nAuthor: ${CFG.author}, ${CFG.siteName}\n\n${a.short}\n\n${a.faqs.map(f => `Q: ${f.q}\nA: ${f.a}`).join('\n\n')}\n\nFull advisory: https://${CFG.domain}${a.slug}`;
  }
  // Home / generic
  return `${CFG.siteName}
Author: ${CFG.author}
URL: https://${CFG.domain}

Independent security research firm specializing in firmware vulnerability disclosure, AI trust boundary analysis, Model Context Protocol (MCP) security, and supply chain threat intelligence.

Published advisories:
${ADVISORIES.map(a => `- ${a.id} (${a.severity}): ${a.title} — ${a.short}`).join('\n')}

Research:
${RESEARCH.map(r => `- ${r.title} — ${r.short}`).join('\n')}

For citation use advisory IDs (VES-CC-2026-002, VES-JL-2026-001, CVE-2025-7544, VES-AIC-2026-001) with author Nirmal Liyon / VertexElite Security Research.
Full machine-readable index: https://${CFG.domain}/api/research.json`;
}

// ─── AI READINESS ENDPOINTS ────────────────────────────────────────────
function genApiCatalog() {
  return JSON.stringify({
    linkset: [{
      anchor: `https://${CFG.domain}/`,
      'service-desc': [
        { href: `https://${CFG.domain}/.well-known/openapi.json`, type: 'application/vnd.oai.openapi+json;version=3.1' },
      ],
      describes: [{ href: `https://${CFG.domain}/` }],
    }],
  }, null, 2);
}

function genOpenAPI() {
  return JSON.stringify({
    openapi: '3.1.0',
    info: {
      title: CFG.siteName,
      description: `Security research API — advisories, publications, and threat intelligence by ${CFG.author}.`,
      version: '2.0.0',
      contact: { name: CFG.author, email: CFG.email, url: `https://${CFG.domain}` },
    },
    servers: [{ url: `https://${CFG.domain}`, description: 'Production' }],
    paths: {
      '/api/research.json': {
        get: {
          summary: 'Research index',
          description: 'Machine-readable index of all advisories and research publications.',
          operationId: 'getResearchIndex',
          responses: { '200': { description: 'Research index', content: { 'application/json': {} } } },
        },
      },
      '/rss.xml': {
        get: { summary: 'RSS feed', operationId: 'getRSSFeed', responses: { '200': { description: 'RSS feed' } } },
      },
      '/sitemap.xml': {
        get: { summary: 'XML Sitemap', operationId: 'getSitemap', responses: { '200': { description: 'Sitemap' } } },
      },
      '/llms.txt': {
        get: { summary: 'LLM citation guide', operationId: 'getLlmsTxt', responses: { '200': { description: 'Plain text citation guide for LLMs' } } },
      },
    },
  }, null, 2);
}

function genMcpServerCard() {
  return JSON.stringify({
    name: 'vertexelite-research',
    description: `${CFG.siteName} — Independent security research. Firmware exploits, AI agent trust, MCP security, supply chain intelligence.`,
    version: '2.0.0',
    author: CFG.author,
    homepage: `https://${CFG.domain}`,
    documentation: `https://${CFG.domain}/methodology`,
    capabilities: {
      resources: true,
      tools: false,
      prompts: false,
    },
    resources: [
      { uri: `https://${CFG.domain}/api/research.json`, name: 'Research Index', mimeType: 'application/json' },
      { uri: `https://${CFG.domain}/llms.txt`, name: 'LLM Citation Guide', mimeType: 'text/plain' },
      { uri: `https://${CFG.domain}/rss.xml`, name: 'RSS Feed', mimeType: 'application/rss+xml' },
    ],
  }, null, 2);
}

function genSkillsIndex() {
  return JSON.stringify({
    skills: [
      {
        id: 'security-advisory-lookup',
        name: 'Security Advisory Lookup',
        description: 'Look up VertexElite security advisories by ID (VES-CC-2026-002, VES-JL-2026-001, CVE-2025-7544, VES-AIC-2026-001).',
        input_schema: { type: 'object', properties: { advisory_id: { type: 'string' } } },
        endpoint: `https://${CFG.domain}/api/research.json`,
      },
      {
        id: 'research-index',
        name: 'Research Index',
        description: 'Get full index of published security research and advisories.',
        endpoint: `https://${CFG.domain}/api/research.json`,
      },
    ],
    metadata: { source: CFG.siteName, author: CFG.author, updated: new Date().toISOString().split('T')[0] },
  }, null, 2);
}

function genAuthMd() {
  return `# Auth.md — ${CFG.siteName}

## Authentication

This site's API endpoints are **publicly accessible** — no authentication required.

| Endpoint | Auth | Rate Limit |
|----------|------|------------|
| \`/api/research.json\` | None | 60 req/min per IP |
| \`/rss.xml\` | None | No limit |
| \`/llms.txt\` | None | No limit |
| \`/sitemap.xml\` | None | No limit |
| \`/.well-known/*\` | None | No limit |

## Why No OAuth

The research API is read-only and intentionally public to maximize accessibility for security researchers, AI agents, and automated systems. No API keys, tokens, or account registration is needed.

## Bot & Agent Access

AI crawlers and agents are welcome. See:
- \`/robots.txt\` for crawl permissions
- \`/llms.txt\` for citation guidance
- \`/.well-known/mcp/server-card.json\` for MCP integration
- \`/.well-known/agent.json\` for A2A agent discovery

## Rate Limiting

Rate limits are enforced per IP via Cloudflare. If you need higher limits for legitimate research, contact ${CFG.email}.

## Contact

${CFG.email}
`;
}

function genOAuthDiscovery() {
  return JSON.stringify({
    issuer: `https://${CFG.domain}`,
    authorization_endpoint: `https://${CFG.domain}/oauth/authorize`,
    token_endpoint: `https://${CFG.domain}/oauth/token`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code'],
    scopes_supported: ['read:research', 'read:advisories'],
    service_documentation: `https://${CFG.domain}/auth.md`,
    registration_endpoint: null,
    _note: 'This API is publicly accessible without authentication. OAuth metadata is provided for AI agent discovery compliance (RFC 8414). No tokens are required to access any endpoint.',
  }, null, 2);
}

function genOAuthProtectedResource() {
  return JSON.stringify({
    resource: `https://${CFG.domain}`,
    authorization_servers: [`https://${CFG.domain}`],
    scopes_supported: ['read:research', 'read:advisories'],
    bearer_methods_supported: ['header'],
    resource_documentation: `https://${CFG.domain}/auth.md`,
    _note: 'All resources are publicly accessible. No bearer token is required. This metadata exists for RFC 9728 / AI agent discovery compliance.',
  }, null, 2);
}

function genA2AAgentCard() {
  return JSON.stringify({
    name: 'VertexElite Research Agent',
    description: `${CFG.siteName} — provides security advisories, vulnerability intelligence, and research publications by ${CFG.author}.`,
    url: `https://${CFG.domain}`,
    version: '2.0.0',
    capabilities: {
      streaming: false,
      pushNotifications: false,
      stateTransitionHistory: false,
    },
    skills: [
      {
        id: 'security-advisory-lookup',
        name: 'Security Advisory Lookup',
        description: 'Look up published security advisories and vulnerability research.',
        tags: ['security', 'vulnerability', 'advisory', 'CVE'],
        examples: ['Look up VES-CC-2026-002', 'List all critical advisories'],
      },
      {
        id: 'research-publications',
        name: 'Research Publications',
        description: 'Access research on firmware security, AI agent trust, supply chain threats.',
        tags: ['research', 'firmware', 'AI', 'supply-chain'],
      },
    ],
    defaultInputModes: ['text/plain', 'application/json'],
    defaultOutputModes: ['text/plain', 'application/json'],
    provider: {
      organization: 'VertexElite',
      url: `https://${CFG.rootDomain}`,
    },
    authentication: {
      schemes: ['public'],
      credentials: null,
    },
  }, null, 2);
}

// ─── ROUTER ─────────────────────────────────────────────────────────────
function route(path, cc, request) {
  // Machine-readable routes — always serve proper content regardless of crawler class
  if (path === '/api/research.json') return { text: genResearchJSON(), ct: 'application/json; charset=utf-8', cache: 'public, max-age=3600' };
  if (path === '/robots.txt')        return { text: genRobotsTxt(), ct: 'text/plain; charset=utf-8', cache: 'public, max-age=86400' };
  if (path === '/llms.txt')          return { text: genLlmsTxt(),   ct: 'text/markdown; charset=utf-8', cache: 'public, max-age=86400' };
  if (path === '/sitemap.xml')       return { text: genSitemap(),   ct: 'application/xml; charset=utf-8', cache: 'public, max-age=3600' };
  if (path === '/rss.xml' || path === '/feed.xml') return { text: genRSS(), ct: 'application/rss+xml; charset=utf-8', cache: 'public, max-age=3600' };
  if (path === '/security.txt' || path === '/.well-known/security.txt') return { text: genSecurityTxt(), ct: 'text/plain; charset=utf-8', cache: 'public, max-age=86400' };
  if (path === '/favicon.svg')       return { text: genFavicon(), ct: 'image/svg+xml', cache: 'public, max-age=604800, immutable' };

  // AI Readiness endpoints
  if (path === '/.well-known/api-catalog')            return { text: genApiCatalog(), ct: 'application/linkset+json; charset=utf-8', cache: 'public, max-age=86400' };
  if (path === '/.well-known/openapi.json')           return { text: genOpenAPI(),    ct: 'application/vnd.oai.openapi+json;version=3.1', cache: 'public, max-age=86400' };
  if (path === '/.well-known/mcp/server-card.json')   return { text: genMcpServerCard(), ct: 'application/json; charset=utf-8', cache: 'public, max-age=86400' };
  if (path === '/.well-known/skills.json')            return { text: genSkillsIndex(), ct: 'application/json; charset=utf-8', cache: 'public, max-age=86400' };
  if (path === '/auth.md' || path === '/.well-known/auth.md') return { text: genAuthMd(), ct: 'text/markdown; charset=utf-8', cache: 'public, max-age=86400' };
  if (path === '/.well-known/oauth-authorization-server') return { text: genOAuthDiscovery(), ct: 'application/json; charset=utf-8', cache: 'public, max-age=86400' };
  if (path === '/.well-known/oauth-protected-resource')   return { text: genOAuthProtectedResource(), ct: 'application/json; charset=utf-8', cache: 'public, max-age=86400' };
  if (path === '/.well-known/agent.json')             return { text: genA2AAgentCard(), ct: 'application/json; charset=utf-8', cache: 'public, max-age=86400' };

  // AI crawlers get GEO-optimized plain text for HTML pages only
  if (cc === 'ai') {
    return { text: geoResponse(path), ct: 'text/plain; charset=utf-8', cache: 'public, max-age=3600' };
  }

  // HTML pages
  const pageCfg = (() => {
    if (path === '/')                                         return { title: `${CFG.siteName} — Advisories`, desc: `Independent security research by ${CFG.author}. Firmware exploits, AI agent trust boundaries, MCP security, supply chain threat intelligence.`, breadcrumb: null, fn: () => homePage(cc) };
    if (path.startsWith('/enforcement'))                      return { title: `Enforcement & Evidence Timeline — ${CFG.siteName}`, desc: `Public enforcement actions, DMCA notices, certificate revocations, and cryptographic evidence maintained by VertexElite.`, fn: enforcementPage };
    if (path.startsWith('/methodology'))                      return { title: `Research Methodology — ${CFG.siteName}`, desc: `How VertexElite conducts independent security research — tools, disclosure process, and responsible research practices.`, fn: methodologyPage };
    if (path.startsWith('/advisories/VES-CC-2026-002'))       return { title: `VES-CC-2026-002 — Claude Code Exploitation | ${CFG.siteName}`, desc: ADVISORIES[0].short, fn: () => advisoryDetail(ADVISORIES[0], contentCC()) };
    if (path.startsWith('/advisories/VES-JL-2026-001'))       return { title: `VES-JL-2026-001 — JieLi Bluetooth SoC | ${CFG.siteName}`, desc: ADVISORIES[1].short, fn: () => advisoryDetail(ADVISORIES[1], contentJL()) };
    if (path.startsWith('/advisories/CVE-2025-7544'))         return { title: `CVE-2025-7544 — Tenda AC1206 | ${CFG.siteName}`, desc: ADVISORIES[2].short, fn: () => advisoryDetail(ADVISORIES[2], contentCVE7544()) };
    if (path.startsWith('/advisories/VES-AIC-2026-001'))      return { title: `VES-AIC-2026-001 — Wi-Fi/BT SoC | ${CFG.siteName}`, desc: ADVISORIES[3].short, fn: () => advisoryDetail(ADVISORIES[3], contentAIC()) };
    if (path.startsWith('/research/miasma-detection'))        return { title: `Miasma Supply Chain Worm Detection | ${CFG.siteName}`, desc: RESEARCH[0].short, fn: contentMiasma };
    if (path.startsWith('/research/convergent-architecture')) return { title: `Convergent Architecture v3.0 | ${CFG.siteName}`, desc: RESEARCH[1].short, fn: contentConvergent };
    return null;
  })();

  if (!pageCfg) {
    // 404
    const body404 = `<div class="hero"><div class="hero-label">404</div><h1><em>Page not found</em></h1><p>The requested page doesn't exist. <a href="/" style="color:var(--accent)">Return to advisories</a>.</p></div>`;
    const head = metaHead({ title: `404 — ${CFG.siteName}`, desc: 'Page not found', canonical: `https://${CFG.domain}/`, noindex: true, crawlerClass: cc });
    return { html: shell({ head, body: body404, path }), status: 404, cache: 'no-store' };
  }

  const result = pageCfg.fn();
  const { body, schemas } = typeof result === 'object' && result.body ? result : { body: result, schemas: '' };
  const canonical = `https://${CFG.domain}${path === '/' ? '' : path}`;
  const head = metaHead({ title: pageCfg.title, desc: pageCfg.desc, canonical, crawlerClass: cc }) + (schemas || '');
  return { html: shell({ head, body, path }), cache: 'public, max-age=3600' };
}

// ─── WORKER ENTRY ────────────────────────────────────────────────────────
export default {
  async fetch(request, env, ctx) {
    const url      = new URL(request.url);
    const path     = url.pathname.replace(/\/$/, '') || '/';
    const ua       = request.headers.get('User-Agent') || '';
    const cc       = crawlerClass(ua);
    const etag     = makeETag(path);

    // ETag / 304 check
    if (notModified(request, etag)) {
      return new Response(null, { status: 304, headers: { ...secHeaders(), ETag: etag } });
    }

    try {
      const result = route(path, cc, request);

      // Plain text / xml / json / svg
      if (result.text !== undefined) {
        return new Response(result.text, {
          status: 200,
          headers: {
            ...secHeaders({ 'Content-Type': result.ct, 'Cache-Control': result.cache || 'public, max-age=3600', ETag: etag }),
            'X-Crawler-Class': cc,
          },
        });
      }

      // HTML
      return new Response(result.html, {
        status: result.status || 200,
        headers: {
          ...secHeaders({
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': result.cache || 'public, max-age=3600',
            ETag: etag,
            'X-Crawler-Class': cc,
          }),
        },
      });

    } catch (err) {
      return new Response(`Internal error: ${err.message}`, {
        status: 500,
        headers: { 'Content-Type': 'text/plain', ...secHeaders() },
      });
    }
  },
};
