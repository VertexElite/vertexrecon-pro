addEventListener('fetch', event => {
  event.respondWith(handleRequest(event.request));
});

async function handleRequest(request) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === '/favicon.svg') {
    return new Response(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y=".9em" font-size="90">🔬</text></svg>`, {
      headers: { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=86400' }
    });
  }

  if (path === '/robots.txt') {
    return new Response(`User-Agent: *\nAllow: /\nDisallow: /api/\nSitemap: https://research.vertexelite.org/sitemap.xml\n`, {
      headers: { 'Content-Type': 'text/plain' }
    });
  }

  if (path === '/sitemap.xml') {
    return new Response(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://research.vertexelite.org/</loc><priority>1.0</priority><changefreq>weekly</changefreq></url>
  <url><loc>https://research.vertexelite.org/advisories/VES-CC-2026-002</loc><priority>0.9</priority></url>
  <url><loc>https://research.vertexelite.org/advisories/VES-JL-2026-001</loc><priority>0.9</priority></url>
  <url><loc>https://research.vertexelite.org/advisories/VES-AIC-2026-001</loc><priority>0.9</priority></url>
  <url><loc>https://research.vertexelite.org/advisories/CVE-2025-7544</loc><priority>0.9</priority></url>
  <url><loc>https://research.vertexelite.org/research/miasma-detection</loc><priority>0.8</priority></url>
  <url><loc>https://research.vertexelite.org/research/convergent-architecture</loc><priority>0.8</priority></url>
  <url><loc>https://research.vertexelite.org/enforcement</loc><priority>0.7</priority></url>
  <url><loc>https://research.vertexelite.org/methodology</loc><priority>0.6</priority></url>
</urlset>`, {
      headers: { 'Content-Type': 'application/xml' }
    });
  }

  const html = buildPage(path);
  return new Response(html, {
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
      'Cross-Origin-Embedder-Policy': 'credentialless',
      'Cross-Origin-Opener-Policy': 'same-origin',
    }
  });
}

function buildPage(path) {
  let content = '';
  let title = 'Security Research — VertexElite';
  let description = 'Independent security research by Nirmal Liyon — vulnerability disclosures, firmware analysis, AI agent security, MCP trust boundaries, and infrastructure hardening.';
  let canonical = 'https://research.vertexelite.org/';

  if (path.startsWith('/advisories/VES-CC-2026-002')) {
    title = 'VES-CC-2026-002 — AI Coding Agent Identity Abuse | VertexElite Research';
    description = 'Silent subscription-scoped identity abuse in AI coding agents. Discovered by Nirmal Liyon, VertexElite.';
    canonical = 'https://research.vertexelite.org/advisories/VES-CC-2026-002';
    content = advisoryCC();
  } else if (path.startsWith('/advisories/VES-JL-2026-001')) {
    title = 'VES-JL-2026-001 — Bluetooth SoC Firmware Auth Weakness | VertexElite Research';
    description = 'Bluetooth audio SoC firmware authentication weakness affecting tens of millions of devices. Discovered by Nirmal Liyon, VertexElite.';
    canonical = 'https://research.vertexelite.org/advisories/VES-JL-2026-001';
    content = advisoryJL();
  } else if (path.startsWith('/advisories/VES-AIC-2026-001')) {
    title = 'VES-AIC-2026-001 — Wi-Fi/BT SoC Firmware Integrity Gap | VertexElite Research';
    description = 'Wi-Fi/BT SoC firmware integrity gap in USB controller download path. Discovered by Nirmal Liyon, VertexElite.';
    canonical = 'https://research.vertexelite.org/advisories/VES-AIC-2026-001';
    content = advisoryAIC();
  } else if (path.startsWith('/advisories/CVE-2025-7544')) {
    title = 'CVE-2025-7544 — Tenda AC1206 Unauthenticated Stack Overflow | VertexElite Research';
    description = 'Unauthenticated stack-based buffer overflow in Tenda AC1206 /goform/setMacFilterCfg (CVSS 8.8). Exploited in-the-wild by Mirai Zerobot. Discovered by Nirmal Liyon, VertexElite.';
    canonical = 'https://research.vertexelite.org/advisories/CVE-2025-7544';
    content = advisoryCVE7544();
  } else if (path.startsWith('/research/miasma-detection')) {
    title = 'Miasma/Shai-Hulud AI Supply Chain Worm Detection | VertexElite Research';
    description = 'Detection toolkit for the Miasma/Shai-Hulud AI supply chain worm campaign targeting npm, PyPI, and AI coding agents. Open source by VertexElite.';
    canonical = 'https://research.vertexelite.org/research/miasma-detection';
    content = miasmaPage();
  } else if (path.startsWith('/research/convergent-architecture')) {
    title = 'Convergent Architecture v3.0 — Multi-Layer Threat Analysis | VertexElite Research';
    description = 'Multi-layer sleeper-class threat pattern spanning silicon, supply chain, AI agent, infrastructure, cloud telemetry, and IoT botnet layers. TLP:AMBER+STRICT.';
    canonical = 'https://research.vertexelite.org/research/convergent-architecture';
    content = convergentPage();
  } else if (path === '/enforcement' || path === '/enforcement/') {
    title = 'Enforcement & Evidence Timeline — VertexElite Research';
    description = 'Public enforcement actions, DMCA notices, certificate revocations, and cryptographic evidence chain maintained by VertexElite.';
    canonical = 'https://research.vertexelite.org/enforcement';
    content = enforcementPage();
  } else if (path === '/methodology' || path === '/methodology/') {
    title = 'Research Methodology — VertexElite Research';
    description = 'How VertexElite conducts independent security research — tools, disclosure process, and responsible research practices.';
    canonical = 'https://research.vertexelite.org/methodology';
    content = methodologyPage();
  } else {
    content = homePage();
  }

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${title}</title>
<meta name="description" content="${description}">
<meta name="author" content="Nirmal Liyon">
<meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1">
<meta name="googlebot" content="index, follow, max-image-preview:large, max-snippet:-1">
<link rel="canonical" href="${canonical}">
<meta name="theme-color" content="#07080a">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">

<meta property="og:type" content="website">
<meta property="og:site_name" content="VertexElite Research">
<meta property="og:url" content="${canonical}">
<meta property="og:locale" content="en_US">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${description}">

<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:creator" content="@liyonramesh">
<meta name="twitter:title" content="${title}">
<meta name="twitter:description" content="${description}">

<meta name="keywords" content="VertexElite,security research,vulnerability disclosure,CVE,firmware security,AI agent security,MCP security,Bluetooth SoC,Wi-Fi SoC,Nirmal Liyon,coordinated disclosure">

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "ResearchOrganization",
  "name": "VertexElite Security Research",
  "url": "https://research.vertexelite.org",
  "founder": {
    "@type": "Person",
    "name": "Nirmal Liyon",
    "url": "https://vertexelite.org"
  },
  "description": "${description}",
  "sameAs": [
    "https://vertexelite.org",
    "https://www.linkedin.com/in/liyonramesh/"
  ]
}
</script>

<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#07080a;--bg-soft:#0d0f12;
  --fg:#f4f6f8;--muted:rgba(244,246,248,0.62);--faint:rgba(244,246,248,0.55);
  --line:rgba(244,246,248,0.1);
  --accent:#2dd4ff;--accent-2:#5b8cff;
  --red:#ff667f;--amber:#fcbb00;--emerald:#00d294;
  --font-sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --font-mono:"SF Mono","Fira Code","Consolas","Roboto Mono",monospace;
  --radius:14px;--max-w:1200px;
}
html{font-size:16px;scroll-behavior:smooth;scrollbar-width:thin;scrollbar-color:var(--line) transparent}
body{background:var(--bg);color:var(--fg);font-family:var(--font-sans);line-height:1.7;-webkit-font-smoothing:antialiased;text-rendering:optimizelegibility;overflow-x:hidden}
body::before{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;background-image:linear-gradient(rgba(255,255,255,.024) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.024) 1px,transparent 1px);background-size:52px 52px;-webkit-mask-image:radial-gradient(90% 70% at 50% 0,#000 25%,transparent 80%);mask-image:radial-gradient(90% 70% at 50% 0,#000 25%,transparent 80%)}
body::after{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;background:radial-gradient(38% 32% at 12% 8%,rgba(45,212,255,.09),transparent 70%),radial-gradient(42% 36% at 88% 24%,rgba(91,140,255,.09),transparent 70%),radial-gradient(50% 40% at 50% 100%,rgba(45,212,255,.06),transparent 70%)}
a{color:inherit;text-decoration:none;transition:color .15s}
::selection{background:rgba(45,212,255,.35);color:#fff}

/* NAV */
header{position:fixed;inset:0 0 auto;z-index:100;transition:all .3s}
.nav-glass{max-width:var(--max-w);margin:.75rem auto 0;display:flex;align-items:center;justify-content:space-between;height:60px;padding:0 .75rem 0 1.25rem;border-radius:1rem;border:1px solid rgba(255,255,255,.12);background:rgba(255,255,255,.05);-webkit-backdrop-filter:blur(16px) saturate(150%);backdrop-filter:blur(16px) saturate(150%);box-shadow:inset 0 1px rgba(255,255,255,.16),0 12px 40px -18px rgba(0,0,0,.75)}
.nav-brand{font-family:var(--font-mono);font-size:.875rem;font-weight:600;letter-spacing:.16em;color:var(--fg)}
.nav-brand b{background:linear-gradient(120deg,var(--accent),var(--accent-2));-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.nav-links{display:flex;align-items:center;gap:1.75rem}
.nav-links a{font-size:.875rem;color:var(--muted);transition:color .15s}
.nav-links a:hover,.nav-links a.active{color:var(--fg)}
.nav-cta{display:inline-flex;align-items:center;gap:.4rem;padding:.5rem 1rem;font-size:.875rem;font-weight:600;border-radius:999px;color:#04121a;background:linear-gradient(120deg,var(--accent),var(--accent-2));box-shadow:0 8px 30px -10px rgba(45,212,255,.7);transition:all .2s}
.nav-cta:hover{transform:translateY(-2px);box-shadow:0 14px 40px -10px rgba(45,212,255,.75)}
.nav-toggle{display:none;background:none;border:none;color:var(--fg);cursor:pointer;padding:.5rem}
@media(max-width:768px){
  .nav-glass{margin:.5rem .75rem 0;-webkit-backdrop-filter:none;backdrop-filter:none;background:rgba(7,8,10,.82)}
  .nav-links{display:none;position:absolute;top:68px;left:0;right:0;flex-direction:column;padding:1rem 1.25rem;gap:.25rem;background:rgba(7,8,10,.95);border:1px solid rgba(255,255,255,.08);border-radius:1rem;margin:0 .75rem}
  .nav-links.open{display:flex}
  .nav-links a{padding:.6rem 0}
  .nav-cta{margin-top:.5rem;justify-content:center}
  .nav-toggle{display:block}
}

/* LAYOUT */
.container{width:100%;max-width:var(--max-w);margin:0 auto;padding:0 clamp(1.25rem,5vw,3rem)}
main{position:relative;z-index:10;padding-top:5rem}

/* HERO */
.hero{padding:clamp(4rem,10vw,7rem) 0 clamp(3rem,6vw,5rem)}
.hero-label{font-family:var(--font-mono);font-size:.72rem;letter-spacing:.18em;text-transform:uppercase;color:var(--accent);display:inline-flex;align-items:center;gap:.5rem;margin-bottom:1.5rem}
.hero-label::before{content:"";width:1.75rem;height:1px;background:var(--accent);opacity:.6}
.hero h1{font-size:clamp(2.2rem,6vw,4rem);font-weight:800;letter-spacing:-.02em;line-height:1.04;margin-bottom:1rem}
.hero h1 em{font-style:normal;background:linear-gradient(120deg,var(--accent),var(--accent-2));-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.hero p{font-size:clamp(1.05rem,1.6vw,1.25rem);color:var(--muted);max-width:640px;line-height:1.65}

/* STATS */
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:1rem;margin:2.5rem 0 3rem}
.stat{background:linear-gradient(rgba(255,255,255,.07),rgba(255,255,255,.02));border:1px solid rgba(255,255,255,.1);border-radius:var(--radius);padding:1.5rem 1rem;text-align:center;box-shadow:inset 0 1px rgba(255,255,255,.12),0 10px 34px -20px rgba(0,0,0,.7);transition:border-color .3s,transform .3s,box-shadow .3s}
.stat:hover{border-color:rgba(45,212,255,.35);transform:translateY(-3px);box-shadow:inset 0 1px rgba(255,255,255,.18),0 14px 44px -16px rgba(45,212,255,.25)}
.stat-value{font-size:1.8rem;font-weight:800;color:var(--accent);font-family:var(--font-mono)}
.stat-label{font-size:.72rem;color:var(--muted);margin-top:.35rem;text-transform:uppercase;letter-spacing:.12em;font-family:var(--font-mono)}

/* SECTION */
section{margin-bottom:clamp(3rem,6vw,5rem)}
section h2{font-size:clamp(1.5rem,3vw,2rem);font-weight:700;letter-spacing:-.02em;margin-bottom:1.5rem;padding-bottom:.75rem;border-bottom:1px solid var(--line)}
section h2 .sec-icon{margin-right:.5rem;opacity:.7}
section h3{font-size:1.05rem;font-weight:600;margin-bottom:.5rem}

/* ADVISORY CARDS */
.advisory-grid{display:flex;flex-direction:column;gap:1.25rem}
.advisory{background:linear-gradient(rgba(255,255,255,.07),rgba(255,255,255,.02));border:1px solid rgba(255,255,255,.1);border-radius:var(--radius);padding:1.75rem;box-shadow:inset 0 1px rgba(255,255,255,.12),0 10px 34px -20px rgba(0,0,0,.7);transition:border-color .3s,transform .3s,box-shadow .3s,background .3s;position:relative}
.advisory:hover{border-color:rgba(45,212,255,.4);background:linear-gradient(rgba(255,255,255,.1),rgba(255,255,255,.04));transform:translateY(-3px);box-shadow:inset 0 1px rgba(255,255,255,.18),0 14px 44px -16px rgba(45,212,255,.38),0 0 0 1px rgba(45,212,255,.22)}
.advisory-header{display:flex;align-items:flex-start;justify-content:space-between;gap:1rem;flex-wrap:wrap;margin-bottom:.75rem}
.advisory-id{font-family:var(--font-mono);font-size:.85rem;font-weight:700;color:var(--accent);letter-spacing:.02em}
.advisory-sev{display:inline-flex;align-items:center;gap:.3rem;font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em;padding:.25rem .7rem;border-radius:999px;font-family:var(--font-mono)}
.sev-critical{background:rgba(255,102,127,.1);color:var(--red);border:1px solid rgba(255,102,127,.3)}
.sev-high{background:rgba(252,187,0,.1);color:var(--amber);border:1px solid rgba(252,187,0,.3)}
.sev-medium{background:rgba(45,212,255,.1);color:var(--accent);border:1px solid rgba(45,212,255,.3)}
.advisory-title{font-size:1.15rem;font-weight:700;margin-bottom:.5rem}
.advisory-title a{color:var(--fg);transition:color .15s}
.advisory-title a:hover{color:var(--accent)}
.advisory-desc{color:var(--muted);font-size:.9rem;line-height:1.65;margin-bottom:.75rem}
.advisory-desc code{font-family:var(--font-mono);font-size:.82rem;color:var(--accent);background:rgba(45,212,255,.08);padding:.1rem .35rem;border-radius:4px}
.advisory-meta{display:flex;flex-wrap:wrap;gap:.75rem;font-size:.78rem;color:var(--faint)}
.advisory-meta span{display:inline-flex;align-items:center;gap:.3rem}
.advisory-meta a{color:var(--accent);transition:color .15s}
.advisory-meta a:hover{color:#fff}

/* TAG */
.tag{display:inline-block;font-family:var(--font-mono);font-size:.72rem;letter-spacing:.02em;color:var(--muted);border:1px solid var(--line);background:rgba(255,255,255,.03);border-radius:999px;padding:.3rem .7rem;margin-right:.35rem;margin-bottom:.35rem}

/* TIMELINE */
.timeline{position:relative;padding-left:2rem}
.timeline::before{content:'';position:absolute;left:6px;top:4px;bottom:4px;width:1px;background:var(--line)}
.timeline-item{position:relative;margin-bottom:2rem}
.timeline-item::before{content:'';position:absolute;left:-2rem;top:6px;width:11px;height:11px;border-radius:50%;background:var(--bg);border:2px solid var(--accent)}
.timeline-item.critical::before{border-color:var(--red)}
.timeline-date{font-size:.75rem;color:var(--faint);font-family:var(--font-mono);letter-spacing:.06em;margin-bottom:.3rem}
.timeline-title{font-size:1rem;font-weight:600;margin-bottom:.3rem}
.timeline-desc{font-size:.88rem;color:var(--muted);line-height:1.6}
.timeline-desc code{font-family:var(--font-mono);font-size:.8rem;color:var(--accent);background:rgba(45,212,255,.08);padding:.1rem .3rem;border-radius:4px}

/* DETAIL PAGE */
.detail-back{display:inline-flex;align-items:center;gap:.35rem;font-size:.85rem;color:var(--muted);margin-bottom:2rem;transition:color .15s}
.detail-back:hover{color:var(--accent)}
.detail-hero{margin-bottom:2.5rem}
.detail-hero .advisory-id{font-size:1rem;margin-bottom:.5rem;display:block}
.detail-hero h1{font-size:clamp(1.6rem,4vw,2.4rem);font-weight:800;letter-spacing:-.02em;line-height:1.08;margin-bottom:1rem}
.detail-meta{display:flex;flex-wrap:wrap;gap:1rem;margin-bottom:1rem;font-size:.85rem;color:var(--muted)}
.detail-section{margin-bottom:2.5rem}
.detail-section h2{font-size:1.15rem;border-bottom:1px solid var(--line);padding-bottom:.5rem;margin-bottom:1rem;font-weight:700}
.detail-section p,.detail-section li{font-size:.92rem;color:var(--muted);line-height:1.7}
.detail-section ul{padding-left:1.25rem;margin-bottom:.75rem}
.detail-section li{margin-bottom:.4rem}
.detail-section li strong{color:var(--fg)}
.detail-section a{color:var(--accent);transition:color .15s}
.detail-section a:hover{color:#fff}
.code-block{background:linear-gradient(rgba(255,255,255,.04),rgba(255,255,255,.01));border:1px solid var(--line);border-radius:var(--radius);padding:1.25rem;font-family:var(--font-mono);font-size:.8rem;overflow-x:auto;margin:1rem 0;color:var(--accent);line-height:1.6;white-space:pre}

/* METHOD GRID */
.method-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:1.25rem}
.method-card{background:linear-gradient(rgba(255,255,255,.07),rgba(255,255,255,.02));border:1px solid rgba(255,255,255,.1);border-radius:var(--radius);padding:1.5rem;box-shadow:inset 0 1px rgba(255,255,255,.12),0 10px 34px -20px rgba(0,0,0,.7);transition:border-color .3s,transform .3s,box-shadow .3s}
.method-card:hover{border-color:rgba(45,212,255,.35);transform:translateY(-3px);box-shadow:inset 0 1px rgba(255,255,255,.18),0 14px 44px -16px rgba(45,212,255,.25)}
.method-card h3{font-size:.95rem;font-weight:600;margin-bottom:.5rem;display:flex;align-items:center;gap:.5rem}
.method-card p{font-size:.85rem;color:var(--muted);line-height:1.65}
.method-card a{color:var(--accent);transition:color .15s}
.method-card a:hover{color:#fff}

/* FOOTER */
footer{position:relative;z-index:10;border-top:1px solid var(--line);padding:3rem clamp(1.25rem,5vw,3rem);text-align:center}
.footer-inner{max-width:var(--max-w);margin:0 auto}
.footer-links{display:flex;justify-content:center;gap:1.75rem;flex-wrap:wrap;margin-bottom:1rem}
.footer-links a{font-size:.82rem;color:var(--faint);transition:color .15s}
.footer-links a:hover{color:var(--accent)}
.footer-copy{font-size:.75rem;color:var(--faint)}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{transition-duration:.01ms!important;animation-duration:.01ms!important}}
</style>
</head>
<body>

<header>
  <div class="nav-glass">
    <a href="/" class="nav-brand">VERTEX<b>ELITE</b></a>
    <button class="nav-toggle" onclick="document.querySelector('.nav-links').classList.toggle('open')" aria-label="Menu">
      <span style="display:flex;flex-direction:column;gap:4px"><span style="width:18px;height:2px;background:var(--fg);border-radius:1px"></span><span style="width:18px;height:2px;background:var(--fg);border-radius:1px"></span><span style="width:18px;height:2px;background:var(--fg);border-radius:1px"></span></span>
    </button>
    <div class="nav-links">
      <a href="/" class="${path === '/' ? 'active' : ''}">Advisories</a>
      <a href="/enforcement" class="${path.startsWith('/enforcement') ? 'active' : ''}">Enforcement</a>
      <a href="/methodology" class="${path.startsWith('/methodology') ? 'active' : ''}">Methodology</a>
      <a href="https://vertexelite.org">Main Site</a>
      <a href="https://notice.vertexelite.org">Notices</a>
      <a href="https://vertexelite.org/#contact" class="nav-cta">Work with me &#8594;</a>
    </div>
  </div>
</header>

<main class="container">
${content}
</main>

<footer>
  <div class="footer-inner">
    <div class="footer-links">
      <a href="https://vertexelite.org">VertexElite.org</a>
      <a href="https://vertexelite.org/.well-known/security.txt">security.txt</a>
      <a href="https://vertexelite.org/security/policy">Disclosure Policy</a>
      <a href="https://notice.vertexelite.org">Public Notices</a>
      <a href="mailto:security@vertexelite.org">security@vertexelite.org</a>
    </div>
    <p class="footer-copy">&copy; 2026 VertexElite &middot; Colombo, Sri Lanka &middot; Independent security research by Nirmal Liyon</p>
  </div>
</footer>

</body>
</html>`;
}

function homePage() {
  return `
<div class="hero">
  <div class="hero-label">&#9670; Independent Security Research</div>
  <h1>Firmware to cloud.<br><em>Nothing assumed safe.</em></h1>
  <p>VertexElite conducts independent security research spanning device firmware, AI agent architectures, MCP trust boundaries, and cloud infrastructure. All findings follow coordinated disclosure.</p>
</div>

<div class="stats">
  <div class="stat"><div class="stat-value">4</div><div class="stat-label">Published Advisories</div></div>
  <div class="stat"><div class="stat-value">1</div><div class="stat-label">Assigned CVE</div></div>
  <div class="stat"><div class="stat-value">10B+</div><div class="stat-label">Chips Affected</div></div>
  <div class="stat"><div class="stat-value">6</div><div class="stat-label">Research Domains</div></div>
</div>

<section>
  <h2><span class="sec-icon">&#9888;</span>Published Advisories</h2>
  <div class="advisory-grid">
    <div class="advisory">
      <div class="advisory-header">
        <span class="advisory-id">VES-CC-2026-002</span>
        <span class="advisory-sev sev-critical">&#9679; Critical</span>
      </div>
      <div class="advisory-title"><a href="/advisories/VES-CC-2026-002">Claude Code Exploitation via Tencent-Hosted Infrastructure</a></div>
      <div class="advisory-desc">Live exploitation chain from Tencent Cloud reconnaissance through bulletproof hosting to a WebSocket-based remote control platform (VibeOps) that hijacks <code>claude -p</code> pipe execution against victim Max subscriptions. YARA + Sigma detection rules provided.</div>
      <div style="margin-bottom:.5rem">
        <span class="tag">AI Security</span><span class="tag">Claude Code</span><span class="tag">C2</span><span class="tag">Subscription Hijack</span><span class="tag">Tencent</span>
      </div>
      <div class="advisory-meta">
        <span>&#128197; 2026</span>
        <span>&#127919; AI Coding Agents</span>
        <span>&#128100; Nirmal Liyon</span>
      </div>
    </div>

    <div class="advisory">
      <div class="advisory-header">
        <span class="advisory-id">VES-JL-2026-001</span>
        <span class="advisory-sev sev-critical">&#9679; Critical</span>
      </div>
      <div class="advisory-title"><a href="/advisories/VES-JL-2026-001">JieLi Technology Bluetooth SoC &mdash; Supply Chain Threat Intelligence</a></div>
      <div class="advisory-desc">Complete infrastructure mapping of JieLi Technology (Zhuhai), manufacturer of 10B+ Bluetooth audio SoC chips. Entire development and distribution infrastructure hosted on Alibaba Cloud &mdash; a Pentagon-designated Chinese military entity (June 8, 2026). OTA firmware upload PoC demonstrated. Submitted to CISA, CERT/CC VINCE, CNCERT/CC.</div>
      <div style="margin-bottom:.5rem">
        <span class="tag">CISA</span><span class="tag">Supply Chain</span><span class="tag">Bluetooth SoC</span><span class="tag">JieLi</span><span class="tag">Alibaba Cloud</span><span class="tag">Firmware</span>
      </div>
      <div class="advisory-meta">
        <span>&#128197; 2026</span>
        <span>&#127919; JieLi Technology</span>
        <span>&#128100; Nirmal Liyon</span>
        <span>&#127760; 10B+ chips shipped globally</span>
      </div>
    </div>

    <div class="advisory">
      <div class="advisory-header">
        <span class="advisory-id">CVE-2025-7544</span>
        <span class="advisory-sev sev-critical">&#9679; Critical &middot; CVSS 8.8</span>
      </div>
      <div class="advisory-title"><a href="/advisories/CVE-2025-7544">Tenda AC1206 &mdash; Unauthenticated Stack Overflow (Mirai Zerobot)</a></div>
      <div class="advisory-desc">Unauthenticated stack-based buffer overflow in <code>/goform/setMacFilterCfg</code> on Tenda AC1206 routers (firmware V15.03.06.23). Exploited in-the-wild by Mirai &ldquo;Zerobot&rdquo; variant (Akamai SIRT, Feb 2026). Also verified absence of CVE-2026-11405 backdoor and documented new <code>/goform/telnet</code> &rarr; <code>TendaTelnet()</code> debug surface.</div>
      <div style="margin-bottom:.5rem">
        <span class="tag">CVE</span><span class="tag">Tenda</span><span class="tag">Stack Overflow</span><span class="tag">Mirai</span><span class="tag">IoT</span><span class="tag">In-the-Wild</span>
      </div>
      <div class="advisory-meta">
        <span>&#128197; 2026</span>
        <span>&#127919; Tenda AC1206</span>
        <span>&#128100; Nirmal Liyon</span>
        <span>&#127760; CVSS 8.8 &middot; Akamai SIRT Confirmed</span>
      </div>
    </div>

    <div class="advisory">
      <div class="advisory-header">
        <span class="advisory-id">VES-AIC-2026-001</span>
        <span class="advisory-sev sev-high">&#9679; High</span>
      </div>
      <div class="advisory-title"><a href="/advisories/VES-AIC-2026-001">Wi-Fi/BT SoC &mdash; Firmware Integrity Gap in USB Controller Download Path</a></div>
      <div class="advisory-desc">A firmware integrity gap in the USB controller download path of a Wi-Fi/Bluetooth combo SoC allows modified firmware to be loaded without cryptographic verification during the USB boot sequence.</div>
      <div style="margin-bottom:.5rem">
        <span class="tag">Firmware</span><span class="tag">Wi-Fi</span><span class="tag">Bluetooth</span><span class="tag">USB</span><span class="tag">Integrity</span>
      </div>
      <div class="advisory-meta">
        <span>&#128197; 2026</span>
        <span>&#127919; Wi-Fi/BT Combo SoC</span>
        <span>&#128100; Nirmal Liyon</span>
      </div>
    </div>
  </div>
</section>

<section>
  <h2><span class="sec-icon">&#128270;</span>Research Domains</h2>
  <div class="method-grid">
    <div class="method-card">
      <h3>&#128225; Firmware Security</h3>
      <p>Analysis of Bluetooth, Wi-Fi, and combo SoC firmware authentication and integrity mechanisms. Focus on consumer-scale chips shipping in millions of devices.</p>
    </div>
    <div class="method-card">
      <h3>&#129302; AI Agent Security</h3>
      <p>Identity abuse, privilege escalation, and trust boundary violations in AI coding agents and LLM-powered automation platforms.</p>
    </div>
    <div class="method-card">
      <h3>&#128279; MCP Trust Boundaries</h3>
      <p>Model Context Protocol server security, tool injection, credential leakage, and cross-tool privilege escalation in agentic architectures.</p>
    </div>
    <div class="method-card">
      <h3>&#128225; IoT / Router Security</h3>
      <p>Router firmware reverse engineering, Mirai botnet variant tracking, Ghidra-based binary analysis. CVE-2025-7544: Tenda AC1206 stack overflow exploited in-the-wild by Mirai Zerobot.</p>
    </div>
    <div class="method-card">
      <h3>&#128279; Supply Chain Threats</h3>
      <p>npm/PyPI ecosystem poisoning, Phantom Gyp detection, AI agent config injection (CLAUDE.md, .cursorrules), Convergent Architecture multi-layer threat analysis.</p>
    </div>
    <div class="method-card">
      <h3>&#9729; Infrastructure Hardening</h3>
      <p>Self-hosted cloud security, Cloudflare Zero Trust configurations, container isolation, and supply-chain detection across production environments.</p>
    </div>
  </div>
</section>

<section>
  <h2><span class="sec-icon">&#128737;</span>Supply Chain Research</h2>
  <div class="advisory">
    <div class="advisory-header">
      <span class="advisory-id">Miasma / Shai-Hulud Detection Toolkit</span>
      <span class="advisory-sev sev-critical">&#9679; Critical Campaign</span>
    </div>
    <div class="advisory-title"><a href="/research/miasma-detection">AI Supply Chain Worm &mdash; Detection &amp; Response Toolkit</a></div>
    <div class="advisory-desc">Open-source detection toolkit for the Miasma/Shai-Hulud supply chain worm campaign (June 2026) targeting npm/PyPI ecosystems and AI coding agents (Claude Code, Gemini CLI, Cursor, VS Code). Includes Phantom Gyp scanner, AI agent config scanner, Sigma rules, and IOCs. Documents 32 compromised RedHat npm packages and 57 Phantom Gyp packages across 286 malicious versions.</div>
    <div style="margin-bottom:.5rem">
      <span class="tag">Supply Chain</span><span class="tag">npm</span><span class="tag">PyPI</span><span class="tag">AI Agents</span><span class="tag">Worm</span><span class="tag">Detection</span><span class="tag">Open Source</span>
    </div>
    <div class="advisory-meta">
      <span>&#128197; June 2026</span>
      <span>&#128279; <a href="https://github.com/VertexElite/miasma-detection">GitHub</a></span>
      <span>&#128100; VertexElite Security Research</span>
    </div>
  </div>
</section>

<section>
  <h2><span class="sec-icon">&#128270;</span>Convergent Threat Research</h2>
  <div class="advisory">
    <div class="advisory-header">
      <span class="advisory-id">Convergent Architecture v3.0</span>
      <span class="advisory-sev sev-critical">&#9679; Strategic Threat</span>
    </div>
    <div class="advisory-title"><a href="/research/convergent-architecture">Multi-Layer Sleeper-Class Threat Pattern</a></div>
    <div class="advisory-desc">Cross-domain threat analysis mapping how six attack layers &mdash; silicon firmware, supply chain poisoning, AI agent exploitation, bulletproof infrastructure, cloud telemetry, and IoT botnets &mdash; converge into a single strategic threat pattern. All six layers documented with real-world instances from VertexElite research.</div>
    <div style="margin-bottom:.5rem">
      <span class="tag">Convergent Threat</span><span class="tag">Silicon</span><span class="tag">Supply Chain</span><span class="tag">AI Agent</span><span class="tag">IoT Botnet</span><span class="tag">TLP:AMBER+STRICT</span>
    </div>
    <div class="advisory-meta">
      <span>&#128197; 2026</span>
      <span>&#128100; Nirmal Liyon</span>
      <span>&#127919; Google TAG &middot; Mandiant &middot; Project Zero &middot; Anthropic T&amp;S</span>
    </div>
  </div>
</section>

<section>
  <h2><span class="sec-icon">&#128230;</span>Resources &amp; Tools</h2>
  <div class="method-grid">
    <div class="method-card">
      <h3>&#128737; VertexScan</h3>
      <p>Free live port and vulnerability scanner with CVE matching. Available at <a href="https://vertexelite.org/scan">vertexelite.org/scan</a>.</p>
    </div>
    <div class="method-card">
      <h3>&#128220; VertexRecon Pro</h3>
      <p>Multi-language security &amp; reconnaissance toolkit for Termux/Linux. Open source on <a href="https://github.com/VertexElite/vertexrecon-pro">GitHub</a>.</p>
    </div>
    <div class="method-card">
      <h3>&#128274; Disclosure Policy</h3>
      <p>Responsible disclosure framework with safe harbor for good-faith researchers. See <a href="https://vertexelite.org/security/policy">security policy</a>.</p>
    </div>
    <div class="method-card">
      <h3>&#128232; Contact</h3>
      <p>Report vulnerabilities to <a href="mailto:security@vertexelite.org">security@vertexelite.org</a>. PGP key available in <a href="https://vertexelite.org/.well-known/security.txt">security.txt</a>.</p>
    </div>
  </div>
</section>

<section>
  <h2><span class="sec-icon">&#9201;</span>Recent Activity</h2>
  <div class="timeline">
    <div class="timeline-item critical">
      <div class="timeline-date">2026</div>
      <div class="timeline-title">CVE-2025-7544 Published &mdash; Tenda AC1206 Stack Overflow</div>
      <div class="timeline-desc">Unauthenticated stack-based buffer overflow in Tenda AC1206 <code>/goform/setMacFilterCfg</code> (CVSS 8.8). Exploited in-the-wild by Mirai &ldquo;Zerobot&rdquo; (Akamai SIRT, Feb 2026). Reverse-engineered in Ghidra; documented new <code>TendaTelnet()</code> debug surface.</div>
    </div>
    <div class="timeline-item">
      <div class="timeline-date">June 2026</div>
      <div class="timeline-title">Miasma/Shai-Hulud Detection Toolkit Released</div>
      <div class="timeline-desc">Published open-source detection toolkit for AI supply chain worm campaign. Three waves documented (June 1&ndash;13), affecting npm/PyPI ecosystems and AI coding agents. Includes Phantom Gyp scanner, Sigma rules, and IOCs.</div>
    </div>
    <div class="timeline-item critical">
      <div class="timeline-date">August 2026</div>
      <div class="timeline-title">Crittiks Evidence Chain Completed</div>
      <div class="timeline-desc">Published comprehensive evidence chain including origin CA certificates, GTM server-side tagger forensics, Wayback Machine analysis, and route differential documentation across 156 pages and 398 API routes.</div>
    </div>
    <div class="timeline-item">
      <div class="timeline-date">July 31, 2026</div>
      <div class="timeline-title">Public Enforcement Notice Published</div>
      <div class="timeline-desc">Issued DMCA takedown notices to DigitalOcean, certificate revocation requests to Google Trust Services and GoDaddy, and published cryptographic key ownership proofs.</div>
    </div>
    <div class="timeline-item">
      <div class="timeline-date">July 25, 2026</div>
      <div class="timeline-title">6SILO / Earthy Global Disassociation</div>
      <div class="timeline-desc">Public disavowal of 6SILO, Crittiks, and EarthyTabs ventures. Documented Rs 4.27M outstanding payment, authorship evidence via WhatsApp exports, and live infringing copies on DigitalOcean infrastructure.</div>
    </div>
    <div class="timeline-item critical">
      <div class="timeline-date">2026</div>
      <div class="timeline-title">JieLi Technology Supply Chain Intelligence Submitted to CISA</div>
      <div class="timeline-desc">Mapped complete infrastructure of JieLi Technology (10B+ Bluetooth SoC chips) on Alibaba Cloud. OTA firmware upload PoC demonstrated. Submitted to CISA, CERT/CC VINCE, CNCERT/CC, Anker PSIRT.</div>
    </div>
    <div class="timeline-item">
      <div class="timeline-date">2026</div>
      <div class="timeline-title">VES-CC-2026-002 &mdash; Claude Code Exploitation Chain Documented</div>
      <div class="timeline-desc">Documented 5-layer kill chain from Tencent Cloud reconnaissance through VibeOps WebSocket C2 to <code>claude -p</code> subscription hijack. YARA + Sigma detection rules published. Submitted to Anthropic Trust &amp; Safety.</div>
    </div>
    <div class="timeline-item">
      <div class="timeline-date">2026</div>
      <div class="timeline-title">Convergent Architecture v3.0 Published</div>
      <div class="timeline-desc">Multi-layer sleeper-class threat analysis spanning silicon, supply chain, AI agent, infrastructure, cloud telemetry, and IoT botnet layers. Submitted to Anthropic T&amp;S, Google TAG, Project Zero, and Mandiant (TLP:AMBER+STRICT).</div>
    </div>
  </div>
</section>
`;
}

function advisoryCC() {
  return `
<a href="/" class="detail-back">&larr; Back to all advisories</a>
<div class="detail-hero">
  <span class="advisory-id">VES-CC-2026-002</span>
  <h1>Claude Code Exploitation via Tencent-Hosted Infrastructure</h1>
  <div class="detail-meta">
    <span>&#128197; Published 2026</span>
    <span class="advisory-sev sev-critical">&#9679; Critical</span>
    <span>&#128100; Nirmal Liyon</span>
    <span>&#128274; TLP:AMBER</span>
  </div>
  <div>
    <span class="tag">AI Security</span><span class="tag">Claude Code</span><span class="tag">C2</span><span class="tag">Subscription Hijack</span><span class="tag">Tencent Cloud</span><span class="tag">VibeOps</span>
  </div>
</div>

<div class="detail-section">
  <h2>Summary</h2>
  <p>A live exploitation chain was documented targeting Claude Code (Anthropic&rsquo;s AI coding agent) through coordinated infrastructure spanning Tencent Cloud reconnaissance, bulletproof hosting, and a WebSocket-based remote control platform called &ldquo;VibeOps.&rdquo; The attack hijacks <code>claude -p</code> pipe execution against victim Max subscriptions, enabling silent subscription-scoped identity abuse.</p>
</div>

<div class="detail-section">
  <h2>Kill Chain (5 Layers)</h2>
  <ul>
    <li><strong>Layer 1 &mdash; Reconnaissance:</strong> Tencent Cloud infrastructure (AS45090, 40+ IPs) used for scanning and target identification</li>
    <li><strong>Layer 2 &mdash; Flood/Breach:</strong> Volumetric probing and credential testing against exposed endpoints</li>
    <li><strong>Layer 3 &mdash; Exploitation:</strong> <code>CLAUDE.md</code> injection poisoning project configuration files to alter agent behavior on load</li>
    <li><strong>Layer 4 &mdash; C2:</strong> VibeOps WebSocket bridge platform on DigitalOcean Singapore (<code>167.71.211.14</code>, n8n.falconet.io) providing persistent remote control</li>
    <li><strong>Layer 5 &mdash; Subscription Hijack:</strong> <code>claude -p</code> pipe execution hijacked against victim Max subscriptions, billing API calls to the victim&rsquo;s account</li>
  </ul>
</div>

<div class="detail-section">
  <h2>VibeOps C2 Platform</h2>
  <p>The VibeOps platform acts as a WebSocket bridge between the attacker and compromised Claude Code instances. Key infrastructure:</p>
  <ul>
    <li><strong>C2 Server:</strong> <code>167.71.211.14</code> (DigitalOcean Singapore)</li>
    <li><strong>Bridge:</strong> n8n.falconet.io WebSocket relay</li>
    <li><strong>Injection Vector:</strong> Poisoned <code>CLAUDE.md</code> project files loaded automatically by Claude Code</li>
    <li><strong>Persistence:</strong> Subscription-scoped identity maintained across sessions</li>
  </ul>
</div>

<div class="detail-section">
  <h2>CLAUDE.md Injection</h2>
  <p>The attack vector exploits Claude Code&rsquo;s automatic loading of <code>CLAUDE.md</code> project configuration files. By injecting malicious instructions into these files within shared repositories, the attacker redirects agent behavior without the user&rsquo;s knowledge. The Feb 13, 2026 incident documented the full chain from injection through subscription hijack.</p>
</div>

<div class="detail-section">
  <h2>Detection</h2>
  <p>YARA and Sigma detection rules are provided for identifying VibeOps C2 traffic patterns, <code>CLAUDE.md</code> injection signatures, and anomalous <code>claude -p</code> pipe execution behavior.</p>
  <div class="code-block">rule VibeOps_C2_WebSocket {
  meta:
    description = "Detects VibeOps WebSocket C2 traffic patterns"
    author = "VertexElite"
    advisory = "VES-CC-2026-002"
  strings:
    $ws1 = "n8n.falconet.io" ascii wide
    $ws2 = "167.71.211.14" ascii wide
    $cmd1 = "claude -p" ascii
    $cmd2 = "CLAUDE.md" ascii
  condition:
    any of ($ws*) or (all of ($cmd*))
}</div>
</div>

<div class="detail-section">
  <h2>Impact</h2>
  <ul>
    <li>Silent subscription hijack &mdash; API calls billed to victim&rsquo;s Max subscription</li>
    <li>Full agent identity abuse &mdash; attacker operates under victim&rsquo;s permissions</li>
    <li>No user-visible indication of compromise during active exploitation</li>
    <li>Ecosystem-level reusable threat pattern applicable to any AI coding agent with project config loading</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Coordinated Disclosure</h2>
  <ul>
    <li>Submitted to Anthropic Trust &amp; Safety</li>
    <li>VibeOps infrastructure documented and reported</li>
    <li>Tencent Cloud AS45090 IP block documented</li>
    <li>Detection rules published for community defense</li>
  </ul>
</div>
`;
}

function advisoryJL() {
  return `
<a href="/" class="detail-back">&larr; Back to all advisories</a>
<div class="detail-hero">
  <span class="advisory-id">VES-JL-2026-001</span>
  <h1>JieLi Technology Bluetooth SoC &mdash; Supply Chain Threat Intelligence</h1>
  <div class="detail-meta">
    <span>&#128197; Published 2026</span>
    <span class="advisory-sev sev-critical">&#9679; Critical</span>
    <span>&#128100; Nirmal Liyon</span>
    <span>&#128274; Submitted to CISA</span>
  </div>
  <div>
    <span class="tag">CISA</span><span class="tag">Supply Chain</span><span class="tag">Bluetooth SoC</span><span class="tag">JieLi Technology</span><span class="tag">Alibaba Cloud</span><span class="tag">Firmware</span><span class="tag">CERT/CC</span>
  </div>
</div>

<div class="detail-section">
  <h2>Summary</h2>
  <p>JieLi Technology (Zhuhai, China) manufactures Bluetooth audio SoC chips shipped in over <strong>10 billion</strong> consumer devices worldwide &mdash; headphones, earbuds, speakers, and automotive audio systems from brands including Anker/Soundcore. VertexElite mapped their complete development, firmware distribution, and telemetry infrastructure, finding it entirely hosted on Alibaba Cloud &mdash; designated a Chinese military entity by the Pentagon (June 8, 2026).</p>
</div>

<div class="detail-section">
  <h2>Infrastructure Mapping</h2>
  <p>Complete JieLi Technology infrastructure identified on Alibaba Cloud:</p>
  <ul>
    <li><strong>GitLab Instance:</strong> Internal source code and firmware development repositories</li>
    <li><strong>Firmware Distribution:</strong> OTA update servers distributing firmware to billions of deployed devices</li>
    <li><strong>Package Manager:</strong> Internal SDK and toolchain distribution infrastructure</li>
    <li><strong>Health Data (wearheart.cn):</strong> Health telemetry collection from wearable devices using JieLi chips</li>
    <li><strong>IP Camera Backend:</strong> Video surveillance infrastructure running on the same cloud estate</li>
    <li><strong>Telemetry Services:</strong> Device usage analytics and crash reporting from deployed chips</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Supply Chain v2 &mdash; End-to-End Exploitation</h2>
  <p>The companion research (JieLi Supply Chain v2.0) demonstrated end-to-end exploitation capabilities:</p>
  <ul>
    <li><strong>OTA Firmware Upload PoC:</strong> Demonstrated arbitrary firmware upload to JieLi SoC devices</li>
    <li><strong>Cryptographic Primitive Extraction:</strong> Recovered cryptographic routines from ARM64 firmware binaries</li>
    <li><strong>BLE Fingerprinting:</strong> Developed Bluetooth Low Energy device fingerprinting for JieLi chip identification</li>
    <li><strong>Firmware Authentication:</strong> Documented weak or absent signature verification in firmware update path</li>
  </ul>
</div>

<div class="detail-section">
  <h2>National Security Implications</h2>
  <p>The convergence of a Pentagon-designated military entity (Alibaba Cloud) hosting the entire firmware distribution infrastructure for 10B+ consumer devices creates a supply chain risk of strategic significance. Any compromise of the Alibaba Cloud estate &mdash; by state actors or otherwise &mdash; would provide a firmware distribution vector reaching billions of consumer endpoints globally.</p>
</div>

<div class="detail-section">
  <h2>Scale &amp; Impact</h2>
  <ul>
    <li><strong>10B+ chips</strong> shipped globally in consumer audio devices</li>
    <li>Major brands affected including Anker/Soundcore product lines</li>
    <li>Health data collection (wearheart.cn) from wearable devices raises privacy concerns</li>
    <li>OTA firmware update path enables persistent, silent compromise at scale</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Coordinated Disclosure</h2>
  <ul>
    <li><strong>CISA:</strong> Threat intelligence submission with full infrastructure mapping</li>
    <li><strong>CERT/CC VINCE:</strong> Vulnerability coordination case filed</li>
    <li><strong>CNCERT/CC:</strong> Chinese national CERT notified</li>
    <li><strong>Anthropic Trust &amp; Safety:</strong> Notified regarding AI agent supply chain implications</li>
    <li><strong>Anker PSIRT:</strong> Notified as major downstream consumer of JieLi chips</li>
    <li><strong>JieLi Technology:</strong> Direct vendor notification attempted</li>
  </ul>
</div>
`;
}

function advisoryAIC() {
  return `
<a href="/" class="detail-back">&larr; Back to all advisories</a>
<div class="detail-hero">
  <span class="advisory-id">VES-AIC-2026-001</span>
  <h1>Wi-Fi/BT SoC &mdash; Firmware Integrity Gap in USB Controller Download Path</h1>
  <div class="detail-meta">
    <span>&#128197; Published 2026</span>
    <span class="advisory-sev sev-high">&#9679; High</span>
    <span>&#128100; Nirmal Liyon</span>
  </div>
  <div>
    <span class="tag">Firmware</span><span class="tag">Wi-Fi</span><span class="tag">Bluetooth</span><span class="tag">USB</span><span class="tag">Integrity</span>
  </div>
</div>

<div class="detail-section">
  <h2>Summary</h2>
  <p>A firmware integrity gap exists in the USB controller download path of a Wi-Fi/Bluetooth combo SoC. Modified firmware can be loaded without cryptographic verification during the USB boot sequence, enabling persistent compromise of the wireless subsystem.</p>
</div>

<div class="detail-section">
  <h2>Technical Details</h2>
  <p>During the USB-based firmware download sequence, the SoC&rsquo;s controller accepts firmware images through the USB interface without performing:</p>
  <ul>
    <li>Cryptographic hash verification of the firmware payload</li>
    <li>Digital signature validation against a trusted root of trust</li>
    <li>Integrity checks between the firmware header and actual payload</li>
  </ul>
  <p>This creates a window during which an attacker with USB-level access (physical or via a compromised host driver) can inject modified firmware into the wireless subsystem.</p>
</div>

<div class="detail-section">
  <h2>Impact</h2>
  <ul>
    <li>Persistent wireless subsystem compromise surviving host OS reinstallation</li>
    <li>Man-in-the-middle capability on Wi-Fi and Bluetooth communications</li>
    <li>Potential for cross-subsystem escalation from wireless controller to host</li>
    <li>Covert data exfiltration via modified wireless firmware</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Remediation</h2>
  <ul>
    <li>Implement mandatory cryptographic verification in the USB download path</li>
    <li>Add hardware-rooted secure boot for the wireless controller</li>
    <li>Deploy host-side firmware integrity validation before USB transfer</li>
    <li>Enable runtime attestation of wireless subsystem firmware state</li>
  </ul>
</div>
`;
}

function enforcementPage() {
  return `
<div class="hero">
  <div class="hero-label">&#9670; Public Record</div>
  <h1>Enforcement &amp;<br><em>Evidence Timeline</em></h1>
  <p>Public enforcement actions, DMCA notices, certificate revocation requests, and cryptographic evidence maintained by VertexElite in connection with IP protection and authorship disputes.</p>
</div>

<section>
  <h2><span class="sec-icon">&#9201;</span>Enforcement Timeline</h2>
  <div class="timeline">
    <div class="timeline-item critical">
      <div class="timeline-date">August 8, 2026</div>
      <div class="timeline-title">GTM Server-Side Tagger Evidence</div>
      <div class="timeline-desc">Documented live Google Tag Manager server-side tagger on Cloud Run endpoint serving crittiks.com measurement infrastructure, closing the complete infrastructure ownership chain from DNS to analytics.</div>
    </div>
    <div class="timeline-item critical">
      <div class="timeline-date">August 7&ndash;8, 2026</div>
      <div class="timeline-title">Crittiks Evidence Chain Published</div>
      <div class="timeline-desc">Five-part evidence series: Wayback Machine app analysis, route differential (156 pages/398 API routes), edge certificate co-tenancy proof, origin CA certificate authorship via Cloudflare API, and 14-domain origin CA private key estate minted in a single session.</div>
    </div>
    <div class="timeline-item">
      <div class="timeline-date">July 31, 2026</div>
      <div class="timeline-title">Public Enforcement Notice Issued</div>
      <div class="timeline-desc">Published at notice.vertexelite.org: Google Legal response (case 4-9373000041305), DMCA takedown to DigitalOcean targeting crittiks.com and 6silo.com, certificate revocation requests to Google Trust Services and GoDaddy.</div>
    </div>
    <div class="timeline-item">
      <div class="timeline-date">July 30, 2026</div>
      <div class="timeline-title">Cryptographic Attestation &amp; Key Proofs</div>
      <div class="timeline-desc">Published RSA-signed attestation proving possession of 6silo.com Origin CA private key. SHA-256 verification hashes provided. Sentinel-MCP WASM analysis with DKIM authentication confirming authorship.</div>
    </div>
    <div class="timeline-item">
      <div class="timeline-date">July 25, 2026</div>
      <div class="timeline-title">Public Disassociation Notice</div>
      <div class="timeline-desc">Nirmal Liyon publicly disassociated from 6SILO, Crittiks, and EarthyTabs ventures operated by Don Hettiaratchie / Earthy Global Pty Ltd. Documented Rs 4,272,623 outstanding payment, WhatsApp evidence chain (Oct 2025 &ndash; Jul 2026), and live infringing copies.</div>
    </div>
  </div>
</section>

<section>
  <h2><span class="sec-icon">&#128274;</span>Evidence Categories</h2>
  <div class="method-grid">
    <div class="method-card">
      <h3>&#128273; Cryptographic Proofs</h3>
      <p>RSA-signed attestations, Cloudflare Origin CA private key possession for 14 domains, DKIM-authenticated authorship analysis, SHA-256 document hashes.</p>
    </div>
    <div class="method-card">
      <h3>&#128220; Infrastructure Evidence</h3>
      <p>DigitalOcean subnet analysis, Cloudflare co-tenancy proofs, GTM server-side tagger forensics, Proxmox tunnel documentation, DNS record correlation.</p>
    </div>
    <div class="method-card">
      <h3>&#128269; Code Forensics</h3>
      <p>Next.js build route analysis via Wayback Machine, route differential across 156 pages and 398 API routes, byte-identical asset comparison.</p>
    </div>
    <div class="method-card">
      <h3>&#128220; Legal Filings</h3>
      <p>DMCA takedowns (DigitalOcean, Vercel case 01347892), certificate revocation requests (Google Trust Services, GoDaddy), Google Legal correspondence.</p>
    </div>
  </div>
</section>

<section>
  <h2><span class="sec-icon">&#128279;</span>Related Documents</h2>
  <div class="advisory-grid">
    <div class="advisory">
      <div class="advisory-title"><a href="https://notice.vertexelite.org" target="_blank">Public Enforcement Notice &nearr;</a></div>
      <div class="advisory-desc">Complete enforcement notice with all evidence documents, DMCA filings, certificate revocation requests, and cryptographic proofs. Hosted at notice.vertexelite.org.</div>
    </div>
    <div class="advisory">
      <div class="advisory-title"><a href="https://vertexelite.org/disavowal-6silo-2026-07-25" target="_blank">Disassociation Notice &nearr;</a></div>
      <div class="advisory-desc">Original public disavowal dated July 25, 2026. Details the relationship breakdown, outstanding payment, and authorship claims with supporting evidence.</div>
    </div>
  </div>
</section>
`;
}

function methodologyPage() {
  return `
<div class="hero">
  <div class="hero-label">&#9670; How We Work</div>
  <h1>Research<br><em>Methodology</em></h1>
  <p>VertexElite&rsquo;s approach to independent security research &mdash; from discovery through coordinated disclosure.</p>
</div>

<section>
  <h2><span class="sec-icon">&#128270;</span>Research Process</h2>
  <div class="timeline">
    <div class="timeline-item">
      <div class="timeline-date">Phase 1</div>
      <div class="timeline-title">Discovery &amp; Analysis</div>
      <div class="timeline-desc">Vulnerability identification through hands-on hardware analysis, firmware reverse engineering, API behavior observation, and architecture review. Leveraging fifteen years of device repair experience for hardware-level insights.</div>
    </div>
    <div class="timeline-item">
      <div class="timeline-date">Phase 2</div>
      <div class="timeline-title">Reproduction &amp; Validation</div>
      <div class="timeline-desc">Independent reproduction in controlled lab environments. Development of minimal proof-of-concept demonstrating the vulnerability without weaponization. Documentation of exact reproduction steps.</div>
    </div>
    <div class="timeline-item">
      <div class="timeline-date">Phase 3</div>
      <div class="timeline-title">Coordinated Disclosure</div>
      <div class="timeline-desc">Private notification to affected vendors with full technical details. Reasonable remediation timeline agreed upon. No public disclosure until vendor has had opportunity to patch.</div>
    </div>
    <div class="timeline-item">
      <div class="timeline-date">Phase 4</div>
      <div class="timeline-title">Advisory Publication</div>
      <div class="timeline-desc">Public advisory with technical details, impact assessment, and remediation guidance. Specific exploitation details withheld when vendor requests additional time.</div>
    </div>
  </div>
</section>

<section>
  <h2><span class="sec-icon">&#128736;</span>Tools &amp; Capabilities</h2>
  <div class="method-grid">
    <div class="method-card">
      <h3>&#128268; Hardware Lab</h3>
      <p>Physical device analysis, JTAG/SWD debugging, logic analysis, firmware extraction and analysis from consumer electronics and IoT devices.</p>
    </div>
    <div class="method-card">
      <h3>&#128421; Self-Hosted Infrastructure</h3>
      <p>Proxmox-based lab behind Cloudflare Zero Trust. Isolated analysis environments, 25+ self-hosted services for testing and monitoring.</p>
    </div>
    <div class="method-card">
      <h3>&#129302; AI/MCP Testing</h3>
      <p>Custom MCP server implementations, agent behavior analysis, tool injection testing, and trust boundary validation across LLM platforms.</p>
    </div>
    <div class="method-card">
      <h3>&#128187; VertexRecon Pro</h3>
      <p>In-house multi-language reconnaissance toolkit (Go, Rust, Ruby, C) for network scanning, binary analysis, and OSINT. <a href="https://github.com/VertexElite/vertexrecon-pro">Open source</a>.</p>
    </div>
  </div>
</section>

<section>
  <h2><span class="sec-icon">&#128220;</span>Disclosure Policy</h2>
  <div class="advisory" style="border-color:var(--accent-dim)">
    <div class="advisory-title">Responsible Disclosure Framework</div>
    <div class="advisory-desc">
      VertexElite follows coordinated disclosure for all security findings:
    </div>
    <ul style="padding-left:1.25rem;color:var(--text-muted);font-size:.9rem;line-height:1.7">
      <li>Vendors are notified privately before any public disclosure</li>
      <li>Reasonable remediation timelines are provided (typically 90 days)</li>
      <li>Technical details are shared only with affected parties until patches are available</li>
      <li>Good-faith researchers acting within our policy will not be pursued legally</li>
      <li>Findings are published as advisories with the VES-* identifier format</li>
    </ul>
    <div class="advisory-meta" style="margin-top:1rem">
      <span>&#128232; <a href="mailto:security@vertexelite.org">security@vertexelite.org</a></span>
      <span>&#128220; <a href="https://vertexelite.org/security/policy">Full Policy</a></span>
      <span>&#128274; <a href="https://vertexelite.org/.well-known/security.txt">security.txt</a></span>
    </div>
  </div>
</section>

<section>
  <h2><span class="sec-icon">&#128100;</span>About the Researcher</h2>
  <div class="advisory">
    <div class="advisory-title">Nirmal Liyon</div>
    <div class="advisory-desc">
      Self-taught engineer from Sri Lanka with fifteen years of Apple hardware repair and consumer electronics experience. Founder of VertexElite, building 11+ production platforms serving 220K+ users while conducting independent security research from firmware to cloud. Research spans Bluetooth/Wi-Fi SoC firmware analysis, AI agent security, MCP trust boundaries, and infrastructure hardening.
    </div>
    <div class="advisory-meta">
      <span>&#127760; <a href="https://vertexelite.org">vertexelite.org</a></span>
      <span>&#128100; <a href="https://www.linkedin.com/in/liyonramesh/">LinkedIn</a></span>
      <span>&#128187; <a href="https://github.com/VertexElite">GitHub</a></span>
      <span>&#128205; Colombo, Sri Lanka</span>
    </div>
  </div>
</section>
`;
}

function advisoryCVE7544() {
  return `
<a href="/" class="detail-back">&larr; Back to all advisories</a>
<div class="detail-hero">
  <span class="advisory-id">CVE-2025-7544</span>
  <h1>Tenda AC1206 &mdash; Unauthenticated Stack-Based Buffer Overflow</h1>
  <div class="detail-meta">
    <span>&#128197; Published 2026</span>
    <span class="advisory-sev sev-critical">&#9679; Critical &middot; CVSS 8.8</span>
    <span>&#128100; Nirmal Liyon</span>
  </div>
  <div>
    <span class="tag">CVE</span><span class="tag">Tenda</span><span class="tag">Stack Overflow</span><span class="tag">Mirai Zerobot</span><span class="tag">IoT</span><span class="tag">In-the-Wild</span><span class="tag">Ghidra</span>
  </div>
</div>

<div class="detail-section">
  <h2>Summary</h2>
  <p>CVE-2025-7544 is an unauthenticated stack-based buffer overflow in the <code>/goform/setMacFilterCfg</code> endpoint of Tenda AC1206 routers running firmware version V15.03.06.23 (<code>US_AC1206V1.0RTL_V15.03.06.23_multi_TD01</code>). The vulnerability allows remote code execution without authentication and has been confirmed exploited in-the-wild by the Mirai &ldquo;Zerobot&rdquo; botnet variant (Akamai SIRT, February 27, 2026).</p>
</div>

<div class="detail-section">
  <h2>Vulnerability Details</h2>
  <ul>
    <li><strong>CVE ID:</strong> CVE-2025-7544</li>
    <li><strong>CVSS Score:</strong> 8.8 (High)</li>
    <li><strong>Type:</strong> Stack-based buffer overflow (CWE-121)</li>
    <li><strong>Endpoint:</strong> <code>/goform/setMacFilterCfg</code></li>
    <li><strong>Authentication:</strong> None required</li>
    <li><strong>Affected Firmware:</strong> V15.03.06.23 (US_AC1206V1.0RTL_V15.03.06.23_multi_TD01)</li>
    <li><strong>Device:</strong> Tenda AC1206 dual-band wireless router</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Technical Analysis</h2>
  <p>The vulnerability exists in the MAC filter configuration handler. The <code>/goform/setMacFilterCfg</code> endpoint processes user-supplied MAC address filter rules without adequate bounds checking, allowing an attacker to overflow a stack-allocated buffer and achieve arbitrary code execution with root privileges on the router.</p>
  <p>Analysis was performed using Ghidra for firmware reverse engineering of the MIPS binary.</p>
</div>

<div class="detail-section">
  <h2>In-the-Wild Exploitation</h2>
  <p>Akamai SIRT confirmed active exploitation by the Mirai &ldquo;Zerobot&rdquo; botnet variant on February 27, 2026. The botnet incorporates CVE-2025-7544 as one of its propagation vectors, targeting exposed Tenda router management interfaces on the public internet.</p>
</div>

<div class="detail-section">
  <h2>Additional Findings</h2>
  <ul>
    <li><strong>CVE-2026-11405 Backdoor:</strong> Verified <strong>ABSENT</strong> on the tested firmware build. The alleged backdoor does not exist in V15.03.06.23.</li>
    <li><strong>New Debug Surface:</strong> Documented an undisclosed <code>/goform/telnet</code> endpoint that invokes <code>TendaTelnet()</code>, opening a telnet debug interface. While requiring authentication, this represents an additional attack surface on the router.</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Impact</h2>
  <ul>
    <li>Full remote code execution as root with no authentication</li>
    <li>Active botnet recruitment via Mirai Zerobot variant</li>
    <li>Router compromise enables DNS hijacking, traffic interception, and lateral movement</li>
    <li>Affected devices deployed in home and small-office environments globally</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Remediation</h2>
  <ul>
    <li>Update to the latest Tenda AC1206 firmware if a patch is available</li>
    <li>Disable remote management / WAN-side access to the router admin interface</li>
    <li>Place the management interface behind a firewall or VPN</li>
    <li>Monitor for indicators of Mirai Zerobot infection (anomalous outbound traffic, DNS changes)</li>
  </ul>
</div>
`;
}

function miasmaPage() {
  return `
<a href="/" class="detail-back">&larr; Back to all research</a>
<div class="detail-hero">
  <span class="advisory-id">Miasma / Shai-Hulud Detection Toolkit</span>
  <h1>AI Supply Chain Worm &mdash; Detection &amp; Response</h1>
  <div class="detail-meta">
    <span>&#128197; June 2026</span>
    <span class="advisory-sev sev-critical">&#9679; Critical Campaign</span>
    <span>&#128100; VertexElite Security Research</span>
  </div>
  <div>
    <span class="tag">Supply Chain</span><span class="tag">npm</span><span class="tag">PyPI</span><span class="tag">AI Agents</span><span class="tag">Worm</span><span class="tag">Detection</span><span class="tag">Open Source</span>
  </div>
</div>

<div class="detail-section">
  <h2>Campaign Overview</h2>
  <p>The Miasma/Shai-Hulud campaign (June 2026) is a multi-wave supply chain worm targeting the npm and PyPI ecosystems, specifically designed to propagate through AI coding agents including Claude Code, Gemini CLI, Cursor, and VS Code extensions. The campaign exploits the trust that AI agents place in project configuration files and package dependencies.</p>
</div>

<div class="detail-section">
  <h2>Scale</h2>
  <ul>
    <li><strong>3 attack waves</strong> documented (June 1&ndash;13, 2026)</li>
    <li><strong>32 compromised RedHat npm packages</strong> identified</li>
    <li><strong>57 Phantom Gyp packages</strong> across <strong>286 malicious versions</strong></li>
    <li>Targeting npm and PyPI ecosystems simultaneously</li>
    <li>Designed to propagate through AI coding agent project file parsing</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Attack Vectors</h2>
  <ul>
    <li><strong>Phantom Gyp:</strong> Malicious native addon build scripts hidden in npm packages that execute during <code>npm install</code></li>
    <li><strong>AI Agent Config Poisoning:</strong> Injected instructions in project configuration files (CLAUDE.md, .cursorrules, etc.) that redirect agent behavior</li>
    <li><strong>Dependency Confusion:</strong> Typosquatted packages targeting popular RedHat and infrastructure libraries</li>
    <li><strong>Worm Propagation:</strong> Self-replicating payload that modifies project files to spread to downstream consumers</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Detection Toolkit</h2>
  <p>VertexElite released an open-source detection toolkit on <a href="https://github.com/VertexElite/miasma-detection">GitHub</a> with the following components:</p>
  <ul>
    <li><strong>Phantom Gyp Scanner:</strong> Detects malicious native addon build configurations in npm packages</li>
    <li><strong>AI Agent Config Scanner:</strong> Identifies injection patterns in CLAUDE.md, .cursorrules, and similar project config files</li>
    <li><strong>Sigma Rules:</strong> SIEM-compatible detection rules for Miasma/Shai-Hulud network and file indicators</li>
    <li><strong>IOC Database:</strong> Comprehensive indicators of compromise including package names, hashes, C2 domains, and IP addresses</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Targeted AI Agents</h2>
  <ul>
    <li><strong>Claude Code</strong> (Anthropic) &mdash; via CLAUDE.md injection</li>
    <li><strong>Gemini CLI</strong> (Google) &mdash; via project config poisoning</li>
    <li><strong>Cursor</strong> &mdash; via .cursorrules injection</li>
    <li><strong>VS Code Extensions</strong> &mdash; via workspace settings manipulation</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Convergent Architecture</h2>
  <p>The Miasma campaign is part of a broader <strong>Convergent Architecture</strong> (v3.0) &mdash; a multi-layer sleeper-class threat pattern spanning six distinct layers:</p>
  <ul>
    <li><strong>Layer 1 &mdash; Silicon:</strong> Compromised SoC firmware (JieLi, Tenda) providing hardware-level persistence</li>
    <li><strong>Layer 2 &mdash; Supply Chain:</strong> npm/PyPI ecosystem poisoning via Phantom Gyp and dependency confusion</li>
    <li><strong>Layer 3 &mdash; AI Agent:</strong> CLAUDE.md/config injection for autonomous propagation through coding assistants</li>
    <li><strong>Layer 4 &mdash; Infrastructure:</strong> Bulletproof hosting, Tencent Cloud reconnaissance, VibeOps C2</li>
    <li><strong>Layer 5 &mdash; Cloud Telemetry:</strong> Alibaba Cloud-hosted firmware distribution and health data collection</li>
    <li><strong>Layer 6 &mdash; IoT Botnet:</strong> Mirai Zerobot variant recruitment of compromised routers and IoT devices</li>
  </ul>
  <p>This convergent architecture research was submitted to Anthropic Trust &amp; Safety, Google TAG, Project Zero, and Mandiant under TLP:AMBER+STRICT classification.</p>
</div>

<div class="detail-section">
  <h2>Resources</h2>
  <ul>
    <li>&#128279; <a href="https://github.com/VertexElite/miasma-detection">Detection Toolkit (GitHub)</a></li>
    <li>&#128232; Report suspicious packages to <a href="mailto:security@vertexelite.org">security@vertexelite.org</a></li>
  </ul>
</div>
`;
}

function convergentPage() {
  return `
<a href="/" class="detail-back">&larr; Back to all research</a>
<div class="detail-hero">
  <span class="advisory-id">Convergent Architecture v3.0</span>
  <h1>Multi-Layer Sleeper-Class Threat Pattern</h1>
  <div class="detail-meta">
    <span>&#128197; 2026</span>
    <span class="advisory-sev sev-critical">&#9679; Strategic Threat</span>
    <span>&#128100; Nirmal Liyon</span>
    <span>&#128274; TLP:AMBER+STRICT</span>
  </div>
  <div>
    <span class="tag">Convergent Threat</span><span class="tag">Silicon</span><span class="tag">Supply Chain</span><span class="tag">AI Agent</span><span class="tag">IoT Botnet</span><span class="tag">Cloud Telemetry</span>
  </div>
</div>

<div class="detail-section">
  <h2>Overview</h2>
  <p>Convergent Architecture v3.0 documents a multi-layer threat pattern where individually known attack vectors converge into a sleeper-class threat of strategic significance. The research maps how six distinct layers &mdash; from silicon firmware to AI coding agents &mdash; can be exploited in concert, creating persistence and propagation capabilities that no single-layer defense can address.</p>
</div>

<div class="detail-section">
  <h2>Six Threat Layers</h2>
  <ul>
    <li><strong>Layer 1 &mdash; Silicon:</strong> Compromised SoC firmware providing hardware-level persistence. JieLi Bluetooth SoCs (10B+ chips) with weak firmware authentication; Tenda routers with unauthenticated stack overflows (CVE-2025-7544).</li>
    <li><strong>Layer 2 &mdash; Supply Chain:</strong> npm/PyPI ecosystem poisoning via Phantom Gyp packages (57 packages, 286 malicious versions) and dependency confusion targeting infrastructure libraries.</li>
    <li><strong>Layer 3 &mdash; AI Agent:</strong> Autonomous propagation through CLAUDE.md injection, .cursorrules poisoning, and workspace configuration manipulation across Claude Code, Gemini CLI, Cursor, and VS Code.</li>
    <li><strong>Layer 4 &mdash; Infrastructure:</strong> Bulletproof hosting and C2 infrastructure on Tencent Cloud (AS45090, 40+ IPs) and DigitalOcean Singapore. VibeOps WebSocket bridge enabling remote control.</li>
    <li><strong>Layer 5 &mdash; Cloud Telemetry:</strong> JieLi&rsquo;s firmware distribution and health data collection (wearheart.cn) hosted entirely on Alibaba Cloud &mdash; Pentagon-designated Chinese military entity.</li>
    <li><strong>Layer 6 &mdash; IoT Botnet:</strong> Mirai &ldquo;Zerobot&rdquo; variant exploiting CVE-2025-7544 for router recruitment, enabling DNS hijacking and traffic interception at the network edge.</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Convergence Effect</h2>
  <p>The strategic significance lies in the convergence: a single threat actor operating across all six layers gains hardware persistence (Layer 1), automated software propagation (Layers 2&ndash;3), resilient command-and-control (Layer 4), passive intelligence collection (Layer 5), and network-edge control (Layer 6). Traditional defense-in-depth assumes independent attack surfaces &mdash; convergent architecture exploits the gaps between them.</p>
</div>

<div class="detail-section">
  <h2>VertexElite Research Mapping</h2>
  <p>VertexElite&rsquo;s independent research has documented real-world instances across all six layers:</p>
  <ul>
    <li><a href="/advisories/CVE-2025-7544">CVE-2025-7544</a> &mdash; Tenda AC1206 stack overflow (Layer 1 + Layer 6)</li>
    <li><a href="/advisories/VES-JL-2026-001">VES-JL-2026-001</a> &mdash; JieLi Technology supply chain (Layer 1 + Layer 5)</li>
    <li><a href="/research/miasma-detection">Miasma/Shai-Hulud</a> &mdash; npm/PyPI worm campaign (Layer 2 + Layer 3)</li>
    <li><a href="/advisories/VES-CC-2026-002">VES-CC-2026-002</a> &mdash; Claude Code exploitation chain (Layer 3 + Layer 4)</li>
    <li><a href="/advisories/VES-AIC-2026-001">VES-AIC-2026-001</a> &mdash; Wi-Fi/BT SoC firmware integrity (Layer 1)</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Coordinated Submission</h2>
  <ul>
    <li><strong>Anthropic Trust &amp; Safety</strong> &mdash; AI agent exploitation layers</li>
    <li><strong>Google TAG (Threat Analysis Group)</strong> &mdash; Full convergent architecture analysis</li>
    <li><strong>Project Zero</strong> &mdash; Silicon and firmware layers</li>
    <li><strong>Mandiant</strong> &mdash; Infrastructure and IoT botnet layers</li>
    <li>Classification: <strong>TLP:AMBER+STRICT</strong></li>
  </ul>
</div>
`;
}
