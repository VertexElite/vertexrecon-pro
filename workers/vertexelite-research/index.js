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
  --bg:#07080a;--bg-card:#0d0f13;--bg-card-hover:#12151b;
  --border:#1a1d25;--border-accent:#2a2d35;
  --text:#e4e4e7;--text-muted:#9ca3af;--text-dim:#6b7280;
  --accent:#6ee7b7;--accent-dim:#34d399;--accent-glow:rgba(110,231,183,0.08);
  --red:#f87171;--amber:#fbbf24;--blue:#60a5fa;
  --font-sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --font-mono:"SF Mono","Fira Code","Fira Mono","Roboto Mono",monospace;
  --max-w:860px;
}
html{font-size:16px;scroll-behavior:smooth}
body{background:var(--bg);color:var(--text);font-family:var(--font-sans);line-height:1.7;-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none;transition:color .15s}
a:hover{color:#fff}

/* NAV */
nav{position:sticky;top:0;z-index:100;background:rgba(7,8,10,.92);backdrop-filter:blur(12px);border-bottom:1px solid var(--border);padding:0 1.5rem}
.nav-inner{max-width:var(--max-w);margin:0 auto;display:flex;align-items:center;justify-content:space-between;height:56px}
.nav-brand{display:flex;align-items:center;gap:.5rem;font-weight:700;font-size:.95rem;letter-spacing:-.01em}
.nav-brand .logo{font-size:1.1rem}
.nav-brand span{color:var(--accent)}
.nav-links{display:flex;gap:.25rem}
.nav-links a{padding:.4rem .75rem;border-radius:6px;font-size:.85rem;color:var(--text-muted);transition:all .15s}
.nav-links a:hover,.nav-links a.active{color:var(--text);background:var(--accent-glow)}

/* MOBILE NAV */
.nav-toggle{display:none;background:none;border:none;color:var(--text-muted);cursor:pointer;padding:.4rem}
@media(max-width:640px){
  .nav-links{display:none;position:absolute;top:56px;left:0;right:0;flex-direction:column;background:rgba(7,8,10,.97);border-bottom:1px solid var(--border);padding:.5rem 1rem}
  .nav-links.open{display:flex}
  .nav-toggle{display:block}
}

main{max-width:var(--max-w);margin:0 auto;padding:2rem 1.5rem 4rem}

/* HERO */
.hero{padding:3rem 0 2.5rem;border-bottom:1px solid var(--border);margin-bottom:2.5rem}
.hero-label{display:inline-flex;align-items:center;gap:.4rem;background:var(--accent-glow);border:1px solid rgba(110,231,183,.15);border-radius:20px;padding:.3rem .8rem;font-size:.75rem;color:var(--accent);text-transform:uppercase;letter-spacing:.06em;margin-bottom:1rem}
.hero h1{font-size:clamp(1.8rem,4vw,2.6rem);font-weight:800;letter-spacing:-.03em;line-height:1.15;margin-bottom:.75rem}
.hero h1 em{font-style:normal;color:var(--accent)}
.hero p{font-size:1.05rem;color:var(--text-muted);max-width:600px;line-height:1.65}

/* STATS */
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:1rem;margin:2rem 0 2.5rem}
.stat{background:var(--bg-card);border:1px solid var(--border);border-radius:10px;padding:1.25rem;text-align:center}
.stat-value{font-size:1.6rem;font-weight:800;color:var(--accent);font-family:var(--font-mono)}
.stat-label{font-size:.78rem;color:var(--text-muted);margin-top:.25rem;text-transform:uppercase;letter-spacing:.05em}

/* SECTION */
section{margin-bottom:3rem}
section h2{font-size:1.35rem;font-weight:700;letter-spacing:-.02em;margin-bottom:1.25rem;padding-bottom:.5rem;border-bottom:1px solid var(--border)}
section h2 .sec-icon{margin-right:.5rem;opacity:.7}
section h3{font-size:1.05rem;font-weight:600;margin-bottom:.5rem}

/* ADVISORY CARDS */
.advisory-grid{display:flex;flex-direction:column;gap:1rem}
.advisory{background:var(--bg-card);border:1px solid var(--border);border-radius:12px;padding:1.5rem;transition:all .2s}
.advisory:hover{border-color:var(--accent-dim);background:var(--bg-card-hover);transform:translateY(-1px)}
.advisory-header{display:flex;align-items:flex-start;justify-content:space-between;gap:1rem;flex-wrap:wrap;margin-bottom:.75rem}
.advisory-id{font-family:var(--font-mono);font-size:.85rem;font-weight:700;color:var(--accent)}
.advisory-sev{display:inline-flex;align-items:center;gap:.3rem;font-size:.72rem;font-weight:600;text-transform:uppercase;letter-spacing:.05em;padding:.2rem .6rem;border-radius:4px}
.sev-critical{background:rgba(248,113,113,.12);color:var(--red);border:1px solid rgba(248,113,113,.2)}
.sev-high{background:rgba(251,191,36,.12);color:var(--amber);border:1px solid rgba(251,191,36,.2)}
.sev-medium{background:rgba(96,165,250,.12);color:var(--blue);border:1px solid rgba(96,165,250,.2)}
.advisory-title{font-size:1.1rem;font-weight:700;margin-bottom:.5rem}
.advisory-title a{color:var(--text)}
.advisory-title a:hover{color:var(--accent)}
.advisory-desc{color:var(--text-muted);font-size:.9rem;line-height:1.6;margin-bottom:.75rem}
.advisory-meta{display:flex;flex-wrap:wrap;gap:.75rem;font-size:.78rem;color:var(--text-dim)}
.advisory-meta span{display:inline-flex;align-items:center;gap:.3rem}

/* TAG */
.tag{display:inline-block;background:rgba(110,231,183,.08);color:var(--accent-dim);font-size:.72rem;padding:.15rem .5rem;border-radius:4px;margin-right:.35rem;margin-bottom:.35rem}

/* TIMELINE */
.timeline{position:relative;padding-left:1.75rem}
.timeline::before{content:'';position:absolute;left:6px;top:4px;bottom:4px;width:1px;background:var(--border)}
.timeline-item{position:relative;margin-bottom:1.75rem}
.timeline-item::before{content:'';position:absolute;left:-1.75rem;top:6px;width:11px;height:11px;border-radius:50%;background:var(--bg);border:2px solid var(--accent-dim)}
.timeline-item.critical::before{border-color:var(--red)}
.timeline-date{font-size:.78rem;color:var(--text-dim);font-family:var(--font-mono);margin-bottom:.25rem}
.timeline-title{font-size:.95rem;font-weight:600;margin-bottom:.25rem}
.timeline-desc{font-size:.85rem;color:var(--text-muted);line-height:1.55}

/* DETAIL PAGE */
.detail-back{display:inline-flex;align-items:center;gap:.35rem;font-size:.85rem;color:var(--text-muted);margin-bottom:1.5rem}
.detail-back:hover{color:var(--accent)}
.detail-hero{margin-bottom:2rem}
.detail-hero .advisory-id{font-size:1rem;margin-bottom:.5rem;display:block}
.detail-hero h1{font-size:clamp(1.5rem,3.5vw,2rem);font-weight:800;letter-spacing:-.02em;margin-bottom:.75rem}
.detail-meta{display:flex;flex-wrap:wrap;gap:1rem;margin-bottom:1rem;font-size:.85rem;color:var(--text-muted)}
.detail-section{margin-bottom:2rem}
.detail-section h2{font-size:1.1rem;border-bottom:1px solid var(--border);padding-bottom:.4rem;margin-bottom:.75rem}
.detail-section p,.detail-section li{font-size:.92rem;color:var(--text-muted);line-height:1.7}
.detail-section ul{padding-left:1.25rem;margin-bottom:.75rem}
.detail-section li{margin-bottom:.35rem}
.code-block{background:var(--bg-card);border:1px solid var(--border);border-radius:8px;padding:1rem;font-family:var(--font-mono);font-size:.82rem;overflow-x:auto;margin:.75rem 0;color:var(--accent-dim);line-height:1.5}

/* METHODOLOGY */
.method-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:1rem}
.method-card{background:var(--bg-card);border:1px solid var(--border);border-radius:10px;padding:1.25rem}
.method-card h3{font-size:.95rem;margin-bottom:.5rem;display:flex;align-items:center;gap:.5rem}
.method-card p{font-size:.85rem;color:var(--text-muted);line-height:1.6}

/* FOOTER */
footer{border-top:1px solid var(--border);padding:2rem 1.5rem;text-align:center}
.footer-inner{max-width:var(--max-w);margin:0 auto}
.footer-links{display:flex;justify-content:center;gap:1.5rem;flex-wrap:wrap;margin-bottom:1rem}
.footer-links a{font-size:.82rem;color:var(--text-dim)}
.footer-links a:hover{color:var(--accent)}
.footer-copy{font-size:.75rem;color:var(--text-dim)}
</style>
</head>
<body>

<nav>
  <div class="nav-inner">
    <a href="/" class="nav-brand">
      <span class="logo">&#9670;</span>
      <span>Vertex</span>Elite Research
    </a>
    <button class="nav-toggle" onclick="document.querySelector('.nav-links').classList.toggle('open')" aria-label="Menu">
      <svg width="22" height="22" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h16M3 11h16M3 16h16"/></svg>
    </button>
    <div class="nav-links">
      <a href="/" class="${path === '/' ? 'active' : ''}">Advisories</a>
      <a href="/enforcement" class="${path.startsWith('/enforcement') ? 'active' : ''}">Enforcement</a>
      <a href="/methodology" class="${path.startsWith('/methodology') ? 'active' : ''}">Methodology</a>
      <a href="https://vertexelite.org" target="_blank">Main Site &nearr;</a>
      <a href="https://notice.vertexelite.org" target="_blank">Notices &nearr;</a>
    </div>
  </div>
</nav>

<main>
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
  <div class="stat"><div class="stat-value">3</div><div class="stat-label">Published Advisories</div></div>
  <div class="stat"><div class="stat-value">10M+</div><div class="stat-label">Devices Affected</div></div>
  <div class="stat"><div class="stat-value">4</div><div class="stat-label">Research Domains</div></div>
  <div class="stat"><div class="stat-value">2026</div><div class="stat-label">Active Since</div></div>
</div>

<section>
  <h2><span class="sec-icon">&#9888;</span>Published Advisories</h2>
  <div class="advisory-grid">
    <div class="advisory">
      <div class="advisory-header">
        <span class="advisory-id">VES-CC-2026-002</span>
        <span class="advisory-sev sev-critical">&#9679; Critical</span>
      </div>
      <div class="advisory-title"><a href="/advisories/VES-CC-2026-002">AI Coding Agent &mdash; Silent Subscription-Scoped Identity Abuse</a></div>
      <div class="advisory-desc">Fallback authentication in an AI coding agent silently inherits the authenticated user&rsquo;s subscription scope, enabling actions under their identity without explicit API key presentation or consent.</div>
      <div style="margin-bottom:.5rem">
        <span class="tag">AI Security</span><span class="tag">Identity</span><span class="tag">Subscription Abuse</span><span class="tag">Coding Agent</span>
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
      <div class="advisory-title"><a href="/advisories/VES-JL-2026-001">Bluetooth Audio SoC &mdash; Firmware Authentication Weakness</a></div>
      <div class="advisory-desc">A firmware-authentication weakness in a widely deployed Bluetooth audio SoC allows unsigned or weakly authenticated firmware to be loaded, affecting tens of millions of consumer audio devices worldwide.</div>
      <div style="margin-bottom:.5rem">
        <span class="tag">Firmware</span><span class="tag">Bluetooth</span><span class="tag">SoC</span><span class="tag">Hardware</span><span class="tag">Authentication Bypass</span>
      </div>
      <div class="advisory-meta">
        <span>&#128197; 2026</span>
        <span>&#127919; Bluetooth Audio SoC</span>
        <span>&#128100; Nirmal Liyon</span>
        <span>&#127760; Tens of millions of devices</span>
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
      <h3>&#9729; Infrastructure Hardening</h3>
      <p>Self-hosted cloud security, Cloudflare Zero Trust configurations, container isolation, and supply-chain detection across production environments.</p>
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
    <div class="timeline-item">
      <div class="timeline-date">2026</div>
      <div class="timeline-title">VES Advisory Series Published</div>
      <div class="timeline-desc">Released three security advisories covering AI coding agent identity abuse, Bluetooth audio SoC firmware authentication, and Wi-Fi/BT combo SoC firmware integrity gaps.</div>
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
  <h1>AI Coding Agent &mdash; Silent Subscription-Scoped Identity Abuse</h1>
  <div class="detail-meta">
    <span>&#128197; Published 2026</span>
    <span class="advisory-sev sev-critical">&#9679; Critical</span>
    <span>&#128100; Nirmal Liyon</span>
  </div>
  <div>
    <span class="tag">AI Security</span><span class="tag">Identity</span><span class="tag">Subscription Abuse</span><span class="tag">Coding Agent</span>
  </div>
</div>

<div class="detail-section">
  <h2>Summary</h2>
  <p>A fallback authentication mechanism in an AI coding agent silently inherits the authenticated user&rsquo;s subscription scope without requiring explicit API key presentation. This enables actions to be performed under the user&rsquo;s identity and billing context without their knowledge or consent.</p>
</div>

<div class="detail-section">
  <h2>Technical Details</h2>
  <p>When no explicit API key is provided to the coding agent, the agent falls back to the authenticated user&rsquo;s active subscription context. This means:</p>
  <ul>
    <li>API calls are billed to the subscription holder without explicit authorization</li>
    <li>Actions inherit the full permission scope of the subscription</li>
    <li>No audit trail distinguishes between user-initiated and agent-initiated calls</li>
    <li>The user receives no notification that their identity is being used</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Impact</h2>
  <p>An attacker or misconfigured integration could silently consume API credits, access subscription-gated resources, or perform privileged operations under the victim&rsquo;s identity. The lack of separation between user identity and agent identity creates a trust boundary violation.</p>
</div>

<div class="detail-section">
  <h2>Affected Systems</h2>
  <p>AI coding agents with subscription-based authentication fallback mechanisms. The specific vendor has been notified through coordinated disclosure.</p>
</div>

<div class="detail-section">
  <h2>Remediation</h2>
  <ul>
    <li>Require explicit API key presentation for all agent-initiated actions</li>
    <li>Implement distinct identity contexts for human users vs. automated agents</li>
    <li>Add billing alerts and audit trails that flag agent-initiated consumption</li>
    <li>Enforce consent prompts before inheriting subscription scope</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Disclosure Timeline</h2>
  <p>This vulnerability was disclosed through VertexElite&rsquo;s coordinated disclosure process. The vendor was notified prior to public advisory release.</p>
</div>
`;
}

function advisoryJL() {
  return `
<a href="/" class="detail-back">&larr; Back to all advisories</a>
<div class="detail-hero">
  <span class="advisory-id">VES-JL-2026-001</span>
  <h1>Bluetooth Audio SoC &mdash; Firmware Authentication Weakness</h1>
  <div class="detail-meta">
    <span>&#128197; Published 2026</span>
    <span class="advisory-sev sev-critical">&#9679; Critical</span>
    <span>&#128100; Nirmal Liyon</span>
  </div>
  <div>
    <span class="tag">Firmware</span><span class="tag">Bluetooth</span><span class="tag">SoC</span><span class="tag">Hardware</span><span class="tag">Authentication Bypass</span>
  </div>
</div>

<div class="detail-section">
  <h2>Summary</h2>
  <p>A firmware-authentication weakness in a widely deployed Bluetooth audio SoC allows unsigned or weakly authenticated firmware to be loaded onto the device. This vulnerability affects tens of millions of consumer audio devices shipping with this chipset worldwide.</p>
</div>

<div class="detail-section">
  <h2>Technical Details</h2>
  <p>The Bluetooth audio system-on-chip implements a firmware download mechanism that either:</p>
  <ul>
    <li>Accepts firmware updates without cryptographic signature verification</li>
    <li>Uses a weak or predictable authentication scheme that can be bypassed</li>
    <li>Does not validate the integrity of firmware images before execution</li>
  </ul>
  <p>This was discovered through hardware-level analysis, drawing on fifteen years of device repair and firmware analysis experience with consumer electronics.</p>
</div>

<div class="detail-section">
  <h2>Impact</h2>
  <ul>
    <li>Persistent malicious firmware installation on consumer audio devices</li>
    <li>Potential for audio surveillance through compromised Bluetooth audio hardware</li>
    <li>Device bricking or denial of service</li>
    <li>Supply chain implications given the chipset&rsquo;s deployment scale</li>
  </ul>
</div>

<div class="detail-section">
  <h2>Scale</h2>
  <p>The affected SoC is deployed in tens of millions of Bluetooth headphones, earbuds, speakers, and automotive audio systems globally. The exact vendor and model are withheld pending coordinated disclosure completion.</p>
</div>

<div class="detail-section">
  <h2>Remediation</h2>
  <ul>
    <li>Implement cryptographic signature verification for all firmware updates</li>
    <li>Deploy secure boot chain validation from ROM to application firmware</li>
    <li>Add anti-rollback protections to prevent downgrade attacks</li>
    <li>Enable firmware integrity monitoring during runtime</li>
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
