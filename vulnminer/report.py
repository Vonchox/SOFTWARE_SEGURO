"""Reportes JSON y HTML autocontenido (sin recursos externos)."""

from collections import Counter
from datetime import datetime
from html import escape

from .io import write_json, write_text

SEVERITIES = ("Crítica", "Alta", "Media", "Baja", "Por determinar")
SEVERITY_CLASS = {"Crítica": "crit", "Alta": "high", "Media": "med", "Baja": "low", "Por determinar": "tbd"}
STANDARD_INFO = {
    "owasp2025": ("OWASP Top 10:2025", "Riesgos de aplicaciones web"),
    "api2023": ("OWASP API Security Top 10:2023", "Riesgos específicos de APIs"),
}

STYLE = """
:root{
  --bg:#f3f5fa;--surface:#ffffff;--surface-2:#f7f9fd;--border:#e1e6f0;--text:#141c2f;--muted:#5b6782;
  --accent:#4f46e5;--accent-soft:#eef0ff;--hero-1:#0f172a;--hero-2:#1e1b4b;--hero-text:#f8fafc;--hero-muted:#c7d2fe;
  --crit:#9f1239;--crit-soft:#ffe4ec;--high:#dc2626;--high-soft:#fee2e2;--med:#d97706;--med-soft:#fef3c7;
  --low:#0891b2;--low-soft:#cffafe;--tbd:#64748b;--tbd-soft:#e2e8f0;--ok:#059669;--ok-soft:#d1fae5;
  --shadow:0 1px 2px rgba(15,23,42,.05),0 8px 24px rgba(15,23,42,.06);
  color-scheme:light;
}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){
  --bg:#0b1020;--surface:#121a2e;--surface-2:#0f1628;--border:#24304a;--text:#e6ebf5;--muted:#93a0bb;
  --accent:#818cf8;--accent-soft:#1f2347;--hero-1:#0b1020;--hero-2:#231b5c;
  --crit:#fb7185;--crit-soft:#3b1020;--high:#f87171;--high-soft:#3a1515;--med:#fbbf24;--med-soft:#3a2a0b;
  --low:#22d3ee;--low-soft:#0b3038;--tbd:#94a3b8;--tbd-soft:#1e293b;--ok:#34d399;--ok-soft:#0b3326;
  --shadow:0 1px 2px rgba(0,0,0,.3),0 8px 24px rgba(0,0,0,.25);color-scheme:dark;
}}
:root[data-theme="dark"]{
  --bg:#0b1020;--surface:#121a2e;--surface-2:#0f1628;--border:#24304a;--text:#e6ebf5;--muted:#93a0bb;
  --accent:#818cf8;--accent-soft:#1f2347;--hero-1:#0b1020;--hero-2:#231b5c;
  --crit:#fb7185;--crit-soft:#3b1020;--high:#f87171;--high-soft:#3a1515;--med:#fbbf24;--med-soft:#3a2a0b;
  --low:#22d3ee;--low-soft:#0b3038;--tbd:#94a3b8;--tbd-soft:#1e293b;--ok:#34d399;--ok-soft:#0b3326;
  --shadow:0 1px 2px rgba(0,0,0,.3),0 8px 24px rgba(0,0,0,.25);color-scheme:dark;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
code,.mono{font-family:ui-monospace,"Cascadia Code",Consolas,monospace;font-size:.9em}
code{overflow-wrap:anywhere}
a{color:inherit}
.wrap{max-width:1120px;margin:0 auto;padding:0 16px}
h1,h2,h3{line-height:1.2;margin:0}
h2{font-size:22px;letter-spacing:-.01em}
h3{font-size:16px}
p{margin:0}
.muted{color:var(--muted)}

/* Navegación */
.nav{position:sticky;top:0;z-index:10;background:color-mix(in srgb,var(--bg) 85%,transparent);backdrop-filter:blur(10px);border-bottom:1px solid var(--border)}
.nav .wrap{display:flex;align-items:center;gap:18px;height:56px}
.brand{display:flex;align-items:center;gap:8px;font-weight:700;letter-spacing:-.01em}
.brand svg{width:22px;height:22px;color:var(--accent)}
.nav-links{display:flex;gap:4px;margin-left:auto;overflow-x:auto;scrollbar-width:none}
.nav-links a{text-decoration:none;color:var(--muted);font-size:14px;padding:6px 10px;border-radius:8px;white-space:nowrap}
.nav-links a:hover{background:var(--surface);color:var(--text)}
.theme-btn{border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:8px;width:34px;height:34px;cursor:pointer;flex:none;display:grid;place-items:center}
.theme-btn svg{width:16px;height:16px}

/* Portada */
.hero{background:radial-gradient(1200px 400px at 85% -10%,rgba(129,140,248,.35),transparent 60%),linear-gradient(135deg,var(--hero-1),var(--hero-2));color:var(--hero-text);padding:56px 0 64px}
.eyebrow{display:inline-flex;align-items:center;gap:8px;font-size:13px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--hero-muted)}
.eyebrow .dot{width:8px;height:8px;border-radius:50%;background:#a5b4fc;box-shadow:0 0 0 4px rgba(165,180,252,.2)}
.hero h1{font-size:clamp(30px,5vw,48px);letter-spacing:-.02em;margin:14px 0 12px;overflow-wrap:anywhere}
.hero .lead{max-width:720px;color:#dbe2ff;font-size:16.5px}
.hero-meta{display:flex;flex-wrap:wrap;gap:8px;margin-top:22px}
.pill{display:inline-flex;align-items:center;gap:6px;padding:5px 12px;border-radius:999px;background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.14);font-size:13px;color:#e0e7ff}
.steps{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-top:34px}
.step{background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.12);border-radius:14px;padding:16px}
.step b{display:flex;align-items:center;gap:10px;font-size:15px;margin-bottom:4px}
.step .n{display:grid;place-items:center;width:26px;height:26px;border-radius:8px;background:rgba(165,180,252,.2);color:#c7d2fe;font-size:13px}
.step p{color:#c7d2fe;font-size:14px}

/* Paneles */
main{padding:0 0 64px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:-34px;position:relative}
.kpi{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:16px 18px;box-shadow:var(--shadow)}
.kpi strong{display:block;font-size:30px;line-height:1.1;letter-spacing:-.02em}
.kpi span{color:var(--muted);font-size:13.5px}
.kpi.high strong{color:var(--high)}.kpi.med strong{color:var(--med)}.kpi.accent strong{color:var(--accent)}
section.block{margin-top:44px;scroll-margin-top:72px}
.block-head{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:8px 16px;margin-bottom:16px}
.block-head p{color:var(--muted);font-size:14px;max-width:640px}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:20px;box-shadow:var(--shadow)}
.grid-3{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px}
.grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px}
.panel h3{margin-bottom:14px}

/* Barras */
.stack{display:flex;height:14px;border-radius:999px;overflow:hidden;background:var(--surface-2);border:1px solid var(--border)}
.stack span{height:100%}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:12px;font-size:13.5px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.bars{display:grid;gap:10px}
.bar-row{display:grid;grid-template-columns:minmax(90px,38%) 1fr 34px;align-items:center;gap:10px;font-size:13.5px}
.bar-row .label{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar-track{height:8px;background:var(--surface-2);border-radius:999px;overflow:hidden;border:1px solid var(--border)}
.bar-fill{height:100%;background:var(--accent);border-radius:999px}
.bar-row .v{text-align:right;font-variant-numeric:tabular-nums;color:var(--muted)}
.sev-crit{background:var(--crit)}.sev-high{background:var(--high)}.sev-med{background:var(--med)}.sev-low{background:var(--low)}.sev-tbd{background:var(--tbd)}

/* Filtros */
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:14px}
.search{flex:1 1 240px;display:flex;align-items:center;gap:8px;background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:0 12px;height:40px}
.search svg{width:16px;height:16px;color:var(--muted);flex:none}
.search input{border:0;background:transparent;color:var(--text);font:inherit;width:100%;outline:none}
select{height:40px;border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:10px;padding:0 10px;font:inherit;max-width:100%}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.chip{border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:999px;padding:6px 12px;font:inherit;font-size:13px;cursor:pointer}
.chip[aria-pressed="true"]{background:var(--accent);border-color:var(--accent);color:#fff}
.count-line{font-size:13.5px;color:var(--muted);margin-bottom:10px}

/* Hallazgos */
.findings{display:grid;gap:12px}
.finding{background:var(--surface);border:1px solid var(--border);border-left:4px solid var(--tbd);border-radius:12px;box-shadow:var(--shadow);overflow:hidden}
.finding.crit{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}.finding.med{border-left-color:var(--med)}.finding.low{border-left-color:var(--low)}
.finding>summary{list-style:none;cursor:pointer;padding:16px 18px;display:grid;grid-template-columns:1fr auto;gap:8px 16px;align-items:start}
.finding>summary::-webkit-details-marker{display:none}
.finding>summary:hover{background:var(--surface-2)}
.f-title{font-weight:650;font-size:15.5px}
.f-meta{display:flex;flex-wrap:wrap;gap:6px 14px;font-size:13px;color:var(--muted);margin-top:4px}
.f-tags{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
.tag{font-size:12px;font-weight:600;padding:3px 8px;border-radius:6px;background:var(--accent-soft);color:var(--accent);white-space:nowrap}
.tag.cwe{background:var(--surface-2);color:var(--muted);border:1px solid var(--border)}
.f-side{display:flex;flex-direction:column;align-items:flex-end;gap:8px}
.badge{font-size:12px;font-weight:700;padding:4px 10px;border-radius:999px;white-space:nowrap}
.badge.crit{background:var(--crit-soft);color:var(--crit)}.badge.high{background:var(--high-soft);color:var(--high)}
.badge.med{background:var(--med-soft);color:var(--med)}.badge.low{background:var(--low-soft);color:var(--low)}.badge.tbd{background:var(--tbd-soft);color:var(--tbd)}
.conf{display:flex;align-items:center;gap:8px;font-size:12.5px;color:var(--muted);font-variant-numeric:tabular-nums}
.conf .bar-track{width:70px}
.chev{width:16px;height:16px;color:var(--muted);transition:transform .2s}
.finding[open] .chev{transform:rotate(180deg)}
.f-body{border-top:1px solid var(--border);padding:18px;display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:18px;background:var(--surface-2)}
.f-body h4{margin:0 0 8px;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
.f-body ul{margin:0;padding-left:18px}
.f-body li{margin:4px 0}
.ev-lines{font-size:12px;color:var(--muted)}
.kv{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;font-size:14px}
.kv dt{color:var(--muted)}.kv dd{margin:0}
.empty{text-align:center;padding:40px 20px;color:var(--muted)}
.empty svg{width:40px;height:40px;color:var(--ok);margin-bottom:8px}
.svc-group{margin-top:22px}
.svc-group:first-child{margin-top:0}
.svc-group>h3{display:flex;align-items:center;gap:8px;margin-bottom:10px;font-size:15px}
.svc-group>h3 .n{font-size:12px;color:var(--muted);font-weight:500}

/* Pendientes */
.pending{margin-top:28px;background:var(--surface);border:1px dashed var(--border);border-radius:14px}
.pending>summary{list-style:none;cursor:pointer;padding:18px 20px;display:flex;justify-content:space-between;gap:16px;align-items:flex-start}
.pending>summary::-webkit-details-marker{display:none}
.pending>summary h3{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:6px}
.pending>summary p{font-size:14px;max-width:760px}
.pending-count{font-size:12px;font-weight:600;padding:3px 10px;border-radius:999px;background:var(--tbd-soft);color:var(--tbd)}
.pending[open] .chev{transform:rotate(180deg)}
.pending-body{padding:0 20px 20px}
.pending .finding{box-shadow:none}

/* Servicios */
.svc{display:flex;flex-direction:column;gap:10px}
.svc-top{display:flex;justify-content:space-between;align-items:flex-start;gap:10px}
.svc h3{margin:0;font-size:16px;overflow-wrap:anywhere}
.svc .path{font-size:13px;color:var(--muted)}
.svc .tech{display:flex;flex-wrap:wrap;gap:6px}
.svc .tech span{font-size:12px;padding:3px 8px;border-radius:6px;background:var(--surface-2);border:1px solid var(--border)}
.svc-count{font-size:12px;font-weight:700;padding:4px 10px;border-radius:999px;background:var(--ok-soft);color:var(--ok);white-space:nowrap}
.svc-count.has{background:var(--high-soft);color:var(--high)}

/* Cobertura */
.cov{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:10px}
.cov-item{border:1px solid var(--border);border-radius:12px;padding:12px 14px;background:var(--surface);display:flex;flex-direction:column;gap:6px}
.cov-item.hit{border-color:color-mix(in srgb,var(--high) 45%,var(--border));background:color-mix(in srgb,var(--high-soft) 45%,var(--surface))}
.cov-item.off{opacity:.62}
.cov-item .id{font-size:12px;font-weight:700;color:var(--accent)}
.cov-item .name{font-size:14px;font-weight:600;line-height:1.3}
.cov-item .foot{display:flex;justify-content:space-between;align-items:center;font-size:12px;color:var(--muted);margin-top:auto}
.cov-item .foot b{font-size:15px;color:var(--text)}
.cov-item.hit .foot b{color:var(--high)}
.cov-title{display:flex;justify-content:space-between;gap:10px;margin:22px 0 10px;font-size:15px}
.cov-title:first-child{margin-top:0}

table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12.5px;text-transform:uppercase;letter-spacing:.05em}
.table-wrap{overflow:auto}
.note{display:flex;gap:12px;align-items:flex-start;padding:14px 16px;border-radius:12px;background:var(--accent-soft);color:var(--text);font-size:14px}
.note svg{width:18px;height:18px;flex:none;color:var(--accent);margin-top:2px}
footer{border-top:1px solid var(--border);padding:24px 0 40px;color:var(--muted);font-size:13px}
footer .wrap{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px}
[hidden]{display:none!important}

@media (max-width:640px){
  .nav-links{display:none}
  .hero{padding:40px 0 56px}
  .finding>summary{grid-template-columns:1fr}
  .f-side{flex-direction:row;align-items:center;justify-content:space-between}
  .bar-row{grid-template-columns:minmax(80px,40%) 1fr 30px}
}
@media print{
  .nav,.toolbar,.theme-btn{display:none!important}
  .hero{background:#1e1b4b!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .finding{break-inside:avoid}
  .kpis{margin-top:16px}
}
"""

SCRIPT = """
(function(){
  var root=document.documentElement;
  try{var saved=localStorage.getItem('vm-theme');if(saved)root.setAttribute('data-theme',saved);}catch(e){}
  var btn=document.getElementById('theme');
  if(btn)btn.addEventListener('click',function(){
    var dark=root.getAttribute('data-theme')==='dark'||(!root.getAttribute('data-theme')&&matchMedia('(prefers-color-scheme: dark)').matches);
    var next=dark?'light':'dark';root.setAttribute('data-theme',next);
    try{localStorage.setItem('vm-theme',next);}catch(e){}
  });
  var cards=[].slice.call(document.querySelectorAll('.finding'));
  var groups=[].slice.call(document.querySelectorAll('.svc-group'));
  var q=document.getElementById('q'),svc=document.getElementById('svc'),std=document.getElementById('std');
  var chips=[].slice.call(document.querySelectorAll('.chip[data-sev]'));
  var counter=document.getElementById('shown'),pcounter=document.getElementById('pshown'),none=document.getElementById('no-match');
  var pendingBox=document.getElementById('pendientes');
  var sev=null;
  function apply(){
    var text=(q&&q.value||'').trim().toLowerCase(),s=svc&&svc.value,k=std&&std.value,shown=0,pshown=0,total=0;
    cards.forEach(function(c){
      var isPending=!!c.closest('.pending');
      var ok=(isPending||!sev||c.dataset.severity===sev)&&(!s||c.dataset.service===s)&&(!k||c.dataset.labels.indexOf(k)!==-1)&&(!text||c.dataset.text.indexOf(text)!==-1);
      c.hidden=!ok;
      if(isPending){if(ok)pshown++;}else{total++;if(ok)shown++;}
    });
    groups.forEach(function(g){g.hidden=!g.querySelector('.finding:not([hidden])');});
    if(counter)counter.textContent=shown;
    if(pcounter)pcounter.textContent=pshown;
    if(none)none.hidden=shown!==0||!total;
  }
  chips.forEach(function(c){c.addEventListener('click',function(){
    var v=c.dataset.sev||null;sev=(sev===v||!v)?null:v;
    chips.forEach(function(o){o.setAttribute('aria-pressed',String((o.dataset.sev||null)===sev));});apply();
  });});
  [q,svc,std].forEach(function(el){if(el)el.addEventListener('input',apply);});
  var exp=document.getElementById('expand');
  if(exp)exp.addEventListener('click',function(){
    var open=exp.dataset.open!=='1';exp.dataset.open=open?'1':'0';exp.textContent=open?'Contraer todo':'Expandir todo';
    cards.forEach(function(c){if(!c.hidden&&!c.closest('.pending'))c.open=open;});
  });
  window.addEventListener('beforeprint',function(){cards.forEach(function(c){if(!c.closest('.pending'))c.open=true;});});
})();
"""

ICONS = {
    "shield": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>',
    "search": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
    "chev": '<svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>',
    "info": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>',
    "check": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m8 12 3 3 5-6"/></svg>',
    "theme": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>',
}


def safe(value):
    return escape(str(value))


def sev_class(severity):
    return SEVERITY_CLASS.get(severity, "tbd")


def readable_date(value):
    try:
        moment = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return str(value)
    return moment.strftime("%d/%m/%Y %H:%M UTC")


def bars(counts, css="bar-fill"):
    if not counts:
        return "<p class='muted'>Sin datos.</p>"
    top = max(counts.values()) or 1
    rows = "".join(
        f"<div class='bar-row'><span class='label' title='{safe(name)}'>{safe(name)}</span>"
        f"<div class='bar-track'><div class='{css}' style='width:{value / top * 100:.1f}%'></div></div>"
        f"<span class='v'>{value}</span></div>"
        for name, value in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
    )
    return f"<div class='bars'>{rows}</div>"


def severity_chart(findings):
    counts = Counter(item["severity"] for item in findings)
    total = sum(counts.values())
    if not total:
        return "<p class='muted'>No hay hallazgos que distribuir.</p>"
    order = [name for name in SEVERITIES if counts[name]] + sorted(set(counts) - set(SEVERITIES))
    stack = "".join(
        f"<span class='sev-{sev_class(name)}' style='width:{counts[name] / total * 100:.2f}%' "
        f"title='{safe(name)}: {counts[name]}'></span>"
        for name in order
    )
    legend = "".join(
        f"<span><i class='sev-{sev_class(name)}'></i>{safe(name)} <b>{counts[name]}</b> "
        f"<span class='muted'>({counts[name] / total:.0%})</span></span>"
        for name in order
    )
    return f"<div class='stack' role='img' aria-label='Distribución por severidad'>{stack}</div><div class='legend'>{legend}</div>"


def finding_card(item, names):
    cls = sev_class(item["severity"])
    location = f"{item['file']}:{item['line']}"
    if item["end_line"] != item["line"]:
        location += f"–{item['end_line']}"
    labels = item["labels"]
    tags = "".join(f"<span class='tag' title='{safe(names.get(label, label))}'>{safe(label)}</span>" for label in labels)
    if not labels:
        tags = "<span class='tag'>Pendiente de revisión</span>"
    tags += "".join(f"<span class='tag cwe'>{safe(cwe)}</span>" for cwe in item["cwe"])
    evidence = "".join(
        f"<li>{safe(value['description'])} <span class='ev-lines'>· línea{'s' if len(value['lines']) > 1 else ''} "
        f"{safe(', '.join(map(str, value['lines'])))}</span></li>"
        for value in item["evidence"]
    ) or "<li class='muted'>Sin evidencias registradas.</li>"
    remediation = "".join(f"<li>{safe(value)}</li>" for value in item["remediation"])
    scores = sorted(item.get("label_scores", {}).items(), key=lambda pair: -pair[1])[:5]
    score_rows = "".join(
        f"<div class='bar-row'><span class='label' title='{safe(names.get(label, label))}'>{safe(label)}</span>"
        f"<div class='bar-track'><div class='bar-fill' style='width:{score * 100:.1f}%'></div></div>"
        f"<span class='v'>{score:.0%}</span></div>"
        for label, score in scores
    )
    search_text = " ".join([
        item["id"], item["service"], item["file"], item["description"], item["language"], " ".join(labels),
        " ".join(item["cwe"]), " ".join(names.get(label, "") for label in labels),
    ]).lower()
    category_names = "".join(f"<li><b>{safe(label)}</b> · {safe(names.get(label, label))}</li>" for label in labels)
    return f"""<details class="finding {cls}" data-severity="{safe(item['severity'])}" data-service="{safe(item['service'])}" data-labels="{safe(' '.join(labels))}" data-text="{safe(search_text)}">
<summary>
  <div>
    <div class="f-title">{safe(item['description'])}</div>
    <div class="f-meta"><span class="mono">{safe(item['id'])}</span><span>{safe(item['service'])}</span><code>{safe(location)}</code><span>{safe(item['language'])}</span></div>
    <div class="f-tags">{tags}</div>
  </div>
  <div class="f-side">
    <span class="badge {cls}">{safe(item['severity'])}</span>
    <span class="conf" title="Puntaje del clasificador">Confianza <span class="bar-track"><span class="bar-fill" style="display:block;width:{item['confidence'] * 100:.1f}%"></span></span>{item['confidence']:.0%}</span>
    {ICONS['chev']}
  </div>
</summary>
<div class="f-body">
  <div><h4>Evidencias</h4><ul>{evidence}</ul></div>
  <div><h4>Remediación sugerida</h4><ul>{remediation or "<li class='muted'>Por determinar.</li>"}</ul></div>
  <div><h4>Por qué esta severidad</h4><p>{safe(item['severity_rationale'])}</p>
    <dl class="kv" style="margin-top:12px"><dt>Estado</dt><dd>{safe(item['verification'])}</dd><dt>CWE</dt><dd>{safe(', '.join(item['cwe']) or 'Por determinar')}</dd></dl></div>
  <div><h4>Categorías OWASP</h4><ul>{category_names or "<li class='muted'>Sin categoría asignada.</li>"}</ul></div>
  {f'<div><h4>Puntajes del modelo</h4><div class="bars">{score_rows}</div></div>' if score_rows else ''}
</div>
</details>"""


def service_groups(items, names):
    by_service = {}
    for item in items:
        by_service.setdefault(item["service"], []).append(item)
    rank = {name: index for index, name in enumerate(SEVERITIES)}
    return "".join(
        f"<div class='svc-group'><h3>{safe(service)} <span class='n'>{len(group)} hallazgo{'s' if len(group) != 1 else ''}</span></h3>"
        "<div class='findings'>" + "".join(
            finding_card(item, names)
            for item in sorted(group, key=lambda f: (rank.get(f["severity"], 99), -f["confidence"], f["file"], f["line"]))
        ) + "</div></div>"
        for service, group in sorted(by_service.items())
    )


def findings_section(report, names):
    findings = report["findings"]
    if not findings:
        return (f"<div class='panel empty'>{ICONS['check']}<h3>Sin hallazgos potenciales</h3>"
                "<p>El análisis no encontró patrones de riesgo en los archivos revisados.</p></div>")
    classified = [item for item in findings if item["labels"]]
    pending = [item for item in findings if not item["labels"]]
    present = Counter(item["severity"] for item in classified)
    chips = "<button class='chip' type='button' data-sev='' aria-pressed='true'>Todas</button>" + "".join(
        f"<button class='chip' type='button' data-sev='{safe(name)}' aria-pressed='false'>{safe(name)} · {present[name]}</button>"
        for name in [n for n in SEVERITIES if present[n]] + sorted(set(present) - set(SEVERITIES))
    )
    services = "".join(
        f"<option value='{safe(name)}'>{safe(name)}</option>" for name in sorted({item["service"] for item in findings})
    )
    standards = []
    if any(label.startswith("A") and not label.startswith("API") for f in classified for label in f["labels"]):
        standards.append((":2025", "OWASP Top 10:2025"))
    if any(label.startswith("API") for f in classified for label in f["labels"]):
        standards.append((":2023", "OWASP API 2023"))
    std_options = "".join(f"<option value='{safe(value)}'>{safe(label)}</option>" for value, label in standards)
    main = service_groups(classified, names) if classified else (
        f"<div class='panel empty'>{ICONS['check']}<h3>Sin hallazgos clasificados</h3>"
        "<p>El modelo no asignó ninguna categoría OWASP con suficiente confianza. Revisa los pendientes más abajo.</p></div>"
    )
    review = ""
    if pending:
        review = f"""<details class="pending" id="pendientes">
<summary><div><h3>Pendientes de revisión <span class="pending-count"><b id="pshown">{len(pending)}</b> de {len(pending)}</span></h3>
<p class="muted">Líneas con alguna señal sospechosa en las que el modelo no alcanzó la confianza para asignar una categoría OWASP.
Suelen ser falsos positivos (nombres de paquetes, imports, scripts de desarrollo), pero conviene revisarlos a mano.</p></div>{ICONS['chev']}</summary>
<div class="pending-body">{service_groups(pending, names)}</div>
</details>"""
    return f"""<div class="toolbar">
  <label class="search">{ICONS['search']}<input id="q" type="search" placeholder="Buscar por archivo, ID, CWE, categoría…" aria-label="Buscar hallazgos"></label>
  <select id="svc" aria-label="Filtrar por microservicio"><option value="">Todos los servicios</option>{services}</select>
  <select id="std" aria-label="Filtrar por estándar"><option value="">Todos los estándares</option>{std_options}</select>
  <button class="chip" id="expand" type="button">Expandir todo</button>
</div>
<div class="toolbar"><div class="chips" role="group" aria-label="Filtrar por severidad">{chips}</div></div>
<p class="count-line">Mostrando <b id="shown">{len(classified)}</b> de {len(classified)} hallazgos clasificados · haz clic en una tarjeta para ver el detalle.</p>
{main}
<div class="panel empty" id="no-match" hidden><p>Ningún hallazgo clasificado coincide con los filtros.</p></div>
{review}"""


def coverage_section(report, totals):
    blocks = []
    groups = (("Top 10:2025", lambda i: not i.startswith("API"), "OWASP Top 10:2025 · Web"),
              ("API 2023", lambda i: i.startswith("API"), "OWASP API Security Top 10:2023"))
    for _, test, title in groups:
        items = [item for item in report["catalog"] if test(item["id"])]
        if not items:
            continue
        evaluated = sum(item["status"] == "Evaluada" for item in items)
        tiles = "".join(
            f"<div class='cov-item{' hit' if totals.get(item['id']) else ''}{' off' if item['status'] != 'Evaluada' else ''}'>"
            f"<span class='id'>{safe(item['id'])}</span><span class='name'>{safe(item['name'])}</span>"
            f"<span class='foot'><span>{safe(item['status'])}</span><b>{totals.get(item['id'], 0)}</b></span></div>"
            for item in items
        )
        blocks.append(f"<div class='cov-title'><h3>{safe(title)}</h3><span class='muted'>{evaluated} de {len(items)} evaluadas</span></div><div class='cov'>{tiles}</div>")
    return "".join(blocks) or "<p class='muted'>Sin estándares seleccionados.</p>"


def html_report(report):
    summary = report["summary"]
    findings = report["findings"]
    names = {item["id"]: item["name"] for item in report["catalog"]}
    classified = [item for item in findings if item["labels"]]
    severity_counts = Counter(item["severity"] for item in classified)
    totals = Counter(label for item in classified for label in item["labels"])
    per_service = Counter(item["service"] for item in classified)

    kpis = "".join(
        f"<div class='kpi {cls}'><strong>{value}</strong><span>{label}</span></div>"
        for value, label, cls in (
            (summary["classified"], "Hallazgos clasificados", "accent"),
            (severity_counts.get("Crítica", 0) + severity_counts.get("Alta", 0), "Severidad alta", "high"),
            (severity_counts.get("Media", 0), "Severidad media", "med"),
            (summary["services"], "Microservicios", ""),
            (summary["files_analyzed"], "Archivos analizados", ""),
            (summary["pending_review"], "Pendientes de revisión", ""),
        )
    )
    standards = "".join(
        f"<span class='pill'>{safe(STANDARD_INFO.get(name, (name, ''))[0])}</span>" for name in report["standards"]
    )
    services = "".join(
        f"""<div class="panel svc"><div class="svc-top"><div><h3>{safe(item['name'])}</h3><span class="path mono">{safe(item['path'] or '.')}</span></div>
<span class="svc-count{' has' if per_service.get(item['name']) else ''}">{per_service.get(item['name'], 0)} clasificado{'s' if per_service.get(item['name'], 0) != 1 else ''}</span></div>
<div class="tech">{''.join(f'<span>{safe(t)}</span>' for t in item['technologies']) or '<span>Sin identificar</span>'}</div>
<span class="muted" style="font-size:13px">Descubierto por: {safe(item['source'])}</span></div>"""
        for item in report["services"]
    ) or "<div class='panel'><p class='muted'>No se identificaron microservicios; los archivos se analizaron como configuración raíz.</p></div>"
    skipped = ""
    if report["skipped_files"]:
        rows = "".join(f"<tr><td><code>{safe(item['file'])}</code></td><td>{safe(item['reason'])}</td></tr>" for item in report["skipped_files"])
        skipped = f"""<section class="block" id="omitidos"><div class="block-head"><h2>Archivos omitidos</h2>
<p>Archivos que no pudieron leerse y por tanto no se analizaron.</p></div>
<div class="panel table-wrap"><table><thead><tr><th>Archivo</th><th>Motivo</th></tr></thead><tbody>{rows}</tbody></table></div></section>"""
    project = safe(report["project"])
    date = safe(readable_date(report["generated_at"]))
    model = report["model"]
    return f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>VulnMiner · {project}</title>
<style>{STYLE}</style>
</head>
<body>
<nav class="nav"><div class="wrap">
  <span class="brand">{ICONS['shield']}VulnMiner</span>
  <div class="nav-links"><a href="#resumen">Resumen</a><a href="#hallazgos">Hallazgos</a><a href="#servicios">Microservicios</a><a href="#cobertura">Cobertura OWASP</a></div>
  <button class="theme-btn" id="theme" type="button" aria-label="Cambiar tema">{ICONS['theme']}</button>
</div></nav>

<header class="hero"><div class="wrap">
  <span class="eyebrow"><span class="dot"></span>Reporte de análisis estático</span>
  <h1>{project}</h1>
  <p class="lead">VulnMiner recorrió el código y la configuración de este repositorio de microservicios
  (Java, Python, JavaScript y TypeScript) en busca de patrones asociados a vulnerabilidades, y un clasificador
  supervisado los asignó a categorías OWASP. Aquí tienes lo que encontró: dónde está cada hallazgo,
  por qué se marcó, qué tan grave podría ser y cómo corregirlo.</p>
  <div class="hero-meta">{standards}<span class="pill">Generado {date}</span><span class="pill">Modelo: {safe(model['algorithm'])}</span></div>
  <div class="steps">
    <div class="step"><b><span class="n">1</span>Inventario</b><p>Detecta los microservicios por Compose y manifiestos (package.json, pom.xml, pyproject…).</p></div>
    <div class="step"><b><span class="n">2</span>Señales estáticas</b><p>Busca patrones de riesgo en código y configuración: secretos, depuración, consultas, errores…</p></div>
    <div class="step"><b><span class="n">3</span>Clasificación</b><p>El modelo asigna categorías OWASP, una confianza y una severidad estimada a cada hallazgo.</p></div>
  </div>
</div></header>

<main class="wrap">
  <section class="kpis" id="resumen" aria-label="Indicadores">{kpis}</section>

  <section class="block">
    <div class="grid-3">
      <div class="panel"><h3>Distribución por severidad</h3>{severity_chart(classified)}</div>
      <div class="panel"><h3>Clasificados por microservicio</h3>{bars(dict(per_service))}</div>
      <div class="panel"><h3>Archivos por tipo</h3>{bars(summary['files_by_language'])}</div>
    </div>
  </section>

  <section class="block" id="hallazgos">
    <div class="block-head"><h2>Hallazgos</h2>
      <p>Hallazgos a los que el modelo asignó una categoría OWASP. Abre cada tarjeta para ver la evidencia, la remediación sugerida y los puntajes del modelo. Los dudosos están al final, en «Pendientes de revisión».</p></div>
    <div class="note" style="margin-bottom:16px">{ICONS['info']}<p>Todos los hallazgos son <b>potenciales</b> y requieren verificación manual. {safe(model['confidence'])}</p></div>
    {findings_section(report, names)}
  </section>

  <section class="block" id="servicios">
    <div class="block-head"><h2>Microservicios</h2><p>Servicios identificados en el repositorio y sus tecnologías.</p></div>
    <div class="grid-3">{services}</div>
  </section>

  <section class="block" id="cobertura">
    <div class="block-head"><h2>Cobertura OWASP</h2>
      <p>Categorías que el modelo sabe evaluar y cuántos hallazgos cayeron en cada una. Las atenuadas no están cubiertas por el modelo actual.</p></div>
    <div class="panel">{coverage_section(report, totals)}</div>
  </section>
  {skipped}
</main>

<footer><div class="wrap"><span>VulnMiner · Laboratorio de Desarrollo de Software Seguro</span>
<span class="mono" title="SHA-256 del modelo">modelo {safe(model['sha256'][:12])}…</span></div></footer>
<script>{SCRIPT}</script>
</body>
</html>"""


def save_reports(report, directory, formats):
    paths = []
    for kind in formats:
        path = directory / f"analisis.{kind}"
        if kind == "json":
            write_json(path, report)
        else:
            write_text(path, html_report(report))
        paths.append(path)
    return paths
