/* ============================================================
   SOC-SIM // core.js
   Estado, persistência, helpers de tempo/SLA, IOCs, índice de
   eventos, telemetria de ambiente e roteador de módulos.
   ============================================================ */
'use strict';

const STORAGE_KEY = 'socsim_state_v3';
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const SLA_MIN = { critical: 15, high: 60, medium: 240, low: 1440 };

const VERDICT_LABELS = {
  true_positive:  '⚠ True Positive — ameaça real',
  false_positive: '○ False Positive — não é ameaça',
  needs_more_info:'? Precisa de mais informação',
};

const ACCENTS = {
  azure:   { a: '#4EA8FF', a2: '#2E7FE0', dim: '#14375E', glow: 'rgba(78,168,255,.45)' },
  emerald: { a: '#36D399', a2: '#21A878', dim: '#0E3A2B', glow: 'rgba(54,211,153,.45)' },
  amber:   { a: '#FFB13D', a2: '#E08A1E', dim: '#3A2A0C', glow: 'rgba(255,177,61,.45)' },
  violet:  { a: '#A88BFF', a2: '#7E5CE0', dim: '#2C2150', glow: 'rgba(168,139,255,.45)' },
};

/* ---------- STATE ---------- */
let state = {
  module: 'alerts',
  // alerts
  selectedId: null, resolved: {}, inProgress: {}, selectedVerdict: null,
  filterSev: 'all', filterStatus: 'all', search: '', sort: 'sev', activeTab: 'overview',
  // cases / incidents
  caseState: {},
  // settings
  settings: { analystName: 'Analista N1', freshTimestamps: false, reduceMotion: false, epsSim: true, accent: 'azure' },
};

function save() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({
      module: state.module,
      resolved: state.resolved, inProgress: state.inProgress,
      caseState: state.caseState, settings: state.settings,
    }));
  } catch (e) {}
}
function load() {
  try {
    const d = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
    if (d.resolved) state.resolved = d.resolved;
    if (d.inProgress) state.inProgress = d.inProgress;
    if (d.caseState) state.caseState = d.caseState;
    if (d.settings) Object.assign(state.settings, d.settings);
    if (d.module) state.module = d.module;
  } catch (e) {}
}

/* ---------- HELPERS ---------- */
function $(s, root) { return (root || document).querySelector(s); }
function $all(s, root) { return [...(root || document).querySelectorAll(s)]; }
function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

/* ---------- TEMPO / SLA ---------- */
let ORIG_MIN = 0, ORIG_MAX = 0, SYN_BASE = 0;
const PAGE_LOADED = Date.now();
function parseTs(s) { return new Date(s.replace(' ', 'T') + 'Z').getTime(); }
function computeTimeBounds() {
  const ts = CASES.map(c => parseTs(c.timestamp));
  ORIG_MIN = Math.min(...ts); ORIG_MAX = Math.max(...ts);
  SYN_BASE = ORIG_MAX + 8 * 60000;
}
// epoch do alerta, respeitando o modo "fresh" das configurações
function caseEpoch(c) {
  const o = parseTs(c.timestamp);
  if (!state.settings.freshTimestamps) return o;
  const span = ORIG_MAX - ORIG_MIN || 1;
  const now = Date.now();
  const newStart = now - 6 * 3600000, newEnd = now - 3 * 60000;
  return newStart + ((o - ORIG_MIN) / span) * (newEnd - newStart);
}
function labNow() {
  return state.settings.freshTimestamps ? Date.now() : SYN_BASE + (Date.now() - PAGE_LOADED);
}
function fmtTs(ep) { return new Date(ep).toISOString().replace('T', ' ').split('.')[0]; }
function caseTsStr(c) { return fmtTs(caseEpoch(c)); }
function ageMinutes(c) { return Math.max(0, Math.floor((labNow() - caseEpoch(c)) / 60000)); }
function fmtAge(min) {
  if (min < 60) return min + 'm';
  const h = Math.floor(min / 60), m = min % 60;
  if (h < 24) return h + 'h' + (m ? ' ' + m + 'm' : '');
  return Math.floor(h / 24) + 'd ' + (h % 24) + 'h';
}
function slaBreached(c) { return ageMinutes(c) > (SLA_MIN[c.severity] || 240); }
function statusOf(id) {
  if (state.resolved[id]) return 'closed';
  if (state.inProgress[id]) return 'progress';
  return 'new';
}

/* ============================================================
   ÍNDICE DE EVENTOS (Threat Hunt) e IOCs (Intel)
   ============================================================ */
const NOISE_EVENTS = [
  '[Auth] user=m.santos logon=success src=10.20.4.11 type=interactive',
  '[DNS] query=updates.windows.com verdict=clean cat=software_update',
  '[Proxy] host=WKS-HR-0007 url=portal.rh.empresa.com.br action=allowed',
  '[EDR] host=WKS-DEV-0021 process=Code.exe parent=explorer.exe verdict=clean',
  '[Firewall] src=10.20.0.0/16 dst=8.8.8.8 port=53 action=allow',
  '[EDR] host=SRV-APP-02 event=heartbeat status=healthy agent=4.7.1',
  '[Auth] user=svc_backup logon=success type=service src=10.10.0.9',
  '[NetFlow] src=SRV-DB-01 dst=SRV-APP-02 port=5432 bytes=14kb verdict=normal',
  '[Proxy] host=WKS-MKT-0019 url=analytics.google.com action=allowed',
  '[DNS] query=ntp.br verdict=clean cat=infrastructure',
];

let EVENT_INDEX = null;
function buildEventIndex() {
  if (EVENT_INDEX) return EVENT_INDEX;
  const events = [];
  CASES.forEach(c => {
    c.rawLog.split('\n').forEach((line, i) => {
      if (!line.trim()) return;
      const source = (line.match(/^\s*\[([^\]]+)\]/) || [])[1] || 'log';
      const ts = (line.match(/(\d{4}-\d{2}-\d{2}T[\d:.]+Z?)/) || [])[1] || c.timestamp;
      const host = (line.match(/host=([^\s]+)/) || [])[1] || c.host;
      events.push({ ts, source, host, raw: line.trim(), caseId: c.id, severity: c.severity, verdict: c.correctVerdict, benign: false });
    });
  });
  // ruído benigno distribuído no tempo
  for (let i = 0; i < 40; i++) {
    const tpl = NOISE_EVENTS[i % NOISE_EVENTS.length];
    const source = (tpl.match(/^\[([^\]]+)\]/) || [])[1];
    const host = (tpl.match(/host=([^\s]+)/) || [])[1] || '—';
    const ep = ORIG_MIN + Math.random() * (ORIG_MAX - ORIG_MIN);
    events.push({ ts: fmtTs(ep).replace(' ', 'T') + 'Z', source, host, raw: tpl, caseId: null, severity: 'info', verdict: null, benign: true });
  }
  events.sort((a, b) => (a.ts < b.ts ? 1 : -1));
  EVENT_INDEX = events;
  return events;
}

// enriquecimento curado de IOCs claramente maliciosos/benignos
const IOC_ENRICH = {
  '185.220.101.47': { verdict: 'malicious', type: 'ipv4', threat: 'Nó de saída TOR / infraestrutura C2', note: 'Destino de beaconing após execução de macro. Geolocalização: RU.', alert: 'ALT-10231' },
  '203.0.113.55': { verdict: 'suspicious', type: 'ipv4', threat: 'IP de envio de phishing', note: 'Associado a domínio registrado há 4 dias.', alert: 'ALT-10231' },
  '4e2f1a9c8b3d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f': { verdict: 'malicious', type: 'sha256', threat: 'Trojan.Downloader', note: '38/70 engines no VirusTotal. Anexo Fatura_88213.xlsm.', alert: 'ALT-10231' },
  '45.155.205.233': { verdict: 'malicious', type: 'ipv4', threat: 'Origem de brute force RDP', note: '212 tentativas em 6 min contra o DC. Geolocalização: RU.', alert: 'ALT-10298' },
  'cdn-analytics-edge.net': { verdict: 'malicious', type: 'domain', threat: 'Domínio C2 (disfarçado de CDN)', note: 'Registrado há 11 dias. Beaconing a cada ~60s.', alert: 'ALT-10555' },
  '45.142.214.88': { verdict: 'malicious', type: 'ipv4', threat: 'Servidor C2', note: 'Destino das conexões periódicas de baixo volume.', alert: 'ALT-10555' },
  'mailchimp-campaigns.net': { verdict: 'benign', type: 'domain', threat: 'Plataforma de e-mail marketing legítima', note: 'SPF fail é esperado; DKIM/DMARC pass. Falso positivo.', alert: 'ALT-10245' },
  'mandrillapp.com': { verdict: 'benign', type: 'domain', threat: 'Infraestrutura Mailchimp/Mandrill', note: 'URL escaneada e categorizada como plataforma de negócio.', alert: 'ALT-10245' },
  '187.45.102.18': { verdict: 'benign', type: 'ipv4', threat: 'ISP residencial (São Paulo)', note: 'Usuário esqueceu a senha; mesmo IP e usuário. Falso positivo.', alert: 'ALT-10301' },
};

let IOC_LIST = null;
function buildIocs() {
  if (IOC_LIST) return IOC_LIST;
  const found = new Map(); // value -> {value,type,sources:Set}
  const ipRe = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  const shaRe = /\b[a-f0-9]{64}\b/gi;
  const domRe = /\b(?:[a-z0-9-]+\.)+(?:com|net|br|org|net\.br|com\.br|gov\.br|io)\b/gi;
  function add(value, type, caseId) {
    value = value.toLowerCase();
    if (type === 'ipv4' && /^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(value)) return; // internos
    if (!found.has(value)) found.set(value, { value, type, sources: new Set() });
    if (caseId) found.get(value).sources.add(caseId);
  }
  CASES.forEach(c => {
    const blob = c.rawLog + ' ' + Object.values(c.context).join(' ');
    (blob.match(shaRe) || []).forEach(v => add(v, 'sha256', c.id));
    (blob.match(ipRe) || []).forEach(v => add(v, 'ipv4', c.id));
    (blob.match(domRe) || []).forEach(v => add(v, 'domain', c.id));
  });
  IOC_LIST = [...found.values()].map(o => {
    const e = IOC_ENRICH[o.value];
    return {
      value: o.value, type: o.type,
      verdict: e ? e.verdict : 'unknown',
      threat: e ? e.threat : 'Sem reputação registrada — requer investigação',
      note: e ? e.note : '',
      sources: [...o.sources],
    };
  });
  // ordena: malicious > suspicious > unknown > benign
  const rank = { malicious: 0, suspicious: 1, unknown: 2, benign: 3 };
  IOC_LIST.sort((a, b) => rank[a.verdict] - rank[b.verdict] || a.type.localeCompare(b.type));
  return IOC_LIST;
}

/* ============================================================
   INCIDENTES correlacionados (módulo Casos)
   ============================================================ */
const INCIDENTS = [
  {
    id: 'INC-2026-014', title: 'Comprometimento do Domain Controller', severity: 'critical',
    alerts: ['ALT-10298', 'ALT-10420', 'ALT-10405'],
    summary: 'Cadeia de ataque contra o Active Directory: acesso inicial por brute force RDP, escalonamento para Domain Admins e movimento lateral via PsExec. Ativo crítico comprometido.',
    chain: ['Acesso inicial (RDP brute force)', 'Escalonamento de privilégio', 'Movimento lateral'],
  },
  {
    id: 'INC-2026-015', title: 'Phishing levando a ransomware', severity: 'critical',
    alerts: ['ALT-10231', 'ALT-10515', 'ALT-10330'],
    summary: 'E-mail de phishing com macro maliciosa resultou em execução, persistência via tarefa agendada e, por fim, criptografia em massa de arquivos em servidor de arquivos.',
    chain: ['Phishing / execução', 'Persistência', 'Impacto (ransomware)'],
  },
  {
    id: 'INC-2026-016', title: 'Exploração de aplicação web e C2', severity: 'high',
    alerts: ['ALT-10502', 'ALT-10555'],
    summary: 'Tentativa de SQL Injection na aplicação web seguida de implante de binário não autorizado fazendo beaconing periódico para servidor C2.',
    chain: ['Exploração web (SQLi)', 'Implante / Command & Control'],
  },
  {
    id: 'INC-2026-017', title: 'Conta comprometida e exfiltração de dados', severity: 'high',
    alerts: ['ALT-10448', 'ALT-10377'],
    summary: 'Login com viagem impossível indicando conta comprometida, seguido de transferência volumosa de dados para armazenamento em nuvem desconhecido.',
    chain: ['Comprometimento de conta', 'Exfiltração de dados'],
  },
];
const IR_PHASES = ['Triagem', 'Contenção', 'Erradicação', 'Recuperação', 'Fechado'];
function incPhase(id) { return state.caseState[id]?.phase ?? 0; }
function incNotes(id) { return state.caseState[id]?.notes ?? ''; }

/* ============================================================
   TOASTS
   ============================================================ */
function toast(kind, head, body) {
  const wrap = $('#toasts');
  const t = document.createElement('div');
  t.className = 'toast ' + (kind || '');
  t.innerHTML = `<div class="t-h">${esc(head)}</div><div class="t-b">${esc(body)}</div>`;
  wrap.appendChild(t);
  setTimeout(() => { t.style.animation = 'toastOut .25s ease forwards'; setTimeout(() => t.remove(), 260); }, 3800);
}

/* ============================================================
   TELEMETRIA DE AMBIENTE (topbar + footer)
   ============================================================ */
function startEps() {
  const valEl = $('#epsVal'), canvas = $('#epsSpark'), ctx = canvas.getContext('2d');
  const W = canvas.width, H = canvas.height;
  const data = Array(40).fill(0).map(() => 800 + Math.random() * 400);
  function tick() {
    if (!state.settings.epsSim) { valEl.textContent = '—'; ctx.clearRect(0, 0, W, H); return; }
    data.shift();
    let next = data[data.length - 1] + (Math.random() - 0.5) * 220;
    next = Math.max(600, Math.min(1400, next));
    data.push(next); valEl.textContent = Math.round(next);
    ctx.clearRect(0, 0, W, H);
    const min = Math.min(...data), max = Math.max(...data), range = max - min || 1;
    ctx.beginPath();
    data.forEach((v, i) => {
      const x = (i / (data.length - 1)) * W, y = H - ((v - min) / range) * (H - 4) - 2;
      i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.strokeStyle = getComputedStyle(document.documentElement).getPropertyValue('--accent').trim() || '#4EA8FF';
    ctx.lineWidth = 1.5; ctx.stroke();
    ctx.lineTo(W, H); ctx.lineTo(0, H); ctx.closePath();
    ctx.fillStyle = 'rgba(78,168,255,0.12)'; ctx.fill();
  }
  tick(); setInterval(tick, 1400);
}
function startTail() {
  const el = $('#tailStream'); let buf = [];
  function push() {
    if (state.settings.reduceMotion) return;
    const ts = new Date().toISOString().split('T')[1].split('.')[0];
    const ev = NOISE_EVENTS[Math.floor(Math.random() * NOISE_EVENTS.length)].replace(/^\[[^\]]+\]\s*/, '');
    buf.unshift(`<span class="tl-new">${ts}</span>  ${ev}`);
    if (buf.length > 6) buf.pop();
    el.innerHTML = buf.join('   ·   ');
  }
  push(); setInterval(push, 2600);
}
function startClock() {
  const el = $('#tbClock');
  function tick() { el.textContent = fmtTs(labNow()) + ' UTC'; }
  tick(); setInterval(tick, 1000);
  setInterval(() => { if (state.module === 'alerts' && $('.q-item')) Modules.alerts.refresh && Modules.alerts.refresh(); }, 30000);
}

/* ============================================================
   ROTEADOR
   ============================================================ */
const Modules = {}; // cada módulo registra { title, render(el) }
function registerModule(name, def) { Modules[name] = def; }

function setModule(name) {
  if (!Modules[name]) return;
  state.module = name; save();
  $all('.rail .nav-btn').forEach(b => b.classList.toggle('active', b.dataset.mod === name));
  const view = $('#view');
  view.innerHTML = '';
  Modules[name].render(view);
}

/* ---------- accent ---------- */
function applyAccent() {
  const a = ACCENTS[state.settings.accent] || ACCENTS.azure;
  const r = document.documentElement.style;
  r.setProperty('--accent', a.a); r.setProperty('--accent-2', a.a2);
  r.setProperty('--accent-dim', a.dim); r.setProperty('--accent-glow', a.glow);
}
function applyMotion() {
  document.documentElement.classList.toggle('no-motion', !!state.settings.reduceMotion);
}

/* ============================================================
   KEYBOARD (contextual ao módulo)
   ============================================================ */
function initKeyboard() {
  document.addEventListener('keydown', e => {
    const tag = (e.target.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
      if (e.key === 'Escape') e.target.blur();
      return;
    }
    if (e.key === '/') { e.preventDefault(); const gs = $('#globalSearch'); if (gs) gs.focus(); return; }
    if (state.module === 'alerts' && Modules.alerts.onKey) Modules.alerts.onKey(e);
  });
}

/* ============================================================
   SHELL INIT
   ============================================================ */
function initShell() {
  $('#analystName').textContent = state.settings.analystName;
  $('#analystAv').textContent = state.settings.analystName.replace(/[^A-Za-zÀ-ÿ]/g, '').slice(0, 2).toUpperCase() || 'AN';

  $all('.rail .nav-btn').forEach(b => { b.onclick = () => setModule(b.dataset.mod); });

  const gs = $('#globalSearch');
  gs.oninput = e => {
    if (state.module !== 'alerts') setModule('alerts');
    state.search = e.target.value;
    Modules.alerts.refresh && Modules.alerts.refresh();
    const qs = $('#queueSearch'); if (qs) qs.value = e.target.value;
  };

  $('#resetBtn').onclick = () => {
    if (confirm('Reiniciar o laboratório? Todo o progresso será apagado.')) {
      localStorage.removeItem(STORAGE_KEY); location.reload();
    }
  };
}

function init() {
  computeTimeBounds();
  load();
  applyAccent();
  applyMotion();
  initShell();
  initKeyboard();
  startEps();
  startTail();
  startClock();
  setModule(state.module || 'alerts');
  const crit = CASES.find(c => c.severity === 'critical' && !state.resolved[c.id]);
  if (crit) setTimeout(() => toast('crit', 'Alerta crítico na fila', `${crit.id} · ${crit.title}`), 900);
}
document.addEventListener('DOMContentLoaded', init);
