/* ============================================================
   SOC-SIM // mod-intel.js — Threat Intelligence (IOCs)
   ============================================================ */
'use strict';
(function () {

const V_LABEL = { malicious: 'Malicioso', suspicious: 'Suspeito', benign: 'Benigno', unknown: 'Não classificado' };
const T_LABEL = { ipv4: 'IP', sha256: 'Hash', domain: 'Domínio' };

function vClass(v) { return 'v-' + v; }

function row(ioc) {
  const src = ioc.sources.map(s => `<span class="ioc-src" data-id="${s}">${s}</span>`).join(' ');
  return `<div class="ioc-row" data-val="${esc(ioc.value)}">
    <div class="ioc-verdict ${vClass(ioc.verdict)}">${V_LABEL[ioc.verdict]}</div>
    <div class="ioc-type">${T_LABEL[ioc.type] || ioc.type}</div>
    <div class="ioc-value" title="${esc(ioc.value)}">${esc(ioc.value)}</div>
    <div class="ioc-threat">${esc(ioc.threat)}</div>
    <div class="ioc-srcs">${src || '—'}</div>
  </div>`;
}

function lookupCard(val) {
  val = val.trim().toLowerCase();
  if (!val) return '';
  const list = buildIocs();
  let ioc = list.find(i => i.value === val);
  if (!ioc) {
    // tipo heurístico
    let type = 'indicador';
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(val)) type = 'IP';
    else if (/^[a-f0-9]{64}$/.test(val)) type = 'Hash SHA-256';
    else if (/\./.test(val)) type = 'Domínio';
    return `<div class="lookup-card v-unknown">
      <div class="lc-top"><span class="lc-verdict v-unknown">Sem reputação registrada</span><span class="lc-type">${type}</span></div>
      <div class="lc-val">${esc(val)}</div>
      <div class="lc-note">Este indicador não consta na base de inteligência do laboratório. Em produção, você consultaria fontes como VirusTotal, AbuseIPDB ou o feed de TI da empresa antes de concluir.</div>
    </div>`;
  }
  const src = ioc.sources.map(s => `<span class="ioc-src" data-id="${s}">${s} →</span>`).join(' ');
  return `<div class="lookup-card ${vClass(ioc.verdict)}">
    <div class="lc-top"><span class="lc-verdict ${vClass(ioc.verdict)}">${V_LABEL[ioc.verdict]}</span><span class="lc-type">${T_LABEL[ioc.type] || ioc.type}</span></div>
    <div class="lc-val">${esc(ioc.value)}</div>
    <div class="lc-threat">${esc(ioc.threat)}</div>
    ${ioc.note ? `<div class="lc-note">${esc(ioc.note)}</div>` : ''}
    ${ioc.sources.length ? `<div class="lc-srcs">Visto em: ${src}</div>` : ''}
  </div>`;
}

function paint(el) {
  const list = buildIocs();
  const counts = { malicious: 0, suspicious: 0, benign: 0, unknown: 0 };
  list.forEach(i => counts[i.verdict]++);
  el.innerHTML = `
    <div class="mod-head">
      <div><h1 class="mh-title">Threat Intelligence</h1><div class="mh-sub">Indicadores de comprometimento (IOCs) extraídos do ambiente</div></div>
      <div class="mh-pills">
        <span class="mh-pill v-malicious">${counts.malicious} maliciosos</span>
        <span class="mh-pill v-suspicious">${counts.suspicious} suspeitos</span>
        <span class="mh-pill v-benign">${counts.benign} benignos</span>
      </div>
    </div>
    <div class="intel-wrap">
      <div class="lookup">
        <div class="lookup-bar"><span class="ic">⌕</span><input id="iocQ" type="text" placeholder="Consultar um IOC: IP, domínio ou hash SHA-256…" spellcheck="false"></div>
        <div id="lookupRes"></div>
      </div>
      <div class="ioc-table">
        <div class="ioc-head"><div>Veredito</div><div>Tipo</div><div>Indicador</div><div>Ameaça associada</div><div>Origem</div></div>
        <div id="iocBody">${list.map(row).join('')}</div>
      </div>
    </div>`;

  const q = $('#iocQ', el), out = $('#lookupRes', el);
  function wireSrcs(root) { $all('.ioc-src', root).forEach(s => s.onclick = () => window.openAlert(s.dataset.id)); }
  q.oninput = () => { out.innerHTML = lookupCard(q.value); wireSrcs(out); };
  $all('.ioc-row', el).forEach(r => r.onclick = () => { q.value = r.dataset.val; out.innerHTML = lookupCard(r.dataset.val); wireSrcs(out); out.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); });
  wireSrcs(el);
}

registerModule('intel', { title: 'Intel', render(el) { paint(el); } });

})();
