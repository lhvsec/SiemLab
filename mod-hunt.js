/* ============================================================
   SOC-SIM // mod-hunt.js — Threat Hunting (busca em eventos)
   ============================================================ */
'use strict';
(function () {

const SAVED = [
  { q: 'EventID=4625', d: 'Falhas de autenticação (logon negado)' },
  { q: 'port=3389', d: 'Tráfego RDP' },
  { q: 'wscript', d: 'Execução de script (wscript/cscript)' },
  { q: 'spf=fail', d: 'E-mails que falharam no SPF' },
  { q: 'severity=critical', d: 'Eventos de casos críticos' },
  { q: 'powershell', d: 'Uso de PowerShell' },
];

// parser simples: tokens field=value (AND) + termos livres (substring)
function runQuery(q) {
  const events = buildEventIndex();
  const tokens = (q.match(/(?:[^\s"]+|"[^"]*")+/g) || []).map(t => t.replace(/"/g, ''));
  if (!tokens.length) return events.slice(0, 60);
  return events.filter(ev => tokens.every(tk => {
    const m = tk.match(/^(\w+)=(.+)$/);
    if (m) {
      const f = m[1].toLowerCase(), v = m[2].toLowerCase();
      if (f === 'host') return ev.host.toLowerCase().includes(v);
      if (f === 'source') return ev.source.toLowerCase().includes(v);
      if (f === 'severity') return ev.severity.toLowerCase() === v;
      if (f === 'verdict') return (ev.verdict || '').toLowerCase() === v;
      return ev.raw.toLowerCase().includes(tk.toLowerCase());
    }
    return ev.raw.toLowerCase().includes(tk.toLowerCase());
  }));
}

function highlightRaw(raw) {
  return esc(raw)
    .replace(/([A-Za-z_][\w.\-]*)=("[^"]*"|[^\s]+)/g, '<span class="ln-key">$1</span>=<span class="ln-val">$2</span>')
    .replace(/^(\[[^\]]+\])/, '<span class="ln-src">$1</span>');
}

function resultsHTML(rows, q) {
  if (!rows.length) return `<div class="hunt-empty">Nenhum evento corresponde a <code>${esc(q)}</code>.<br>Tente termos mais amplos ou use os hunts salvos.</div>`;
  const shown = rows.slice(0, 80);
  return `<div class="hunt-count">${rows.length} evento${rows.length !== 1 ? 's' : ''} encontrado${rows.length !== 1 ? 's' : ''}${rows.length > 80 ? ' (exibindo 80)' : ''}</div>
    <div class="hunt-table">
      <div class="ht-head"><div>Timestamp</div><div>Fonte</div><div>Host</div><div>Evento</div><div></div></div>
      ${shown.map(ev => `<div class="ht-row ${ev.benign ? '' : 'flagged'}">
        <div class="ht-ts">${esc(ev.ts)}</div>
        <div class="ht-src">${esc(ev.source)}</div>
        <div class="ht-host">${esc(ev.host)}</div>
        <div class="ht-raw">${highlightRaw(ev.raw)}</div>
        <div class="ht-go">${ev.caseId ? `<span class="ht-link" data-id="${ev.caseId}">${ev.caseId} →</span>` : '<span class="ht-benign">benigno</span>'}</div>
      </div>`).join('')}
    </div>`;
}

function paint(el) {
  el.innerHTML = `
    <div class="mod-head">
      <div><h1 class="mh-title">Threat Hunting</h1><div class="mh-sub">Busca proativa sobre o índice de eventos do ambiente</div></div>
      <div class="mh-pills"><span class="mh-pill">${buildEventIndex().length} eventos indexados</span></div>
    </div>
    <div class="hunt-wrap">
      <div class="hunt-bar">
        <span class="hb-prompt">&gt;</span>
        <input id="huntQ" type="text" placeholder='Ex.: host=SRV-DC-01   ·   EventID=4625   ·   source=EDR   ·   wscript' spellcheck="false">
        <button class="submit-btn hunt-run" id="huntRun">Executar busca</button>
      </div>
      <div class="hunt-saved">
        <span class="hs-lab">Hunts salvos:</span>
        ${SAVED.map(s => `<span class="hs-chip" data-q="${esc(s.q)}" title="${esc(s.d)}">${esc(s.q)}</span>`).join('')}
      </div>
      <div class="hunt-help">Campos: <code>host=</code> <code>source=</code> <code>severity=</code> <code>verdict=</code> · qualquer outro texto vira busca livre · múltiplos termos = E (AND)</div>
      <div class="hunt-results" id="huntRes">${resultsHTML(runQuery(''), '')}</div>
    </div>`;

  const input = $('#huntQ', el), res = $('#huntRes', el);
  function run(q) { input.value = q; const rows = runQuery(q); res.innerHTML = resultsHTML(rows, q); wireLinks(); }
  function wireLinks() { $all('.ht-link', res).forEach(l => l.onclick = () => window.openAlert(l.dataset.id)); }
  $('#huntRun', el).onclick = () => run(input.value);
  input.onkeydown = e => { if (e.key === 'Enter') run(input.value); };
  $all('.hs-chip', el).forEach(ch => ch.onclick = () => run(ch.dataset.q));
  wireLinks();
}

registerModule('hunt', { title: 'Threat Hunt', render(el) { paint(el); } });

})();
