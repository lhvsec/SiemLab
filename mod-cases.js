/* ============================================================
   SOC-SIM // mod-cases.js — Gestão de incidentes correlacionados
   ============================================================ */
'use strict';
(function () {

let selectedInc = null;

function alertsOf(inc) { return inc.alerts.map(id => CASES.find(c => c.id === id)).filter(Boolean); }

function renderList() {
  return INCIDENTS.map(inc => {
    const phase = incPhase(inc.id);
    const closed = phase >= IR_PHASES.length - 1;
    return `<div class="inc-item ${inc.id === selectedInc ? 'active' : ''} ${closed ? 'closed' : ''}" data-id="${inc.id}">
      <div class="qi-top"><div class="qi-left"><span class="sev-dot ${inc.severity}"></span><span class="qi-id">${inc.id}</span></div><span class="status-pill ${closed ? 'closed' : 'progress'}">${IR_PHASES[phase]}</span></div>
      <div class="qi-title">${esc(inc.title)}</div>
      <div class="qi-meta"><span>${inc.alerts.length} alertas</span><span>·</span><span>${esc(inc.severity)}</span></div>
    </div>`;
  }).join('');
}

function renderDetail() {
  const inc = INCIDENTS.find(i => i.id === selectedInc);
  if (!inc) return `<div class="empty-state">
    <svg class="es-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>
    <div class="es-t">Selecione um incidente</div>
    <div class="es-s">Incidentes agrupam alertas correlacionados em uma única investigação. Acompanhe o ciclo de resposta de cada um.</div></div>`;

  const phase = incPhase(inc.id);
  const steps = IR_PHASES.map((p, i) => `<div class="step ${i < phase ? 'done' : ''} ${i === phase ? 'cur' : ''}"><span class="step-dot">${i < phase ? '✓' : i + 1}</span><span class="step-lab">${p}</span></div>`).join('<div class="step-line"></div>');
  const chain = inc.chain.map((s, i) => `<div class="chain-step"><span class="chain-n">${i + 1}</span>${esc(s)}</div>`).join('<span class="chain-arrow">→</span>');
  const alerts = alertsOf(inc).map(c => `<div class="linked-alert" data-id="${c.id}">
      <span class="sev-dot ${c.severity}"></span>
      <div class="la-body"><div class="la-title">${esc(c.title)}</div><div class="la-meta">${c.id} · ${esc(c.host)} · ${esc(c.category)}</div></div>
      <span class="la-go">abrir →</span></div>`).join('');

  // timeline agregada dos alertas vinculados
  const evs = [];
  alertsOf(inc).forEach(c => c.rawLog.split('\n').filter(l => l.trim()).forEach(line => {
    const ts = (line.match(/(\d{4}-\d{2}-\d{2}T[\d:.]+Z?)/) || [])[1];
    if (ts) evs.push({ ts, c: c.id, text: line.replace(/^\s*\[[^\]]+\]\s*/, '').replace(/\d{4}-\d{2}-\d{2}T[\d:.]+Z?\s*/, '').slice(0, 110) });
  }));
  evs.sort((a, b) => (a.ts < b.ts ? -1 : 1));
  const tl = evs.slice(0, 12).map(e => `<div class="tl-item"><span class="tl-time">${esc(e.ts)}</span><span class="tl-src">${e.c}</span><div class="tl-text">${esc(e.text)}</div></div>`).join('');

  const atFinal = phase >= IR_PHASES.length - 1;
  return `<div class="detail-scroll">
    <div class="d-head">
      <div class="dh-top"><span class="sev-badge ${inc.severity}">${inc.severity}</span><span class="dh-id">${inc.id}</span><span class="status-pill ${atFinal ? 'closed' : 'progress'} dh-status">${IR_PHASES[phase]}</span></div>
      <h1>${esc(inc.title)}</h1>
      <div class="dh-desc">${esc(inc.summary)}</div>
    </div>
    <div class="d-body">
      <div class="sec"><h3>Ciclo de resposta a incidente (NIST)</h3><div class="ir-steps">${steps}</div>
        <div class="ir-actions">
          <button class="ghost-btn" id="incBack" ${phase === 0 ? 'disabled' : ''}>← Fase anterior</button>
          <button class="submit-btn ir-adv" id="incAdv" ${atFinal ? 'disabled' : ''}>${atFinal ? 'Incidente fechado' : 'Avançar para ' + IR_PHASES[phase + 1] + ' →'}</button>
        </div>
      </div>
      <div class="sec"><h3>Cadeia do ataque</h3><div class="kill-chain">${chain}</div></div>
      <div class="sec"><h3>Alertas correlacionados <span class="tab-badge">${inc.alerts.length}</span></h3><div class="linked-list">${alerts}</div></div>
      <div class="sec"><h3>Timeline consolidada</h3><div class="timeline">${tl}</div></div>
      <div class="sec"><h3>Notas do caso</h3>
        <textarea class="notes" id="incNotes" placeholder="Registre ações tomadas, evidências coletadas, hand-off para N2…">${esc(incNotes(inc.id))}</textarea>
        <button class="ghost-btn" id="incSave" style="margin-top:8px">Salvar notas</button>
      </div>
    </div></div>`;
}

function paint(el) {
  el.innerHTML = `
    <div class="mod-head">
      <div><h1 class="mh-title">Gestão de incidentes</h1><div class="mh-sub">Alertas correlacionados agrupados em casos investigáveis</div></div>
      <div class="mh-pills"><span class="mh-pill">${INCIDENTS.length} incidentes</span></div>
    </div>
    <div class="board">
      <aside class="queue"><div class="queue-top"><div class="qt-row"><h2>Incidentes</h2><span class="qcount">${INCIDENTS.length}</span></div></div>
        <div class="queue-list" id="incList">${renderList()}</div></aside>
      <section class="detail" id="incDetail">${renderDetail()}</section>
    </div>`;
  wire(el);
}

function wire(el) {
  $all('#incList .inc-item', el).forEach(it => it.onclick = () => { selectedInc = it.dataset.id; refresh(el); });
  const d = $('#incDetail', el); if (!d) return;
  $all('.linked-alert', d).forEach(a => a.onclick = () => window.openAlert(a.dataset.id));
  const adv = $('#incAdv', d), back = $('#incBack', d), save = $('#incSave', d), notes = $('#incNotes', d);
  if (adv) adv.onclick = () => { const p = incPhase(selectedInc); if (p < IR_PHASES.length - 1) { state.caseState[selectedInc] = { phase: p + 1, notes: incNotes(selectedInc) }; save_(); toast('good', 'Fase avançada', `${selectedInc} → ${IR_PHASES[p + 1]}`); refresh(el); } };
  if (back) back.onclick = () => { const p = incPhase(selectedInc); if (p > 0) { state.caseState[selectedInc] = { phase: p - 1, notes: incNotes(selectedInc) }; save_(); refresh(el); } };
  if (save) save.onclick = () => { state.caseState[selectedInc] = { phase: incPhase(selectedInc), notes: notes.value }; save_(); toast('', 'Notas salvas', selectedInc); };
}
function save_() { save(); }
function refresh(el) { $('#incList', el).innerHTML = renderList(); $('#incDetail', el).innerHTML = renderDetail(); wire(el); }

registerModule('cases', { title: 'Casos', render(el) { paint(el); } });

})();
