/* ============================================================
   SOC-SIM // mod-alerts.js — Console de triagem de alertas
   ============================================================ */
'use strict';
(function () {

const VIEW = `
  <section class="kpis">
    <div class="kpi"><div class="k-lab">Alertas abertos</div><div class="k-val" id="kOpen">0</div><div class="k-sub">na fila de triagem</div></div>
    <div class="kpi crit"><div class="k-lab">Críticos</div><div class="k-val" id="kCrit">0</div><div class="k-sub">prioridade máxima</div></div>
    <div class="kpi"><div class="k-lab">Em análise</div><div class="k-val" id="kProg">0</div><div class="k-sub">reconhecidos</div></div>
    <div class="kpi"><div class="k-lab">Fechados</div><div class="k-val" id="kClosed">0</div><div class="k-sub">resolvidos no turno</div></div>
    <div class="kpi acc"><div class="k-lab">Acurácia</div><div class="k-val" id="kAcc">—</div><div class="k-sub" id="kAccSub">sem dados</div></div>
    <div class="kpi"><div class="k-lab">Fontes ativas</div><div class="k-val">14</div><div class="k-sub">EDR · FW · DNS · Email</div></div>
  </section>
  <section class="board">
    <aside class="queue">
      <div class="queue-top">
        <div class="qt-row"><h2>Fila de alertas</h2><span class="qcount" id="qcount">—</span></div>
        <div class="queue-search"><span class="ic">⌕</span><input id="queueSearch" type="text" placeholder="Filtrar na fila…" spellcheck="false"></div>
        <div class="filters" id="sevChips">
          <span class="chip on" data-sev="all">Todas</span>
          <span class="chip c-crit" data-sev="critical">Crítico</span>
          <span class="chip c-high" data-sev="high">Alto</span>
          <span class="chip c-med" data-sev="medium">Médio</span>
          <span class="chip c-low" data-sev="low">Baixo</span>
        </div>
        <div class="filters" id="statusChips">
          <span class="chip on" data-status="all">Status: todos</span>
          <span class="chip" data-status="new">Novos</span>
          <span class="chip" data-status="progress">Em análise</span>
          <span class="chip" data-status="closed">Fechados</span>
        </div>
        <div class="sort-row">
          <label>Ordenar</label>
          <select id="sortSelect">
            <option value="sev">Severidade ↓</option>
            <option value="age">Mais antigos</option>
            <option value="recent">Mais recentes</option>
          </select>
        </div>
      </div>
      <div class="queue-list" id="queueList"></div>
    </aside>
    <section class="detail" id="detailCol"></section>
    <aside class="triage" id="triageCol"></aside>
  </section>`;

/* ---------- QUEUE ---------- */
function visibleCases() {
  let list = CASES.slice();
  if (state.filterSev !== 'all') list = list.filter(c => c.severity === state.filterSev);
  if (state.filterStatus !== 'all') list = list.filter(c => statusOf(c.id) === state.filterStatus);
  if (state.search.trim()) {
    const q = state.search.toLowerCase();
    list = list.filter(c => (c.id + ' ' + c.title + ' ' + c.host + ' ' + c.user + ' ' + c.category).toLowerCase().includes(q));
  }
  list.sort((a, b) => {
    if (state.sort === 'sev') return SEV_RANK[b.severity] - SEV_RANK[a.severity] || caseEpoch(b) - caseEpoch(a);
    if (state.sort === 'age') return caseEpoch(a) - caseEpoch(b);
    if (state.sort === 'recent') return caseEpoch(b) - caseEpoch(a);
    return 0;
  });
  return list;
}

function renderQueue() {
  const list = $('#queueList'); if (!list) return;
  const cases = visibleCases();
  const openCount = CASES.filter(c => !state.resolved[c.id]).length;
  $('#qcount').textContent = openCount + ' aberto' + (openCount !== 1 ? 's' : '');
  if (!cases.length) {
    list.innerHTML = `<div class="q-empty">Nenhum alerta corresponde<br>aos filtros atuais.</div>`;
  } else {
    list.innerHTML = cases.map(c => {
      const st = statusOf(c.id), res = state.resolved[c.id];
      const breached = st !== 'closed' && slaBreached(c);
      const vb = res ? `<div class="qi-verdict ${res.correct ? 'correct' : 'incorrect'}">${res.correct ? '✓ avaliado ok' : '✕ revisar racional'}</div>` : '';
      const stTxt = st === 'new' ? 'novo' : st === 'progress' ? 'em análise' : 'fechado';
      return `<div class="q-item ${c.id === state.selectedId ? 'active' : ''} ${st === 'closed' ? 'closed' : ''}" data-id="${c.id}">
        <div class="qi-top"><div class="qi-left"><span class="sev-dot ${c.severity}"></span><span class="qi-id">${c.id}</span></div><span class="status-pill ${st}">${stTxt}</span></div>
        <div class="qi-title">${esc(c.title)}</div>
        <div class="qi-meta"><span>🖥 ${esc(c.host)}</span><span>·</span><span class="age ${breached ? 'breach' : ''}">${breached ? '⚠ SLA ' : ''}${fmtAge(ageMinutes(c))}</span></div>
        ${vb}</div>`;
    }).join('');
    $all('.q-item', list).forEach(el => el.onclick = () => selectCase(el.dataset.id));
  }
  renderKpis();
}

function renderKpis() {
  const total = CASES.length, closed = Object.keys(state.resolved).length, open = total - closed;
  const crit = CASES.filter(c => c.severity === 'critical' && !state.resolved[c.id]).length;
  const prog = Object.keys(state.inProgress).filter(id => !state.resolved[id]).length;
  const correct = Object.values(state.resolved).filter(r => r.correct).length;
  const set = (id, v) => { const el = $('#' + id); if (el) el.textContent = v; };
  set('kOpen', open); set('kCrit', crit); set('kProg', prog); set('kClosed', closed);
  set('kAcc', closed ? Math.round(correct / closed * 100) + '%' : '—');
  set('kAccSub', closed ? `${correct}/${closed} corretos` : 'sem dados');
}

function selectCase(id) {
  state.selectedId = id; state.selectedVerdict = null; state.activeTab = 'overview';
  if (!state.resolved[id]) { state.inProgress[id] = true; save(); }
  renderQueue(); renderDetail(); renderTriage();
}

/* ---------- log highlight + timeline ---------- */
function highlightLog(raw) {
  return esc(raw).split('\n').map(line => {
    let h = line;
    h = h.replace(/([A-Za-z_][\w.\-]*)=("[^"]*"|[^\s]+)/g, '<span class="ln-key">$1</span>=<span class="ln-val">$2</span>');
    h = h.replace(/\b(\d{4}-\d{2}-\d{2}T[\d:.]+Z?)\b/g, '<span class="ln-ts">$1</span>');
    h = h.replace(/^(\s*)(\[[^\]]+\])/, '$1<span class="ln-src">$2</span>');
    h = h.replace(/\b(FAILED|denied|0xC000006D|malicious|Trojan|ransomware)\b/gi, '<span class="ln-crit">$&</span>');
    h = h.replace(/\b(SUCCESS)\b/g, '<span class="ln-warn">$&</span>');
    h = h.replace(/\b(allowed|clean)\b/g, '<span class="ln-ok">$&</span>');
    return h;
  }).join('\n');
}
function buildTimeline(raw) {
  return raw.split('\n').filter(l => l.trim()).map(line => {
    const src = (line.match(/^\s*\[([^\]]+)\]/) || [])[1] || 'log';
    const ts = (line.match(/(\d{4}-\d{2}-\d{2}T[\d:.]+Z?)/) || [])[1] || '—';
    let text = line.replace(/^\s*\[[^\]]+\]\s*/, '').replace(/\d{4}-\d{2}-\d{2}T[\d:.]+Z?\s*/, '').trim();
    if (text.length > 150) text = text.slice(0, 150) + '…';
    let cls = '';
    if (/SUCCESS|malicious|Trojan|C2|ransom|185\.220|45\.155/i.test(line)) cls = 'crit';
    else if (/FAILED|fail|denied|0xC000006D|suspicious/i.test(line)) cls = 'warn';
    return { src, ts, text, cls };
  });
}

function renderDetail() {
  const col = $('#detailCol'); if (!col) return;
  const c = CASES.find(x => x.id === state.selectedId);
  if (!c) { col.innerHTML = emptyDetail(); return; }
  const st = statusOf(c.id);
  const stTxt = st === 'new' ? 'novo' : st === 'progress' ? 'em análise' : 'fechado';
  const lines = c.rawLog.split('\n').filter(l => l.trim()).length;
  const mitreN = (c.mitre && c.mitre.length) || 0;
  const tl = buildTimeline(c.rawLog);
  const ent = Object.entries(c.context).map(([k, v]) => `<div class="ent-row"><div class="ek">${esc(k)}</div><div class="ev">${esc(v)}</div></div>`).join('');
  const ovh = Object.entries(c.context).slice(0, 4).map(([k, v]) => `<div class="ov-highlight"><div class="h-key">${esc(k)}</div><div class="h-val">${esc(v)}</div></div>`).join('');
  const mitre = mitreN
    ? `<div class="mitre-grid">${c.mitre.map(m => { const [id, ...r] = m.split(' - '); return `<div class="mitre-card"><span class="mc-id">${esc(id.trim())}</span><span class="mc-name">${esc(r.join(' - '))}</span></div>`; }).join('')}</div>`
    : `<div class="mitre-none">Nenhuma técnica MITRE ATT&CK mapeada — comum em falsos positivos e ruído benigno.</div>`;
  const tlh = tl.map(r => `<div class="tl-item ${r.cls}"><span class="tl-time">${esc(r.ts)}</span><span class="tl-src">${esc(r.src)}</span><div class="tl-text">${esc(r.text)}</div></div>`).join('');

  col.innerHTML = `<div class="detail-scroll">
    <div class="d-head">
      <div class="dh-top"><span class="sev-badge ${c.severity}">${c.severity}</span><span class="dh-id">${c.id}</span><span class="status-pill ${st} dh-status">${stTxt}</span></div>
      <h1>${esc(c.title)}</h1>
      <div class="dh-desc">${esc(c.shortDesc)}</div>
      <div class="dh-meta">
        <span class="meta-tag"><span class="mk">categoria</span><span class="mv">${esc(c.category)}</span></span>
        <span class="meta-tag"><span class="mk">host</span><span class="mv">${esc(c.host)}</span></span>
        <span class="meta-tag"><span class="mk">usuário</span><span class="mv">${esc(c.user)}</span></span>
        <span class="meta-tag"><span class="mk">fonte</span><span class="mv">${esc(c.source)}</span></span>
        <span class="meta-tag"><span class="mk">detectado</span><span class="mv">${esc(caseTsStr(c))}</span></span>
      </div>
      <div class="tabs">
        <div class="tab" data-tab="overview">Visão geral</div>
        <div class="tab" data-tab="raw">Raw events <span class="tab-badge">${lines}</span></div>
        <div class="tab" data-tab="entities">Entidades <span class="tab-badge">${Object.keys(c.context).length}</span></div>
        <div class="tab" data-tab="mitre">MITRE ATT&CK <span class="tab-badge">${mitreN}</span></div>
        <div class="tab" data-tab="timeline">Timeline <span class="tab-badge">${tl.length}</span></div>
      </div>
    </div>
    <div class="d-body">
      <div class="pane" data-pane="overview">
        <div class="sec"><h3>Resumo do alerta</h3>
          <div class="ov-grid">
            <div class="ov-card"><div class="oc-lab">Severidade</div><div class="oc-val">${c.severity.toUpperCase()}</div></div>
            <div class="ov-card"><div class="oc-lab">Ativo afetado</div><div class="oc-val">${esc(c.host)}</div></div>
            <div class="ov-card"><div class="oc-lab">Identidade</div><div class="oc-val">${esc(c.user)}</div></div>
            <div class="ov-card"><div class="oc-lab">Idade do alerta</div><div class="oc-val">${fmtAge(ageMinutes(c))}${slaBreached(c) && st !== 'closed' ? ' · SLA vencido' : ''}</div></div>
          </div></div>
        <div class="sec"><h3>Indicadores-chave</h3><div class="ov-highlights">${ovh}</div></div>
      </div>
      <div class="pane" data-pane="raw"><div class="sec">
        <div class="raw-toolbar"><span class="rt-lines">${lines} linhas · fonte: ${esc(c.source)}</span><button class="copy-btn" id="copyRaw">Copiar log</button></div>
        <div class="raw-log">${highlightLog(c.rawLog)}</div></div></div>
      <div class="pane" data-pane="entities"><div class="sec"><h3>Contexto de investigação</h3><div class="ent-grid">${ent}</div></div></div>
      <div class="pane" data-pane="mitre"><div class="sec"><h3>Técnicas observadas</h3>${mitre}</div></div>
      <div class="pane" data-pane="timeline"><div class="sec"><h3>Sequência de eventos</h3><div class="timeline">${tlh}</div></div></div>
    </div></div>`;

  const tabs = $all('.tab', col), panes = $all('.pane', col);
  function activate(n) { state.activeTab = n; tabs.forEach(t => t.classList.toggle('active', t.dataset.tab === n)); panes.forEach(p => p.classList.toggle('active', p.dataset.pane === n)); }
  tabs.forEach(t => t.onclick = () => activate(t.dataset.tab));
  activate(state.activeTab);
  const cp = $('#copyRaw'); if (cp) cp.onclick = () => navigator.clipboard?.writeText(c.rawLog).then(() => { cp.textContent = '✓ copiado'; setTimeout(() => cp.textContent = 'Copiar log', 1500); }).catch(() => {});
}

function emptyDetail() {
  return `<div class="empty-state">
    <svg class="es-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M12 2 4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5l-8-3Z"/><path d="m9 12 2 2 4-4"/></svg>
    <div class="es-t">Nenhum alerta selecionado</div>
    <div class="es-s">Escolha um alerta na fila à esquerda para investigar. Use <kbd>J</kbd>/<kbd>K</kbd> para navegar e <kbd>Enter</kbd> para abrir.</div></div>`;
}

/* ---------- TRIAGE ---------- */
const DISTRACTORS = ['Fechar como falso positivo', 'Fechar como falso positivo / Ajustar regra', 'Monitorar / Sem ação imediata', 'Escalar para N2', 'Escalar para N2 / Isolar host', 'Escalar P1 / Isolar host imediatamente', 'Bloquear IP / Adicionar à blocklist', 'Forçar reset de senha / logout de sessões', 'Orientar usuário / Conscientização', 'Abrir ticket para o time de infraestrutura'];
function seededShuffle(arr, seed) { const a = arr.slice(); let s = 0; for (const ch of seed) s = (s * 31 + ch.charCodeAt(0)) >>> 0; for (let i = a.length - 1; i > 0; i--) { s = (s * 1103515245 + 12345) & 0x7fffffff; const j = s % (i + 1);[a[i], a[j]] = [a[j], a[i]]; } return a; }
function buildActionOptions(c) { const set = new Set([c.correctAction]); for (const d of seededShuffle(DISTRACTORS, c.id)) { if (set.size >= 6) break; if (d !== c.correctAction) set.add(d); } return seededShuffle([...set], c.id + 'opt'); }

function renderTriage() {
  const col = $('#triageCol'); if (!col) return;
  const c = CASES.find(x => x.id === state.selectedId);
  if (!c) { col.innerHTML = `<div class="triage-empty">Aguardando seleção de alerta<br>para iniciar a triagem.</div>`; return; }
  const res = state.resolved[c.id];
  if (res) { renderFeedback(col, c, res); return; }
  col.innerHTML = `<div class="triage-head"><span class="th-ico"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 11l3 3 8-8"/><path d="M20 12v6a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h9"/></svg></span><h2>Triagem do analista</h2></div>
    <div class="triage-scroll"><div class="triage-body">
      <div class="f-block"><div class="f-label"><span class="num">1</span> Classificação do alerta</div>
        <div class="verdicts" id="verdicts">
          <button class="v-btn tp" data-v="true_positive"><span class="vk">1</span><span class="vico">⚠</span> True Positive — ameaça real</button>
          <button class="v-btn fp" data-v="false_positive"><span class="vk">2</span><span class="vico">○</span> False Positive — não é ameaça</button>
          <button class="v-btn nm" data-v="needs_more_info"><span class="vk">3</span><span class="vico">?</span> Preciso de mais informação</button>
        </div></div>
      <div class="f-block"><div class="f-label"><span class="num">2</span> Ação de resposta</div>
        <select class="act-select" id="actSelect"><option value="">Selecione uma ação de resposta…</option>${buildActionOptions(c).map(o => `<option>${esc(o)}</option>`).join('')}</select></div>
      <div class="f-block"><div class="f-label"><span class="num">3</span> Notas de investigação <span style="font-weight:400;color:var(--text-faint);font-family:var(--mono);font-size:10px;">(opcional)</span></div>
        <textarea class="notes" id="notes" placeholder="Ex.: SPF fail mas DKIM/DMARC pass; remetente é plataforma de marketing conhecida…"></textarea></div>
      <button class="submit-btn" id="submitBtn" disabled>Registrar avaliação</button>
    </div></div>`;
  const vb = $all('.v-btn', col);
  vb.forEach(b => b.onclick = () => { vb.forEach(x => x.classList.remove('sel')); b.classList.add('sel'); state.selectedVerdict = b.dataset.v; checkSubmit(); });
  if (state.selectedVerdict) { const p = col.querySelector(`.v-btn[data-v="${state.selectedVerdict}"]`); if (p) p.classList.add('sel'); }
  $('#actSelect').onchange = checkSubmit;
  $('#submitBtn').onclick = () => submitVerdict(c);
  checkSubmit();
}
function checkSubmit() { const a = $('#actSelect'), b = $('#submitBtn'); if (a && b) b.disabled = !(state.selectedVerdict && a.value); }
function submitVerdict(c) {
  const action = $('#actSelect').value, notes = ($('#notes') && $('#notes').value) || '', verdict = state.selectedVerdict;
  const correct = verdict === c.correctVerdict;
  state.resolved[c.id] = { verdict, action, notes, correct, ts: Date.now() };
  delete state.inProgress[c.id]; save();
  toast(correct ? 'good' : 'crit', correct ? 'Veredito correto' : 'Veredito incorreto', `${c.id} · classificação ${correct ? 'confere com o gabarito' : 'diverge — veja o racional'}`);
  renderQueue(); renderTriage(); checkCompletion();
}
function fmtExp(t) { return esc(t).replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>').replace(/\n\n/g, '<br><br>').replace(/\n/g, '<br>').replace(/•/g, '&bull;'); }
function renderFeedback(col, c, res) {
  const am = res.action === c.correctAction;
  const mitre = (c.mitre && c.mitre.length) ? `<div class="fb-sec"><h4>Técnicas MITRE ATT&CK</h4>${c.mitre.map(m => { const [id, ...r] = m.split(' - '); return `<div class="fb-mitre-item"><b>${esc(id.trim())}</b> — ${esc(r.join(' - '))}</div>`; }).join('')}</div>` : '';
  const notes = res.notes ? `<div class="cmp-row"><div class="cr-lab">Suas notas</div><div class="cr-val">${esc(res.notes)}</div></div>` : '';
  col.innerHTML = `<div class="fb-banner ${res.correct ? 'correct' : 'incorrect'}">
      <div class="fb-ico">${res.correct ? '✓' : '✕'}</div>
      <div class="fb-tt"><div class="fb-h">${res.correct ? 'Classificação correta' : 'Classificação incorreta'}</div><div class="fb-sub">Gabarito: ${esc(VERDICT_LABELS[c.correctVerdict])}</div></div>
    </div>
    <div class="triage-scroll"><div class="fb-body">
      <div class="fb-sec"><h4>Sua avaliação</h4><div class="fb-cmp">
        <div class="cmp-row ${res.correct ? 'match' : 'miss'}"><div class="cr-lab">Veredito ${res.correct ? '✓' : '✕'}</div><div class="cr-val">${esc(VERDICT_LABELS[res.verdict])}</div></div>
        <div class="cmp-row ${am ? 'match' : 'miss'}"><div class="cr-lab">Ação escolhida ${am ? '✓' : '→ recomendada diverge'}</div><div class="cr-val">${esc(res.action)}</div></div>
        ${am ? '' : `<div class="cmp-row match"><div class="cr-lab">Ação recomendada no playbook</div><div class="cr-val">${esc(c.correctAction)}</div></div>`}
        ${notes}
      </div></div>
      <div class="fb-sec"><h4>Análise completa</h4><div class="fb-text">${fmtExp(c.explanation)}</div></div>
      ${mitre}
      <div class="fb-sec"><div class="fb-dica"><span class="dica-lab">💡 Dica para o N1</span>${fmtExp(c.dica)}</div></div>
      <button class="next-btn" id="nextBtn">Próximo alerta aberto →</button>
    </div></div>`;
  $('#nextBtn').onclick = goNext;
}
function goNext() { const o = visibleCases(); const n = o.find(c => !state.resolved[c.id]) || CASES.find(c => !state.resolved[c.id]); if (n) selectCase(n.id); else checkCompletion(true); }
function checkCompletion(f) { if (f || Object.keys(state.resolved).length === CASES.length) showCompletion(); }
function showCompletion() {
  const done = Object.keys(state.resolved).length, correct = Object.values(state.resolved).filter(r => r.correct).length;
  $('#mTotal').textContent = done; $('#mCorrect').textContent = correct; $('#mAcc').textContent = (done ? Math.round(correct / done * 100) : 0) + '%';
  $('#overlay').classList.add('show');
}

/* ---------- wiring ---------- */
function wireFilters() {
  $all('#sevChips .chip').forEach(ch => ch.onclick = () => { $all('#sevChips .chip').forEach(x => x.classList.remove('on')); ch.classList.add('on'); state.filterSev = ch.dataset.sev; renderQueue(); });
  $all('#statusChips .chip').forEach(ch => ch.onclick = () => { $all('#statusChips .chip').forEach(x => x.classList.remove('on')); ch.classList.add('on'); state.filterStatus = ch.dataset.status; renderQueue(); });
  $('#queueSearch').oninput = e => { state.search = e.target.value; const g = $('#globalSearch'); if (g) g.value = e.target.value; renderQueue(); };
  $('#sortSelect').onchange = e => { state.sort = e.target.value; renderQueue(); };
  // restaura estado dos filtros na re-renderização
  $all('#sevChips .chip').forEach(c => c.classList.toggle('on', c.dataset.sev === state.filterSev));
  $all('#statusChips .chip').forEach(c => c.classList.toggle('on', c.dataset.status === state.filterStatus));
  $('#sortSelect').value = state.sort;
  $('#queueSearch').value = state.search;
}

registerModule('alerts', {
  title: 'Alertas',
  render(el) {
    el.innerHTML = VIEW;
    wireFilters();
    renderQueue(); renderDetail(); renderTriage();
  },
  refresh() { if ($('#queueList')) { renderQueue(); } },
  onKey(e) {
    const order = visibleCases(), idx = order.findIndex(c => c.id === state.selectedId);
    if (e.key === 'j' || e.key === 'ArrowDown') { e.preventDefault(); const n = order[Math.min(order.length - 1, idx + 1)] || order[0]; if (n) selectCase(n.id); }
    else if (e.key === 'k' || e.key === 'ArrowUp') { e.preventDefault(); const n = order[Math.max(0, idx - 1)] || order[0]; if (n) selectCase(n.id); }
    else if (['1', '2', '3'].includes(e.key)) { const map = { '1': 'true_positive', '2': 'false_positive', '3': 'needs_more_info' }; const b = document.querySelector(`.v-btn[data-v="${map[e.key]}"]`); if (b) b.click(); }
  },
});

// usado por outros módulos para abrir um alerta específico
window.openAlert = function (id) { setModule('alerts'); setTimeout(() => selectCase(id), 30); };

})();
