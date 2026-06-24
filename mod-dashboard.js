/* ============================================================
   SOC-SIM // mod-dashboard.js — Visão geral do SOC
   ============================================================ */
'use strict';
(function () {

const SEV_COLOR = { critical: '#FF4D6D', high: '#FF9F3D', medium: '#F2D047', low: '#6E97D6', info: '#56C2E0' };
const SEV_LABEL = { critical: 'Crítico', high: 'Alto', medium: 'Médio', low: 'Baixo' };

function donut(data, opts) {
  // data: [{label,value,color}]
  const size = 150, cx = size / 2, cy = size / 2, r = 58, sw = 22;
  const total = data.reduce((s, d) => s + d.value, 0) || 1;
  let acc = 0;
  const segs = data.filter(d => d.value > 0).map(d => {
    const frac = d.value / total, a0 = acc * 2 * Math.PI - Math.PI / 2;
    acc += frac; const a1 = acc * 2 * Math.PI - Math.PI / 2;
    const large = frac > 0.5 ? 1 : 0;
    const x0 = cx + r * Math.cos(a0), y0 = cy + r * Math.sin(a0);
    const x1 = cx + r * Math.cos(a1), y1 = cy + r * Math.sin(a1);
    return `<path d="M ${x0} ${y0} A ${r} ${r} 0 ${large} 1 ${x1} ${y1}" fill="none" stroke="${d.color}" stroke-width="${sw}"/>`;
  }).join('');
  const center = opts && opts.center ? `<text x="${cx}" y="${cy - 4}" text-anchor="middle" class="dn-num">${opts.center}</text><text x="${cx}" y="${cy + 13}" text-anchor="middle" class="dn-lab">${opts.centerLab || ''}</text>` : '';
  const legend = data.filter(d => d.value > 0).map(d => `<div class="lg-item"><span class="lg-dot" style="background:${d.color}"></span>${d.label} <b>${d.value}</b></div>`).join('');
  return `<div class="chart-donut"><svg viewBox="0 0 ${size} ${size}">
    <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--border)" stroke-width="${sw}"/>${segs}${center}
  </svg><div class="dn-legend">${legend}</div></div>`;
}

function hbars(data, opts) {
  // data: [{label,value,color?}]
  const max = Math.max(...data.map(d => d.value), 1);
  return `<div class="chart-hbars">${data.map(d => `
    <div class="hb-row"><div class="hb-lab" title="${esc(d.label)}">${esc(d.label)}</div>
    <div class="hb-track"><div class="hb-fill" style="width:${(d.value / max * 100).toFixed(1)}%;background:${d.color || 'var(--accent)'}"></div></div>
    <div class="hb-val">${d.value}</div></div>`).join('')}</div>`;
}

function areaChart(points) {
  // points: [{label, value}]
  const W = 520, H = 150, pad = 28;
  const max = Math.max(...points.map(p => p.value), 1);
  const stepX = (W - pad * 2) / Math.max(points.length - 1, 1);
  const xy = points.map((p, i) => [pad + i * stepX, H - pad - (p.value / max) * (H - pad * 2)]);
  const line = xy.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
  const area = line + ` L ${xy[xy.length - 1][0].toFixed(1)} ${H - pad} L ${xy[0][0].toFixed(1)} ${H - pad} Z`;
  const dots = xy.map((p, i) => `<circle cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="3" fill="var(--accent)"/><text x="${p[0].toFixed(1)}" y="${p[1] - 8}" text-anchor="middle" class="ac-val">${points[i].value}</text>`).join('');
  const labs = points.map((p, i) => `<text x="${(pad + i * stepX).toFixed(1)}" y="${H - 8}" text-anchor="middle" class="ac-lab">${esc(p.label)}</text>`).join('');
  return `<div class="chart-area"><svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
    <path d="${area}" fill="var(--accent-glow)" opacity="0.18"/>
    <path d="${line}" fill="none" stroke="var(--accent)" stroke-width="2"/>${dots}${labs}
  </svg></div>`;
}

function compute() {
  const total = CASES.length;
  const sev = ['critical', 'high', 'medium', 'low'].map(s => ({ label: SEV_LABEL[s], value: CASES.filter(c => c.severity === s).length, color: SEV_COLOR[s] }));
  const tp = CASES.filter(c => c.correctVerdict === 'true_positive').length;
  const fp = CASES.filter(c => c.correctVerdict === 'false_positive').length;
  // categorias (primeira parte antes da /)
  const catMap = {};
  CASES.forEach(c => { const k = c.category.split('/')[0].trim(); catMap[k] = (catMap[k] || 0) + 1; });
  const cats = Object.entries(catMap).map(([label, value]) => ({ label, value })).sort((a, b) => b.value - a.value).slice(0, 7);
  // hosts
  const hostMap = {};
  CASES.forEach(c => { const h = c.host; hostMap[h] = (hostMap[h] || 0) + 1; });
  const hosts = Object.entries(hostMap).map(([label, value]) => ({ label, value })).sort((a, b) => b.value - a.value).slice(0, 6);
  // mitre
  const mMap = {};
  CASES.forEach(c => (c.mitre || []).forEach(m => { const id = m.split(' - ')[0].trim(); mMap[id] = (mMap[id] || 0) + 1; }));
  const mitre = Object.entries(mMap).map(([label, value]) => ({ label, value })).sort((a, b) => b.value - a.value).slice(0, 6);
  // por dia
  const dayMap = {};
  CASES.forEach(c => { const d = caseTsStr(c).split(' ')[0].slice(5); dayMap[d] = (dayMap[d] || 0) + 1; });
  const days = Object.entries(dayMap).sort().map(([label, value]) => ({ label, value }));
  // performance
  const closed = Object.keys(state.resolved).length;
  const correct = Object.values(state.resolved).filter(r => r.correct).length;
  return { total, sev, tp, fp, cats, hosts, mitre, days, closed, correct, open: total - closed };
}

registerModule('dashboard', {
  title: 'Dashboard',
  render(el) {
    const d = compute();
    const acc = d.closed ? Math.round(d.correct / d.closed * 100) : 0;
    el.innerHTML = `
    <div class="mod-head">
      <div><h1 class="mh-title">Visão geral do SOC</h1><div class="mh-sub">Panorama da postura de detecção — ambiente de laboratório</div></div>
      <div class="mh-pills"><span class="mh-pill">Janela: turno atual</span><span class="mh-pill ok">● operacional</span></div>
    </div>
    <div class="dash-scroll">
      <div class="kpis dash-kpis">
        <div class="kpi"><div class="k-lab">Alertas totais</div><div class="k-val">${d.total}</div><div class="k-sub">no período</div></div>
        <div class="kpi crit"><div class="k-lab">Críticos abertos</div><div class="k-val">${CASES.filter(c => c.severity === 'critical' && !state.resolved[c.id]).length}</div><div class="k-sub">exigem ação</div></div>
        <div class="kpi"><div class="k-lab">Em aberto</div><div class="k-val">${d.open}</div><div class="k-sub">na fila</div></div>
        <div class="kpi"><div class="k-lab">Resolvidos</div><div class="k-val">${d.closed}</div><div class="k-sub">no turno</div></div>
        <div class="kpi acc"><div class="k-lab">Acurácia</div><div class="k-val">${d.closed ? acc + '%' : '—'}</div><div class="k-sub">${d.closed ? d.correct + '/' + d.closed : 'sem dados'}</div></div>
        <div class="kpi"><div class="k-lab">Incidentes</div><div class="k-val">${INCIDENTS.length}</div><div class="k-sub">correlacionados</div></div>
      </div>

      <div class="dash-grid">
        <div class="panel"><div class="panel-h">Alertas por severidade</div>${donut(d.sev, { center: d.total, centerLab: 'alertas' })}</div>
        <div class="panel"><div class="panel-h">Distribuição True / False Positive</div>${donut([{ label: 'True Positive', value: d.tp, color: '#FF4D6D' }, { label: 'False Positive', value: d.fp, color: '#36D399' }], { center: Math.round(d.tp / d.total * 100) + '%', centerLab: 'são reais' })}</div>
        <div class="panel wide"><div class="panel-h">Volume de alertas por dia</div>${areaChart(d.days)}</div>
        <div class="panel"><div class="panel-h">Alertas por categoria</div>${hbars(d.cats)}</div>
        <div class="panel"><div class="panel-h">Ativos mais afetados</div>${hbars(d.hosts, {})}</div>
        <div class="panel"><div class="panel-h">Top técnicas MITRE ATT&CK</div>${hbars(d.mitre.map(m => ({ ...m, color: 'var(--accent)' })))}</div>
        <div class="panel"><div class="panel-h">Seu desempenho no turno</div>
          <div class="perf">
            <div class="perf-ring">${donut([{ label: 'Corretos', value: d.correct, color: '#36D399' }, { label: 'Incorretos', value: d.closed - d.correct, color: '#FF4D6D' }, { label: 'Pendentes', value: d.open, color: '#232E40' }], { center: d.closed ? acc + '%' : '0%', centerLab: 'acurácia' })}</div>
            <div class="perf-stats">
              <div class="ps-row"><span>Triados</span><b>${d.closed}/${d.total}</b></div>
              <div class="ps-row"><span>Vereditos corretos</span><b style="color:var(--good)">${d.correct}</b></div>
              <div class="ps-row"><span>A revisar</span><b style="color:var(--crit)">${d.closed - d.correct}</b></div>
              <div class="ps-row"><span>Pendentes na fila</span><b>${d.open}</b></div>
            </div>
          </div>
          <button class="ghost-btn" id="goAlerts">Ir para a fila de alertas →</button>
        </div>
      </div>
    </div>`;
    const g = $('#goAlerts'); if (g) g.onclick = () => setModule('alerts');
  },
});

})();
