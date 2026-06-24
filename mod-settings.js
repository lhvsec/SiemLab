/* ============================================================
   SOC-SIM // mod-settings.js — Configurações do laboratório
   ============================================================ */
'use strict';
(function () {

function toggle(id, on, lab, desc) {
  return `<div class="set-row"><div class="set-txt"><div class="set-lab">${lab}</div><div class="set-desc">${desc}</div></div>
    <button class="switch ${on ? 'on' : ''}" data-k="${id}"><span class="knob"></span></button></div>`;
}

function paint(el) {
  const s = state.settings;
  const accents = Object.keys(ACCENTS).map(k => `<button class="acc-dot ${s.accent === k ? 'sel' : ''}" data-acc="${k}" style="background:${ACCENTS[k].a}" title="${k}"></button>`).join('');
  el.innerHTML = `
    <div class="mod-head"><div><h1 class="mh-title">Configurações</h1><div class="mh-sub">Preferências do laboratório (salvas neste navegador)</div></div></div>
    <div class="settings-wrap">
      <div class="panel set-panel">
        <div class="panel-h">Perfil</div>
        <div class="set-row"><div class="set-txt"><div class="set-lab">Nome do analista</div><div class="set-desc">Exibido na barra superior.</div></div>
          <input class="set-input" id="setName" value="${esc(s.analystName)}"></div>
        <div class="set-row"><div class="set-txt"><div class="set-lab">Cor de destaque</div><div class="set-desc">Tema do console.</div></div>
          <div class="acc-dots">${accents}</div></div>
      </div>

      <div class="panel set-panel">
        <div class="panel-h">Simulação</div>
        ${toggle('freshTimestamps', s.freshTimestamps, 'Alertas com horários recentes', 'Reescala as datas dos alertas para as últimas 6 horas, em vez de manter as datas originais dos logs. Útil para evitar “SLA vencido” em todos.')}
        ${toggle('epsSim', s.epsSim, 'Telemetria de EPS', 'Liga/desliga o gráfico de eventos por segundo na barra superior.')}
        ${toggle('reduceMotion', s.reduceMotion, 'Reduzir movimento', 'Pausa o feed de telemetria e animações para um ambiente mais estático.')}
      </div>

      <div class="panel set-panel">
        <div class="panel-h">Dados</div>
        <div class="set-row"><div class="set-txt"><div class="set-lab">Reiniciar laboratório</div><div class="set-desc">Apaga todo o progresso: alertas triados, fases de incidentes e notas.</div></div>
          <button class="danger-btn" id="setReset">Reiniciar tudo</button></div>
      </div>

      <div class="panel set-panel about">
        <div class="panel-h">Sobre</div>
        <div class="about-txt">
          <b>SOC-SIM</b> — laboratório de treino para analista SOC N1.<br>
          Módulos: Dashboard, Alertas, Casos, Threat Hunt e Intel.<br><br>
          <span class="about-dim">Fase 2: gerador de casos · Fase 3: integração com Wazuh real.</span>
        </div>
      </div>
    </div>`;

  $('#setName', el).onchange = e => { state.settings.analystName = e.target.value.trim() || 'Analista N1'; save(); $('#analystName').textContent = state.settings.analystName; $('#analystAv').textContent = state.settings.analystName.replace(/[^A-Za-zÀ-ÿ]/g, '').slice(0, 2).toUpperCase() || 'AN'; };
  $all('.switch', el).forEach(sw => sw.onclick = () => {
    const k = sw.dataset.k; state.settings[k] = !state.settings[k]; sw.classList.toggle('on'); save();
    if (k === 'reduceMotion') applyMotion();
    toast('', 'Configuração salva', sw.previousElementSibling.querySelector('.set-lab').textContent);
  });
  $all('.acc-dot', el).forEach(d => d.onclick = () => { state.settings.accent = d.dataset.acc; save(); applyAccent(); $all('.acc-dot', el).forEach(x => x.classList.toggle('sel', x === d)); });
  $('#setReset', el).onclick = () => { if (confirm('Reiniciar o laboratório? Todo o progresso será apagado.')) { localStorage.removeItem(STORAGE_KEY); location.reload(); } };
}

registerModule('settings', { title: 'Configurações', render(el) { paint(el); } });

})();
