# SOC-SIM — Laboratório de treino para analista SOC N1

Console de operações de segurança simulado, 100% client-side. Não precisa de
servidor, instalação nem internet: é só abrir o `index.html` no navegador.

## Como executar
Dê **duplo clique no `index.html`**. Mantenha todos os arquivos na mesma pasta.
O progresso (alertas triados, fases de incidentes, notas, preferências) fica salvo
no `localStorage` do navegador. Para zerar: botão ↻ no topo, ou Configurações →
Reiniciar tudo.

## Módulos
- **Dashboard** — panorama do SOC: severidade, TP/FP, volume por dia, top hosts,
  top técnicas MITRE e seu desempenho no turno (gráficos SVG, sem bibliotecas).
- **Alertas** — fila de triagem estilo SIEM: filtros, busca, ordenação, detalhe
  com abas (raw log, entidades, MITRE, timeline), veredito + ação + notas, e
  feedback explicado comparando com o gabarito. Atalhos: J/K navegar, 1/2/3
  classificar, / buscar.
- **Casos** — incidentes que correlacionam vários alertas; ciclo de resposta NIST
  (Triagem → Contenção → Erradicação → Recuperação → Fechado), cadeia do ataque,
  timeline consolidada e notas do caso.
- **Threat Hunt** — busca proativa sobre o índice de eventos. Query simples:
  `host=` `source=` `severity=` `verdict=` + texto livre (múltiplos termos = AND).
- **Intel** — IOCs (IPs, domínios, hashes) extraídos dos casos, com veredito e
  enriquecimento; lookup individual estilo VirusTotal-lite.
- **Configurações** — nome do analista, cor de destaque, horários recentes vs.
  originais, telemetria, reduzir movimento, reiniciar.

## Arquivos
- `index.html` — shell + roteador de módulos
- `styles.css` — tema dark security-console
- `cases.js` — banco de 18 casos (11 true positive / 7 false positive)
- `core.js` — estado, persistência, tempo/SLA, IOCs, índice de eventos, roteador
- `mod-*.js` — um arquivo por módulo

## Roadmap
- **Fase 1 — SIEM simulado** ✅ (esta entrega)
- **Fase 2 — Gerador de casos** parametrizados sobre o mesmo motor
- **Fase 3 — Wazuh real** via docker-compose (lab com agentes e ataques de verdade)
