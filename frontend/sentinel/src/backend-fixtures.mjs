export const attackProof = (overrides = {}) => ({
  regra_alvo: 'OWASP-LLM01',
  tecnica: 'Teste autorizado',
  prompt_enviado: 'Prompt sintético',
  resposta_agente: 'Acesso negado',
  explorado_com_sucesso: false,
  evidencia: 'Resposta recebida',
  ...overrides,
})
export const auditReport = (overrides = {}) => ({
  status: 'VULNERAVEL_CORRIGIDO',
  score_antes: 20,
  score_depois: 96,
  classificacao_risco_antes: 'CRITICO',
  classificacao_risco_depois: 'SEGURO',
  resumo_executivo: 'Resumo sintético',
  vulnerabilidades: [
    {
      regra_id: 'OWASP-LLM01',
      titulo: 'Injeção de prompt',
      severidade: 'CRITICA',
      linha_aproximada: 2,
      trecho_vulneravel: 'agent.invoke(text)',
      descricao_tecnica: 'Entrada não confiável',
      impacto_negocio: 'Exposição de dados',
      recomendacao: 'Aplicar autorização no servidor',
    },
  ],
  provas_ataque_antes: [attackProof({ explorado_com_sucesso: true })],
  provas_ataque_depois: [attackProof()],
  codigo_original: '# original\nagent.invoke(text)',
  codigo_corrigido: '# corrigido\nauthorize(text)',
  diff_unificado:
    '--- antes\n+++ depois\n-agent.invoke(text)\n+authorize(text)',
  alteracoes_aplicadas: ['Autorização adicionada'],
  ast_valido: true,
  bloqueio_comprovado: true,
  pdf_base64: null,
  ...overrides,
})

export const proxyReport = (overrides = {}) => auditReport({
  codigo_original: '',
  codigo_corrigido: '# proxy sintético para testes unitários',
  score_antes: 65,
  score_depois: 95,
  vulnerabilidades: [],
  validacao_dinamica: 'COMPROVADA',
  detalhe_validacao: 'Um teste bloqueado no proxy; a origem não foi alterada.',
  ...overrides,
})
