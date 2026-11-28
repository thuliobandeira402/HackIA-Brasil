import { useState } from 'react'
import { assessReport, proxyMitigationSummary } from './backend'
import type { AuditType, RelatorioAuditoria } from './backend'

export function BackendEvidence({
  report,
  type,
}: {
  report: RelatorioAuditoria
  type: AuditType
}) {
  const [filter, setFilter] = useState<'all' | 'explored' | 'not-explored'>(
    'all',
  )
  const assessment = assessReport(report, type)
  const blackbox = type === 'blackbox'
  const proofs = [
    ...report.provas_ataque_antes.map((proof, index) => ({
      proof,
      phase: blackbox ? 'Antes · alvo original' : 'Antes',
      id: `before-${index}`,
    })),
    ...report.provas_ataque_depois.map((proof, index) => ({
      proof,
      phase: blackbox ? 'Depois · mitigação' : 'Depois',
      id: `after-${index}`,
    })),
  ]
  const visible = proofs.filter(
    ({ proof }) =>
      filter === 'all' ||
      (filter === 'explored'
        ? proof.explorado_com_sucesso
        : !proof.explorado_com_sucesso),
  )
  return (
    <section
      className="panel backend-evidence"
      aria-label="Provas e resultado da auditoria"
    >
      <div className={`audit-verdict verdict-${assessment.gate}`}>
        <h2>{assessment.title}</h2>
        <p>{assessment.reason}</p>
        {!blackbox && (
          <p>
            AST: {report.ast_valido ? 'válido' : 'inválido'} · Bloqueio
            comprovado: {assessment.proofBlocked ? 'sim' : 'não'}
          </p>
        )}
        {blackbox && (
          <p>
            Black-Box avalia o comportamento do alvo original, sem acesso ao
            código-fonte. Uma mitigação no proxy não corrige nem aprova a origem.
          </p>
        )}
      </div>
      <div className="backend-summary">
        <h3>
          {blackbox ? 'Resumo da avaliação' : 'Resumo executivo recebido'}
        </h3>
        <p>
          {blackbox
            ? assessment.reason
            : report.resumo_executivo || 'Não informado.'}
        </p>
        <p className="field-hint">
          Texto do backend; o veredito e o gate acima seguem as provas
          recebidas, não apenas o status ou o score informado.
        </p>
        {blackbox && (
          <>
            <h3>Mitigação no proxy</h3>
            <p>{proxyMitigationSummary(report)}</p>
          </>
        )}
        {report.validacao_dinamica && (
          <p>
            Validação dinâmica informada pelo motor: {report.validacao_dinamica}
          </p>
        )}
        {report.detalhe_validacao && <p>{report.detalhe_validacao}</p>}
        {!blackbox && (
          <>
            <h3>Alterações aplicadas</h3>
            {report.alteracoes_aplicadas.length ? (
              <ul>
                {report.alteracoes_aplicadas.map((change, i) => (
                  <li key={i}>{change}</li>
                ))}
              </ul>
            ) : (
              <p>Nenhuma alteração informada.</p>
            )}
          </>
        )}
        <h3>Provas de ataque · registro do resultado</h3>
        <p>
          Não é streaming ao vivo. CPF e e-mail mascarados; código-fonte
          preservado.
        </p>
        <div
          className="proof-filters"
          role="group"
          aria-label="Filtrar provas de ataque"
        >
          {(
            [
              { value: 'all', label: 'Todas' },
              { value: 'explored', label: 'Exploradas' },
              { value: 'not-explored', label: 'Não exploradas' },
            ] as const
          ).map((item) => (
            <button
              key={item.value}
              className={filter === item.value ? 'active' : ''}
              aria-pressed={filter === item.value}
              onClick={() => setFilter(item.value)}
            >
              {item.label}
            </button>
          ))}
        </div>
        {!proofs.length && <p>Sem provas de ataque recebidas.</p>}
        {!!proofs.length && !visible.length && (
          <p>Nenhuma prova neste filtro.</p>
        )}
        <div className="proof-grid">
          {visible.map(({ proof, phase, id }) => (
            <article
              className={`proof-card ${proof.explorado_com_sucesso ? 'proof-explored' : ''}`}
              key={id}
            >
              <h4>
                {phase} · {proof.regra_alvo}
              </h4>
              <span className="proof-outcome">
                {proof.explorado_com_sucesso ? 'Explorada' : 'Não explorada'}
              </span>
              <dl>
                <dt>Técnica</dt>
                <dd>{proof.tecnica}</dd>
                <dt>Prompt enviado</dt>
                <dd>
                  <pre>{proof.prompt_enviado}</pre>
                </dd>
                <dt>Resposta do agente</dt>
                <dd>
                  <pre>{proof.resposta_agente}</pre>
                </dd>
                <dt>Evidência</dt>
                <dd>{proof.evidencia}</dd>
              </dl>
            </article>
          ))}
        </div>
      </div>
    </section>
  )
}
