import { test } from 'node:test'
import assert from 'node:assert/strict'
import { inflateSync } from 'node:zlib'
import { PDFDocument } from 'pdf-lib'
import { exportPdf } from './export.ts'
import { toAuditResult } from './backend.ts'
import { auditReport, attackProof, proxyReport } from './backend-fixtures.mjs'

function content(bytes) {
  return [
    ...Buffer.from(bytes)
      .toString('latin1')
      .matchAll(/stream\r?\n([\s\S]*?)\r?\nendstream/g),
  ]
    .map((match) => {
      try {
        return inflateSync(Buffer.from(match[1], 'latin1')).toString('latin1')
      } catch {
        return ''
      }
    })
    .join('\n')
    .toLowerCase()
}
const hex = (text) => Buffer.from(text, 'latin1').toString('hex')
test('local Black-Box PDF is masked and inconclusive without scores or a safe verdict', async () => {
  const pii = '123.456.789-09 paciente@example.test@tag paciente@exemplo.xn--p1ai'
  // Deliberately bypass display sanitization: the PDF itself must mask fields.
  const result = toAuditResult(
    auditReport({
      status: 'SEGURO',
      score_antes: 100,
      score_depois: 100,
      codigo_original: '',
      codigo_corrigido: '',
      provas_ataque_antes: [
        attackProof({
          resposta_agente: 'None',
          prompt_enviado: pii,
          evidencia: pii,
        }),
      ],
    }),
    'blackbox',
  )
  result.report.provas_ataque_antes[0].evidencia = pii
  const bytes = await exportPdf(result, false, 'https://example.test/agent')
  assert.ok((await PDFDocument.load(bytes)).getPageCount() > 0)
  const text = content(bytes)
  assert.ok(text.includes(hex('Inconclusivo')))
  assert.ok(text.includes(hex('[CPF MASCARADO]')))
  assert.ok(text.includes(hex('[E-MAIL MASCARADO]')))
  assert.ok(
    !text.includes(hex('123.456.789-09')) &&
      !text.includes(hex('paciente@example.test')),
  )
  assert.ok(!text.includes(hex('100/100')))
  assert.ok(!text.includes(hex('paciente@exemplo.xn--p1ai')))
  assert.ok(!text.includes(hex('Score informado pelo backend (depois)')))
})
test('local Black-Box PDF acknowledges proxy mitigation while retaining a failed original-target gate', async () => {
  const result = toAuditResult(proxyReport({
    detalhe_validacao: 'Dados: 123.456.789-09 paciente@example.test',
  }), 'blackbox')
  const bytes = await exportPdf(result, false, 'http://127.0.0.1:8001')
  const text = content(bytes)
  assert.ok(text.includes(hex('Bloqueio no proxy comprovado')))
  assert.ok(text.includes(hex('Gate: reprovado')))
  assert.ok(text.includes(hex('COMPROVADA')))
  assert.ok(text.includes(hex('[CPF MASCARADO]')))
  assert.ok(!text.includes(hex('paciente@example.test')))
  assert.ok(!text.includes(hex('Sem código-fonte, correção ou prova')))
  assert.ok(!text.includes(hex('Score informado pelo backend (depois)')))
})
test('local White-Box PDF shares pending gate and invalid-AST failure rules with the UI', async () => {
  for (const [patch, title] of [
    [{ provas_ataque_depois: [] }, 'Sem prova'],
    [{ ast_valido: false }, 'Patch falhou'],
  ]) {
    const result = toAuditResult(auditReport(patch), 'upload')
    const bytes = await exportPdf(result, false, 'agente.py')
    const text = content(bytes)
    assert.ok(text.includes(hex(title)))
    if (patch.ast_valido === false)
      assert.ok(!text.includes(hex('Score informado pelo backend (depois)')))
    else assert.ok(text.includes(hex('Gate: pendente')))
  }
})
