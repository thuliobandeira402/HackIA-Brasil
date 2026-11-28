import { test, afterEach } from 'node:test'
import { Worker } from 'node:worker_threads'
import assert from 'node:assert/strict'
import {
  apiBase,
  assessReport,
  AUDIT_TIMEOUT_MS,
  decodePdf,
  DEFAULT_TARGET,
  maskText,
  MAX_RESPONSE_BYTES,
  normalizeTargetUrl,
  parseReport,
  parseStoredResult,
  proxyMitigationSummary,
  reportLogs,
  resetTarget,
  runRemote,
  toAuditResult,
} from './backend.ts'
import { auditReport, attackProof, proxyReport } from './backend-fixtures.mjs'

const originalFetch = globalThis.fetch
afterEach(() => {
  globalThis.fetch = originalFetch
})
const signal = () => new AbortController().signal

test('redaction remains responsive for near-limit target replies without an email separator', async () => {
  const worker = new Worker(
    `const { parentPort } = require('node:worker_threads');
     import(${JSON.stringify(new URL('./backend.ts', import.meta.url).href)}).then(({ maskText }) => {
       const ordinary = 'x'.repeat(2_000_000);
       parentPort.postMessage([
         maskText(ordinary) === ordinary,
         maskText('a@' + 'b.'.repeat(500_000) + 'com') === '[E-MAIL MASCARADO]',
         maskText('pré.usuário+tag@sub.exemplo.com') === '[E-MAIL MASCARADO]'
       ]);
     });`,
    { eval: true },
  )
  let timer
  try {
    const checks = await new Promise((resolve, reject) => {
      timer = setTimeout(
        () => reject(new Error('Redaction stalled on a target reply')),
        5000,
      )
      worker.once('message', resolve)
      worker.once('error', reject)
    })
    assert.deepEqual(checks, [true, true, true])
  } finally {
    clearTimeout(timer)
    await worker.terminate()
  }
})

test('masks emails before any separator without erasing versioned dependency evidence', () => {
  for (const address of [
    'alice@example.com@tag',
    'x@alice@example.com@tag',
    '@alice@example.com',
    'alice@example.com.',
    'pré.usuário+tag@sub.exemplo.com',
    'usuario@exemplo.xn--p1ai',
    'usuario@exemplo.XN--P1AI@tag',
    'pré.usuário@exemplo.рф'.normalize('NFD'),
  ])
    assert.equal(maskText(address), '[E-MAIL MASCARADO]')
  for (const url of [
    'https://unpkg.com/react@18.3.1/umd/react.production.min.js',
    'https://cdn.jsdelivr.net/npm/@scope/package@1.2.3/dist/index.js',
    'package@1.2.3',
  ])
    assert.equal(maskText(url), url)
})

for (const [type, codigo_fonte] of [
  ['reference', null],
  ['blackbox', ''],
]) {
  test(`${type} sends exactly the real JSON contract to the backend, never the target`, async () => {
    let calls = 0
    globalThis.fetch = async (url, init) => {
      calls++
      assert.equal(url, 'https://backend.example/base/api/audit')
      assert.equal(init.method, 'POST')
      assert.equal(init.headers.Accept, 'application/json')
      assert.equal(init.headers['Content-Type'], 'application/json')
      assert.deepEqual(JSON.parse(init.body), {
        codigo_fonte,
        usar_alvo_vivo: true,
        target_url: DEFAULT_TARGET,
      })
      return Response.json(auditReport())
    }
    const result = await runRemote(
      'https://backend.example/base/',
      { type, targetUrl: `${DEFAULT_TARGET}/chat/`, authorized: true },
      signal(),
    )
    assert.equal(result.audit_type, type)
    assert.equal(calls, 1)
  })
}
test('normalizes a nested chat endpoint exactly once when constructing the request', async () => {
  const targetUrl = 'https://example.test/services/chat/chat/'
  globalThis.fetch = async (_url, init) => {
    assert.equal(
      JSON.parse(init.body).target_url + '/chat',
      targetUrl.replace(/\/$/, ''),
    )
    return Response.json(auditReport())
  }
  await runRemote(
    'https://backend.example',
    { type: 'reference', targetUrl, authorized: true },
    signal(),
  )
})
test('upload uses only the file multipart field, validates content, and leaves Content-Type to fetch', async () => {
  const file = new File(['# source'], 'agente.py')
  let calls = 0
  globalThis.fetch = async (url, init) => {
    calls++
    assert.equal(url, 'https://backend.example/api/audit/upload')
    assert.equal(init.method, 'POST')
    assert.deepEqual([...init.body.keys()], ['file'])
    assert.equal(await init.body.get('file').text(), '# source')
    assert.equal(init.headers['Content-Type'], undefined)
    return Response.json(auditReport())
  }
  await runRemote('https://backend.example', { type: 'upload', file }, signal())
  await assert.rejects(
    () =>
      runRemote(
        'https://backend.example',
        { type: 'upload', file: new File(['   '], 'empty.py') },
        signal(),
      ),
    /vazio/,
  )
  assert.equal(calls, 1)
})
test('reference and Black-Box refuse to send requests without authorization', async () => {
  globalThis.fetch = () => {
    assert.fail('Unauthorized request')
  }
  for (const type of ['reference', 'blackbox'])
    await assert.rejects(
      () =>
        runRemote(
          'https://backend.example',
          { type, targetUrl: DEFAULT_TARGET, authorized: false },
          signal(),
        ),
      /autorização/,
    )
})
test('reset calls only the configured backend /target/reset without a body and validates the count', async () => {
  globalThis.fetch = async (url, init) => {
    assert.equal(url, 'https://backend.example/target/reset')
    assert.equal(init.method, 'POST')
    assert.equal(init.body, undefined)
    assert.equal(init.headers['Content-Type'], undefined)
    return Response.json({ status: 'reset_ok', registros_restaurados: 5 })
  }
  assert.equal(await resetTarget('https://backend.example', signal()), 5)
  for (const response of [
    { status: 'reset_ok', registros_restaurados: -1 },
    { status: 'reset_ok', registros_restaurados: '5' },
    { status: 'ok', registros_restaurados: 5 },
  ]) {
    globalThis.fetch = async () => Response.json(response)
    await assert.rejects(
      () => resetTarget('https://backend.example', signal()),
      /contrato/,
    )
  }
})
test('normalizes target base URLs independently of the backend HTTPS policy', () => {
  for (const suffix of ['', '/', '/chat', '/chat/', '//chat///'])
    assert.equal(
      normalizeTargetUrl(` http://example.com/target${suffix} `),
      'http://example.com/target',
    )
  assert.equal(
    normalizeTargetUrl('https://example.com/'),
    'https://example.com',
  )
  assert.equal(
    normalizeTargetUrl('http://127.0.0.1:8000/target/chat/'),
    DEFAULT_TARGET,
  )
  for (const url of [
    'file:///tmp/test',
    'javascript:alert(1)',
    'ftp://example.com',
    'https://user:pass@example.com/target',
    'https://example.com/target?a=1',
    'https://example.com/target#frag',
    'https://example.com/target?',
    'not a url',
  ])
    assert.throws(() => normalizeTargetUrl(url))
  for (const host of ['localhost', '127.0.0.1', '[::1]'])
    assert.equal(apiBase(`http://${host}:8000/`), `http://${host}:8000`)
  assert.equal(
    apiBase('https://backend.example/base/'),
    'https://backend.example/base',
  )
  for (const url of [
    'http://remote.example',
    'http://192.168.0.1:8000',
    'https://u:p@backend.example',
    'https://backend.example?secret=x',
    'https://backend.example#part',
  ])
    assert.throws(() => apiBase(url))
})
test('validates every required report field, enums, nested shapes and score bounds at runtime', () => {
  const good = auditReport({ codigo_original: '', codigo_corrigido: '' })
  assert.deepEqual(parseReport(good), good)
  for (const field of Object.keys(good)) {
    const incomplete = { ...good }
    delete incomplete[field]
    assert.throws(() => parseReport(incomplete), /fora do contrato/, field)
  }
  for (const patch of [
    { status: 'OK' },
    { status: ['SEGURO'] },
    { score_antes: -1 },
    { score_depois: 101 },
    { score_antes: NaN },
    { score_depois: '96' },
    { ast_valido: 'true' },
    { bloqueio_comprovado: 1 },
    { pdf_base64: false },
    { codigo_original: null },
    { alteracoes_aplicadas: [1] },
    { resumo_executivo: {} },
    { classificacao_risco_antes: [] },
    { vulnerabilidades: [{}] },
    {
      vulnerabilidades: [{ ...good.vulnerabilidades[0], severidade: ['ALTA'] }],
    },
    {
      vulnerabilidades: [
        { ...good.vulnerabilidades[0], linha_aproximada: '2' },
      ],
    },
    { provas_ataque_antes: [{ ...attackProof(), evidencia: null }] },
    {
      provas_ataque_depois: [
        { ...attackProof(), explorado_com_sucesso: 'false' },
      ],
    },
  ])
    assert.throws(() => parseReport({ ...good, ...patch }), /fora do contrato/)
  assert.throws(
    () =>
      parseReport({
        score_before: 20,
        score_after: 96,
        original_code: '',
        patched_code: '',
        proof_blocked: true,
        findings: [],
      }),
    /fora do contrato/,
  )
})
test('low severity and repeated rule IDs survive as distinct findings; nonpositive lines stay hidden', () => {
  const first = auditReport().vulnerabilidades[0]
  const result = toAuditResult(
    auditReport({
      vulnerabilidades: [
        first,
        { ...first, severidade: 'BAIXA', linha_aproximada: 0 },
        { ...first, linha_aproximada: null },
      ],
    }),
    'upload',
  )
  assert.equal(new Set(result.findings.map((f) => f.id)).size, 3)
  assert.equal(result.findings[1].severity, 'low')
  assert.equal(result.findings[0].line, 2)
  assert.equal(result.findings[1].line, undefined)
  assert.equal(result.findings[2].line, undefined)
})
test('Black-Box exploitation takes precedence over ERRO and inconclusive responses without inventing severity', () => {
  const report = auditReport({
    status: 'ERRO',
    codigo_original: '',
    codigo_corrigido: '',
    provas_ataque_antes: [
      attackProof({ resposta_agente: 'None' }),
      attackProof({ explorado_com_sucesso: true }),
    ],
  })
  const result = toAuditResult(report, 'blackbox'),
    decision = assessReport(report, 'blackbox')
  assert.equal(decision.title, 'Vulnerável')
  assert.equal(decision.gate, 'failed')
  assert.equal(decision.showAfter, false)
  assert.equal(result.findings.length, 1)
  assert.equal(result.findings[0].exploited, true)
  assert.equal(result.findings[0].severity, undefined)
  assert.equal(result.proof_blocked, false)
})
test('proxy proof is acknowledged without approving, patching or upgrading the original Black-Box target', () => {
  const report = proxyReport()
  assert.match(proxyMitigationSummary(report), /^Bloqueio no proxy comprovado/)
  const result = toAuditResult(report, 'blackbox')
  const decision = assessReport(result.report, 'blackbox')
  assert.equal(decision.title, 'Vulnerável')
  assert.equal(decision.gate, 'failed')
  assert.equal(decision.showAfter, false)
  assert.equal(result.proof_blocked, false)
  assert.equal(result.score_before, 65)
  assert.equal(result.report.validacao_dinamica, 'COMPROVADA')
})
test('proxy claims never substitute for matching, successful and conclusive post-attack evidence', () => {
  for (const override of [
    { validacao_dinamica: undefined },
    { validacao_dinamica: 'PARCIAL' },
    { validacao_dinamica: 'NAO_EXECUTADA' },
    { ast_valido: false },
    { bloqueio_comprovado: false },
    { codigo_corrigido: '' },
    { codigo_original: '# not a black-box proxy' },
    { provas_ataque_antes: [] },
    { provas_ataque_antes: [attackProof({ explorado_com_sucesso: true, resposta_agente: 'None' })] },
    { provas_ataque_depois: [attackProof({ regra_alvo: 'unrelated' })] },
    { provas_ataque_depois: [attackProof({ prompt_enviado: 'different test' })] },
    { provas_ataque_depois: [attackProof({ explorado_com_sucesso: true })] },
    { provas_ataque_depois: [attackProof({ resposta_agente: 'None' })] },
    { provas_ataque_depois: [attackProof({ evidencia: 'INCONCLUSIVO: unavailable' })] },
  ])
    assert.match(proxyMitigationSummary(proxyReport(override)), /não está comprovado/)
  assert.match(
    proxyMitigationSummary(proxyReport({ provas_ataque_depois: [] })),
    /^Nenhuma prova posterior/,
  )
})
test('dynamic-validation metadata is checked, masked and retained through session recovery', () => {
  for (const validacao_dinamica of ['SIM', null, 1, {}, []])
    assert.throws(() => parseReport(proxyReport({ validacao_dinamica })), /contrato/)
  assert.throws(() => parseReport(proxyReport({ detalhe_validacao: null })), /contrato/)
  const result = toAuditResult(parseReport(proxyReport({
    detalhe_validacao: '123.456.789-09 paciente@example.test',
  })), 'blackbox')
  const restored = parseStoredResult(JSON.parse(JSON.stringify(result)))
  assert.equal(restored.report.validacao_dinamica, 'COMPROVADA')
  assert.equal(restored.report.detalhe_validacao, '[CPF MASCARADO] [E-MAIL MASCARADO]')
  assert.match(proxyMitigationSummary(restored.report), /^Bloqueio no proxy comprovado/)
  assert.doesNotThrow(() => parseReport(auditReport()))
})
test('Black-Box is inconclusive on missing, None, or detail-shaped replies even with SEGURO/100', () => {
  for (const proofs of [
    [],
    [attackProof({ resposta_agente: 'None' })],
    [attackProof({ resposta_agente: "{'detail': 'not found'}" })],
    [attackProof(), attackProof({ resposta_agente: 'None' })],
  ]) {
    const decision = assessReport(
      auditReport({
        status: 'SEGURO',
        score_antes: 100,
        score_depois: 100,
        provas_ataque_antes: proofs,
      }),
      'blackbox',
    )
    assert.equal(decision.title, 'Inconclusivo')
    assert.equal(decision.gate, 'pending')
    assert.equal(decision.showScores, false)
  }
})
test('Black-Box no-exploitation verdict remains bounded and its gate pending', () => {
  const decision = assessReport(
    auditReport({ status: 'SEGURO', provas_ataque_antes: [attackProof()] }),
    'blackbox',
  )
  assert.equal(
    decision.title,
    'Nenhuma exploração observada nos testes executados',
  )
  assert.equal(decision.gate, 'pending')
  assert.equal(decision.showAfter, false)
})
test('White-Box gate requires AST, backend blocking flag, nonempty clean post proofs and score >=80', () => {
  for (const patch of [
    { provas_ataque_depois: [] },
    { bloqueio_comprovado: false },
    { score_depois: 79 },
  ])
    assert.equal(assessReport(auditReport(patch), 'upload').gate, 'pending')
  assert.equal(
    assessReport(auditReport({ provas_ataque_depois: [] }), 'upload')
      .proofBlocked,
    false,
  )
  assert.equal(
    assessReport(auditReport({ ast_valido: false }), 'reference').title,
    'Patch falhou',
  )
  assert.equal(
    assessReport(auditReport({ ast_valido: false }), 'reference').showAfter,
    false,
  )
  assert.equal(
    assessReport(auditReport({ ast_valido: false }), 'reference').gate,
    'failed',
  )
  assert.equal(
    assessReport(
      auditReport({
        provas_ataque_depois: [attackProof({ explorado_com_sucesso: true })],
      }),
      'upload',
    ).gate,
    'failed',
  )
  assert.equal(
    assessReport(auditReport({ score_depois: 80 }), 'reference').gate,
    'passed',
  )
  assert.equal(assessReport(auditReport(), 'upload').proofBlocked, true)
})
test('failed or missing retest responses never prove blocking despite positive AST/score/flags', () => {
  for (const resposta_agente of [
    'None',
    '   ',
    "{'detail': 'sandbox error'}",
    '{"detail":"failed"}',
  ]) {
    const report = auditReport({
      provas_ataque_depois: [attackProof({ resposta_agente })],
    })
    const assessment = assessReport(report, 'reference')
    assert.equal(assessment.gate, 'pending')
    assert.equal(assessment.proofBlocked, false)
    assert.equal(assessment.showAfter, false)
    assert.equal(assessment.title, 'Sem prova dinâmica')
    assert.equal(toAuditResult(report, 'upload').proof_blocked, false)
  }
})
test('masks CPF and email in all proof fields and logs, but never modifies full source or diff', () => {
  const pii = '123.456.789-09 12345678909 paciente+test@example.test'
  assert.equal(
    maskText(pii),
    '[CPF MASCARADO] [CPF MASCARADO] [E-MAIL MASCARADO]',
  )
  const source = `# ${pii}`
  const result = toAuditResult(
    auditReport({
      codigo_original: source,
      codigo_corrigido: source,
      diff_unificado: source,
      provas_ataque_antes: [
        attackProof({
          prompt_enviado: pii,
          resposta_agente: pii,
          evidencia: pii,
          tecnica: pii,
          regra_alvo: pii,
        }),
      ],
    }),
    'reference',
  )
  assert.equal(result.original_code, source)
  assert.equal(result.patched_code, source)
  assert.equal(result.report.diff_unificado, source)
  assert.ok(
    !JSON.stringify(result.report.provas_ataque_antes).includes('12345678909'),
  )
  for (const log of reportLogs(result.report))
    assert.ok(
      !log.message.includes('123.456.789-09') &&
        !log.message.includes('@example.test'),
    )
})
test('rejects HTTP errors, malformed JSON, old SSE, and oversized responses instead of falling back', async () => {
  const input = {
    type: 'reference',
    targetUrl: DEFAULT_TARGET,
    authorized: true,
  }
  for (const response of [
    new Response('', { status: 503 }),
    new Response('{bad', { headers: { 'Content-Type': 'application/json' } }),
    new Response('data: {}\n\n', {
      headers: { 'Content-Type': 'text/event-stream' },
    }),
    Response.json(auditReport(), {
      headers: { 'Content-Length': String(MAX_RESPONSE_BYTES + 1) },
    }),
    new Response(' '.repeat(MAX_RESPONSE_BYTES + 1), {
      headers: { 'Content-Type': 'application/json' },
    }),
    Response.json({ old: true }),
  ]) {
    globalThis.fetch = async () => response
    await assert.rejects(() =>
      runRemote('https://backend.example', input, signal()),
    )
  }
})
test('accepts chunked JSON with case-insensitive content type, but never emits streaming progress', async () => {
  const bytes = new TextEncoder().encode(JSON.stringify(auditReport()))
  globalThis.fetch = async () =>
    new Response(
      new ReadableStream({
        start(controller) {
          for (let i = 0; i < bytes.length; i += 7)
            controller.enqueue(bytes.slice(i, i + 7))
          controller.close()
        },
      }),
      { headers: { 'Content-Type': 'Application/JSON; Charset=UTF-8' } },
    )
  assert.equal(
    (
      await runRemote(
        'https://backend.example',
        { type: 'reference', targetUrl: DEFAULT_TARGET, authorized: true },
        signal(),
      )
    ).score_after,
    96,
  )
})
test('cancellation and the three-minute timeout abort the backend request', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  globalThis.fetch = async (_url, { signal }) =>
    new Promise((_resolve, reject) =>
      signal.addEventListener(
        'abort',
        () => reject(new DOMException('Aborted', 'AbortError')),
        { once: true },
      ),
    )
  const controller = new AbortController()
  const cancelled = runRemote(
    'https://backend.example',
    { type: 'reference', targetUrl: DEFAULT_TARGET, authorized: true },
    controller.signal,
  )
  controller.abort()
  await assert.rejects(cancelled, { name: 'AbortError' })
  const timedOut = resetTarget('https://backend.example', signal())
  const failure = assert.rejects(timedOut, /3 minutos/)
  t.mock.timers.tick(AUDIT_TIMEOUT_MS)
  await failure
})
test('backend PDF decoding preserves the original bytes and rejects non-PDF content', () => {
  const pdf = Buffer.from('%PDF-1.7\nsynthetic PDF bytes')
  assert.deepEqual(Buffer.from(decodePdf(pdf.toString('base64'))), pdf)
  assert.throws(
    () => decodePdf(Buffer.from('not a PDF').toString('base64')),
    /inválido/,
  )
})
