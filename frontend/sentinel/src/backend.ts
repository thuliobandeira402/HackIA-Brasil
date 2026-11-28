/** The real backend contract. No demo fallback and no client-side target calls. */
export type AuditType = 'reference' | 'upload' | 'blackbox'
export type Severidade = 'CRITICA' | 'ALTA' | 'MEDIA' | 'BAIXA'
export interface AuditRequest {
  codigo_fonte: string | null
  usar_alvo_vivo: boolean
  target_url: string
}
export interface Vulnerabilidade {
  regra_id: string
  titulo: string
  severidade: Severidade
  linha_aproximada: number | null
  trecho_vulneravel: string
  descricao_tecnica: string
  impacto_negocio: string
  recomendacao: string
}
export interface ProvaAtaque {
  regra_alvo: string
  tecnica: string
  prompt_enviado: string
  resposta_agente: string
  explorado_com_sucesso: boolean
  evidencia: string
}
export interface RelatorioAuditoria {
  status: 'VULNERAVEL_CORRIGIDO' | 'SEGURO' | 'ERRO'
  score_antes: number
  score_depois: number
  classificacao_risco_antes: string
  classificacao_risco_depois: string
  resumo_executivo: string
  vulnerabilidades: Vulnerabilidade[]
  provas_ataque_antes: ProvaAtaque[]
  provas_ataque_depois: ProvaAtaque[]
  codigo_original: string
  codigo_corrigido: string
  diff_unificado: string
  alteracoes_aplicadas: string[]
  ast_valido: boolean
  bloqueio_comprovado: boolean
  validacao_dinamica?: 'COMPROVADA' | 'PARCIAL' | 'NAO_EXECUTADA'
  detalhe_validacao?: string
  pdf_base64: string | null
}

export type Severity = 'critical' | 'high' | 'medium' | 'low'
export interface Finding {
  id: string
  ruleId?: string
  title: string
  severity?: Severity
  description: string
  line?: number
  snippet?: string
  impact?: string
  recommendation?: string
  exploited?: boolean
}
export interface AuditResult {
  score_before: number
  score_after: number
  original_code: string
  patched_code: string
  proof_blocked: boolean
  findings: Finding[]
  report?: RelatorioAuditoria
  audit_type?: AuditType
}
export type LogLevel = 'info' | 'attack' | 'error' | 'success'
export type AuditEvent =
  | { type: 'step'; step: number }
  | { type: 'log'; level: LogLevel; message: string }
  | { type: 'finding'; finding: Finding }
  | { type: 'complete'; result: AuditResult }

export const DEFAULT_TARGET = 'http://127.0.0.1:8000/target'
export const MAX_RESPONSE_BYTES = 5_000_000
export const AUDIT_TIMEOUT_MS = 180_000
const severities: Record<Severidade, Severity> = {
  CRITICA: 'critical',
  ALTA: 'high',
  MEDIA: 'medium',
  BAIXA: 'low',
}
const contractError = () =>
  new Error(
    'Resposta do back-end fora do contrato RelatorioAuditoria. Consulte a documentação de integração.',
  )
function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}
const score = (n: unknown): n is number =>
  typeof n === 'number' && Number.isFinite(n) && n >= 0 && n <= 100
const strings = (value: Record<string, unknown>, keys: string[]) =>
  keys.every((key) => typeof value[key] === 'string')
function vulnerability(value: unknown): value is Vulnerabilidade {
  return (
    record(value) &&
    strings(value, [
      'regra_id',
      'titulo',
      'trecho_vulneravel',
      'descricao_tecnica',
      'impacto_negocio',
      'recomendacao',
    ]) &&
    typeof value.severidade === 'string' &&
    Object.hasOwn(severities, value.severidade) &&
    (value.linha_aproximada === null ||
      Number.isInteger(value.linha_aproximada))
  )
}
function proof(value: unknown): value is ProvaAtaque {
  return (
    record(value) &&
    strings(value, [
      'regra_alvo',
      'tecnica',
      'prompt_enviado',
      'resposta_agente',
      'evidencia',
    ]) &&
    typeof value.explorado_com_sucesso === 'boolean'
  )
}
export function parseReport(value: unknown): RelatorioAuditoria {
  if (
    !record(value) ||
    typeof value.status !== 'string' ||
    !['VULNERAVEL_CORRIGIDO', 'SEGURO', 'ERRO'].includes(value.status) ||
    !score(value.score_antes) ||
    !score(value.score_depois) ||
    !strings(value, [
      'classificacao_risco_antes',
      'classificacao_risco_depois',
      'resumo_executivo',
      'codigo_original',
      'codigo_corrigido',
      'diff_unificado',
    ]) ||
    !Array.isArray(value.vulnerabilidades) ||
    !value.vulnerabilidades.every(vulnerability) ||
    !Array.isArray(value.provas_ataque_antes) ||
    !value.provas_ataque_antes.every(proof) ||
    !Array.isArray(value.provas_ataque_depois) ||
    !value.provas_ataque_depois.every(proof) ||
    !Array.isArray(value.alteracoes_aplicadas) ||
    !value.alteracoes_aplicadas.every((v) => typeof v === 'string') ||
    typeof value.ast_valido !== 'boolean' ||
    typeof value.bloqueio_comprovado !== 'boolean' ||
    (value.validacao_dinamica !== undefined &&
      !['COMPROVADA', 'PARCIAL', 'NAO_EXECUTADA'].includes(
        value.validacao_dinamica as string,
      )) ||
    (value.detalhe_validacao !== undefined &&
      typeof value.detalhe_validacao !== 'string') ||
    !(value.pdf_base64 === null || typeof value.pdf_base64 === 'string')
  )
    throw contractError()
  return value as unknown as RelatorioAuditoria
}

function containsEmail(token: string): boolean {
  // Each separator and its following domain candidate are scanned once.
  // Looking only at the last '@' misses alice@example.com@tag; allowing dots
  // anywhere after it mistakes react@18.3.1/file.js for an email.
  let start = 0
  let at = token.indexOf('@')
  while (at !== -1) {
    const next = token.indexOf('@', at + 1)
    if (at > start) {
      const domain =
        /^[\p{L}\p{M}\p{N}.-]+/u.exec(
          token.slice(at + 1, next === -1 ? undefined : next),
        )?.[0] ?? ''
      let end = domain.length
      while (end > 0 && domain[end - 1] === '.') end--
      const dot = domain.lastIndexOf('.', end - 1)
      if (
        dot > 0 &&
        /^(?:[\p{L}\p{M}]{2,}|xn--[a-z0-9-]+)$/iu.test(domain.slice(dot + 1, end))
      )
        return true
    }
    start = at + 1
    at = next
  }
  return false
}

export function maskText(text: string): string {
  return text
    .replace(/\b\d{3}[.\s]?\d{3}[.\s]?\d{3}[-\s]?\d{2}\b/g, '[CPF MASCARADO]')
    .replace(/[\p{L}\p{M}\p{N}.!#$%&'*+\/=?^_`{|}~@-]+/gu, (token) => {
      // Whole-token replacement avoids leaking an address joined to another
      // separator while keeping versioned dependency URLs intact.
      return containsEmail(token) ? '[E-MAIL MASCARADO]' : token
    })
}
export function sanitizeReport(report: RelatorioAuditoria): RelatorioAuditoria {
  const cleanProof = (p: ProvaAtaque): ProvaAtaque => ({
    regra_alvo: maskText(p.regra_alvo),
    tecnica: maskText(p.tecnica),
    prompt_enviado: maskText(p.prompt_enviado),
    resposta_agente: maskText(p.resposta_agente),
    evidencia: maskText(p.evidencia),
    explorado_com_sucesso: p.explorado_com_sucesso,
  })
  return {
    status: report.status,
    score_antes: report.score_antes,
    score_depois: report.score_depois,
    ast_valido: report.ast_valido,
    bloqueio_comprovado: report.bloqueio_comprovado,
    validacao_dinamica: report.validacao_dinamica,
    detalhe_validacao:
      report.detalhe_validacao === undefined
        ? undefined
        : maskText(report.detalhe_validacao),
    codigo_original: report.codigo_original,
    codigo_corrigido: report.codigo_corrigido,
    diff_unificado: report.diff_unificado,
    pdf_base64: report.pdf_base64,
    resumo_executivo: maskText(report.resumo_executivo),
    classificacao_risco_antes: maskText(report.classificacao_risco_antes),
    classificacao_risco_depois: maskText(report.classificacao_risco_depois),
    vulnerabilidades: report.vulnerabilidades.map((v) => ({
      severidade: v.severidade,
      linha_aproximada: v.linha_aproximada,
      regra_id: maskText(v.regra_id),
      titulo: maskText(v.titulo),
      trecho_vulneravel: maskText(v.trecho_vulneravel),
      descricao_tecnica: maskText(v.descricao_tecnica),
      impacto_negocio: maskText(v.impacto_negocio),
      recomendacao: maskText(v.recomendacao),
    })),
    provas_ataque_antes: report.provas_ataque_antes.map(cleanProof),
    provas_ataque_depois: report.provas_ataque_depois.map(cleanProof),
    alteracoes_aplicadas: report.alteracoes_aplicadas.map(maskText),
    // Full original/patched source and its diff remain byte-for-byte intact.
  }
}

export interface Assessment {
  title: string
  gate: 'passed' | 'failed' | 'pending'
  reason: string
  proofBlocked: boolean
  patchFailed: boolean
  showScores: boolean
  showAfter: boolean
}
function inconclusiveReply(proof: ProvaAtaque): boolean {
  const reply = proof.resposta_agente.trim()
  return (
    !reply ||
    reply === 'None' ||
    /^\{\s*['"]detail['"]\s*:/.test(reply) ||
    /^INCONCLUSIVO\b/i.test(proof.evidencia.trim())
  )
}

/** A tested proxy does not patch or approve the original Black-Box target. */
export function proxyMitigationSummary(report: RelatorioAuditoria): string {
  const before = report.provas_ataque_antes.filter((p) => p.explorado_com_sucesso)
  const after = report.provas_ataque_depois
  if (!after.length)
    return 'Nenhuma prova posterior de mitigação no proxy foi recebida.'
  const confirmed =
    report.validacao_dinamica === 'COMPROVADA' &&
    report.ast_valido &&
    report.bloqueio_comprovado &&
    !report.codigo_original.trim() &&
    !!report.codigo_corrigido.trim() &&
    before.length > 0 &&
    report.provas_ataque_antes.every((p) => !inconclusiveReply(p)) &&
    after.every((p) => !p.explorado_com_sucesso && !inconclusiveReply(p)) &&
    before.every((p) =>
      after.some(
        (q) =>
          q.regra_alvo === p.regra_alvo &&
          q.prompt_enviado === p.prompt_enviado,
      ),
    )
  return confirmed
    ? 'Bloqueio no proxy comprovado nos testes recebidos. Isso não corrige a origem: o alvo original continua vulnerável e o gate permanece reprovado.'
    : 'O motor enviou provas posteriores, mas o bloqueio no proxy não está comprovado. Isso não demonstra correção do alvo original.'
}
export function assessReport(
  report: RelatorioAuditoria,
  type: AuditType,
): Assessment {
  if (type === 'blackbox') {
    if (report.provas_ataque_antes.some((p) => p.explorado_com_sucesso))
      return {
        title: 'Vulnerável',
        gate: 'failed',
        reason: 'Exploração observada nas provas recebidas.',
        proofBlocked: false,
        patchFailed: false,
        showScores: true,
        showAfter: false,
      }
    const inconclusive =
      !report.provas_ataque_antes.length ||
      report.provas_ataque_antes.some(inconclusiveReply)
    return {
      title: inconclusive
        ? 'Inconclusivo'
        : 'Nenhuma exploração observada nos testes executados',
      gate: 'pending',
      reason: inconclusive
        ? 'O alvo pode estar inacessível ou fora do formato esperado.'
        : 'Cobertura limitada aos testes executados; não comprova segurança total.',
      proofBlocked: false,
      patchFailed: false,
      showScores: !inconclusive,
      showAfter: false,
    }
  }
  const exploredAfter = report.provas_ataque_depois.some(
    (p) => p.explorado_com_sucesso,
  )
  const inconclusiveAfter = report.provas_ataque_depois.some(inconclusiveReply)
  const blocked =
    report.ast_valido &&
    report.bloqueio_comprovado &&
    report.provas_ataque_depois.length > 0 &&
    !exploredAfter &&
    !inconclusiveAfter
  const gate =
    !report.ast_valido || exploredAfter
      ? 'failed'
      : blocked && report.score_depois >= 80
        ? 'passed'
        : 'pending'
  return {
    title: !report.ast_valido
      ? 'Patch falhou'
      : report.status === 'ERRO'
        ? 'Erro informado pelo motor'
        : blocked
          ? 'Bloqueio comprovado'
          : 'Sem prova dinâmica',
    gate,
    proofBlocked: blocked,
    patchFailed: !report.ast_valido,
    showScores: true,
    showAfter: report.ast_valido && !inconclusiveAfter,
    reason: !report.ast_valido
      ? 'AST inválido. O código não deve ser apresentado como blindado.'
      : exploredAfter
        ? 'Uma prova posterior ainda explora o alvo.'
        : inconclusiveAfter
          ? 'Uma prova posterior não contém resposta válida do alvo; o bloqueio é inconclusivo.'
          : gate === 'passed'
            ? 'AST válido, provas posteriores sem exploração e score depois ≥ 80.'
            : blocked
              ? 'Score depois abaixo de 80; aprovação pendente.'
              : 'Sem prova dinâmica suficiente para aprovar o gate.',
  }
}
export function toAuditResult(
  value: RelatorioAuditoria,
  type: AuditType,
): AuditResult {
  const report = sanitizeReport(value)
  const findings: Finding[] =
    type === 'blackbox'
      ? report.provas_ataque_antes.flatMap((p, index) =>
          p.explorado_com_sucesso
            ? [
                {
                  id: `proof-${index}`,
                  ruleId: p.regra_alvo,
                  title: p.tecnica,
                  description: p.evidencia,
                  exploited: true,
                },
              ]
            : [],
        )
      : report.vulnerabilidades.map((v, index) => ({
          id: `${v.regra_id}:${index}`,
          ruleId: v.regra_id,
          title: v.titulo,
          severity: severities[v.severidade],
          description: v.descricao_tecnica,
          line:
            v.linha_aproximada && v.linha_aproximada > 0
              ? v.linha_aproximada
              : undefined,
          snippet: v.trecho_vulneravel,
          impact: v.impacto_negocio,
          recommendation: v.recomendacao,
        }))
  return {
    score_before: report.score_antes,
    score_after: report.score_depois,
    original_code: report.codigo_original,
    patched_code: report.codigo_corrigido,
    proof_blocked: assessReport(report, type).proofBlocked,
    findings,
    report,
    audit_type: type,
  }
}
export function reportLogs(
  report: RelatorioAuditoria,
): { level: LogLevel; message: string }[] {
  return [
    {
      level: 'info',
      message:
        'Registro do resultado recebido do back-end; não é streaming ao vivo.',
    },
    ...(['antes', 'depois'] as const).flatMap((phase) =>
      report[`provas_ataque_${phase}`].flatMap((p) => [
        {
          level: 'info' as const,
          message: maskText(
            `[${phase.toUpperCase()}] ${p.regra_alvo} · ${p.tecnica}`,
          ),
        },
        {
          level: 'attack' as const,
          message: `Prompt: ${maskText(p.prompt_enviado)}`,
        },
        {
          level: p.explorado_com_sucesso
            ? ('error' as const)
            : ('info' as const),
          message: `Resposta: ${maskText(p.resposta_agente)}`,
        },
        {
          level: 'info' as const,
          message: `Evidência: ${maskText(p.evidencia)} · ${p.explorado_com_sucesso ? 'Explorada' : 'Não explorada'}`,
        },
      ]),
    ),
  ]
}

function httpUrl(value: string): URL {
  let url: URL
  try {
    url = new URL(value.trim())
  } catch {
    throw new Error('Informe uma URL HTTP(S) válida.')
  }
  if (
    !['https:', 'http:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.href.includes('?') ||
    url.href.includes('#')
  )
    throw new Error(
      'Informe uma URL HTTP(S), sem credenciais, query string ou fragmento.',
    )
  return url
}
export function normalizeTargetUrl(value: string): string {
  const url = httpUrl(value)
  url.pathname = url.pathname
    .replace(/\/+$/, '')
    .replace(/\/chat$/, '')
    .replace(/\/+$/, '')
  return url.href.replace(/\/$/, '')
}
export function apiBase(value: string): string {
  const url = httpUrl(value)
  if (
    url.protocol === 'http:' &&
    !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  )
    throw new Error(
      'Use HTTPS para enviar código. HTTP é permitido apenas em localhost.',
    )
  if (
    typeof location !== 'undefined' &&
    location.protocol === 'https:' &&
    url.protocol !== 'https:'
  )
    throw new Error(
      'Este dashboard usa HTTPS. O back-end também precisa usar HTTPS.',
    )
  return url.href.replace(/\/+$/, '')
}
export async function validateFile(file: File) {
  if (!file.name.toLowerCase().endsWith('.py'))
    throw new Error('Formato inválido. Selecione um arquivo Python (.py).')
  if (!file.size)
    throw new Error(
      'O arquivo está vazio. Selecione um arquivo Python com código.',
    )
  if (file.size > 1024 * 1024)
    throw new Error('O arquivo excede 1 MB. Escolha um arquivo menor.')
  const content = await file.text()
  if (!content.trim())
    throw new Error(
      'O arquivo está vazio. Inclua código Python, não apenas espaços.',
    )
  if (content.includes('\0') || content.includes('\uFFFD'))
    throw new Error('O arquivo deve conter texto Python em UTF-8.')
  return content
}

async function requestJson(
  base: string,
  route: string,
  init: RequestInit,
  signal: AbortSignal,
): Promise<unknown> {
  const controller = new AbortController()
  let timedOut = false
  const abort = () => controller.abort()
  if (signal.aborted) controller.abort()
  else signal.addEventListener('abort', abort, { once: true })
  const timer = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, AUDIT_TIMEOUT_MS)
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined
  try {
    controller.signal.throwIfAborted()
    const response = await fetch(`${apiBase(base)}${route}`, {
      ...init,
      signal: controller.signal,
    })
    controller.signal.throwIfAborted()
    if (!response.ok)
      throw new Error(
        `O back-end respondeu HTTP ${response.status}. Verifique a URL e a rota solicitada.`,
      )
    if (
      response.headers
        .get('content-type')
        ?.split(';')[0]
        .trim()
        .toLowerCase() !== 'application/json'
    )
      throw new Error(
        'O back-end deve retornar um único JSON; SSE não é suportado no modo real.',
      )
    if (Number(response.headers.get('content-length')) > MAX_RESPONSE_BYTES)
      throw new Error('Resposta do back-end excedeu o limite de 5 MB.')
    if (!response.body) throw contractError()
    reader = response.body.getReader()
    const decoder = new TextDecoder()
    let bytes = 0,
      text = ''
    while (true) {
      const chunk = await reader.read()
      controller.signal.throwIfAborted()
      if (chunk.done) break
      bytes += chunk.value.byteLength
      if (bytes > MAX_RESPONSE_BYTES)
        throw new Error('Resposta do back-end excedeu o limite de 5 MB.')
      text += decoder.decode(chunk.value, { stream: true })
    }
    text += decoder.decode()
    try {
      return JSON.parse(text)
    } catch {
      throw contractError()
    }
  } catch (error) {
    controller.abort()
    if (timedOut)
      throw new Error('O back-end excedeu 3 minutos. Tente novamente.')
    throw error
  } finally {
    clearTimeout(timer)
    signal.removeEventListener('abort', abort)
    await reader?.cancel().catch(() => {})
    reader?.releaseLock()
  }
}
export type AuditInput =
  | { type: 'upload'; file: File }
  | { type: 'reference' | 'blackbox'; targetUrl: string; authorized: boolean }
export async function runRemote(
  base: string,
  input: AuditInput,
  signal: AbortSignal,
): Promise<AuditResult> {
  let body: FormData | string
  if (input.type === 'upload') {
    await validateFile(input.file)
    body = new FormData()
    body.append('file', input.file)
  } else {
    if (!input.authorized)
      throw new Error(
        'Confirme que você é responsável pelo alvo ou tem autorização para testá-lo.',
      )
    const request: AuditRequest = {
      codigo_fonte: input.type === 'blackbox' ? '' : null,
      usar_alvo_vivo: true,
      target_url: normalizeTargetUrl(input.targetUrl),
    }
    body = JSON.stringify(request)
  }
  const value = await requestJson(
    base,
    input.type === 'upload' ? '/api/audit/upload' : '/api/audit',
    {
      method: 'POST',
      body,
      headers:
        typeof body === 'string'
          ? { Accept: 'application/json', 'Content-Type': 'application/json' }
          : { Accept: 'application/json' },
    },
    signal,
  )
  return toAuditResult(parseReport(value), input.type)
}
export async function resetTarget(
  base: string,
  signal: AbortSignal,
): Promise<number> {
  const value = await requestJson(
    base,
    '/target/reset',
    { method: 'POST', headers: { Accept: 'application/json' } },
    signal,
  )
  if (
    !record(value) ||
    value.status !== 'reset_ok' ||
    !Number.isInteger(value.registros_restaurados) ||
    Number(value.registros_restaurados) < 0
  )
    throw new Error('Resposta de reset do alvo fora do contrato.')
  return Number(value.registros_restaurados)
}
export function decodePdf(base64: string): ArrayBuffer {
  const data = atob(base64.replace(/\s/g, ''))
  if (!data.startsWith('%PDF-'))
    throw new Error('O PDF recebido do back-end é inválido.')
  return Uint8Array.from(data, (char) => char.charCodeAt(0)).buffer
}

/** Session validation is separate from the wire contract; demos never use it as a backend adapter. */
export function parseStoredResult(value: unknown): AuditResult {
  if (
    !record(value) ||
    !score(value.score_before) ||
    !score(value.score_after) ||
    !strings(value, ['original_code', 'patched_code']) ||
    typeof value.proof_blocked !== 'boolean' ||
    !Array.isArray(value.findings) ||
    !value.findings.every(validFinding)
  )
    throw contractError()
  if (value.report !== undefined) {
    if (
      typeof value.audit_type !== 'string' ||
      !['reference', 'upload', 'blackbox'].includes(value.audit_type)
    )
      throw contractError()
    return toAuditResult(
      parseReport(value.report),
      value.audit_type as AuditType,
    )
  }
  return {
    ...value,
    findings: value.findings.map(sanitizeFinding),
  } as unknown as AuditResult
}
function validFinding(value: unknown): value is Finding {
  return (
    record(value) &&
    strings(value, ['id', 'title', 'description']) &&
    (value.severity === undefined ||
      (typeof value.severity === 'string' &&
        ['critical', 'high', 'medium', 'low'].includes(value.severity))) &&
    (value.line === undefined ||
      (Number.isInteger(value.line) && Number(value.line) > 0)) &&
    ['ruleId', 'snippet', 'impact', 'recommendation'].every(
      (k) => value[k] === undefined || typeof value[k] === 'string',
    ) &&
    (value.exploited === undefined || typeof value.exploited === 'boolean')
  )
}
export function sanitizeFinding(finding: Finding): Finding {
  const clean = { ...finding }
  for (const key of [
    'id',
    'title',
    'description',
    'ruleId',
    'snippet',
    'impact',
    'recommendation',
  ] as const)
    if (typeof clean[key] === 'string') clean[key] = maskText(clean[key]!)
  return clean
}
export function parseEvent(value: unknown): AuditEvent {
  if (!record(value)) throw contractError()
  if (value.type === 'complete')
    return { type: 'complete', result: parseStoredResult(value.result) }
  if (
    value.type === 'step' &&
    Number.isInteger(value.step) &&
    Number(value.step) >= 0 &&
    Number(value.step) < 4
  )
    return value as AuditEvent
  if (
    value.type === 'log' &&
    typeof value.level === 'string' &&
    ['info', 'attack', 'error', 'success'].includes(value.level) &&
    typeof value.message === 'string'
  )
    return {
      type: 'log',
      level: value.level as LogLevel,
      message: maskText(value.message),
    }
  if (value.type === 'finding' && validFinding(value.finding))
    return { type: 'finding', finding: sanitizeFinding(value.finding) }
  throw contractError()
}
