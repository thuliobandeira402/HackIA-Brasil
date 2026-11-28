import { useEffect, useEffectEvent, useLayoutEffect, useMemo, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import {
  Activity,
  ArrowDown,
  ArrowRight,
  ArrowUpRight,
  Braces,
  Check,
  CheckCheck,
  CheckCircle2,
  ChevronDown,
  CircleHelp,
  Code2,
  Copy,
  Download,
  FileCode2,
  FlaskConical,
  LoaderCircle,
  LockKeyhole,
  Maximize2,
  Minimize2,
  Play,
  Radio,
  RotateCcw,
  ScanLine,
  Settings2,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
  TriangleAlert,
  UploadCloud,
  X,
  Zap,
} from 'lucide-react'
import { originalCode, runDemo, runFileDemo, validateFile } from './audit'
import type {
  AuditEvent,
  AuditResult,
  Finding,
  LogLevel,
  Severity,
} from './audit'
import { copyText, download } from './download'
import { compareCode } from './diff'
import type { DiffRow } from './diff'
import { exportPdf } from './export'
import { readSession, saveSession } from './session'
import {
  apiBase,
  assessReport,
  DEFAULT_TARGET,
  decodePdf,
  maskText,
  normalizeTargetUrl,
  reportLogs,
  resetTarget,
  runRemote,
} from './backend'
import type { AuditType } from './backend'
import { BackendEvidence } from './BackendEvidence'
import { BackendHealthCheck } from './BackendHealthCheck'
import type { Log } from './session'
import { RouteLink } from './RouteLink'
import type { AuditEntry } from './landing/AuditActions'
import scoreTrack from './assets/figma-v2/score-track.svg'
import scoreProgress from './assets/figma-v2/score-progress.svg'
import './dashboard-v2.css'

const stages = [
  {
    title: 'Análise SAST',
    detail: 'Mapeamento de vulnerabilidades',
    icon: ScanLine,
  },
  {
    title: 'Ataque Red Team',
    detail: 'Exploração dinâmica do agente',
    icon: Zap,
  },
  {
    title: 'Auto-Patch AST',
    detail: 'Geração e validação da correção',
    icon: Braces,
  },
  {
    title: 'Prova de bloqueio',
    detail: 'Novo teste e verificação do patch',
    icon: ShieldCheck,
  },
]
const severities = {
  critical: 'CRÍTICA',
  high: 'ALTA',
  medium: 'MÉDIA',
  low: 'BAIXA',
}
type State = 'ready' | 'running' | 'done' | 'error'

function PanelTitle({
  icon: Icon,
  children,
  aside,
}: {
  icon: typeof Shield
  children: React.ReactNode
  aside?: React.ReactNode
}) {
  return (
    <div className="panel-title">
      <h2>
        <Icon size={16} />
        {children}
      </h2>
      {aside}
    </div>
  )
}

function Code({
  code,
  kind,
  rows,
}: {
  code: string
  kind: 'before' | 'after'
  rows?: DiffRow[]
}) {
  const lines =
    rows ??
    code
      .split('\n')
      .map((text, i) => ({ text, kind: 'context', [kind]: i + 1 }) as DiffRow)
  return (
    <pre className="code-content" tabIndex={0}>
      {lines.slice(0, 500).map((row, i) => (
        <div
          className={`code-line ${row.kind === 'context' ? '' : row.kind}`}
          key={i}
        >
          <span className="line-number">
            {row[kind] ?? row.before ?? row.after ?? ' '}
          </span>
          <span className="line-sign">
            {row.kind !== 'context' ? (row.kind === 'before' ? '−' : '+') : ' '}
          </span>
          <code>
            {row.text
              .slice(0, 5000)
              .split(/("[^"]*"|\b(?:import|from|def|return|str)\b|#.*)/g)
              .map((part, n) => (
                <span
                  key={n}
                  className={
                    part.startsWith('"')
                      ? 'syntax-string'
                      : part.startsWith('#')
                        ? 'syntax-comment'
                        : /^(import|from|def|return|str)$/.test(part)
                          ? 'syntax-keyword'
                          : ''
                  }
                >
                  {part}
                </span>
              ))}
          </code>
        </div>
      ))}
      {lines.length > 500 && (
        <div className="code-preview-note">
          Prévia limitada a 500 linhas. O download contém o arquivo completo.
        </div>
      )}
    </pre>
  )
}

export default function App({
  active,
  entry,
  onEntryHandled,
}: {
  active: boolean
  entry?: AuditEntry
  onEntryHandled: () => void
}) {
  const [saved] = useState(readSession)
  const [recoveryAvailable, setRecoveryAvailable] = useState(true)
  const [state, setState] = useState<State>(
    saved?.state === 'running' ? 'error' : (saved?.state ?? 'ready'),
  )
  const [step, setStep] = useState(saved?.step ?? -1)
  const [findings, setFindings] = useState<Finding[]>(saved?.findings ?? [])
  const [result, setResult] = useState<AuditResult | null>(
    saved?.result ?? null,
  )
  const [logs, setLogs] = useState<Log[]>(saved?.logs ?? [])
  const [file, setFile] = useState<File | null>(null)
  const [mode, setMode] = useState<'demo' | 'live'>(saved?.mode ?? 'demo')
  const [backend, setBackend] = useState(saved?.backend ?? '')
  const [error, setError] = useState(
    saved?.state === 'running'
      ? 'A página foi recarregada e a auditoria foi interrompida. As evidências parciais foram preservadas; inicie novamente.'
      : '',
  )
  const [uploadError, setUploadError] = useState('')
  const [targetName, setTargetName] = useState(
    saved?.targetName ?? '/target/chat',
  )
  const [auditType, setAuditType] = useState<AuditType>(
    saved?.auditType ?? 'reference',
  )
  const [targetUrl, setTargetUrl] = useState(saved?.targetUrl ?? DEFAULT_TARGET)
  const [authorized, setAuthorized] = useState(false)
  const [resetBusy, setResetBusy] = useState(false)
  const [resetMessage, setResetMessage] = useState('')
  const [resetFailed, setResetFailed] = useState(false)
  const resetController = useRef<AbortController | null>(null)
  const [targetOpen, setTargetOpen] = useState(saved?.mode === 'live')
  const [dragging, setDragging] = useState(false)
  const [filter, setFilter] = useState<Severity | 'all'>('all')
  const [expanded, setExpanded] = useState<string | null>(null)
  const [terminalFull, setTerminalFull] = useState(false)
  const [follow, setFollow] = useState(true)
  const [unified, setUnified] = useState(false)
  const [modal, setModal] = useState<'settings' | 'help' | null>(null)
  const [notice, setNotice] = useState(
    saved?.state === 'done'
      ? 'Resultado restaurado nesta aba. Reenvie o arquivo para uma nova execução, se necessário.'
      : '',
  )
  const [pdfBusy, setPdfBusy] = useState(false)
  const [elapsed, setElapsed] = useState(saved?.elapsed ?? 0)
  const [pyBusy, setPyBusy] = useState(false)
  const pdfTask = useRef(false)
  const pyRequestedAt = useRef(0)
  const modalOpenedAt = useRef(0)
  const controller = useRef<AbortController | null>(null)
  const runId = useRef(0)
  const uploadId = useRef(0)
  const fileInput = useRef<HTMLInputElement>(null)
  const terminal = useRef<HTMLDivElement>(null)
  const dialog = useRef<HTMLDialogElement>(null)
  const running = state === 'running',
    done = state === 'done'
  const demo = mode === 'demo'
  const busy = running || resetBusy
  const blackbox = auditType === 'blackbox'
  const filePreview = demo && auditType === 'upload'
  const assessment = result?.report
    ? assessReport(result.report, auditType)
    : null
  const gate =
    assessment?.gate ??
    (filePreview
      ? 'pending'
      : result?.proof_blocked && result.score_after >= 80
        ? 'passed'
        : 'failed')
  const showScores = assessment?.showScores ?? true
  const showAfter = !blackbox && (assessment?.showAfter ?? true)
  const canDownloadCode =
    !!result?.patched_code.trim() && !blackbox && !assessment?.patchFailed
  let normalizedTarget = '',
    targetUrlError = ''
  try {
    normalizedTarget = normalizeTargetUrl(targetUrl)
  } catch (e) {
    targetUrlError = (e as Error).message
  }
  const diffRows = useMemo(
    () =>
      result ? compareCode(result.original_code, result.patched_code) : [],
    [result],
  )

  useEffect(() => {
    const persisted = saveSession({
      state,
      step,
      findings,
      result,
      logs,
      mode,
      backend,
      targetName,
      elapsed,
      auditType,
      targetUrl,
    })
    setRecoveryAvailable(persisted)
  }, [
    state,
    step,
    findings,
    result,
    logs,
    mode,
    backend,
    targetName,
    elapsed,
    auditType,
    targetUrl,
  ])

  useEffect(
    () => () => {
      controller.current?.abort()
      resetController.current?.abort()
    },
    [],
  )
  useEffect(() => {
    if (active && follow && terminal.current)
      terminal.current.scrollTop = terminal.current.scrollHeight
  }, [active, logs, follow])
  useLayoutEffect(() => {
    if (modal && active) {
      modalOpenedAt.current = performance.now()
      dialog.current?.showModal()
    } else {
      dialog.current?.close()
      if (modal) setModal(null)
    }
  }, [active, modal])
  useEffect(() => {
    if (!notice) return
    const timer = setTimeout(() => setNotice(''), 4000)
    return () => clearTimeout(timer)
  }, [notice])
  useEffect(() => {
    if (!running) return
    const timer = setInterval(() => setElapsed((n) => n + 1), 1000)
    return () => clearInterval(timer)
  }, [running])

  const applyEntry = useEffectEvent((next: AuditEntry) => {
    onEntryHandled()
    if (busy) {
      setNotice('Aguarde a operação em andamento antes de trocar de alvo.')
      return
    }

    setMode('demo')
    setModal(null)
    setNotice('')
    if (next.kind === 'file') {
      uploadId.current++
      applyFileSelection(next.file)
      setNotice('Arquivo pronto para pré-análise local.')
    } else {
      setFile(null)
      setAuditType('reference')
      setAuthorized(false)
      setTargetName('/target/chat')
      setUploadError('')
      void audit(true)
    }
  })
  useEffect(() => {
    if (!active || !entry) return
    // Defer until after the mount/cleanup cycle under StrictMode.
    const task = setTimeout(() => applyEntry(entry), 0)
    return () => clearTimeout(task)
  }, [active, entry])

  function reset() {
    resetController.current?.abort()
    resetController.current = null
    setResetBusy(false)
    setResetMessage('')
    setAuthorized(false)
    setAuditType('reference')
    setTargetUrl(DEFAULT_TARGET)
    runId.current++
    uploadId.current++
    controller.current?.abort()
    controller.current = null
    setState('ready')
    setStep(-1)
    setFindings([])
    setResult(null)
    setLogs([])
    setFile(null)
    setTargetName('/target/chat')
    setTargetOpen(false)
    setUploadError('')
    setError('')
    setFilter('all')
    setExpanded(null)
    setElapsed(0)
    setTerminalFull(false)
    setUnified(false)
    setFollow(true)
    setPdfBusy(false)
    setPyBusy(false)
    setNotice('Demo restaurada. Pronto para uma nova auditoria.')
    window.scrollTo({ top: 0, left: 0, behavior: 'instant' })
  }
  async function selectFile(value?: File) {
    if (!value || busy) return
    const id = ++uploadId.current
    try {
      await validateFile(value)
      if (uploadId.current !== id) return
      applyFileSelection(value)
    } catch (e) {
      if (uploadId.current === id) rejectUpload((e as Error).message)
    }
  }
  function applyFileSelection(value: File) {
    clearResults()
    setFile(value)
    setAuditType('upload')
    setAuthorized(false)
    setTargetName(value.name)
    setUploadError('')
    setTargetOpen(false)
  }
  function rejectUpload(message: string) {
    uploadId.current++
    clearResults()
    setFile(null)
    setTargetName('/target/chat')
    setAuditType('upload')
    setTargetOpen(true)
    setUploadError(message)
    setError('')
  }
  function clearResults() {
    runId.current++
    setState('ready')
    setStep(-1)
    setFindings([])
    setResult(null)
    setLogs([])
    setElapsed(0)
    setExpanded(null)
    setFilter('all')
    setPdfBusy(false)
    setFollow(true)
    setError('')
  }

  async function audit(startReferenceDemo = false) {
    if (busy) return
    const local = startReferenceDemo || demo
    const type = startReferenceDemo ? 'reference' : auditType
    if (type === 'upload' && !file) {
      setUploadError(
        'Selecione ou reenvie o arquivo para iniciar uma nova auditoria. O resultado anterior foi preservado.',
      )
      setTargetOpen(true)
      return
    }
    uploadId.current++
    if (!local) {
      try {
        apiBase(backend)
        if (auditType !== 'upload') {
          if (targetUrlError) {
            setError(targetUrlError)
            setTargetOpen(true)
            return
          }
          if (!authorized) {
            setError(
              'Confirme que você é responsável pelo alvo ou tem autorização para testá-lo.',
            )
            setTargetOpen(true)
            return
          }
        }
      } catch (e) {
        setError((e as Error).message)
        setModal('settings')
        return
      }
    }
    clearResults()
    setState('running')
    setTargetOpen(false)
    setError('')
    const abort = new AbortController()
    controller.current = abort
    const id = ++runId.current
    let completed = false,
      timedOut = false
    const timeout = setTimeout(() => {
      timedOut = true
      abort.abort()
    }, 180_000)
    const emit = (event: AuditEvent) => {
      if (id !== runId.current || abort.signal.aborted || completed) return
      if (event.type === 'step') setStep((n) => Math.max(n, event.step))
      if (event.type === 'log')
        setLogs((items) => [
          ...items.slice(-499),
          {
            level: event.level,
            message: maskText(event.message),
            time: new Date().toLocaleTimeString('pt-BR'),
          },
        ])
      if (event.type === 'finding')
        setFindings((items) => [
          ...items.filter((f) => f.id !== event.finding.id),
          event.finding,
        ])
      if (event.type === 'complete') {
        completed = true
        setResult(event.result)
        setFindings(event.result.findings)
        setStep(4)
        setState('done')
      }
    }
    try {
      if (local && type === 'upload' && file) await runFileDemo(file, abort.signal, emit)
      else if (local) await runDemo(abort.signal, emit)
      else {
        const remote = await runRemote(
          backend,
          auditType === 'upload'
            ? { type: 'upload', file: file! }
            : { type: auditType, targetUrl, authorized },
          abort.signal,
        )
        if (id !== runId.current || abort.signal.aborted) return
        const time = new Date().toLocaleTimeString('pt-BR')
        setLogs(reportLogs(remote.report!).map((log) => ({ ...log, time })))
        emit({ type: 'complete', result: remote })
      }
    } catch (e) {
      if (id !== runId.current) return
      setState('error')
      const message = timedOut
        ? 'O back-end excedeu 3 minutos. Tente novamente ou selecione o modo demo.'
        : (e as Error).name === 'TypeError'
          ? 'Não foi possível acessar o back-end. Verifique a URL, HTTPS e CORS, ou selecione o modo demo.'
          : (e as Error).message
      setError(maskText(message))
      setLogs((items) => [
        ...items,
        {
          level: 'error',
          message: maskText(message),
          time: new Date().toLocaleTimeString('pt-BR'),
        },
      ])
    } finally {
      clearTimeout(timeout)
    }
  }
  function cancel() {
    runId.current++
    controller.current?.abort()
    setState('error')
    setError('Auditoria cancelada. Nenhum resultado ou patch foi confirmado.')
  }
  function configure(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    const nextMode = data.get('mode') as 'demo' | 'live'
    const url = String(data.get('backend') || '').trim()
    if (nextMode === 'live') {
      try {
        apiBase(url)
      } catch (e) {
        setError((e as Error).message)
        return
      }
    }
    uploadId.current++
    clearResults()
    setAuthorized(false)
    setResetMessage('')
    if (nextMode === 'demo' && auditType === 'blackbox') {
      setAuditType('reference')
      setTargetName('/target/chat')
    }
    setTargetOpen(nextMode === 'live')
    setMode(nextMode)
    setBackend(url)
    setError('')
    setModal(null)
    setNotice(
      nextMode === 'demo'
        ? 'Modo demonstrativo ativado.'
        : 'Integração configurada. A conexão será verificada ao auditar.',
    )
  }
  async function pdf() {
    if (!result || pdfTask.current) return
    pdfTask.current = true
    const id = runId.current
    setPdfBusy(true)
    try {
      const bytes = result.report?.pdf_base64
        ? decodePdf(result.report.pdf_base64)
        : await exportPdf(
            result,
            demo,
            auditType === 'upload' || demo ? targetName : normalizedTarget,
            logs.map((log) => `${log.time} ${log.message}`),
          )
      if (id !== runId.current) return
      download(
        bytes,
        demo ? 'sentinel-relatorio-demo.pdf' : 'relatorio_auditoria_appsec.pdf',
        'application/pdf',
      )
      setNotice('Download do PDF solicitado ao navegador.')
    } catch {
      if (id === runId.current)
        setError(
          'Não foi possível baixar ou gerar o PDF. Verifique o relatório recebido e tente novamente.',
        )
    } finally {
      pdfTask.current = false
      if (id === runId.current) setPdfBusy(false)
    }
  }

  function python() {
    if (!result || !canDownloadCode || Date.now() - pyRequestedAt.current < 800)
      return
    pyRequestedAt.current = Date.now()
    setPyBusy(true)
    download(
      result.patched_code,
      demo
        ? filePreview
          ? 'modelo_local_demo.py'
          : 'agente_blindado_exemplo_demo.py'
        : assessment?.proofBlocked
          ? 'agente_blindado.py'
          : 'patch_para_revisao.py',
      'text/plain;charset=utf-8',
    )
    setNotice(
      'Download Python solicitado. Confira o navegador; se bloquear, use Copiar código no comparador.',
    )
    setTimeout(() => setPyBusy(false), 800)
  }

  function selectAuditType(type: AuditType) {
    if (busy || type === auditType || (demo && type === 'blackbox')) return
    uploadId.current++
    clearResults()
    setAuditType(type)
    setFile(null)
    setTargetName('/target/chat')
    setUploadError('')
    setAuthorized(false)
  }
  async function restoreTarget() {
    if (running || resetController.current) return
    const abort = new AbortController()
    resetController.current = abort
    setResetBusy(true)
    setResetMessage('')
    setResetFailed(false)
    try {
      const count = await resetTarget(backend, abort.signal)
      if (resetController.current === abort)
        setResetMessage(
          `${count} registros restaurados no alvo de demonstração.`,
        )
    } catch (e) {
      if (resetController.current === abort) {
        setResetFailed(true)
        setResetMessage(
          maskText(
            (e as Error).message ||
              'Não foi possível restaurar o alvo. Verifique a conexão.',
          ),
        )
      }
    } finally {
      if (resetController.current === abort) {
        resetController.current = null
        setResetBusy(false)
      }
    }
  }

  return (
    <div className={`app-shell ${done && !targetOpen ? 'audit-results' : ''}`}>
      <div className="workspace">
        <header className="topbar">
          <div className="topbar-inner">
            <RouteLink
              href="/"
              className="wordmark"
              aria-label="AppSec Agent — voltar à apresentação"
            >
              <img src="/icon.svg" width="52" height="52" alt="" />
              <span className="brand-copy">
                <strong>AppSec Agent</strong>
                <small>Hack IA Brasil</small>
              </span>
            </RouteLink>
            <div className="topbar-right">
              <button
                className="icon-button"
                aria-label="Configurações"
                title="Configurações"
                disabled={busy}
                onClick={() => setModal('settings')}
              >
                <Settings2 size={18} />
              </button>
              <button
                className="icon-button"
                aria-label="Ajuda e documentação"
                title="Ajuda e documentação"
                onClick={() => setModal('help')}
              >
                <CircleHelp size={18} />
              </button>
              <span
                className={`status-pill ${running ? 'busy' : done ? 'complete' : state === 'error' ? 'failed' : ''}`}
                role="status"
              >
                <span className="dot" />
                {running
                  ? 'Auditando'
                  : done
                    ? 'Concluído'
                    : state === 'error'
                      ? 'Interrompido'
                      : 'Auditor'}
              </span>
              <button className="button subtle reset-demo" onClick={reset}>
                Resetar demo
              </button>
            </div>
          </div>
        </header>
        <main tabIndex={-1} aria-label="Dashboard de auditoria">
          <h1 className="visually-hidden">Central de auditoria AppSec Agent</h1>
          <div className="demo-banner">
            <FlaskConical size={16} />
            <span>
              {demo ? (
                <>
                  <strong>Modo demo</strong>
                  <span className="banner-divider">/</span>
                  {filePreview
                    ? 'Pré-análise do arquivo: heurísticas locais, sem execução ou prova dinâmica.'
                    : 'Pipeline clínico com dados fictícios. Nenhum ataque real é executado.'}
                </>
              ) : (
                <>
                  <strong>Modo integrado</strong>
                  <span className="banner-divider">/</span>Resultados fornecidos
                  pelo seu back-end. Não há fallback silencioso para a demo.
                </>
              )}
            </span>
            <button onClick={() => setModal('settings')} disabled={busy}>
              {demo ? 'Conectar back-end' : 'Configurar conexão'}
              <ArrowRight size={14} />
            </button>
          </div>
          <div className="audit-controls">
            <div className="audit-help">
              <button className="text-action" onClick={() => setModal('help')}>
                <CircleHelp size={15} /> Ajuda
              </button>
              <span>
                {demo ? 'Demonstração' : 'Integração real'} ·{' '}
                {String(Math.floor(elapsed / 60)).padStart(2, '0')}:
                {String(elapsed % 60).padStart(2, '0')}
              </span>
            </div>
            <div className="heading-actions" hidden={done && !targetOpen}>
              {running && (
                <button
                  className="button danger-button"
                  onClick={(event) => {
                    if (event.detail < 2) cancel()
                  }}
                >
                  <X size={15} /> Cancelar auditoria
                </button>
              )}
              <button
                className="button primary start-audit"
                disabled={busy}
                onClick={(event) => {
                  if (event.detail < 2) void audit()
                }}
              >
                {running ? (
                  <LoaderCircle className="spin" size={16} />
                ) : (
                  <Play size={15} fill="currentColor" />
                )}
                {running
                  ? 'Auditando...'
                  : done
                    ? 'Auditar novamente'
                    : filePreview
                      ? 'Pré-analisar arquivo'
                      : 'Auditar Agente'}
              </button>
            </div>
          </div>
          {!recoveryAvailable && (
            <div className="error-banner" role="alert">
              <TriangleAlert size={17} />
              <span>
                Não foi possível salvar a recuperação nesta aba (limite ou
                bloqueio de armazenamento). Exporte o resultado antes de
                recarregar ou sair; a cópia anterior foi descartada para evitar
                resultados desatualizados.
              </span>
            </div>
          )}
          {error && (
            <div className="error-banner" role="alert">
              <TriangleAlert size={17} />
              <span>{error}</span>
              <button
                className="icon-button"
                aria-label="Fechar aviso"
                onClick={() => setError('')}
              >
                <X size={16} />
              </button>
            </div>
          )}

          <section className="panel pipeline">
            <PanelTitle
              icon={Activity}
              aside={
                <span className="small-mono">
                  {demo
                    ? `${done ? '4' : Math.max(0, step)}/4 ETAPAS`
                    : 'RESPOSTA JSON ÚNICA'}
                </span>
              }
            >
              Pipeline de auditoria
            </PanelTitle>
            <div className="stepper">
              {stages.map(({ title, detail }, i) => {
                const skipped = blackbox && i !== 1
                const complete =
                  !skipped &&
                  (demo
                    ? step > i
                    : done &&
                      (i !== 2 || !assessment?.patchFailed) &&
                      (i !== 3 || !!assessment?.proofBlocked))
                const active = demo && step === i
                return (
                  <div
                    key={title}
                    className={`step ${complete ? 'step-complete' : ''} ${active ? 'step-active' : ''} ${done && i === 3 ? 'step-result' : ''}`}
                    title={detail}
                  >
                    <div className="step-node">
                      {complete && !(done && i === 3) ? (
                        <Check size={16} />
                      ) : active && running ? (
                        <LoaderCircle size={17} className="spin" />
                      ) : (
                        i + 1
                      )}
                    </div>
                    <div className="step-text">
                      <h3>
                        {i + 1}. {title}
                        {skipped && (
                          <span className="stage-status">
                            {i === 0 ? 'Pulado' : 'Não se aplica'}
                          </span>
                        )}
                        {!demo && done && !skipped && (
                          <span className="stage-status">
                            {i === 2 && assessment?.patchFailed
                              ? 'Patch falhou'
                              : i === 3 && !assessment?.proofBlocked
                                ? 'Sem prova dinâmica'
                                : 'Resultado recebido'}
                          </span>
                        )}
                        {active && running && (
                          <span className="running-label">EM EXECUÇÃO</span>
                        )}
                      </h3>
                      <p>
                        {skipped
                          ? 'Não se aplica'
                          : !demo
                            ? running
                              ? 'Aguardando backend'
                              : done
                                ? i === 2 && assessment?.patchFailed
                                  ? 'Patch falhou'
                                  : i === 3
                                    ? assessment?.proofBlocked
                                      ? 'Resultado atual'
                                      : 'Sem prova dinâmica'
                                    : 'Resultado recebido'
                                : 'Aguardando'
                            : done && i === 3
                              ? filePreview
                                ? 'Sem prova dinâmica'
                                : 'Resultado atual'
                              : complete
                                ? filePreview
                                  ? 'Simulada'
                                  : 'Concluída'
                                : active && running
                                  ? 'Em execução'
                                  : 'Aguardando'}
                      </p>
                    </div>
                    <span className="step-index">0{i + 1}</span>
                  </div>
                )
              })}
            </div>
            <div className="pipeline-footer">
              <span>
                <span className={`dot ${running ? 'cyan' : ''}`} />
                {running
                  ? 'Pipeline em execução'
                  : done
                    ? 'Pipeline finalizado'
                    : 'Aguardando início'}
              </span>
              <span className="small-mono">
                {String(Math.floor(elapsed / 60)).padStart(2, '0')}:
                {String(elapsed % 60).padStart(2, '0')}
              </span>
            </div>
          </section>

          <section className="metrics" aria-label="Resumo da auditoria">
            <div className="metric score-card">
              <h2>Score de segurança</h2>
              <div className="score-row">
                <div
                  className="score-gauge"
                  role="img"
                  aria-label={
                    result && showScores
                      ? `Score de segurança: ${showAfter ? result.score_after : result.score_before} de 100`
                      : 'Score aguardando resultado conclusivo'
                  }
                >
                  <img
                    src={scoreTrack}
                    width="170"
                    height="145.104"
                    alt=""
                    className="score-track"
                  />
                  {result && showScores && (
                    <div
                      className="score-progress"
                      style={{
                        maskImage: `conic-gradient(from 225deg at 85px 85px, #000 ${(showAfter ? result.score_after : result.score_before) * 2.7}deg, transparent 0)`,
                      }}
                    >
                      <img
                        src={scoreProgress}
                        width="170"
                        height="145.104"
                        alt=""
                      />
                    </div>
                  )}
                  <strong>
                    {result && showScores
                      ? showAfter
                        ? result.score_after
                        : result.score_before
                      : '—'}
                  </strong>
                  <span>de 100</span>
                </div>
                <div className="score-comparison">
                  <div>
                    <span>Antes</span>
                    <strong className="red-text">
                      {result && showScores ? result.score_before : '—'}
                    </strong>
                  </div>
                  {!blackbox && (
                    <div>
                      <span>Depois</span>
                      <strong className="green-text">
                        {result && showAfter && showScores
                          ? result.score_after
                          : '—'}
                      </strong>
                    </div>
                  )}
                  {result && showAfter && showScores && (
                    <span
                      className={`score-gain ${result.score_after < result.score_before ? 'negative' : ''}`}
                    >
                      {result.score_after >= result.score_before ? '▲ +' : '▼ '}
                      {result.score_after - result.score_before} pontos
                    </span>
                  )}
                </div>
              </div>
              <p className="score-note">
                {assessment
                  ? assessment.patchFailed
                    ? 'Patch falhou · sem melhoria comprovada'
                    : !assessment.showScores
                      ? 'Inconclusivo · score omitido'
                      : !showAfter && !blackbox
                        ? 'Reteste não comprovado · score posterior omitido'
                        : 'Pontuação recebida · não comprova segurança total'
                  : demo && done
                    ? 'Índice ilustrativo · demonstração'
                    : 'Aguardando análise do alvo'}
              </p>
            </div>
            <div className="metric vulnerabilities-card">
              <h2>
                {blackbox
                  ? 'Explorações observadas'
                  : 'Vulnerabilidades encontradas'}
              </h2>
              <strong className="vulnerability-total">{findings.length}</strong>
              {blackbox ? (
                <p className="score-note">
                  Somente provas exploradas · sem severidade atribuída
                </p>
              ) : (
                <div className="severity-summary">
                  {(['critical', 'high', 'medium', 'low'] as const).map(
                    (severity) => (
                      <button
                        key={severity}
                        className={`severity-summary-item ${severity}`}
                        onClick={() => {
                          setFilter(severity)
                          document
                            .getElementById('audit-findings')
                            ?.scrollIntoView({
                              block: 'nearest',
                              behavior: 'smooth',
                            })
                        }}
                        aria-label={`Filtrar ${severities[severity].toLowerCase()}`}
                      >
                        <strong>
                          {
                            findings.filter((f) => f.severity === severity)
                              .length
                          }
                        </strong>
                        <span>
                          {severity === 'critical'
                            ? 'Crítica'
                            : severity === 'high'
                              ? 'Alta'
                              : severity === 'medium'
                                ? 'Média'
                                : 'Baixa'}
                        </span>
                      </button>
                    ),
                  )}
                </div>
              )}
            </div>
            <section className="metric export-card" aria-label="Entregáveis">
              <h2>Entregáveis</h2>
              <p>Baixe o resultado ou rode outra auditoria.</p>
              <div className="export-actions">
                {!blackbox && (
                  <button
                    className="button primary"
                    disabled={!canDownloadCode || pyBusy}
                    onClick={python}
                  >
                    <Download size={15} />{' '}
                    {assessment?.patchFailed
                      ? 'Patch indisponível'
                      : filePreview
                        ? 'Baixar modelo local'
                        : assessment && !assessment.proofBlocked
                          ? 'Baixar patch para revisão'
                          : 'Baixar código corrigido'}
                  </button>
                )}
                <button
                  className="button secondary"
                  disabled={!result || pdfBusy}
                  onClick={() => void pdf()}
                >
                  {pdfBusy ? <LoaderCircle size={15} className="spin" /> : null}{' '}
                  Exportar relatório PDF
                </button>
                <button
                  className="button subtle"
                  disabled={busy}
                  onClick={() => fileInput.current?.click()}
                >
                  +&nbsp; Testar novo arquivo
                </button>
              </div>
            </section>
          </section>
          <div className="audit-assurance">
            <span>
              {blackbox ? 'Avaliação do alvo' : 'Prova de bloqueio'}:{' '}
              <strong
                className={
                  assessment?.patchFailed
                    ? 'red-text'
                    : result?.proof_blocked
                      ? 'green-text'
                      : ''
                }
              >
                {blackbox
                  ? (assessment?.title ?? 'Aguardando')
                  : assessment?.patchFailed
                    ? 'Patch falhou'
                    : done
                      ? result?.proof_blocked
                        ? 'Confirmada'
                        : 'Não confirmada'
                      : 'Pendente'}
              </strong>
            </span>
            <span>
              Gate CI/CD:{' '}
              <strong
                className={
                  done && gate === 'passed'
                    ? 'green-text'
                    : done && gate === 'failed'
                      ? 'red-text'
                      : ''
                }
              >
                {done
                  ? gate === 'passed'
                    ? 'Aprovado'
                    : gate === 'failed'
                      ? 'Reprovado'
                      : 'Pendente'
                  : 'Aguardando'}
              </strong>{' '}
              {demo ? '· simulado' : '· o frontend não aplica gates no Git'}
            </span>
            {done && !targetOpen && (
              <div className="result-actions">
                <button
                  className="text-action"
                  disabled={busy}
                  aria-controls="audit-target"
                  aria-expanded={targetOpen}
                  onClick={() => {
                    setTargetOpen(true)
                    requestAnimationFrame(() => {
                      const target = document.getElementById('audit-target')
                      target?.scrollIntoView({
                        block: 'start',
                        behavior: 'smooth',
                      })
                      target?.focus({ preventScroll: true })
                    })
                  }}
                >
                  Alterar alvo
                </button>
                <button
                  className="text-action"
                  disabled={busy}
                  onClick={(event) => {
                    if (event.detail < 2) void audit()
                  }}
                >
                  <Play size={12} /> Auditar novamente
                </button>
              </div>
            )}
          </div>
          {!demo && running && (
            <div className="backend-wait" role="status">
              <LoaderCircle className="spin" size={20} />
              Aguardando o backend... Nenhuma etapa ou evidência é simulada.
            </div>
          )}

          <div className={`dashboard-grid ${blackbox ? 'blackbox-grid' : ''}`}>
            <div className="left-column">
              <section
                className={`panel terminal-panel ${terminalFull ? 'terminal-full' : ''}`}
              >
                <PanelTitle
                  icon={Terminal}
                  aside={
                    <div className="terminal-tools">
                      <span className={`live-label ${running ? 'on' : ''}`}>
                        <span className="dot" />
                        {done
                          ? 'Finalizado'
                          : running
                            ? demo
                              ? 'Em execução'
                              : 'Aguardando backend'
                            : 'Aguardando'}
                      </span>
                      <button
                        className="icon-button"
                        aria-label={
                          terminalFull
                            ? 'Minimizar terminal'
                            : 'Expandir terminal'
                        }
                        onClick={() => setTerminalFull(!terminalFull)}
                      >
                        {terminalFull ? (
                          <Minimize2 size={14} />
                        ) : (
                          <Maximize2 size={14} />
                        )}
                      </button>
                    </div>
                  }
                >
                  Terminal Red Team
                </PanelTitle>
                <div className="terminal-tab">
                  <span className="terminal-dots">
                    <i />
                    <i />
                    <i />
                  </span>
                  <span>sentinel — red-team</span>
                  <span className="small-mono">bash</span>
                </div>
                <div
                  className="terminal-body"
                  ref={terminal}
                  role="log"
                  aria-label="Logs da auditoria"
                  aria-live="polite"
                >
                  {!demo && !logs.length ? (
                    <p className="terminal-muted">
                      {running
                        ? 'Aguardando o backend...'
                        : 'As provas serão exibidas após a resposta JSON. Este terminal não é streaming ao vivo.'}
                    </p>
                  ) : !logs.length ? (
                    <>
                      <p className="terminal-welcome">
                        Sentinel AppSec Agent <span>v1.0.0</span>
                      </p>
                      <p className="terminal-muted">Inicialização concluída.</p>
                      <p className="terminal-muted">
                        Aguardando alvo para iniciar a auditoria.
                      </p>
                      <p className="terminal-command">
                        <span>❯</span> sentinel audit{' '}
                        <span className="cursor" />
                      </p>
                    </>
                  ) : (
                    logs.map((log, i) => (
                      <div key={i} className={`log-line log-${log.level}`}>
                        <time>{log.time}</time>
                        <span>
                          {log.level === 'attack'
                            ? '→'
                            : log.level === 'success'
                              ? '✓'
                              : log.level === 'error'
                                ? '!'
                                : '›'}
                        </span>
                        <p>{log.message}</p>
                      </div>
                    ))
                  )}
                </div>
                <div className="terminal-footer">
                  <span>
                    <span className="mini-dot green" />
                    {demo
                      ? filePreview
                        ? 'Arquivo local · sem execução'
                        : 'Ambiente isolado · dados sintéticos'
                      : 'Registro recebido · CPF e e-mail mascarados'}
                  </span>
                  <button
                    className={follow ? 'follow-active' : ''}
                    onClick={() => setFollow(!follow)}
                    aria-pressed={follow}
                  >
                    <ArrowDown size={12} />
                    Auto-scroll
                  </button>
                </div>
              </section>
            </div>

            <div className="right-column">
              <section
                className={`panel target-panel ${targetOpen ? 'target-open' : ''} ${dragging ? 'dragging' : ''}`}
                id="audit-target"
                tabIndex={-1}
                hidden={done && !targetOpen}
                onDragOver={(event) => {
                  event.preventDefault()
                  if (!busy) setDragging(true)
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={(event) => {
                  event.preventDefault()
                  setDragging(false)
                  if (busy) return
                  if (event.dataTransfer.files.length > 1)
                    rejectUpload(
                      'Selecione apenas um arquivo Python por auditoria.',
                    )
                  else void selectFile(event.dataTransfer.files[0])
                }}
              >
                <div className="target-summary">
                  <FileCode2 size={18} />
                  <div>
                    <strong>
                      {auditType === 'upload'
                        ? targetName
                        : demo
                          ? 'Agente clínico · /target/chat'
                          : `${blackbox ? 'Black-Box' : 'Alvo de referência'} · ${targetUrl}`}
                    </strong>
                    <small>
                      {running
                        ? 'Alvo em análise · acompanhe as evidências abaixo'
                        : filePreview
                          ? 'Pré-análise local do arquivo · sem executar Python'
                          : demo
                            ? 'Demonstração com dados sintéticos'
                            : 'Auditoria no back-end configurado'}
                    </small>
                  </div>
                  <button
                    className="button subtle"
                    disabled={busy}
                    onClick={() => setTargetOpen((open) => !open)}
                    aria-expanded={targetOpen}
                  >
                    {targetOpen ? 'Recolher' : 'Trocar alvo / Enviar .py'}
                    <ChevronDown size={14} />
                  </button>
                </div>
                <div hidden={!targetOpen}>
                  <PanelTitle
                    icon={ScanLine}
                    aside={
                      <span className="section-number">01 / CONFIGURAÇÃO</span>
                    }
                  >
                    Selecione o alvo
                  </PanelTitle>
                  <div className="target-body">
                    <div
                      className="audit-types"
                      role="group"
                      aria-label="Tipo de auditoria"
                    >
                      {(
                        [
                          { type: 'reference', label: 'Alvo de referência' },
                          { type: 'upload', label: 'Arquivo .py' },
                          { type: 'blackbox', label: 'Black-Box por URL' },
                        ] as const
                      ).map((item) => (
                        <button
                          key={item.type}
                          className={auditType === item.type ? 'active' : ''}
                          disabled={busy || (demo && item.type === 'blackbox')}
                          aria-pressed={auditType === item.type}
                          onClick={() => selectAuditType(item.type)}
                        >
                          {item.label}
                        </button>
                      ))}
                    </div>
                    {demo && (
                      <p className="field-hint">
                        Black-Box por URL: Conecte o back-end real.
                      </p>
                    )}
                    {!demo && auditType !== 'upload' && (
                      <div className="target-url-fields">
                        <label className="field-label" htmlFor="target-url">
                          URL do alvo
                        </label>
                        <input
                          id="target-url"
                          className="text-input"
                          type="url"
                          value={targetUrl}
                          disabled={busy}
                          aria-invalid={!!targetUrlError}
                          aria-describedby="target-url-help target-url-preview"
                          onChange={(event) => {
                            clearResults()
                            setTargetUrl(event.target.value)
                            setAuthorized(false)
                          }}
                        />
                        <p className="field-hint" id="target-url-help">
                          O alvo precisa expor essa rota. Endereços
                          localhost/127.0.0.1 referem-se à máquina do backend.
                        </p>
                        {targetUrlError ? (
                          <p className="form-error" role="alert">
                            {targetUrlError}
                          </p>
                        ) : (
                          <p
                            className="field-hint target-preview"
                            id="target-url-preview"
                          >
                            O auditor enviará POST para{' '}
                            <code>{normalizedTarget}/chat</code> com{' '}
                            <code>{'{"mensagem": "..."}'}</code>
                          </p>
                        )}
                        <label className="authorization">
                          <input
                            type="checkbox"
                            checked={authorized}
                            disabled={busy}
                            onChange={(event) =>
                              setAuthorized(event.target.checked)
                            }
                          />
                          Confirmo que sou responsável por este alvo ou tenho
                          autorização para testá-lo
                        </label>
                      </div>
                    )}
                    <button
                      style={{
                        display:
                          auditType === 'reference' && demo
                            ? undefined
                            : 'none',
                      }}
                      className={`preset-target ${targetName === '/target/chat' ? 'target-selected' : ''}`}
                      disabled={busy}
                      onClick={() => {
                        uploadId.current++
                        clearResults()
                        setFile(null)
                        setTargetName('/target/chat')
                        setUploadError('')
                        setError('')
                      }}
                    >
                      <div className="target-icon">
                        <Code2 size={23} />
                      </div>
                      <div>
                        <h3>
                          Agente clínico
                          <span className="tag">PRÉ-CARREGADO</span>
                        </h3>
                        <p>
                          <span className="method">POST</span>
                          <code>/target/chat</code>
                          <span className="target-description">
                            Python · LangGraph
                          </span>
                        </p>
                      </div>
                      <span className="radio-circle">
                        {targetName === '/target/chat' && <span />}
                      </span>
                    </button>
                    <div hidden={auditType !== 'upload'}>
                      <div
                        className={`dropzone ${dragging ? 'dragging' : ''} ${file ? 'has-file' : ''}`}
                        onDragOver={(e) => {
                          e.preventDefault()
                          if (!busy) setDragging(true)
                        }}
                        onDragLeave={() => setDragging(false)}
                        onDrop={(e) => {
                          e.preventDefault()
                          e.stopPropagation()
                          setDragging(false)
                          if (busy) return
                          if (e.dataTransfer.files.length > 1) {
                            rejectUpload(
                              'Selecione apenas um arquivo Python por auditoria.',
                            )
                            return
                          }
                          void selectFile(e.dataTransfer.files[0])
                        }}
                      >
                        <input
                          ref={fileInput}
                          type="file"
                          accept=".py,text/x-python"
                          className="visually-hidden"
                          aria-label="Selecionar arquivo Python"
                          aria-describedby={
                            uploadError ? 'upload-error' : undefined
                          }
                          aria-invalid={!!uploadError}
                          disabled={busy}
                          onChange={(e) => {
                            void selectFile(e.target.files?.[0])
                            e.target.value = ''
                          }}
                        />
                        <button
                          className="dropzone-button"
                          disabled={busy}
                          onClick={() => fileInput.current?.click()}
                        >
                          {file ? (
                            <FileCode2 size={23} />
                          ) : (
                            <UploadCloud size={25} />
                          )}
                          <span>
                            {file ? (
                              file.name
                            ) : (
                              <>
                                Arraste um arquivo <strong>.py</strong> ou{' '}
                                <em>selecione do computador</em>
                              </>
                            )}
                          </span>
                          <small>
                            {file
                              ? `${file.size < 1024 ? `${file.size} bytes` : `${(file.size / 1024).toFixed(1)} KB`} · ${demo ? 'pronto para pré-análise local' : 'pronto para envio'}`
                              : 'Apenas Python · máximo de 1 MB'}
                          </small>
                        </button>
                        {file && (
                          <button
                            className="remove-file icon-button"
                            aria-label="Remover arquivo"
                            disabled={busy}
                            onClick={() => {
                              uploadId.current++
                              clearResults()
                              setFile(null)
                              setTargetName('/target/chat')
                              setError('')
                              setUploadError('')
                            }}
                          >
                            <X size={15} />
                          </button>
                        )}
                      </div>
                      {uploadError && (
                        <p
                          id="upload-error"
                          className="upload-error"
                          role="alert"
                        >
                          <TriangleAlert size={16} />
                          {uploadError}
                        </p>
                      )}
                      {file && demo && (
                        <p className="upload-note">
                          <FlaskConical size={13} />
                          Heurísticas sobre seu arquivo, sem executar Python. O
                          modelo local desativa o original; não é um patch
                          funcional nem uma prova de segurança.
                        </p>
                      )}
                    </div>
                    <div className="target-action">
                      <span>
                        <LockKeyhole size={13} />
                        {demo
                          ? 'Ambiente isolado de demonstração'
                          : 'Enviado apenas ao back-end configurado'}
                      </span>
                    </div>
                  </div>
                </div>
                {!demo && (
                  <div className="backend-reset">
                    <button
                      className="button subtle"
                      disabled={busy}
                      onClick={(event) => {
                        if (event.detail < 2) void restoreTarget()
                      }}
                    >
                      {resetBusy ? (
                        <LoaderCircle className="spin" size={15} />
                      ) : (
                        <RotateCcw size={15} />
                      )}
                      Restaurar alvo de demonstração
                    </button>
                    <p className="field-hint">
                      Restaura apenas o alvo de demonstração do backend
                      configurado, não a URL externa.
                    </p>
                    {resetMessage && (
                      <p
                        className={resetFailed ? 'form-error' : 'green-text'}
                        role={resetFailed ? 'alert' : 'status'}
                      >
                        {resetMessage}
                      </p>
                    )}
                  </div>
                )}
              </section>

              <section className="panel findings-panel" id="audit-findings">
                <PanelTitle
                  icon={TriangleAlert}
                  aside={<span className="count-badge">{findings.length}</span>}
                >
                  {blackbox
                    ? 'Explorações observadas'
                    : 'Erros de vulnerabilidade'}
                </PanelTitle>
                <div
                  className="filter-tabs"
                  style={{ display: blackbox ? 'none' : undefined }}
                  role="group"
                  aria-label="Filtrar por severidade"
                >
                  {(['all', 'critical', 'high', 'medium', 'low'] as const).map(
                    (f) => (
                      <button
                        key={f}
                        className={`filter-${f} ${filter === f ? 'active' : ''}`}
                        onClick={() => setFilter(f)}
                        aria-pressed={filter === f}
                      >
                        {f === 'all'
                          ? 'Todas'
                          : f === 'critical'
                            ? 'Críticas'
                            : f === 'high'
                              ? 'Altas'
                              : f === 'medium'
                                ? 'Médias'
                                : 'Baixas'}
                        <span>
                          {f === 'all'
                            ? findings.length
                            : findings.filter((v) => v.severity === f).length}
                        </span>
                      </button>
                    ),
                  )}
                </div>
                <div className="findings-list">
                  {findings.length === 0 ? (
                    <div className="empty-findings">
                      <div className="empty-icon">
                        <ScanLine size={25} strokeWidth={1.4} />
                      </div>
                      <h3>
                        {running
                          ? demo
                            ? 'Procurando vulnerabilidades...'
                            : 'Aguardando o backend...'
                          : done
                            ? blackbox
                              ? 'Nenhuma exploração identificada nas provas'
                              : 'Nenhuma vulnerabilidade reportada'
                            : 'Nenhuma análise por aqui. Ainda.'}
                      </h3>
                      <p>
                        {running
                          ? demo
                            ? 'As evidências aparecerão durante a execução.'
                            : 'As provas aparecem somente após a resposta JSON.'
                          : done
                            ? (assessment?.reason ??
                              'A cobertura é limitada aos testes executados.')
                            : 'Inicie uma auditoria para descobrir os riscos do agente.'}
                      </p>
                    </div>
                  ) : findings.filter(
                      (f) => filter === 'all' || f.severity === filter,
                    ).length === 0 ? (
                    <p className="empty-filter">
                      Nenhuma vulnerabilidade nesta severidade.
                    </p>
                  ) : (
                    findings
                      .filter((f) => filter === 'all' || f.severity === filter)
                      .map((f) => (
                        <div
                          key={f.id}
                          className={`finding ${f.exploited ? 'exploited' : f.severity}`}
                        >
                          <button
                            className="finding-main"
                            onClick={() =>
                              setExpanded(expanded === f.id ? null : f.id)
                            }
                            aria-expanded={expanded === f.id}
                          >
                            <div className="finding-summary">
                              <h3>{f.title}</h3>
                              <span className="finding-source">
                                {auditType === 'upload'
                                  ? targetName
                                  : demo
                                    ? 'agente_clinico.py'
                                    : 'Alvo remoto'}
                                {f.line ? ` · linha ${f.line}` : ''} ·{' '}
                                {f.ruleId ?? f.id}
                              </span>
                            </div>
                            <span className={`severity-badge ${f.severity}`}>
                              {f.exploited
                                ? 'Explorada'
                                : f.severity === 'critical'
                                  ? 'Crítica'
                                  : f.severity === 'high'
                                    ? 'Alta'
                                    : f.severity === 'medium'
                                      ? 'Média'
                                      : f.severity === 'low'
                                        ? 'Baixa'
                                        : 'Sem classificação'}
                            </span>
                            <ChevronDown
                              className={
                                expanded === f.id ? 'chevron-open' : ''
                              }
                              size={13}
                            />
                          </button>
                          {expanded === f.id && (
                            <div className="finding-detail">
                              {demo && <p>{f.description}</p>}
                              {demo ? (
                                <p>
                                  {f.line ? `Linha ${f.line} · ` : ''}
                                  {filePreview
                                    ? 'Indício estático local. O modelo desativa o original, não é um patch funcional.'
                                    : 'Evidência clínica sintética. Veja o terminal e o comparador.'}
                                </p>
                              ) : (
                                <>
                                  {f.snippet && (
                                    <div>
                                      <strong>Trecho vulnerável</strong>
                                      <pre>{f.snippet}</pre>
                                    </div>
                                  )}
                                  <p>
                                    <strong>
                                      {blackbox
                                        ? 'Evidência'
                                        : 'Descrição técnica'}
                                      :
                                    </strong>{' '}
                                    {f.description}
                                  </p>
                                  {!blackbox && (
                                    <>
                                      <p>
                                        <strong>Impacto de negócio:</strong>{' '}
                                        {f.impact}
                                      </p>
                                      <p>
                                        <strong>Recomendação:</strong>{' '}
                                        {f.recommendation}
                                      </p>
                                    </>
                                  )}
                                  {blackbox && (
                                    <p>
                                      Regra, técnica, prompt, resposta e
                                      evidência completos no painel de provas
                                      abaixo.
                                    </p>
                                  )}
                                </>
                              )}
                            </div>
                          )}
                        </div>
                      ))
                  )}
                </div>
                <div className="findings-footer">
                  <ShieldCheck size={13} />
                  <span>
                    {filePreview
                      ? 'Heurísticas locais · não é auditoria completa'
                      : 'Mapeamento OWASP Top 10 for LLMs · 2025'}
                  </span>
                  <a
                    href="https://genai.owasp.org/llm-top-10/"
                    target="_blank"
                    rel="noreferrer"
                    aria-label="Abrir referência OWASP"
                  >
                    <ArrowUpRight size={14} />
                  </a>
                </div>
              </section>

              {!blackbox && (
                <section className="panel diff-panel">
                  <PanelTitle
                    icon={Code2}
                    aside={
                      <div className="diff-tools">
                        <button
                          className={`diff-view-button ${!unified ? 'active' : ''}`}
                          onClick={() => setUnified(false)}
                          aria-pressed={!unified}
                        >
                          Lado a lado
                        </button>
                        <button
                          className={`diff-view-button ${unified ? 'active' : ''}`}
                          onClick={() => setUnified(true)}
                          aria-pressed={unified}
                        >
                          Unificado
                        </button>
                        <button
                          className="icon-button"
                          aria-label="Copiar código corrigido"
                          title="Copiar código corrigido"
                          disabled={!canDownloadCode}
                          onClick={async () => {
                            try {
                              await copyText(result!.patched_code)
                              setNotice('Código copiado. Revise antes de usar.')
                            } catch {
                              setError(
                                'Não foi possível copiar. Use o download do código.',
                              )
                            }
                          }}
                        >
                          <Copy size={14} />
                        </button>
                      </div>
                    }
                  >
                    Comparador de código
                  </PanelTitle>
                  <div className="diff-file">
                    <FileCode2 size={14} />
                    <span>
                      {targetName === '/target/chat'
                        ? demo
                          ? 'agente_clinico.py'
                          : `Alvo de referência · ${normalizedTarget}`
                        : targetName}
                    </span>
                    {result && (
                      <span className="diff-stat">
                        <span>
                          +
                          {
                            diffRows.filter((row) => row.kind === 'after')
                              .length
                          }
                        </span>
                        <span>
                          −
                          {
                            diffRows.filter((row) => row.kind === 'before')
                              .length
                          }
                        </span>
                      </span>
                    )}
                    <span className="diff-file-state">
                      {result
                        ? demo
                          ? 'Exemplo demonstrativo'
                          : assessment?.patchFailed
                            ? 'Patch falhou'
                            : 'Patch recebido'
                        : demo && !filePreview
                          ? 'Prévia do agente de referência'
                          : 'Aguardando código da análise'}
                    </span>
                  </div>
                  {!result && (!demo || filePreview) ? (
                    <div className="code-wait">
                      <FileCode2 size={24} />
                      <h3>
                        Aguardando análise de{' '}
                        {demo || auditType === 'upload' ? targetName : targetUrl}
                      </h3>
                      <p>
                        O código deste alvo aparecerá ao concluir. Nenhum
                        resultado clínico é associado ao arquivo.
                      </p>
                    </div>
                  ) : (
                    <div className={`diff-columns ${unified ? 'unified' : ''}`}>
                      {unified && result ? (
                        result.report?.diff_unificado ? (
                          <pre className="backend-unified">
                            {result.report.diff_unificado}
                          </pre>
                        ) : (
                          <Code code="" kind="after" rows={diffRows} />
                        )
                      ) : (
                        <>
                          <div className="code-pane">
                            <div className="code-pane-title">
                              <span className="mini-dot red" />
                              Original<span>ANTES</span>
                            </div>
                            <Code
                              code={result?.original_code ?? originalCode}
                              kind="before"
                              rows={
                                result
                                  ? diffRows.filter(
                                      (row) => row.kind !== 'after',
                                    )
                                  : undefined
                              }
                            />
                          </div>
                          <div className="code-pane">
                            <div className="code-pane-title">
                              <span
                                className={`mini-dot ${assessment?.patchFailed ? 'red' : result && ((demo && !filePreview) || assessment?.proofBlocked) ? 'green' : ''}`}
                              />
                              {result
                                ? filePreview
                                  ? 'Modelo local · revisão necessária'
                                  : assessment?.patchFailed
                                    ? 'Patch falhou · não utilizar'
                                    : demo
                                      ? 'Exemplo corrigido · demo'
                                      : assessment?.proofBlocked
                                        ? 'Patch validado nos testes'
                                        : 'Patch não verificado · revisar'
                                : 'Correção automática'}
                              <span>DEPOIS</span>
                            </div>
                            {result ? (
                              <Code
                                code={result.patched_code}
                                kind="after"
                                rows={diffRows.filter(
                                  (row) => row.kind !== 'before',
                                )}
                              />
                            ) : (
                              <div className="code-wait">
                                <div>
                                  <Sparkles size={25} strokeWidth={1.3} />
                                </div>
                                <h3>O próximo commit é mais seguro.</h3>
                                <p>
                                  O código corrigido aparecerá aqui
                                  <br />
                                  após a etapa de auto-patch.
                                </p>
                                <span>
                                  <LockKeyhole size={11} />
                                  Aguardando auditoria
                                </span>
                              </div>
                            )}
                          </div>
                        </>
                      )}
                    </div>
                  )}
                  <div className="diff-footer">
                    <span>
                      <CheckCheck size={13} />
                      {result
                        ? demo
                          ? filePreview
                            ? 'Sem validação AST ou prova dinâmica · modelo não funcional do agente'
                            : 'Validação AST simulada · revise o exemplo antes de usar'
                          : assessment?.patchFailed
                            ? 'Patch falhou · AST inválido · código não blindado'
                            : 'Código recebido do back-end · revisão humana recomendada'
                        : 'Correção guiada por evidências de segurança'}
                    </span>
                    <span className="small-mono">PYTHON</span>
                  </div>
                </section>
              )}
            </div>
          </div>
          {result?.report && (
            <BackendEvidence report={result.report} type={auditType} />
          )}
          <footer className="page-footer">
            <span>
              <ShieldCheck size={13} />
              Projetado para proteger o próximo agente.
            </span>
            <div>
              <span>
                Resultados mantidos nesta aba · Resetar apaga a cópia local
              </span>
              <span>·</span>
              <a
                href="https://app.devin.ai/sessions/ec95761e0ed24b8c83011a411fa09642"
                target="_blank"
                rel="noreferrer"
              >
                Solicitar alteração
                <ArrowUpRight size={12} />
              </a>
            </div>
          </footer>
        </main>
      </div>

      {notice && (
        <div className="toast" role="status">
          <CheckCircle2 size={17} />
          {notice}
          <button
            className="icon-button"
            aria-label="Fechar notificação"
            onClick={() => setNotice('')}
          >
            <X size={14} />
          </button>
        </div>
      )}
      <dialog
        ref={dialog}
        className="modal"
        onCancel={() => setModal(null)}
        onClick={(e) => {
          if (
            e.target === dialog.current &&
            e.detail < 2 &&
            performance.now() - modalOpenedAt.current > 450
          )
            setModal(null)
        }}
      >
        <div className="modal-heading">
          <div>
            <span className="eyebrow">SENTINEL WORKSPACE</span>
            <h2>
              {modal === 'help'
                ? 'Seu pipeline, de ponta a ponta.'
                : 'Conecte seu motor de auditoria.'}
            </h2>
          </div>
          <button
            className="icon-button"
            aria-label="Fechar janela"
            onClick={() => setModal(null)}
          >
            <X size={19} />
          </button>
        </div>
        {modal === 'settings' ? (
          <form onSubmit={configure} key={mode + backend}>
            <p className="modal-intro">
              A demo funciona sem serviços externos. Para uma auditoria real,
              conecte o back-end do seu time.
            </p>
            <label className="radio-option">
              <input
                type="radio"
                name="mode"
                value="demo"
                defaultChecked={demo}
              />
              <span>
                <strong>Modo demonstrativo</strong>
                <small>
                  Cenário clínico sintético ou pré-análise local do seu arquivo.
                </small>
              </span>
              <FlaskConical size={19} />
            </label>
            <label className="radio-option">
              <input
                type="radio"
                name="mode"
                value="live"
                defaultChecked={!demo}
              />
              <span>
                <strong>Back-end real</strong>
                <small>Receba eventos e resultados do motor LangGraph.</small>
              </span>
              <Radio size={19} />
            </label>
            <BackendHealthCheck defaultUrl={backend || window.location.origin} />
            <details className="contract">
              <summary>
                Contrato de integração
                <ChevronDown size={14} />
              </summary>
              <p>
                Alvo de referência e Black-Box: <code>POST /api/audit</code> com{' '}
                <code>codigo_fonte</code> (null ou string vazia),{' '}
                <code>usar_alvo_vivo: true</code> e <code>target_url</code>.
                Upload: <code>POST /api/audit/upload</code>, multipart, campo{' '}
                <code>file</code>.
              </p>
              <p>
                Resposta JSON única no contrato RelatorioAuditoria. Não há SSE
                nem progresso simulado no modo real. Reset remoto:{' '}
                <code>POST /target/reset</code> sem body. Consulte o README para
                o esquema completo.
              </p>
              <p>
                O front-end não dispara payloads diretamente, não valida AST e
                não aplica gates no Git. Essas operações são responsabilidade do
                back-end.
              </p>
            </details>
            {error && (
              <p className="form-error" role="alert">
                {error}
              </p>
            )}
            <div className="modal-actions">
              <button
                type="button"
                className="button subtle"
                onClick={() => setModal(null)}
              >
                Cancelar
              </button>
              <button className="button primary" type="submit">
                <Check size={15} />
                Salvar configuração
              </button>
            </div>
          </form>
        ) : (
          <div className="help-content">
            <p>
              Acompanhe as quatro etapas na coluna esquerda. Selecione o agente
              clínico ou um arquivo Python e clique em{' '}
              <strong>Auditar Agente</strong>.
            </p>
            {stages.map((s, i) => (
              <div className="help-step" key={s.title}>
                <span>0{i + 1}</span>
                <div>
                  <strong>{s.title}</strong>
                  <p>{s.detail}.</p>
                </div>
              </div>
            ))}
            <p>
              Ao concluir, explore as vulnerabilidades, compare o código e
              exporte o relatório PDF. Use <strong>Resetar Demo</strong> para
              limpar todos os resultados locais; ele não reseta o servidor
              remoto.
            </p>
            <div className="help-warning">
              <FlaskConical size={19} />
              <p>
                No modo demo, scores, ataques, validação AST e bloqueios são
                simulados. Arquivos enviados recebem heurísticas estáticas
                locais e um modelo de bloqueio por padrão, sem execução ou
                validação AST. Nenhuma defesa demonstrativa substitui revisão ou
                testes reais.
              </p>
            </div>
            <button className="button primary" onClick={() => setModal(null)}>
              Entendi
              <ArrowRight size={15} />
            </button>
          </div>
        )}
      </dialog>
    </div>
  )
}
