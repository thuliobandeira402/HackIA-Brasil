import { useEffect, useRef, useState } from 'react'
import { ArrowRight, UploadCloud } from 'lucide-react'
import { RouteLink } from '../RouteLink'

export type AuditEntry = { kind: 'demo' } | { kind: 'file'; file: File }

export function AuditActions({
  onEnter,
}: {
  onEnter: (entry: AuditEntry) => void
}) {
  const input = useRef<HTMLInputElement>(null)
  const [pendingFile, setPendingFile] = useState<File>()
  const [error, setError] = useState('')

  useEffect(() => {
    if (!pendingFile) return
    let current = true
    import('../backend')
      .then(({ validateFile }) => validateFile(pendingFile))
      .then(
        () => {
          if (current) onEnter({ kind: 'file', file: pendingFile })
        },
        (cause: Error) => {
          if (!current) return
          setPendingFile(undefined)
          setError(cause.message)
        },
      )
    return () => { current = false }
  }, [pendingFile, onEnter])

  return (
    <>
      <div className="final-cta__actions">
        <div className="final-cta__option">
          <p>Acompanhe um cenário fictício no dashboard.</p>
          <button
            type="button"
            className="btn btn--primary btn--large"
            aria-disabled={!!pendingFile}
            onClick={() => {
              if (!pendingFile) onEnter({ kind: 'demo' })
            }}
          >
            Iniciar demonstração
            <ArrowRight className="icon" aria-hidden="true" />
          </button>
        </div>
        <div className="final-cta__option">
          <p id="file-analysis-help">
            Pré-análise de um arquivo Python (.py) de até 1 MB. Seu código não é
            enviado nem executado.
          </p>
          <button
            type="button"
            className="btn btn--outline btn--large"
            aria-describedby="file-analysis-help"
            aria-disabled={!!pendingFile}
            onClick={() => {
              if (!pendingFile) input.current?.click()
            }}
          >
            Analisar meu código
            <UploadCloud className="icon" aria-hidden="true" />
          </button>
          <input
            ref={input}
            type="file"
            accept=".py"
            aria-label="Selecionar arquivo Python para pré-análise"
            hidden
            onChange={(event) => {
              const file = event.currentTarget.files?.[0]
              event.currentTarget.value = ''
              if (!file) return
              setError('')
              setPendingFile(file)
            }}
          />
          {pendingFile && <p role="status">Validando arquivo…</p>}
          {error && <p className="final-cta__error" role="alert">{error}</p>}
        </div>
      </div>
      <RouteLink className="btn btn--quiet" href="/auditoria">
        Abrir dashboard
      </RouteLink>
    </>
  )
}
