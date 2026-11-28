import { useEffect, useRef, useState } from 'react'
import { checkBackendHealth } from './backend-health'

export function BackendHealthCheck({ defaultUrl }: { defaultUrl: string }) {
  const [url, setUrl] = useState(defaultUrl)
  const [status, setStatus] = useState<{ text: string; error?: true }>()
  const [checking, setChecking] = useState(false)
  const request = useRef<AbortController | null>(null)

  useEffect(() => () => {
    request.current?.abort()
    request.current = null
  }, [])

  async function verify() {
    request.current?.abort()
    const current = new AbortController()
    request.current = current
    setStatus(undefined)
    setChecking(true)
    const timeout = setTimeout(() => current.abort(new DOMException('Timeout', 'TimeoutError')), 5_000)
    try {
      await checkBackendHealth(url.trim(), current.signal)
      if (request.current === current)
        setStatus({ text: 'API online. Nenhuma auditoria foi iniciada.' })
    } catch (error) {
      if (request.current !== current) return
      if (current.signal.aborted && current.signal.reason?.name !== 'TimeoutError') return
      setStatus({
        error: true,
        text: current.signal.aborted
          ? 'A API não respondeu a tempo.'
          : error instanceof TypeError
            ? 'Não foi possível acessar a API. Verifique a URL e o CORS.'
            : error instanceof SyntaxError
              ? 'A API retornou JSON inválido.'
              : (error as Error).message,
      })
    } finally {
      clearTimeout(timeout)
      if (request.current === current) {
        request.current = null
        setChecking(false)
      }
    }
  }

  return (
    <>
      <label className="field-label" htmlFor="backend">URL base do back-end</label>
      <input
        id="backend"
        name="backend"
        className="text-input"
        type="url"
        placeholder="https://seu-backend.exemplo.com"
        value={url}
        onChange={(event) => {
          request.current?.abort()
          request.current = null
          setChecking(false)
          setStatus(undefined)
          setUrl(event.currentTarget.value)
        }}
      />
      <p className="field-hint">
        Em desenvolvimento, use a origem do dashboard com o proxy Vite. Para
        outra origem, a API precisa permitir CORS. Sem chaves na URL.
      </p>
      <button
        type="button"
        className="button secondary"
        disabled={checking || !url.trim()}
        onClick={() => void verify()}
      >
        {checking ? 'Verificando conexão…' : 'Verificar conexão'}
      </button>
      {status && (
        <p className={status.error ? 'form-error' : 'green-text'} role={status.error ? 'alert' : 'status'}>
          {status.text}
        </p>
      )}
    </>
  )
}
