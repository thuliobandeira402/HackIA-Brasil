import { StrictMode, useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import ReactDOM from 'react-dom/client'
import { navigateTo, routeChange } from './RouteLink'
import type { AuditEntry } from './landing/AuditActions'
import auditStyles from './style.css?url'
import landingStyles from './landing/landing.css?url'

type Route = 'audit' | 'landing'

function currentRoute(): Route {
  return /^\/auditoria\/?$/.test(window.location.pathname) ? 'audit' : 'landing'
}

function loadStyles(href: string) {
  return new Promise<HTMLLinkElement>((resolve, reject) => {
    const link = document.createElement('link')
    link.rel = 'stylesheet'
    link.href = href
    link.media = 'not all'
    link.onload = () => resolve(link)
    link.onerror = reject
    document.head.appendChild(link)
  })
}

let auditRequest: ReturnType<typeof loadAudit> | undefined
let landingRequest: ReturnType<typeof loadLanding> | undefined

function loadAudit() {
  return Promise.all([import('./App'), loadStyles(auditStyles)])
}

function loadLanding() {
  return Promise.all([import('./landing/Landing'), loadStyles(landingStyles)])
}

function Site() {
  const [route, setRoute] = useState(currentRoute)
  const [audit, setAudit] = useState<Awaited<ReturnType<typeof loadAudit>>>()
  const [landing, setLanding] = useState<Awaited<ReturnType<typeof loadLanding>>>()
  const [failed, setFailed] = useState<Route>()
  const [entry, setEntry] = useState<AuditEntry>()
  const previousRoute = useRef<Route>(null)

  useEffect(() => {
    const navigate = () => {
      const next = currentRoute()
      if (next === 'landing') setEntry(undefined)
      setRoute(next)
    }
    window.addEventListener('popstate', navigate)
    window.addEventListener(routeChange, navigate)
    return () => {
      window.removeEventListener('popstate', navigate)
      window.removeEventListener(routeChange, navigate)
    }
  }, [])

  const enterAudit = useCallback((next: AuditEntry) => {
    setEntry(next)
    navigateTo('/auditoria')
  }, [])

  useEffect(() => {
    const onError = () => setFailed(route)
    if (route === 'audit') {
      auditRequest ??= loadAudit()
      auditRequest.then(setAudit, onError)
    } else {
      landingRequest ??= loadLanding()
      landingRequest.then(setLanding, onError)
    }
  }, [route])

  const ready = route === 'audit' ? !!audit : !!landing

  useLayoutEffect(() => {
    if (audit) audit[1].media = route === 'audit' ? 'all' : 'not all'
    if (landing) landing[1].media = route === 'landing' ? 'all' : 'not all'
  }, [route, audit, landing])

  useLayoutEffect(() => {
    document.title = route === 'audit'
      ? 'AppSec Agent | Central de auditoria'
      : 'AppSec Agent — Análise de segurança de aplicações'
    if (!ready) return
    if (previousRoute.current && previousRoute.current !== route) {
      document.querySelector<HTMLElement>(`#${route}-page main`)?.focus({
        preventScroll: true,
      })
    }
    previousRoute.current = route
    const anchor = document.getElementById(window.location.hash.slice(1))
    if (anchor) anchor.scrollIntoView({ behavior: 'instant' })
    else window.scrollTo({ top: 0, behavior: 'instant' })
  }, [route, ready])

  const Dashboard = audit?.[0].default
  const Landing = landing?.[0].default
  return (
    <>
      {/* Keep uploads and ongoing audits in memory when visiting the landing. */}
      {Dashboard && (
        <div id="audit-page" hidden={route !== 'audit'}>
          <Dashboard
            active={route === 'audit'}
            entry={entry}
            onEntryHandled={() => setEntry(undefined)}
          />
        </div>
      )}
      {route === 'landing' && Landing && (
        <div id="landing-page"><Landing onEnter={enterAudit} /></div>
      )}
      {!ready && (
        failed === route
          ? <p role="alert">Não foi possível carregar o AppSec Agent. Recarregue a página para tentar novamente.</p>
          : <p role="status">Carregando AppSec Agent…</p>
      )}
    </>
  )
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <StrictMode><Site /></StrictMode>,
)
