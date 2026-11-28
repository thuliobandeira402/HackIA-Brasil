import { useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import {
  ArrowDownRight,
  ArrowRight,
  ArrowUp,
  Code2,
  Download,
  FileText,
  Gauge,
  LockKeyhole,
  Menu,
  Search,
  Target,
} from 'lucide-react'
import { AuditActions } from './AuditActions'
import type { AuditEntry } from './AuditActions'

const telemetry = new URL('./assets/telemetria.svg', import.meta.url).href
const exampleScore = 84

const navigation = [
  { href: '#como-funciona', label: 'Como funciona' },
  { href: '#vulnerabilidades', label: 'Vulnerabilidades' },
  { href: '#entregaveis', label: 'Entregáveis' },
]

const principles = [
  { icon: Target, label: 'Escopo autorizado' },
  { icon: Gauge, label: 'Risco mensurável' },
  { icon: Code2, label: 'Correções revisáveis' },
]

const steps = [
  {
    icon: Target,
    title: 'Ataque controlado',
    detail: 'Testes em ambiente autorizado, limitados ao escopo aprovado.',
  },
  {
    icon: Search,
    title: 'Análise',
    detail: 'Achados documentados com evidências, impacto e severidade.',
  },
  {
    icon: Gauge,
    title: 'Score',
    detail: 'Uma nota e recomendações para priorizar a revisão e a correção.',
  },
]

type Finding = {
  id: string
  title: string
  severity: 'high' | 'medium'
  language: string
  detail: string
  before: ReactNode
  after: ReactNode
}

const findings: Finding[] = [
  {
    id: 'VULN-01',
    title: 'SQL Injection',
    severity: 'high',
    language: 'Python',
    detail:
      'Separe os parâmetros da instrução SQL para que a entrada seja tratada como dado.',
    before: (
      <>
        {'consulta = ("SELECT id FROM usuarios "\n'}
        <span className="snippet__change">{`            + "WHERE email = '" + email + "'")`}</span>
      </>
    ),
    after: (
      <>
        {`consulta = ("SELECT id FROM usuarios "\n            "WHERE email = ?")\n`}
        <span className="snippet__change">
          {'db.execute(consulta, (email,))'}
        </span>
      </>
    ),
  },
  {
    id: 'VULN-02',
    title: 'Cross-Site Scripting (XSS)',
    severity: 'high',
    language: 'JavaScript',
    detail: 'Exiba a entrada como texto, sem interpretá-la como HTML.',
    before: (
      <span className="snippet__change">painel.innerHTML = entrada;</span>
    ),
    after: (
      <span className="snippet__change">painel.textContent = entrada;</span>
    ),
  },
  {
    id: 'VULN-03',
    title: 'Cross-Site Request Forgery (CSRF)',
    severity: 'medium',
    language: 'Python',
    detail:
      'Valide no servidor um token associado à sessão antes de alterar dados.',
    before: (
      <>
        {'def atualizar(sessao, formulario):\n'}
        <span className="snippet__change">
          {'    salvar(sessao, formulario)'}
        </span>
      </>
    ),
    after: (
      <>
        {'def atualizar(sessao, formulario):\n'}
        <span className="snippet__change">
          {'    validar_csrf(sessao, formulario)'}
        </span>
        {'\n    salvar(sessao, formulario)'}
      </>
    ),
  },
]

const outputs = [
  {
    icon: Code2,
    title: 'Código corrigido',
    detail:
      'Trechos defensivos com as mudanças sugeridas, prontos para revisar e adaptar.',
    href: '/downloads/codigo-corrigido.zip',
    action: 'Baixar código (.zip)',
  },
  {
    icon: FileText,
    title: 'Relatório em PDF',
    detail:
      'O score e a explicação de cada falha, com impacto e orientação de correção.',
    href: '/downloads/relatorio-sentinela.pdf',
    action: 'Baixar relatório (.pdf)',
  },
]

function Brand() {
  return (
    <a className="brand" href="#inicio" aria-label="AppSec Agent — início">
      <img className="brand__mark" src="/icon.svg" alt="" width={36} height={36} />
      <span>AppSec Agent</span>
    </a>
  )
}

function Eyebrow({ children }: { children: ReactNode }) {
  return (
    <p className="eyebrow">
      <span className="eyebrow__line" />
      {children}
    </p>
  )
}

function SectionIntro({
  id,
  label,
  title,
  children,
}: {
  id: string
  label: string
  title: ReactNode
  children: ReactNode
}) {
  return (
    <header className="section__intro">
      <Eyebrow>{label}</Eyebrow>
      <h2 id={id}>{title}</h2>
      <p>{children}</p>
    </header>
  )
}

function Header() {
  const [menuOpen, setMenuOpen] = useState(false)
  const header = useRef<HTMLElement>(null)
  const toggle = useRef<HTMLButtonElement>(null)
  const firstLink = useRef<HTMLAnchorElement>(null)

  useEffect(() => {
    if (!menuOpen) return
    firstLink.current?.focus()
    const desktop = window.matchMedia('(min-width: 768px)')
    function closeOnOutside(event: PointerEvent) {
      if (
        event.target instanceof Node &&
        !header.current?.contains(event.target)
      )
        setMenuOpen(false)
    }
    function closeOnEscape(event: KeyboardEvent) {
      if (event.key !== 'Escape') return
      setMenuOpen(false)
      toggle.current?.focus()
    }
    function closeOnResize() {
      setMenuOpen(false)
    }
    desktop.addEventListener('change', closeOnResize)
    document.addEventListener('pointerdown', closeOnOutside)
    document.addEventListener('keydown', closeOnEscape)
    return () => {
      desktop.removeEventListener('change', closeOnResize)
      document.removeEventListener('pointerdown', closeOnOutside)
      document.removeEventListener('keydown', closeOnEscape)
    }
  }, [menuOpen])

  return (
    <header
      className="site-header"
      ref={header}
      data-menu-open={menuOpen ? '' : undefined}
    >
      <div className="container site-header__inner">
        <Brand />
        <nav
          className="site-nav"
          id="site-nav"
          aria-label="Navegação principal"
        >
          {navigation.map(({ href, label }, index) => (
            <a
              className="site-nav__link"
              href={href}
              key={href}
              ref={index === 0 ? firstLink : undefined}
              onClick={() => setMenuOpen(false)}
            >
              {label}
            </a>
          ))}
        </nav>
        <div className="site-header__actions">
          <a
            className="btn btn--small btn--outline"
            href="#teste"
            aria-label="Solicitar execução"
            onClick={() => setMenuOpen(false)}
          >
            <span className="site-header__request-full">
              Solicitar execução
            </span>
            <span className="site-header__request-short" aria-hidden="true">
              Solicitar
            </span>
            <ArrowRight className="icon" aria-hidden="true" />
          </a>
          <button
            className="site-header__toggle"
            ref={toggle}
            type="button"
            aria-controls="site-nav"
            aria-expanded={menuOpen}
            aria-label={menuOpen ? 'Fechar navegação' : 'Abrir navegação'}
            onClick={() => setMenuOpen((open) => !open)}
          >
            <Menu className="icon" aria-hidden="true" />
          </button>
        </div>
      </div>
    </header>
  )
}

function Hero() {
  const findingCount = String(findings.length).padStart(2, '0')
  return (
    <section className="hero" aria-labelledby="hero-title">
      <div className="container hero__inner">
        <div className="hero__copy">
          <Eyebrow>Plataforma de análise AppSec</Eyebrow>
          <h1 id="hero-title">
            Segurança que se <em>prova na prática.</em>
          </h1>
          <p className="hero__intro">
            Teste sua aplicação em um ambiente controlado, descubra
            vulnerabilidades e saiba o que corrigir primeiro.
          </p>
          <div className="hero__actions">
            <a href="#teste" className="btn btn--primary">
              Comece a sua análise
              <ArrowRight className="icon" aria-hidden="true" />
            </a>
            <a href="#como-funciona" className="btn btn--quiet">
              Como funciona
              <ArrowDownRight className="icon" aria-hidden="true" />
            </a>
          </div>
          <p className="hero__note">
            <LockKeyhole className="icon" aria-hidden="true" /> Testes limitados
            a ambientes autorizados.
          </p>
        </div>
        <figure className="telemetry" aria-labelledby="telemetry-title">
          <figcaption className="telemetry__bar" id="telemetry-title">
            <span className="telemetry__title">
              <span className="telemetry__lights" aria-hidden="true">
                <i />
                <i />
                <i />
              </span>{' '}
              Análise de exemplo
            </span>
            <span className="telemetry__mode">
              <span className="status-dot" /> Simulação
            </span>
          </figcaption>
          <img
            className="telemetry__visual"
            src={telemetry}
            alt="Ilustração de um escudo cercado por um radar de análise de segurança"
            width={520}
            height={274}
          />
          <dl className="telemetry__metrics">
            <div>
              <dt>Score de segurança</dt>
              <dd>
                {exampleScore}
                <span> / 100</span>
              </dd>
            </div>
            <div>
              <dt>Achados</dt>
              <dd>{findingCount}</dd>
            </div>
            <div>
              <dt>Correções sugeridas</dt>
              <dd>{findingCount}</dd>
            </div>
          </dl>
        </figure>
      </div>
      <div className="hero__strip">
        <ul
          className="container hero__principles"
          aria-label="Princípios da plataforma"
        >
          {principles.map(({ icon: Icon, label }) => (
            <li key={label}>
              <Icon className="icon" aria-hidden="true" />
              {label}
            </li>
          ))}
        </ul>
      </div>
    </section>
  )
}

function Flow() {
  return (
    <section
      className="section"
      id="como-funciona"
      aria-labelledby="flow-title"
      tabIndex={-1}
    >
      <div className="container">
        <div className="flow__summary">
          <SectionIntro
            id="flow-title"
            label="01 / Como funciona"
            title={
              <>
                Do teste ao score, <em>sem caixa-preta.</em>
              </>
            }
          >
            Em um escopo autorizado, a plataforma simula ataques para avaliar as
            defesas da aplicação. Cada achado explica o que falhou, qual é o
            impacto e por onde começar a corrigir.
          </SectionIntro>
          <article className="card score">
            <div
              className="score__ring"
              role="img"
              aria-label={`Score de segurança de exemplo: ${exampleScore} de 100`}
            >
              <span aria-hidden="true">
                <strong>{exampleScore}</strong>
                <small>/ 100</small>
              </span>
            </div>
            <div className="score__copy">
              <h3>Score de segurança</h3>
              <p>
                De 0 a 100. O número ajuda a comparar avaliações, sem substituir
                a revisão dos achados.
              </p>
              <small className="score__label">
                <span className="status-dot" /> Resultado ilustrativo
              </small>
            </div>
          </article>
        </div>
        <ol className="flow__steps">
          {steps.map(({ icon: Icon, title, detail }, index) => (
            <li className="card step" key={title}>
              <div className="step__top">
                <span className="icon-tile">
                  <Icon className="icon" aria-hidden="true" />
                </span>
                <span className="step__number" aria-hidden="true">
                  0{index + 1}
                </span>
              </div>
              <h3>{title}</h3>
              <p>{detail}</p>
            </li>
          ))}
        </ol>
      </div>
    </section>
  )
}

function Snippet({
  kind,
  language,
  children,
}: {
  kind: 'before' | 'after'
  language: string
  children: ReactNode
}) {
  const isBefore = kind === 'before'
  return (
    <figure className={`snippet snippet--${kind}`}>
      <figcaption>
        <span>{isBefore ? 'Antes' : 'Depois'}</span>
        <small>
          {isBefore ? 'Código vulnerável' : 'Código corrigido'} · {language}
        </small>
      </figcaption>
      <pre>
        <code>{children}</code>
      </pre>
    </figure>
  )
}

function Findings() {
  return (
    <section
      className="section section--tinted"
      id="vulnerabilidades"
      aria-labelledby="findings-title"
      tabIndex={-1}
    >
      <div className="container">
        <SectionIntro
          id="findings-title"
          label="02 / Vulnerabilidades"
          title={
            <>
              Veja o que muda <em>no código.</em>
            </>
          }
        >
          Três falhas comuns e exemplos de como corrigi-las. As severidades são
          ilustrativas e dependem do contexto.
        </SectionIntro>
        <div className="findings">
          {findings.map(
            ({ id, title, severity, detail, language, before, after }) => (
              <article className="card finding" key={id}>
                <header className="finding__head">
                  <div>
                    <span className="finding__index">{id}</span>
                    <h3>{title}</h3>
                  </div>
                  <span className={`severity severity--${severity}`}>
                    <span />
                    {severity === 'high' ? 'Alta' : 'Média'}
                  </span>
                </header>
                <p>{detail}</p>
                <div className="finding__diff">
                  <Snippet kind="before" language={language}>
                    {before}
                  </Snippet>
                  <Snippet kind="after" language={language}>
                    {after}
                  </Snippet>
                </div>
              </article>
            ),
          )}
        </div>
      </div>
    </section>
  )
}

function Outputs() {
  return (
    <section
      className="section"
      id="entregaveis"
      aria-labelledby="outputs-title"
      tabIndex={-1}
    >
      <div className="container">
        <SectionIntro
          id="outputs-title"
          label="03 / Entregáveis"
          title={
            <>
              Da descoberta <em>à correção.</em>
            </>
          }
        >
          Baixe os exemplos para ver o que sua equipe receberia em uma análise.
        </SectionIntro>
        <div className="outputs">
          {outputs.map(({ icon: Icon, title, detail, href, action }) => (
            <article className="card output" key={href}>
              <span className="icon-tile">
                <Icon className="icon" aria-hidden="true" />
              </span>
              <h3>{title}</h3>
              <p>{detail}</p>
              <a href={href} className="btn btn--outline" download>
                {action}
                <Download className="icon" aria-hidden="true" />
              </a>
            </article>
          ))}
        </div>
      </div>
    </section>
  )
}

export default function Landing({
  onEnter,
}: {
  onEnter: (entry: AuditEntry) => void
}) {
  return (
    <div id="inicio">
      <a className="skip-link" href="#conteudo">
        Ir para o conteúdo
      </a>
      <Header />
      <main id="conteudo" tabIndex={-1}>
        <Hero />
        <Flow />
        <Findings />
        <Outputs />
        <section
          className="section section--cta"
          id="teste"
          aria-labelledby="cta-title"
          tabIndex={-1}
        >
          <div className="container">
            <div className="final-cta">
              <Eyebrow>Demonstração interativa</Eyebrow>
              <h2 id="cta-title">Teste agora</h2>
              <p>
                Teste o AppSec Agent em um cenário fictício ou faça uma
                pré-análise local do seu próprio código.
              </p>
              <AuditActions onEnter={onEnter} />
            </div>
          </div>
        </section>
      </main>
      <footer className="site-footer">
        <div className="container site-footer__inner">
          <div>
            <Brand />
            <p>© {new Date().getFullYear()} AppSec Agent</p>
          </div>
          <nav className="site-footer__nav" aria-label="Links do rodapé">
            <a href="#como-funciona">Como funciona</a>
            <a href="#entregaveis">Entregáveis</a>
            <a className="site-footer__top" href="#inicio">
              Voltar ao topo
              <ArrowUp className="icon" aria-hidden="true" />
            </a>
          </nav>
        </div>
      </footer>
    </div>
  )
}
