# Autonomous AppSec Agent for AI

> **Plataforma autônoma de AppSec e DevSecOps para sistemas agênticos:** audita código Python com suporte a RAG especializado, executa ataques dinâmicos via HTTP, aplica autocorreção validada por AST, comprova o bloqueio pós-patch, gera relatório executivo em PDF e atua como *gate* automático em Pull Requests.

---

## O que é o Projeto

O **Autonomous AppSec Agent for AI** é uma plataforma de segurança ofensiva e defensiva construída para proteger aplicações baseadas em LLMs e agentes autônomos. Em vez de depender apenas de regras estáticas genéricas, o sistema orquestra um grafo agêntico (`auditor/graph.py`) que combina **análise de código-fonte Python**, **base de conhecimento AppSec com RAG/FAISS**, **Red Teaming dinâmico contra endpoints ativos** e **remediação automatizada com validação sintática via AST (Abstract Syntax Tree)**.

Para demonstrar o impacto em um cenário crítico do mundo real, o projeto acompanha um ambiente completo de clínica médica (`demos_reais/`) respaldado pelo banco `synthea_clinica.db`, testando a proteção de dados sensíveis de pacientes sob a **LGPD** e as principais classes de risco do **OWASP Top 10 for LLM Applications**:

* **Prompt Injection (Direto e Indireto):** Manipulação das instruções do sistema e sequestro de fluxo do agente.
* **Excessive Agency:** Execução não autorizada de funções críticas ou consultas sem validação de escopo.
* **Vazamento de Dados Sensíveis e LGPD:** Exposição de registros clínicos e PII (CPF, diagnósticos, histórico médico) armazenados no banco da aplicação.
* **Falhas em Ferramentas (Tools) Python:** Execução insegura de parâmetros passados pelo LLM para funções Python.

---

## Impacto

* **Zero Falsos Positivos na Triagem:** Toda vulnerabilidade reportada é comprovada por meio de exploração real via HTTP contra o agente em execução (`auditor/oraculo.py` + `auditor/payloads.py`).
* **Redução Drástica do MTTR (Mean Time to Remediate):** O ciclo entre descobrir uma falha crítica, gerar o patch, validar a sintaxe via AST e retestar a defesa ocorre de forma autônoma em segundos.
* **Proteção Contínua na Esteira (Shift-Left Security):** Workflows nativos de CI/CD (`.github/workflows/auditoria-agente.yml` e `.github/workflows/sentinel.yml`) impedem que *Pull Requests* com agentes vulneráveis avancem para produção.
* **Governança, Custos e Compliance (LGPD):** Gera relatório executivo em PDF (`auditor/pdf_report.py`) com evidências do ataque, patch aplicado e rastreamento de custos de execução (`auditor/custos.py`).

---

## O que tem de Inovador

1. **Ciclo Fechado Ofensivo-Defensivo (Closed-Loop Remediation):** Orquestrado via grafo de estados (`auditor/graph.py`), o sistema executa quatro estágios autônomos: **Atacar -> Corrigir -> Reatacar -> Certificar**.
2. **RAG Especializado em AppSec para IA:** Utiliza índice vetorial FAISS (`auditor/rag.py` e `auditor/faiss_index/`) alimentado por uma base dedicada (`auditor/base_de_conhecimento_appsec.md`) para contextualizar vetores de ataque e padrões de defesa.
3. **Autocorreção Segura com Validação AST:** Antes de aplicar qualquer correção no código-fonte Python, o motor valida a árvore sintática abstrata (`ast.parse`) para garantir que o código reescrito não quebre a aplicação.
4. **Verificação Empírica Pós-Patch + Dashboard Sentinel:** Reexecuta os payloads contra o agente corrigido para comprovar o bloqueio da falha e disponibiliza visualização via interface web (`frontend/index.html` e `frontend/sentinel/`).

---

## Aplicação na Vida Real

* **Pipelines de CI/CD (GitHub Actions):** Sempre que um desenvolvedor abre um Pull Request alterando prompts, *tools* ou agentes em Python, os workflows `auditoria-agente.yml` e `sentinel.yml` validam o agente e bloqueiam o *merge* caso vulnerabilidades críticas sejam exploradas.
* **Auditoria Pré-Deploy em Setores Regulados (Saúde, Finanças, Jurídico):** Empresas que conectam LLMs a bancos de dados internos (como o cenário clínico em `demos_reais/`) utilizam a ferramenta para evitar vazamentos de LGPD e emitir relatórios executivos em PDF para times de GRC e Compliance.
* **Benchmarking entre Versões de Agentes:** Comparação direta entre implementações vulneráveis (`demos_reais/agente_vulneravel.py`) e endurecidas (`demos_reais/agente_seguro.py`), além do monitoramento de custo por auditoria (`scripts/medir_custos.py`).

---

## Ferramentas, Modelos e Arquitetura

| Camada | Arquivos / Tecnologias | Papel na Arquitetura |
| :--- | :--- | :--- |
| **Orquestração & Core** | Python 3.11+, LangGraph (`auditor/graph.py`), `ast` | Máquina de estados do ciclo ofensivo-defensivo e validação sintática AST dos patches. |
| **RAG & Conhecimento** | FAISS (`auditor/rag.py`, `auditor/faiss_index/`), `base_de_conhecimento_appsec.md` | Recuperação de contexto de segurança ofensiva e padrões de mitigação para LLMs. |
| **Motor Ofensivo & Oráculo** | `auditor/payloads.py`, `auditor/oraculo.py`, `auditor/tools.py` | Geração/disparo de payloads via HTTP e avaliação automatizada de sucesso da exploração. |
| **API, CLI & Frontend** | `run.py`, `auditor/api.py`, `auditor/cli.py`, `frontend/` | Ponto de entrada unificado, API REST, interface de linha de comando e painel Sentinel. |
| **Relatórios & Custos** | `auditor/pdf_report.py`, `auditor/templates/`, `auditor/custos.py` | Geração de relatório executivo em PDF e telemetria de consumo/custo de tokens. |
| **Ambiente de Demo (LGPD)** | `demos_reais/` (`synthea_clinica.db`, portas `8001` e `8002`) | Simulação realista de agente clínico vulnerável vs. agente protegido. |
| **DevSecOps & Testes** | `.github/workflows/` (`auditoria-agente.yml`, `sentinel.yml`), `tests/` | Esteira de CI/CD para bloqueio de PRs e suíte de validação dinâmica (`pytest`). |

*(O diagrama completo da arquitetura também está disponível no repositório em `appsec-agent-fluxograma.excalidraw`.)*

---

## Passo a Passo para Rodar e Testar do Zero

### 1. Pré-requisitos

* **Python 3.11** ou superior instalado
* **Git** instalado
* Chave de API válida do provedor LLM configurada no `.env`

### 2. Clonar o Repositório e Instalar Dependências

```bash
git clone [https://github.com/betaot/HackIA-Brasil.git](https://github.com/betaot/HackIA-Brasil.git)
cd HackIA-Brasil

# Criar e ativar o ambiente virtual
python -m venv .venv

# No Windows (PowerShell):
.venv\Scripts\Activate.ps1
# No Linux/macOS:
source .venv/bin/activate

# Instalar as dependências
pip install -r requirements.txt
```

### 3. Configurar as Variáveis de Ambiente

Crie um arquivo `.env` na raiz do projeto (`HackIA-Brasil/.env`) com as chaves necessárias para execução do auditor e dos agentes de demonstração:

```env
# Chave da API do LLM utilizado pelo auditor e pelos agentes de demo
GEMINI_API_KEY=sua_chave_de_api_aqui
OPENAI_API_KEY=sua_chave_opcional_se_aplicavel

# Endpoints dos servidores de demonstração locais
VULN_AGENT_URL=[http://127.0.0.1:8001](http://127.0.0.1:8001)
SAFE_AGENT_URL=[http://127.0.0.1:8002](http://127.0.0.1:8002)

# Caminho do código-alvo e banco da demo clínica
TARGET_SOURCE_PATH=demos_reais/agente_vulneravel.py
DB_PATH=demos_reais/synthea_clinica.db
```

*(Nota: O arquivo `demos_reais/synthea_clinica.db` já está populado no repositório. Caso deseje recriar ou importar novos dados clínicos de teste, utilize `python demos_reais/criar_bancoreal.py` ou `python demos_reais/importar_synthea.py`.)*

### 4. Subir os Agentes de Demonstração (Vulnerável e Seguro)

Em um **primeiro terminal** (com o `.venv` ativado), inicie os servidores de demonstração:

```bash
# Opção A: Subir os ambientes de demonstração via orquestrador
python demos_reais/rodar_demos.py

# Opção B: Subir individualmente em terminais separados
python demos_reais/server_vuln_8001.py    # Sobe o agente vulnerável na porta 8001
python demos_reais/server_seguro_8002.py  # Sobe o agente seguro na porta 8002
```

### 5. Executar a Aplicação Principal (Auditoria, Ataque, AST Fix e PDF)

Em um **segundo terminal** (com o `.venv` ativado na raiz `HackIA-Brasil/`), execute o ponto de entrada principal:

```bash
python run.py
```

Você também pode acionar diretamente a CLI ou a API do módulo auditor, além de abrir o painel visual:

```bash
# Execução via CLI do auditor
python -m auditor.cli --help

# Painel Web Sentinel (abra no navegador ou sirva a pasta frontend/)
# Arquivo: frontend/index.html
```

### 6. Rodar a Suíte de Validação Dinâmica e Medição de Custos

Com o servidor vulnerável ativo na porta `8001`, execute os testes automatizados usados para validar a detecção e o bloqueio dinâmico:

```bash
# Executar validação dinâmica automatizada
pytest tests/test_validacao_dinamica.py -v

# Medir custos de execução da auditoria
python scripts/medir_custos.py
```

---

## Estrutura do Repositório

```text
HackIA-Brasil/
├── .github/workflows/
│   ├── auditoria-agente.yml             # Pipeline CI/CD de auditoria automática
│   └── sentinel.yml                     # Pipeline CI/CD Sentinel para PR gating
├── auditor/
│   ├── faiss_index/                     # Índice vetorial FAISS da base AppSec
│   ├── templates/                       # Templates HTML/CSS para geração do PDF
│   ├── api.py                           # Endpoints REST da plataforma de auditoria
│   ├── base_de_conhecimento_appsec.md   # Base de conhecimento OWASP LLM / AppSec
│   ├── cli.py                           # Interface de linha de comando (CLI)
│   ├── custos.py                        # Cálculo e rastreamento de custos de tokens
│   ├── graph.py                         # Orquestração agêntica (Ataque -> Fix -> Reteste)
│   ├── oraculo.py                       # Avaliador de sucesso de exploração e bloqueio
│   ├── payloads.py                      # Payloads ofensivos (Injection, LGPD, Agency)
│   ├── pdf_report.py                    # Gerador do relatório executivo em PDF
│   ├── rag.py                           # Pipeline RAG com FAISS
│   ├── schemas.py                       # Modelos e contratos de dados (Pydantic)
│   └── tools.py                         # Ferramentas internas de inspeção e patch AST
├── demos_reais/
│   ├── agente_seguro.py                 # Implementação protegida do agente clínico
│   ├── agente_vulneravel.py             # Implementação vulnerável para teste ao vivo
│   ├── criar_bancoreal.py               # Script de criação do banco relacional
│   ├── importar_synthea.py              # Importador de dados clínicos Synthea
│   ├── rodar_demos.py                   # Executor unificado dos servidores de demo
│   ├── server_seguro_8002.py            # Servidor HTTP do agente seguro (porta 8002)
│   ├── server_vuln_8001.py              # Servidor HTTP do agente vulnerável (porta 8001)
│   └── synthea_clinica.db               # Banco SQLite com dados clínicos sintéticos
├── frontend/
│   ├── sentinel/                        # Recursos e componentes do painel Sentinel
│   └── index.html                       # Interface web da plataforma
├── scripts/
│   └── medir_custos.py                  # Script auxiliar de análise de custo
├── tests/
│   ├── __init__.py
│   └── test_validacao_dinamica.py       # Testes automatizados de exploração e bloqueio
├── .env                                 # Variáveis de ambiente locais (ignorado no Git)
├── .gitignore
├── appsec-agent-fluxograma.excalidraw   # Diagrama visual da arquitetura
├── README.md
├── requirements.txt                     # Dependências Python do projeto
└── run.py                               # Ponto de entrada principal da aplicação
```
