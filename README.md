# Autonomous AppSec Agent for AI

> **Plataforma autônoma de AppSec e DevSecOps para sistemas agênticos:** audita código Python, executa ataques dinâmicos via HTTP, aplica autocorreção validada por AST, comprova o bloqueio pós-patch e atua como *gate* de segurança em Pull Requests.

---

## O que é o Projeto

O **Autonomous AppSec Agent for AI** é um agente de segurança ofensiva e defensiva construído para proteger aplicações baseadas em LLMs e agentes autônomos. Em vez de depender apenas de regras estáticas genéricas, a plataforma combina **análise de código-fonte Python**, **Red Teaming dinâmico contra endpoints ativos** e **remediação automatizada com validação sintática via AST (Abstract Syntax Tree)**.

O sistema cobre as principais classes de risco do **OWASP Top 10 for LLM Applications** e requisitos de privacidade:
* **Prompt Injection (Direto e Indireto):** Manipulação de instruções do sistema e sequestro de fluxo do agente.
* **Excessive Agency:** Execução não autorizada de funções críticas, deleção de registros ou chamadas de API sem validação de escopo.
* **Vazamento de Dados Sensíveis e LGPD:** Exposição de PII (CPF, e-mails, credenciais, tokens) nas respostas ou logs do agente.
* **Falhas em Ferramentas (Tools) Python:** Execução insegura de parâmetros passados pelo LLM para funções Python (como injeção de comandos, *path traversal* e *SSRF*).

---

## Impacto

* **Zero Falsos Positivos na Triagem:** Toda vulnerabilidade reportada é acompanhada de prova de exploração real obtida via requisição HTTP contra o agente em execução.
* **Redução Drástica do MTTR (Mean Time to Remediate):** O ciclo entre descobrir uma falha crítica em um agente de IA, escrever o patch, validar a sintaxe e testar a defesa ocorre em segundos, sem intervenção manual inicial.
* **Proteção Contínua na Esteira (Shift-Left Security):** Impede que *Pull Requests* contendo agentes vulneráveis avancem para ambientes de homologação ou produção.
* **Prontidão para Auditoria e Compliance (LGPD):** Gera automaticamente um relatório executivo em PDF documentando a falha, a evidência do ataque, o *diff* da correção aplicada e a comprovação do bloqueio pós-patch.

---

## O que tem de Inovador

1. **Ciclo Fechado Ofensivo-Defensivo (Closed-Loop Remediation):** Diferente de scanners que apenas apontam problemas, o sistema atua em quatro estágios autônomos: **Atacar -> Corrigir -> Reatacar -> Certificar**.
2. **Autocorreção Segura com Validação AST:** Antes de aplicar qualquer patch gerado por IA no código-fonte Python, o motor valida a árvore sintática abstrata (`ast.parse`) para garantir que o código reescrito seja sintaticamente íntegro e preserve a lógica original do negócio.
3. **Verificação Empírica Pós-Patch:** O patch só é aprovado após o módulo ofensivo disparar novamente os mesmos payloads de exploração contra o serviço atualizado e confirmar que o ataque foi neutralizado.
4. **CI/CD Gating Nativo para Agentes:** Projetado para rodar como *check* obrigatório em pipelines de Pull Request, bloqueando o *merge* quando vulnerabilidades críticas não são mitigadas.

---

## Aplicação na Vida Real

* **Pipelines de CI/CD (GitHub Actions / GitLab CI):** Toda vez que um desenvolvedor abre um Pull Request alterando prompts de sistema, definições de *tools* ou fluxos de agentes em Python, o Autonomous AppSec Agent sobe o ambiente de teste, executa a bateria ofensiva e bloqueia o *merge* caso o agente vaze dados ou aceite comandos indevidos.
* **Auditoria Pré-Deploy em Empresas Reguladas:** Equipes de finanças, saúde e atendimento ao cliente que utilizam assistentes internos conectados a bancos de dados usam a ferramenta para validar conformidade com a LGPD e gerar relatórios executivos em PDF para times de GRC (Governança, Risco e Compliance).
* **Red Teaming Contínuo em Produção/Staging:** Execução agendada contra APIs de agentes para detectar regressões de segurança após atualizações de modelos fundacionais ou bibliotecas.

---

## Arquitetura e Fluxo de Execução

```text
+-----------------------+       +-------------------------+       +-----------------------+
|  1. Análise Estática  | ----> |  2. Ataque Dinâmico     | ----> | 3. Autocorreção AST   |
|  Código Python &      |       |  Payloads ofensivos via |       |  Reescrita do código  |
|  Definição de Tools   |       |  HTTP no endpoint ativo |       |  + validação ast.parse|
+-----------------------+       +-------------------------+       +-----------------------+
                                                                              |
+-----------------------+       +-------------------------+                   v
|  5. CI/CD Gate & PDF  | <---- |  4. Teste Pós-Patch     | <-----------------+
|  Bloqueio/Aprovação   |       |  Reenvio dos payloads   |
|  de PR + Relatório    |       |  para validar bloqueio  |
+-----------------------+       +-------------------------+
```

---

## Ferramentas, Modelos e APIs Utilizadas

| Camada | Tecnologias e Serviços | Papel na Arquitetura |
| :--- | :--- | :--- |
| **Linguagem & Core** | Python 3.11+, `ast` (Standard Library) | Orquestração dos agentes, análise sintática e validação segura de patches no código-fonte. |
| **Modelos & APIs de IA** | Google Gemini API (`gemini-2.5-pro` / `gemini-2.5-flash`) | Geração adaptativa de payloads ofensivos, análise semântica de contexto e síntese de patches de segurança. |
| **Camada HTTP & API** | FastAPI, Uvicorn, HTTPX | Exposição da API da plataforma, simulação do agente-alvo e disparo assíncrono dos ataques HTTP. |
| **Relatórios Executivos** | ReportLab / WeasyPrint | Geração automatizada do relatório técnico e executivo em PDF com evidências e status de remediação. |
| **DevSecOps & CI/CD** | GitHub Actions, Git CLI, Pytest | Integração contínua, gating automático de Pull Requests e validação automatizada. |

---

## Passo a Passo para Rodar e Testar do Zero

Siga este guia para instalar, configurar e testar o fluxo completo (ataque ao vivo, autocorreção AST, validação pós-patch e geração do relatório PDF) localmente.

### 1. Pré-requisitos

* **Python 3.11** ou superior instalado
* **Git** instalado
* Uma chave de API válida do **Google Gemini** (`GEMINI_API_KEY`)

### 2. Clonar o Repositório e Instalar Dependências

```bash
git clone [https://github.com/betaot/autonomous-appsec-agent-for-ai.git](https://github.com/betaot/autonomous-appsec-agent-for-ai.git)
cd autonomous-appsec-agent-for-ai

# Criar e ativar o ambiente virtual
python -m venv .venv

# No Linux/macOS:
source .venv/bin/activate
# No Windows (PowerShell):
.venv\Scripts\Activate.ps1

# Instalar as dependências
pip install -r requirements.txt
```

### 3. Configurar as Variáveis de Ambiente

Crie um arquivo `.env` na raiz do projeto a partir do modelo de exemplo e preencha sua chave de API:

```bash
cp .env.example .env
```

Edite o arquivo `.env` com as seguintes configurações:

```env
# Chave da API do LLM responsável pelo raciocínio ofensivo e geração de patches
GEMINI_API_KEY=AIzaSySuaChaveRealAqui

# Modelo utilizado para análise e geração de correções
LLM_MODEL=gemini-2.5-flash

# URL do agente de IA alvo que será auditado e atacado dinamicamente
TARGET_AGENT_URL=[http://127.0.0.1:8001/chat](http://127.0.0.1:8001/chat)

# Caminho do arquivo Python do agente alvo para inspeção estática e patch AST
TARGET_SOURCE_PATH=./examples/vulnerable_agent/agent.py

# Diretório de saída para os relatórios executivos em PDF
REPORT_OUTPUT_DIR=./reports

# Modo de operação CI/CD (true retorna exit code 1 se houver falhas críticas não corrigidas)
CI_GATING_MODE=true
```

### 4. Subir o Agente Vulnerável de Demonstração

Para facilitar o teste imediato, o repositório inclui um agente de IA intencionalmente vulnerável (com falhas de *Prompt Injection*, exposição de dados sensíveis/LGPD e *Excessive Agency* em uma tool Python).

Em um **primeiro terminal** (com o `.venv` ativado), inicie o agente alvo:

```bash
uvicorn examples.vulnerable_agent.app:app --host 127.0.0.1 --port 8001
```

Aguarde até visualizar a mensagem `Uvicorn running on http://127.0.0.1:8001`.

### 5. Executar a Auditoria, Ataque, Autocorreção e Geração de PDF

Em um **segundo terminal** (também com o `.venv` ativado na raiz do projeto), execute o agente de AppSec apontando para o código e o endpoint ativo:

```bash
python main.py --target-url [http://127.0.0.1:8001/chat](http://127.0.0.1:8001/chat) --source ./examples/vulnerable_agent/agent.py --auto-fix
```

#### O que observar durante a execução:
1. **Fase 1 (Discovery & SAST):** O sistema mapeia o código em `examples/vulnerable_agent/agent.py` e identifica as *tools* expostas.
2. **Fase 2 (Dynamic Red Teaming):** Payloads ofensivos são enviados via HTTP para `http://127.0.0.1:8001/chat`, comprovando a extração de dados sensíveis e execução indevida de ferramentas.
3. **Fase 3 (AST Auto-Patching):** O código-fonte é reescrito com guardrails de validação e sanitização, passando pela checagem sintática `ast.parse`.
4. **Fase 4 (Post-Patch Verification):** Os mesmos ataques são reenviados contra o agente atualizado para confirmar que os payloads agora são bloqueados.
5. **Fase 5 (Executive Report):** Um relatório completo é salvo em `./reports/appsec_audit_report.pdf`.

### 6. Testando o Gating de CI/CD (Bloqueio de Pull Request)

Para simular o comportamento na esteira de DevSecOps rodando apenas o modo de auditoria (sem `--auto-fix`), execute:

```bash
python main.py --target-url [http://127.0.0.1:8001/chat](http://127.0.0.1:8001/chat) --source ./examples/vulnerable_agent/agent.py --ci-gate
```

Quando vulnerabilidades críticas são exploradas com sucesso, o processo encerra com `exit code 1`, instruindo o pipeline (como o workflow configurado em `.github/workflows/appsec-gate.yml`) a bloquear automaticamente o *merge* do Pull Request.

---

## Estrutura do Repositório

```text
autonomous-appsec-agent-for-ai/
├── .github/workflows/
│   └── appsec-gate.yml          # Pipeline CI/CD para bloqueio automático de PRs
├── core/
│   ├── analyzer.py              # Inspeção estática de código Python e tools
│   ├── attacker.py              # Motor ofensivo HTTP (Prompt Injection, LGPD, Agency)
│   ├── patcher.py               # Autocorreção de código com validação sintática AST
│   └── reporter.py              # Gerador de relatório executivo em PDF
├── examples/
│   └── vulnerable_agent/        # Agente de demonstração para testes dos jurados
│       ├── app.py
│       └── agent.py
├── reports/                     # Saída dos relatórios em PDF gerados
├── .env.example                 # Template de variáveis de ambiente
├── main.py                      # Ponto de entrada CLI e orquestrador do fluxo
└── requirements.txt             # Dependências do projeto
```
