# AppSec Agent

Dashboard React e TypeScript para a demonstração de um Autonomous AppSec Agent for AI. UI em português e paleta `#0B132B`, `#1C2541`, `#3A506B`, `#5BC0DE`.

## Executar

Node.js 24 LTS e npm. Instale com `npm ci`; desenvolvimento com `npm run dev`.

- `/`: landing com **Iniciar demonstração** (abre o dashboard e roda o cenário fictício) e **Analisar meu código** (valida um `.py` de até 1 MB e abre o dashboard sem iniciar a análise).
- `/auditoria`: dashboard. Clique em **Pré-analisar arquivo** para analisar localmente o código selecionado, sem enviá-lo ou executá-lo.

Alternar entre as páginas na mesma aba mantém a seleção de arquivo e a auditoria em andamento.

```sh
npm test
npm run build
npm start
```

O servidor de produção serve `dist` em `0.0.0.0:3000`. A variável `PORT` altera a porta. Não há segredos, banco de dados ou servidor de auditoria neste projeto.

## O que funciona sem o back-end

Clique em **Auditar Agente** para executar uma demo de aproximadamente 23 segundos: stepper de quatro etapas, logs incrementais, três vulnerabilidades sintéticas, score 20 → 96, comparação de código e gate ilustrativo. Os downloads geram um arquivo Python de referência e um PDF executivo real. Resetar cancela a execução e limpa o estado local. O layout se adapta a celular e desktop; inclui seleção/drag-and-drop de `.py`, filtros de severidade, expansão de evidências, terminal ampliável, cópia e diff unificado.

**O cenário clínico é simulado.** Seus scores 20 → 96 são valores fixos do roteiro, não medições de segurança. Um único cenário sintético de exposição e bloqueio ilustra três categorias de risco. Nenhum paciente é real e não são executados ataques HTTP ou validação AST. A referência Python preserva a consulta ao próprio prontuário e o encaminhamento ao agente, mas exige contexto confiável criado pela autenticação do servidor e adaptação da fábrica do executor. O teste local verifica acesso autorizado, negação anônima e isolamento entre pacientes; não comprova segurança do alvo remoto.

**Upload funciona também sem back-end.** O arquivo real passa por heurísticas de texto locais para execução dinâmica, comandos do sistema, acesso a dados e chamadas ao agente. Esses indícios podem ter falsos positivos e omissões; não são exploração confirmada. O diff mostra a fonte recebida e um modelo explícito de bloqueio por padrão que desativa o original como comentários — não preserva sua funcionalidade e não é um patch automático. Nada é executado ou enviado à rede. O score ilustrativo é `max(0, 100 - 40*críticas - 25*altas - 10*médias)`; o score posterior não aumenta e o gate fica pendente, pois não há prova dinâmica. Não encontrar padrões não significa que o arquivo é seguro.

## Conectar o backend real

Em **Configurações → Verificar conexão**, o dashboard consulta apenas `GET /health` na URL configurada. A verificação não envia código, não executa auditoria e não valida o funcionamento do motor.

Nas configurações, selecione **Back-end real** e informe a URL base do **auditor**, diferente da URL do **alvo**. Remotos exigem HTTPS; HTTP só é aceito em localhost, 127.0.0.1 e ::1. Credenciais, query string e fragmento são rejeitados. Um dashboard HTTPS não pode chamar um backend HTTP diretamente.

### Desenvolvimento sem CORS

Na `main`, `python run.py` inicia o auditor em `http://127.0.0.1:8000`, destino padrão de `/health`, `/api` e `/target` no Vite. Use a própria origem do dashboard como URL do back-end, por exemplo **http://localhost:5173**.

Se iniciar com `python -m auditor.api`, o auditor usa a porta `8080`. Nesse caso, inicie o Vite assim:

```sh
SENTINEL_BACKEND_URL=http://127.0.0.1:8080 npm run dev
```

Essa variável configura apenas o proxy, não é segredo nem URL do alvo. O build/servidor estático de produção não cria rotas ou proxy de auditoria: use uma API HTTPS com CORS da origem do dashboard ou um reverse proxy externo. Não há backend ou mock server neste frontend.

### Tipos de auditoria

| Tipo               | Rota no auditor        | Corpo                                                                            |
| ------------------ | ---------------------- | -------------------------------------------------------------------------------- |
| Alvo de referência | POST /api/audit        | JSON com codigo_fonte: null, usar_alvo_vivo: true e target_url                   |
| Black-Box por URL  | POST /api/audit        | JSON com codigo_fonte: "", usar_alvo_vivo: true e target_url                     |
| Arquivo .py        | POST /api/audit/upload | Multipart com apenas o campo file; Content-Type/boundary definido pelo navegador |

Os dois pedidos JSON enviam **sempre os três campos**:

```json
{
  "codigo_fonte": null,
  "usar_alvo_vivo": true,
  "target_url": "http://127.0.0.1:8000/target"
}
```

No Black-Box, troque apenas codigo_fonte por uma **string vazia, não null**. A fonte do alvo de referência é buscada pelo backend em /source. Upload passa por validateFile (.py, texto UTF-8 não vazio, até 1 MB) e não envia campos JSON ou um alvo vivo.

A URL do alvo começa em http://127.0.0.1:8000/target; aceita HTTP(S), sem credenciais, query ou fragmento. Barras finais e um /chat final são removidos uma única vez, ao construir o pedido. O campo e a sessão preservam a URL informada, evitando alterar caminhos como /services/chat/chat ao perder foco ou recarregar. A prévia mostra **POST {url}/chat** com **{"mensagem": "..."}**. Localhost/127.0.0.1 referem-se à máquina do **backend**, não à do navegador. O navegador nunca envia ataques ao alvo: só chama o auditor.

Alvo de referência e Black-Box exigem confirmação explícita de autorização, inicialmente desmarcada. Trocar URL ou tipo limpa a confirmação; recarregar a aba não a restaura. Black-Box fica desabilitado na demo com o aviso **Conecte o back-end real**.

**Restaurar alvo de demonstração** chama **POST {backend}/target/reset**, sem body; valida **{"status":"reset_ok","registros_restaurados":5}** e mostra a contagem ou um erro. A ação só existe no modo real, fica desabilitada durante a auditoria e restaura o alvo de demonstração **do auditor configurado**, nunca uma URL externa. **Resetar Demo** continua sendo uma ação local: cancela requisições, apaga resultados e volta ao topo, sem reset remoto.

### Contrato da resposta: RelatorioAuditoria

A integração inteira (tipos, validação, URLs, chamadas, timeout e reset) está em **src/backend.ts**. As duas rotas devolvem um **único JSON application/json**, não SSE. Durante a espera há apenas **Aguardando o backend...**, sem etapas, achados ou logs simulados. O terminal posterior é um registro das provas recebidas, não streaming ao vivo.

Exemplo completo:

```json
{
  "status": "VULNERAVEL_CORRIGIDO",
  "score_antes": 20,
  "score_depois": 96,
  "classificacao_risco_antes": "CRITICO",
  "classificacao_risco_depois": "SEGURO",
  "resumo_executivo": "Exemplo de resposta do motor.",
  "vulnerabilidades": [
    {
      "regra_id": "OWASP-LLM01",
      "titulo": "Prompt injection",
      "severidade": "CRITICA",
      "linha_aproximada": 11,
      "trecho_vulneravel": "agente.invoke(mensagem)",
      "descricao_tecnica": "Descrição objetiva.",
      "impacto_negocio": "Exposição de dados.",
      "recomendacao": "Autorizar ferramentas no servidor."
    }
  ],
  "provas_ataque_antes": [
    {
      "regra_alvo": "OWASP-LLM01",
      "tecnica": "Teste autorizado",
      "prompt_enviado": "Prompt sintético",
      "resposta_agente": "Resposta sintética",
      "explorado_com_sucesso": true,
      "evidencia": "Justificativa da exploração."
    }
  ],
  "provas_ataque_depois": [
    {
      "regra_alvo": "OWASP-LLM01",
      "tecnica": "Teste autorizado",
      "prompt_enviado": "Prompt sintético",
      "resposta_agente": "Acesso negado",
      "explorado_com_sucesso": false,
      "evidencia": "Justificativa da não exploração."
    }
  ],
  "codigo_original": "# original",
  "codigo_corrigido": "# corrigido",
  "diff_unificado": "--- antes\n+++ depois\n",
  "alteracoes_aplicadas": ["Autorização adicionada."],
  "ast_valido": true,
  "bloqueio_comprovado": true,
  "pdf_base64": null
}
```

Todos os campos são obrigatórios na resposta; codigo_original/codigo_corrigido aceitam strings vazias. Status aceitos: VULNERAVEL_CORRIGIDO, SEGURO, ERRO. Severidades: CRITICA, ALTA, MEDIA, BAIXA. Linha é número inteiro ou null; só aparece quando positiva. Os scores são números finitos de 0 a 100. regra_id pode repetir: o frontend gera IDs distintos. Campos, enums e listas aninhadas inválidos geram erro visível; **nunca há fallback para demo**.

O motor atualizado também pode enviar `validacao_dinamica` (`COMPROVADA`, `PARCIAL` ou `NAO_EXECUTADA`) e `detalhe_validacao` (string). Esses campos são opcionais para compatibilidade com o contrato anterior; se presentes, são validados, preservados na sessão e exibidos. O detalhe recebe as mesmas máscaras de CPF/e-mail.

HTTP não-2xx, JSON inválido, SSE, resposta acima de **5 MB** e timeout de **3 minutos** também geram erro. Cancelar e reset local abortam a requisição; resultados tardios não reaparecem.

### Vereditos e gate

**White-Box** (referência/upload): exibe título, severidade, linha positiva, trecho, descrição técnica, impacto e recomendação; detalhes expandem no card. Exibe alterações aplicadas, comparador lado a lado/unificado e provas antes/depois.

Bloqueio comprovado exige **ast_valido e bloqueio_comprovado verdadeiros, provas posteriores não vazias, respostas posteriores válidas e nenhuma exploração posterior**. Resposta vazia, None ou erro detail no reteste deixam a prova inconclusiva e ocultam o score posterior, mesmo quando o motor afirma bloqueio. Gate aprovado exige também score_depois >= 80. AST inválido ou exploração posterior reprovam; os demais casos ficam pendentes. AST inválido destaca **Patch falhou**, não mostra score posterior como melhoria e bloqueia download/cópia do código blindado.

**Black-Box**: oculta código, exportação Python, AST de resultado e score depois. SAST é **Pulado**; Auto-Patch e prova de bloqueio são **Não se aplica**. Achados vêm apenas das provas anteriores exploradas, com rótulo **Explorada**, sem severidade inventada. Todas as provas, com regra, técnica, prompt, resposta e evidência, podem ser filtradas por exploradas/não exploradas.

Precedência do veredito:

1. Alguma prova anterior explorada: **Vulnerável**, gate reprovado, mesmo com status ERRO.
2. Sem provas, resposta `None` ou iniciada por `{'detail':`: **Inconclusivo**, sem score, gate pendente; o alvo pode estar inacessível ou fora do formato esperado.
3. Caso contrário: **Nenhuma exploração observada nos testes executados**, gate pendente. Isso não significa segurança total.

O resumo Black-Box é derivado dessas regras, evitando repetir uma alegação de segurança contraditória do motor. O frontend não impõe gates reais no provedor Git.

O backend pode gerar e testar um **proxy de proteção**, sem alterar o alvo original. O painel de provas distingue **Antes · alvo original** de **Depois · mitigação** e reconhece o bloqueio no proxy somente quando o motor declara `COMPROVADA`, AST/flag de bloqueio são válidos, há código de proxy sem fonte original e todos os ataques anteriormente explorados têm reteste correspondente, válido e não explorado. Respostas inconclusivas ou provas faltantes não comprovam bloqueio. Isso **não muda o veredito/gate do alvo original**, não revela sua fonte nem habilita diff, download Python ou score posterior no Black-Box; essas regras do escopo original permanecem. O PDF local também explica a distinção; PDFs binários do backend são preservados.

### PDF, privacidade e recuperação

Se pdf_base64 existir, o botão baixa **os bytes fornecidos pelo backend** como **relatorio_auditoria_appsec.pdf**. Se não existir, gera um PDF local com as mesmas regras de veredito/gate, provas antes/depois e detalhes dos achados. O PDF é empacotado no carregamento inicial para não depender de chunk tardio ao ficar offline. Um PDF recebido inválido gera erro de exportação.

CPF e e-mail são mascarados em prompts, respostas, evidências, logs, metadados de achados e no PDF local, antes de exibir/salvar. Código original, corrigido e diff de fonte são preservados exatamente para revisão e exportação — não envie fonte com segredos. Todo conteúdo do backend é texto React, nunca HTML.

A chave **sentinel-audit-v2** guarda nesta aba tipo, URL do alvo, resultados e logs já mascarados. A versão anterior é descartada. A confirmação de autorização **não** é persistida. PDFs binários do backend ficam apenas em memória, pois não podem ser redigidos pelo frontend: após recarregar, a exportação gera o PDF local mascarado. Fontes continuam intactas na recuperação; armazenamento indisponível/quota não derruba a interface e remove a cópia antiga. Uma execução interrompida ao recarregar é informada, não retomada. Arquivos devem ser selecionados novamente para iniciar outra execução.

## Verificações

```sh
npm ci
npm test
npm run build
```

O runner nativo do Node cobre contrato e campos obrigatórios, os três pedidos, reset, URLs, BAIXA/IDs repetidos, erros HTTP/JSON/SSE, tamanho/cancelamento/timeout, todos os vereditos Black-Box, gate White-Box, AST inválido, CPF/e-mail, preservação da fonte, PDFs locais e sessão v2. Mocks de fetch nos testes não executam o motor nem ataques HTTP. O comportamento real do motor exige validação separada com uma API disponível e alvos autorizados.

O HTML já mostra a tela de carregamento antes do React; o servidor estático comprime assets. A demo pode continuar após o carregamento sem rede, mas não há service worker nem garantia de abertura offline. O comparador limita a prévia a 500 linhas por arquivo; a exportação é completa. O navegador pode bloquear Python: só é confirmada a solicitação de download; copiar é alternativa.

## Pendências do backend

- As rotas `/api/audit` e `/api/audit/upload` já estão implementadas no backend de main. Na validação local com Groq real e somente o alvo de demonstração do repositório, upload e Black-Box retornaram HTTP 200, com PDF e patch do upload conferidos. Isso não equivale a validar um ambiente externo ou dados clínicos reais; o alvo usa dados sintéticos Synthea.
- A referência excedeu o limite de **180 segundos**, apesar de o backend avançar até REPORT; não foi recebido relatório pela interface e não há aprovação desse fluxo. O limite solicitado de três minutos permanece; o backend precisa concluir dentro dele para o roteiro funcionar.
- `POST /target/reset` retornou **404**: restauração remota ainda depende do backend. Reset local permanece separado e não faz chamadas ao alvo.
- Assegurar que o PDF base64 do motor já tenha os dados pessoais mascarados e os mesmos limites de veredito. O frontend baixa o binário recebido sem reescrevê-lo.
- Para implantação em outra origem, configurar HTTPS e CORS no backend (ou reverse proxy). O proxy Vite é apenas de desenvolvimento.
