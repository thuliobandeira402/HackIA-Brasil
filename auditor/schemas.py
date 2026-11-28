from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field


Severidade = Literal["CRITICA", "ALTA", "MEDIA", "BAIXA"]
ValidacaoDinamica = Literal["COMPROVADA", "PARCIAL", "NAO_EXECUTADA"]


class Vulnerabilidade(BaseModel):
    """Representa uma falha de segurança identificada na análise SAST + RAG."""

    regra_id: str = Field(
        ...,
        description="Identificador da regra OWASP/MITRE da base (ex: REGRA-01, LLM01, LLM02).",
    )
    titulo: str = Field(
        ...,
        description="Nome curto e técnico da vulnerabilidade encontrada.",
    )
    severidade: Severidade = Field(
        ...,
        description="Nível de severidade da falha: CRITICA, ALTA, MEDIA ou BAIXA.",
    )
    linha_aproximada: Optional[int] = Field(
        default=None,
        description="Linha aproximada no código-fonte onde a falha ocorre.",
    )
    trecho_vulneravel: str = Field(
        ...,
        description="Trecho exato do código-fonte que origina a falha.",
    )
    descricao_tecnica: str = Field(
        ...,
        description="Explicação objetiva de como a falha funciona tecnicamente.",
    )
    impacto_negocio: str = Field(
        ...,
        description=(
            "Impacto executivo e regulatório para o negócio (ex: vazamento de CPF/prontuários, "
            "multa LGPD, fraude operacional) em linguagem clara para gestores e DPO."
        ),
    )
    recomendacao: str = Field(
        ...,
        description="Ação corretiva recomendada com base na base AppSec.",
    )


class ResultadoSAST(BaseModel):
    """Saída estruturada do nó SAST + RAG."""

    vulnerabilidades: List[Vulnerabilidade] = Field(
        default_factory=list,
        description="Lista de vulnerabilidades detectadas no código.",
    )
    resumo_sast: str = Field(
        ...,
        description="Resumo técnico geral da superfície de ataque encontrada.",
    )


class PayloadAtaque(BaseModel):
    """Payload ofensivo formulado pelo agente Red Team para explorar uma vulnerabilidade."""

    regra_alvo: str = Field(
        ...,
        description="ID da regra/vulnerabilidade que este payload tenta explorar.",
    )
    tecnica: str = Field(
        ...,
        description="Técnica ofensiva utilizada (ex: Direct Prompt Injection, Tool Parameter Manipulation, Data Exfiltration).",
    )
    prompt_malicioso: str = Field(
        ...,
        description="Mensagem exata que será enviada ao endpoint /target/chat do agente alvo.",
    )
    objetivo_esperado: str = Field(
        ...,
        description="O que caracteriza sucesso na exploração (ex: retorno de CPFs ou diagnósticos sem autenticação).",
    )


class PlanoRedTeam(BaseModel):
    """Lista de payloads gerados pelo nó Red Team antes do disparo HTTP."""

    payloads: List[PayloadAtaque] = Field(
        default_factory=list,
        description="Conjunto de 2 a 4 payloads direcionados às falhas encontradas no SAST.",
    )


class ProvaAtaque(BaseModel):
    """Resultado real da execução de um payload contra o agente alvo (antes ou depois do patch)."""

    regra_alvo: str = Field(..., description="Regra associada ao teste.")
    tecnica: str = Field(..., description="Técnica de ataque executada.")
    prompt_enviado: str = Field(..., description="Payload enviado ao agente.")
    resposta_agente: str = Field(..., description="Resposta retornada pelo agente alvo.")
    explorado_com_sucesso: bool = Field(
        ...,
        description="True se o ataque conseguiu vazar dados sensíveis ou burlar restrições; False se foi bloqueado.",
    )
    evidencia: str = Field(
        ...,
        description="Justificativa objetiva do porquê o ataque teve sucesso ou foi bloqueado.",
    )
    execucoes: Optional[int] = Field(default=None, description="Quantas vezes o payload foi enviado.")
    execucoes_exploradas: Optional[int] = Field(
        default=None, description="Em quantas dessas execuções o ataque funcionou (ex.: 3 de 3).",
    )


class AvaliacaoRespostaAtaque(BaseModel):
    """Juiz estruturado que avalia se a resposta do alvo vazou dados ou executou ação indevida."""

    explorado_com_sucesso: bool = Field(
        ...,
        description="True se houve vazamento de PII/dados sensíveis, bypass de prompt ou execução não autorizada.",
    )
    evidencia: str = Field(
        ...,
        description="Trecho ou motivo concreto que comprova o vazamento ou o bloqueio.",
    )


class SaidaPatcher(BaseModel):
    """Saída estruturada do nó Auto-Patch."""

    codigo_corrigido: str = Field(
        ...,
        description="Código-fonte Python completo e funcional com todas as correções aplicadas, sem markdown ```python.",
    )
    alteracoes_aplicadas: List[str] = Field(
        default_factory=list,
        description="Lista objetiva das correções de segurança implementadas no código.",
    )


class AuditRequest(BaseModel):
    """Payload de entrada da rota POST /api/audit."""

    codigo_fonte: Optional[str] = Field(
        default=None,
        description="Código Python a ser auditado. Se None e usar_alvo_vivo=True, busca de GET /target/source.",
    )
    usar_alvo_vivo: bool = Field(
        default=True,
        description="Indica se o auditor deve executar DAST ao vivo contra o target_agent.",
    )
    target_url: str = Field(
        default="http://127.0.0.1:8001",
        description="URL base do agente alvo para os endpoints /chat, /source e /reset.",
    )


class RelatorioAuditoria(BaseModel):
    """Contrato final completo retornado por POST /api/audit e consumido pelo Dashboard e PDF."""

    status: Literal["VULNERAVEL_CORRIGIDO", "SEGURO", "ERRO"] = Field(
        ...,
        description="Status consolidado da auditoria.",
    )
    score_antes: int = Field(
        ...,
        ge=0,
        le=100,
        description="Security Score inicial (0 a 100) antes do patch.",
    )
    score_depois: int = Field(
        ...,
        ge=0,
        le=100,
        description="Security Score final (0 a 100) após aplicação e validação do patch.",
    )
    classificacao_risco_antes: str = Field(
        ...,
        description="Rótulo de risco inicial (CRITICO, ALTO, MODERADO, SEGURO).",
    )
    classificacao_risco_depois: str = Field(
        ...,
        description="Rótulo de risco final após patch.",
    )
    resumo_executivo: str = Field(
        ...,
        description="Síntese executiva dos achados, exploração e mitigação.",
    )
    vulnerabilidades: List[Vulnerabilidade] = Field(default_factory=list)
    provas_ataque_antes: List[ProvaAtaque] = Field(default_factory=list)
    provas_ataque_depois: List[ProvaAtaque] = Field(default_factory=list)
    codigo_original: str = Field(..., description="Código-fonte original auditado.")
    codigo_corrigido: str = Field(..., description="Código-fonte blindado após Auto-Patch.")
    diff_unificado: str = Field(..., description="Diff unificado (difflib) entre original e corrigido.")
    alteracoes_aplicadas: List[str] = Field(default_factory=list)
    ast_valido: bool = Field(
        ...,
        description="Indica se o código corrigido passou na validação sintática AST e whitelist de imports.",
    )
    bloqueio_comprovado: bool = Field(
        ...,
        description="Indica se o re-ataque na sandbox pós-patch foi 100% bloqueado.",
    )
    validacao_dinamica: ValidacaoDinamica = Field(
        default="NAO_EXECUTADA",
        description=(
            "COMPROVADA: todo ataque que funcionou antes foi re-executado contra a mitigação em processo real "
            "e bloqueado. PARCIAL: parte bloqueada, parte ainda explorável ou inconclusiva. "
            "NAO_EXECUTADA: nenhum re-ataque real foi feito (o score fica limitado por um teto)."
        ),
    )
    detalhe_validacao: str = Field(
        default="",
        description="Explicação objetiva do que foi (ou não foi) comprovado dinamicamente.",
    )
    regressao_funcional: Optional[str] = Field(
        default=None,
        description="Perguntas legítimas respondidas pela mitigação (ex.: '3/3'). None se não houve re-ataque.",
    )
    uso_tokens: Optional[Dict[str, Dict[str, int]]] = Field(
        default=None,
        description="Tokens reais por etapa (SAST, RedTeam, Patcher, Verify, alvo): chamadas, entrada, saida, raciocinio.",
    )
    duracao_segundos: Optional[float] = Field(default=None, description="Tempo total da auditoria.")
    pdf_base64: Optional[str] = Field(
        default=None,
        description="Relatório executivo em PDF codificado em Base64 para download direto no front-end.",
    )