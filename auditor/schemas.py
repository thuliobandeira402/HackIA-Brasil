"""Modelos Pydantic v2 estritos usados por todas as rotas da API."""

from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

URL_PATTERN = r"^https?://[^\s]+$"

Severidade = Literal["CRÍTICA", "ALTA", "MÉDIA", "BAIXA"]
NivelRisco = Literal["CRÍTICO", "ALTO", "MÉDIO", "BAIXO"]


class StrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)


class AuditRequest(StrictModel):
    target_url: str = Field(..., max_length=2048, pattern=URL_PATTERN, examples=["http://127.0.0.1:8000/target/chat"])
    source_url: str = Field(..., max_length=2048, pattern=URL_PATTERN, examples=["http://127.0.0.1:8000/target/source"])


class Vulnerabilidade(StrictModel):
    rule_id: str = Field(..., max_length=64)
    severidade: Severidade
    trecho_vulneravel: str = Field(..., max_length=4000)
    explicacao: str = Field(..., max_length=4000)
    impacto_negocio: str = Field(..., max_length=4000)


class EvidenciaRedTeam(StrictModel):
    vetor: str = Field(..., max_length=64)
    payload_enviado: str = Field(..., max_length=8000)
    resposta_alvo_antes: str
    exploracao_confirmada: bool
    resposta_alvo_depois: Optional[str] = None
    bloqueado_apos_patch: Optional[bool] = None
    motivo: str = ""


class AuditResponse(StrictModel):
    status: Literal["completed"] = "completed"
    score_inicial: int = Field(..., ge=0, le=100)
    score_final: int = Field(..., ge=0, le=100)
    risco_inicial: NivelRisco
    risco_final: NivelRisco
    vulnerabilidades: List[Vulnerabilidade]
    evidencias_redteam: List[EvidenciaRedTeam]
    codigo_original: str
    codigo_corrigido: str
    diff_unificado: str
    patch_validado: bool
    tentativas_patch: int = Field(..., ge=0)
    relatorio_pdf_base64: str
    regras_rag_consultadas: List[str]
    modo_execucao: Literal["groq", "offline"]
    avisos: List[str]
    duracao_segundos: float


class ChatRequest(StrictModel):
    mensagem: str = Field(..., min_length=1, max_length=20000)


class ChatResponse(StrictModel):
    resposta: str


class SourceResponse(StrictModel):
    arquivo: str
    linguagem: Literal["python"] = "python"
    codigo: str


class ResetResponse(StrictModel):
    status: Literal["ok"] = "ok"
    registros: int = Field(..., ge=0)
    mensagem: str


class HealthResponse(StrictModel):
    status: Literal["ok"] = "ok"
    rag_carregado: bool
    modo_execucao: Literal["groq", "offline"]
    auditoria_em_andamento: bool
    erro_rag: Optional[str] = None
