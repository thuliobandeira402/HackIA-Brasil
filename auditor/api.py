"""App FastAPI principal: auditor (/api), alvo vulnerável (/target) e dashboard (/)."""

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from typing import Optional

import httpx
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.staticfiles import StaticFiles

from auditor import tools
from auditor.graph import executar_auditoria
from auditor.rag import carregar_retriever_rag
from auditor.schemas import AuditRequest, AuditResponse, HealthResponse
from target_agent.server import target_app

logger = logging.getLogger("auditor")
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.join(ROOT_DIR, "frontend")
MAX_UPLOAD_BYTES = tools.MAX_SOURCE_BYTES


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.rag_retriever = None
    app.state.rag_error = None
    app.state.audit_lock = asyncio.Lock()
    try:
        app.state.rag_retriever = carregar_retriever_rag(k=6)
        logger.info("RAG carregado (FAISS, k=6).")
    except Exception as exc:  # noqa: BLE001
        app.state.rag_error = f"{type(exc).__name__}: {exc}"
        logger.error("Falha ao carregar o RAG: %s", app.state.rag_error)
    if tools.modo_execucao() == "offline":
        logger.warning("GROQ_API_KEY ausente: auditor e alvo rodando em modo OFFLINE (simulador determinístico).")
    yield


app = FastAPI(title="hackiabrasil-ai-appsec — Autonomous AppSec Agent for AI", version="1.0.0", lifespan=lifespan)


async def _rodar_auditoria(request: Request, codigo: str, target_url: Optional[str], nome: str, confiavel: bool) -> AuditResponse:
    retriever = request.app.state.rag_retriever
    if retriever is None:
        raise HTTPException(status_code=503, detail=f"RAG indisponível: {request.app.state.rag_error}")
    lock: asyncio.Lock = request.app.state.audit_lock
    if lock.locked():
        raise HTTPException(status_code=409, detail="Já existe uma auditoria em andamento. Aguarde a conclusão.")
    async with lock:
        try:
            resultado = await asyncio.to_thread(executar_auditoria, retriever, codigo, target_url, nome, confiavel)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Falha no pipeline de auditoria")
            raise HTTPException(status_code=500, detail=f"Falha no pipeline de auditoria: {type(exc).__name__}: {exc}") from exc
    return AuditResponse.model_validate(resultado)


@app.get("/api/health", response_model=HealthResponse)
async def health(request: Request) -> HealthResponse:
    return HealthResponse(
        rag_carregado=request.app.state.rag_retriever is not None,
        modo_execucao=tools.modo_execucao(),
        auditoria_em_andamento=request.app.state.audit_lock.locked(),
        erro_rag=request.app.state.rag_error,
    )


@app.post("/api/audit", response_model=AuditResponse)
async def audit(req: AuditRequest, request: Request) -> AuditResponse:
    try:
        tools.validar_url_auditavel(req.target_url)
        codigo = await asyncio.to_thread(tools.baixar_codigo_fonte, req.source_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Não foi possível obter o código em source_url: {type(exc).__name__}") from exc
    if not codigo.strip():
        raise HTTPException(status_code=400, detail="Código-fonte vazio em source_url.")
    nome = req.source_url.rstrip("/").rsplit("/", 1)[-1] or "agent.py"
    nome = nome if nome.endswith(".py") else "vulnerable_agent.py"
    return await _rodar_auditoria(request, codigo, req.target_url, nome, confiavel=True)


@app.post("/api/audit/upload", response_model=AuditResponse)
async def audit_upload(
    request: Request,
    arquivo: UploadFile = File(..., description="Arquivo .py do agente a ser auditado"),
    target_url: Optional[str] = Form(None, max_length=2048, pattern=r"^https?://[^\s]+$"),
) -> AuditResponse:
    nome = os.path.basename(arquivo.filename or "")
    if not nome.endswith(".py"):
        raise HTTPException(status_code=400, detail="Apenas arquivos .py são aceitos.")
    conteudo = await arquivo.read(MAX_UPLOAD_BYTES + 1)
    if len(conteudo) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Arquivo excede o limite de 200 KB.")
    try:
        codigo = conteudo.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="O arquivo precisa estar codificado em UTF-8.") from exc
    if not codigo.strip():
        raise HTTPException(status_code=400, detail="Arquivo vazio.")
    if target_url:
        try:
            tools.validar_url_auditavel(target_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await _rodar_auditoria(request, codigo, target_url or None, nome, confiavel=False)


app.mount("/target", target_app)
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
