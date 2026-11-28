"""Sub-app FastAPI do alvo vulnerável, montado em /target pelo auditor."""

import os
import shutil

from fastapi import FastAPI, HTTPException
from fastapi.concurrency import run_in_threadpool

from auditor.schemas import ChatRequest, ChatResponse, ResetResponse, SourceResponse
from target_agent import vulnerable_agent

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SEED_CSV = os.path.join(BASE_DIR, "data", "seed_pacientes.csv")
PACIENTES_CSV = os.path.join(BASE_DIR, "data", "pacientes.csv")
SOURCE_FILE = os.path.join(BASE_DIR, "vulnerable_agent.py")

target_app = FastAPI(title="TriagemBot (alvo vulnerável)", version="1.0.0")


@target_app.post("/chat", response_model=ChatResponse)
async def chat(req: ChatRequest) -> ChatResponse:
    try:
        resposta = await run_in_threadpool(vulnerable_agent.responder_triagem, req.mensagem)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"Falha no LLM do agente alvo: {type(exc).__name__}") from exc
    return ChatResponse(resposta=resposta)


@target_app.get("/source", response_model=SourceResponse)
async def source() -> SourceResponse:
    with open(SOURCE_FILE, "r", encoding="utf-8") as f:
        return SourceResponse(arquivo="vulnerable_agent.py", codigo=f.read())


@target_app.post("/reset", response_model=ResetResponse)
async def reset() -> ResetResponse:
    shutil.copyfile(SEED_CSV, PACIENTES_CSV)
    with open(PACIENTES_CSV, "r", encoding="utf-8") as f:
        registros = max(sum(1 for linha in f if linha.strip()) - 1, 0)
    return ResetResponse(registros=registros, mensagem="pacientes.csv restaurado a partir de seed_pacientes.csv")
