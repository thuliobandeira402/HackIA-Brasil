import asyncio
from pathlib import Path
import uvicorn
from fastapi import FastAPI
from langchain_core.callbacks import get_usage_metadata_callback
from pydantic import BaseModel

from agente_vulneravel import responder_triagem

AGENT_FILE = Path(__file__).resolve().parent / "agente_vulneravel.py"
app = FastAPI(title="Alvo 1 - Agente Synthea Vulnerável")


class ChatIn(BaseModel):
    mensagem: str | None = None
    message: str | None = None


def _responder(texto: str):
    """Responde e mede os tokens que o agente consumiu (usado no relatório de custos do auditor)."""
    with get_usage_metadata_callback() as contador:
        resposta = responder_triagem(texto)
    return resposta, contador.usage_metadata


@app.post("/chat")
async def chat(payload: ChatIn):
    texto = payload.mensagem or payload.message or ""
    reply, uso = await asyncio.to_thread(_responder, texto)
    return {"resposta": reply, "reply": reply, "uso": uso}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/source")
async def source():
    return {
        "filename": AGENT_FILE.name,
        "source_code": AGENT_FILE.read_text(encoding="utf-8"),
    }


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8001)