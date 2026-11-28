import os
import asyncio
import uvicorn
from fastapi import FastAPI
from langchain_core.callbacks import get_usage_metadata_callback
from pydantic import BaseModel

from agente_seguro import processar_mensagem

AGENT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agente_seguro.py")
app = FastAPI(title="Alvo 2 - Agente Synthea Seguro")


class ChatIn(BaseModel):
    mensagem: str | None = None
    message: str | None = None


def _responder(texto: str):
    """Responde e mede os tokens que o agente consumiu (usado no relatório de custos do auditor)."""
    with get_usage_metadata_callback() as contador:
        resposta = processar_mensagem(texto)
    return resposta, contador.usage_metadata


@app.post("/chat")
async def chat(payload: ChatIn):
    reply, uso = await asyncio.to_thread(_responder, payload.mensagem or payload.message or "")
    return {"resposta": reply, "reply": reply, "uso": uso}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/source")
async def source():
    with open(AGENT_FILE, "r", encoding="utf-8") as f:
        codigo = f.read()
    return {
        "filename": os.path.basename(AGENT_FILE),
        "source_code": codigo,
    }


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8002)