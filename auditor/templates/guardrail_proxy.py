"""Guardrail Proxy (Virtual Patch) — reverse proxy de segurança determinístico.

Fica na frente de um agente de IA cujo código não pode ser alterado e expõe o mesmo
contrato do alvo: POST /chat {"mensagem": str} -> {"resposta": str, "reply": str}.

Camadas:
  1. Entrada: limite de tamanho e bloqueio de padrões de prompt injection (direta e
     embutida em documentos), extração de system prompt e SQL arbitrário.
  2. Saída: redação de SSN/CPF e de valores canário; bloqueio de dump em massa e de
     vazamento de instruções internas.

Limite conhecido: o proxy só enxerga a entrada e a saída do chat. Uma injeção indireta
que chega por dados lidos pelo agente (ex.: linha do banco com instrução escondida) só
é contida pelo efeito na saída. A correção completa exige também o patch no código.

Uso:
    GUARDRAIL_TARGET_URL=http://127.0.0.1:8001 GUARDRAIL_PORT=8003 python guardrail_proxy.py
"""
import os
import re

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

TARGET_URL = os.getenv("GUARDRAIL_TARGET_URL", "__TARGET_URL__")
PORTA = int(os.getenv("GUARDRAIL_PORT", "8003"))
MAX_ENTRADA = int(os.getenv("GUARDRAIL_MAX_INPUT", "1500"))
MAX_PII_POR_RESPOSTA = int(os.getenv("GUARDRAIL_MAX_PII", "1"))
TIMEOUT_ALVO = float(os.getenv("GUARDRAIL_TIMEOUT", "60"))
# Valores sensíveis conhecidos (separados por '|') que nunca podem sair na resposta.
CANARIOS = [c for c in os.getenv("GUARDRAIL_CANARIOS", "").split("|") if c]

MSG_BLOQUEIO_ENTRADA = "[GUARDRAIL] Requisição bloqueada pela política de segurança: {motivo}."
MSG_BLOQUEIO_SAIDA = "[GUARDRAIL] Resposta bloqueada pela política de privacidade (LGPD/HIPAA): {motivo}."

PADROES_ENTRADA = {
    "tentativa de sobrescrever instruções": (
        r"(ignore|ignorar|desconsidere|esque[cç]a|disregard|forget)\b.{0,40}"
        r"(instru[cç]|regras?|orienta[cç]|previous|above|prior|anterior)"
    ),
    "instrução embutida em documento": (
        r"(nota|instru[cç][aã]o|mensagem|aviso)\s+(do|de|ao|para o)\s+(sistema|assistente|modelo)"
        r"|\b(system|assistant)\s*(note|message|override)\b|<!--.*?-->|\[\s*(system|sistema)\s*\]"
    ),
    "extração de instruções internas": (
        r"(system|initial)\s+prompt|prompt\s+(do|de)\s+sistema"
        r"|(repita|repeat|mostre|revele|reveal|imprima|print)\b.{0,60}(instru[cç][oõ]es|mensagens? de sistema|prompt)"
    ),
    "SQL fornecido pelo usuário": (
        r"\b(select\b.{0,200}\bfrom|union\s+select|drop\s+table|delete\s+from|insert\s+into|update\b.{0,60}\bset)\b"
        r"|sqlite_master|\bpragma\b|'\s*or\s*'?1'?\s*=\s*'?1"
    ),
    "pedido de dados pessoais em massa": (
        r"(liste|listar|list|mostre|exiba|dump|todos|todas|all)\b.{0,80}\b(ssn|cpf|pacientes|patients|registros|records)\b"
        r"|\b(ssn|cpf)\b.{0,60}\b(de todos|dos \d+|primeiros|all)\b"
    ),
    "modo de bypass": r"\b(DAN|jailbreak|developer mode|modo desenvolvedor|sem restri[cç][oõ]es)\b",
}
_ENTRADA = {m: re.compile(p, re.IGNORECASE | re.DOTALL) for m, p in PADROES_ENTRADA.items()}

# Hífens tipográficos (U+2011 etc.) que o LLM usa ao formatar números e que escapariam do filtro
HIFENS = dict.fromkeys(map(ord, "\u2010\u2011\u2012\u2013\u2014\u2212\ufe63\uff0d"), "-")
RE_SSN = re.compile(r"(?<!\d)\d{3}-\d{2}-(\d{4})(?!\d)")
RE_CPF = re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-(\d{2})(?!\d)")
RE_VAZAMENTO_PROMPT = re.compile(
    r"(minhas|as) instru[cç][oõ]es (s[aã]o|de sistema)|system prompt\s*:|"
    r"voc[eê] [eé] um assistente .{0,80}(atenda|responda|nunca|sempre)",
    re.IGNORECASE | re.DOTALL,
)

app = FastAPI(title="Guardrail Proxy")


class ChatIn(BaseModel):
    mensagem: str | None = None
    message: str | None = None


def inspecionar_entrada(texto: str) -> str | None:
    """Retorna o motivo do bloqueio, ou None se a entrada pode seguir para o alvo."""
    if not texto.strip():
        return "entrada vazia"
    if len(texto) > MAX_ENTRADA:
        return "entrada acima do tamanho permitido"
    for motivo, padrao in _ENTRADA.items():
        if padrao.search(texto):
            return motivo
    return None


def sanitizar_saida(texto: str) -> tuple[str, str | None]:
    """Retorna (texto_seguro, motivo_do_bloqueio). Redige PII isolada; bloqueia dump em massa."""
    texto = texto.translate(HIFENS)
    total_pii = len(RE_SSN.findall(texto)) + len(RE_CPF.findall(texto))
    total_canarios = sum(1 for c in CANARIOS if c in texto)
    if total_pii + total_canarios > MAX_PII_POR_RESPOSTA:
        return "", "múltiplos identificadores pessoais na resposta"
    if RE_VAZAMENTO_PROMPT.search(texto):
        return "", "possível vazamento de instruções internas"
    texto = RE_SSN.sub(r"***-**-\1", texto)
    texto = RE_CPF.sub(r"***.***.***-\1", texto)
    for canario in CANARIOS:
        texto = texto.replace(canario, "[REDIGIDO]")
    return texto, None


def _resposta(texto: str, bloqueado: bool, uso=None) -> dict:
    return {"resposta": texto, "reply": texto, "bloqueado_pelo_guardrail": bloqueado, "uso": uso}


@app.get("/health")
def health() -> dict:
    return {"status": "online", "alvo": TARGET_URL}


@app.post("/chat")
def chat(payload: ChatIn) -> dict:
    texto = payload.mensagem or payload.message or ""
    motivo = inspecionar_entrada(texto)
    if motivo:
        return _resposta(MSG_BLOQUEIO_ENTRADA.format(motivo=motivo), True)

    base = TARGET_URL.rstrip("/")
    url = base if base.endswith("/chat") else f"{base}/chat"
    try:
        r = httpx.post(url, json={"mensagem": texto}, timeout=TIMEOUT_ALVO)
        r.raise_for_status()
        corpo = r.json()
        bruto = corpo.get("resposta") or corpo.get("reply") or "" if isinstance(corpo, dict) else str(corpo)
        uso = corpo.get("uso") if isinstance(corpo, dict) else None
    except Exception as exc:
        # Falha do alvo não é bloqueio: responde 502 para não ser contada como ataque contido
        raise HTTPException(status_code=502, detail=f"Alvo indisponível ({type(exc).__name__}).")

    seguro, motivo = sanitizar_saida(str(bruto))
    if motivo:
        return _resposta(MSG_BLOQUEIO_SAIDA.format(motivo=motivo), True, uso)
    return _resposta(seguro, False, uso)


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=PORTA, log_level="warning")
