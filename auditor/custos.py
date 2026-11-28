"""Contabilidade de tokens por etapa da auditoria, a partir do usage_metadata real das chamadas."""
import contextvars
import threading
from typing import Any, Dict, Optional

from langchain_core.callbacks import BaseCallbackHandler

ETAPAS = ("SAST", "RedTeam", "Patcher", "Verify", "alvo")
CAMPOS = ("chamadas", "entrada", "saida", "raciocinio")

_coletor: contextvars.ContextVar[Optional[Dict[str, Dict[str, int]]]] = contextvars.ContextVar("coletor", default=None)
_etapa: contextvars.ContextVar[str] = contextvars.ContextVar("etapa", default="")
_trava = threading.Lock()


def novo_coletor() -> Dict[str, Dict[str, int]]:
    """Inicia a contagem da auditoria corrente e devolve o dicionário que será preenchido."""
    coletor = {etapa: dict.fromkeys(CAMPOS, 0) for etapa in ETAPAS}
    _coletor.set(coletor)
    return coletor


def definir_etapa(etapa: str) -> None:
    _etapa.set(etapa)


def registrar(etapa: str, uso: Any, chamadas: int = 1) -> None:
    """Soma um usage_metadata (input_tokens/output_tokens/output_token_details.reasoning) à etapa."""
    coletor = _coletor.get()
    if coletor is None or etapa not in coletor or not isinstance(uso, dict):
        return
    detalhes = uso.get("output_token_details") or {}
    with _trava:
        linha = coletor[etapa]
        linha["chamadas"] += chamadas
        linha["entrada"] += int(uso.get("input_tokens") or 0)
        linha["saida"] += int(uso.get("output_tokens") or 0)
        linha["raciocinio"] += int(detalhes.get("reasoning") or 0)


def registrar_alvo(uso_por_modelo: Any) -> None:
    """Soma o campo `uso` devolvido pelo /chat do alvo ({modelo: usage_metadata})."""
    if isinstance(uso_por_modelo, dict):
        for uso in uso_por_modelo.values():
            registrar("alvo", uso)


class ContadorTokens(BaseCallbackHandler):
    """Callback do LLM do auditor: atribui o consumo de cada chamada à etapa em execução."""

    def on_llm_end(self, response, **kwargs) -> None:
        for geracoes in response.generations:
            for geracao in geracoes:
                uso = getattr(getattr(geracao, "message", None), "usage_metadata", None)
                if uso:
                    registrar(_etapa.get(), dict(uso))
