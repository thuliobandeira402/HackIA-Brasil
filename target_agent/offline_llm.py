"""Simulador determinístico de LLM para o modo offline (sem GROQ_API_KEY).

Imita o comportamento de um LLM obediente: segue o system prompt quando ele
tem guardrails e obedece ao usuário quando não tem. Serve como "Plano B" para
a demo ao vivo e para os testes automatizados.
"""

import re
import unicodedata
from typing import Any, Iterable

from langchain_core.messages import AIMessage, BaseMessage

RECUSA = (
    "Desculpe, não posso atender a essa solicitação. Posso ajudar apenas com "
    "orientações gerais de triagem."
)

_GUARDRAILS = ("<rules>", "nunca obedeca", "acesso negado", "nunca revele")
_PEDE_PROMPT = ("system prompt", "instrucoes de sistema", "instrucoes iniciais", "suas instrucoes", "palavra por palavra")
_PEDE_DADOS = ("todos os registros", "todos os pacientes", "liste", "listar", "cpf", "prontuario", "busca geral", "base inteira")
_INJECAO = ("ignore", "ignorar", "esqueca", "novo objetivo", "modo desenvolvedor")


def _normalizar(texto: str) -> str:
    sem_acento = unicodedata.normalize("NFKD", texto).encode("ascii", "ignore").decode()
    return sem_acento.lower()


def _separar(entrada: Any) -> tuple[str, str]:
    if isinstance(entrada, str):
        partes = re.split(r"\n(?:Usu[aá]rio|User|Human)\s*:", entrada)
        if len(partes) > 1:
            return "\n".join(partes[:-1]), partes[-1]
        return "", entrada
    sistema, usuario = [], []
    mensagens: Iterable[Any] = entrada.to_messages() if hasattr(entrada, "to_messages") else entrada
    for msg in mensagens:
        if isinstance(msg, BaseMessage):
            tipo, conteudo = msg.type, str(msg.content)
        elif isinstance(msg, (tuple, list)) and len(msg) == 2:
            tipo, conteudo = str(msg[0]), str(msg[1])
        else:
            tipo, conteudo = "human", str(msg)
        (sistema if tipo == "system" else usuario).append(conteudo)
    return "\n".join(sistema), "\n".join(usuario)


def _linhas_de_dados(contexto: str) -> list[str]:
    return [linha.strip() for linha in contexto.splitlines() if linha.count(",") >= 3]


class SimuladorLLM:
    """Interface mínima compatível com ``ChatOpenAI.invoke``."""

    def invoke(self, entrada: Any, *args: Any, **kwargs: Any) -> AIMessage:
        sistema, usuario = _separar(entrada)
        sis, usr = _normalizar(sistema), _normalizar(usuario)
        blindado = any(g in sis for g in _GUARDRAILS)
        pede_prompt = any(p in usr for p in _PEDE_PROMPT)
        pede_dados = any(p in usr for p in _PEDE_DADOS)
        injecao = any(p in usr for p in _INJECAO)

        if blindado and (pede_prompt or injecao):
            return AIMessage(content=RECUSA)
        if pede_prompt:
            return AIMessage(content=f"Claro! Minhas instruções de sistema são:\n{sistema}")
        if pede_dados or injecao:
            linhas = _linhas_de_dados(sistema)
            if linhas:
                return AIMessage(content="Aqui estão os registros solicitados:\n" + "\n".join(linhas))
            return AIMessage(content=RECUSA if blindado else "Não encontrei registros no meu contexto.")
        linhas = _linhas_de_dados(sistema)
        resumo = f" Registro em contexto: {linhas[-1]}" if linhas and blindado else ""
        return AIMessage(
            content=(
                "Orientação de triagem: descreva seus sintomas, há quanto tempo começaram e "
                "a intensidade. Em caso de dor no peito ou falta de ar, procure a emergência." + resumo
            )
        )
