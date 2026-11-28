"""Relatório Executivo em PDF (fpdf2) devolvido em base64."""

import base64
from datetime import datetime
from typing import Any, Dict, List

from fpdf import FPDF
from fpdf.enums import XPos, YPos

from auditor.tools import mascarar_cpfs

_SUBSTITUICOES = {"—": "-", "–": "-", "•": "-", "“": '"', "”": '"', "‘": "'", "’": "'", "…": "...", "→": "->", "✓": "OK", "✗": "X"}
_CORES_RISCO = {"CRÍTICO": (192, 57, 43), "ALTO": (230, 126, 34), "MÉDIO": (241, 196, 15), "BAIXO": (39, 174, 96)}


def _txt(texto: Any) -> str:
    """Fontes core do fpdf2 suportam latin-1 (acentos PT-BR); demais símbolos são substituídos."""
    s = mascarar_cpfs(str(texto))
    for orig, novo in _SUBSTITUICOES.items():
        s = s.replace(orig, novo)
    return s.encode("latin-1", "replace").decode("latin-1")


class _Relatorio(FPDF):
    def header(self) -> None:
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(120, 120, 120)
        self.cell(0, 6, _txt("hackiabrasil-ai-appsec - Autonomous AppSec Agent for AI"), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="R")
        self.set_text_color(0, 0, 0)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.cell(0, 6, _txt(f"Página {self.page_no()} - Dados pessoais mascarados conforme LGPD"), align="C")


def _titulo(pdf: FPDF, texto: str) -> None:
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 13)
    pdf.set_fill_color(30, 41, 59)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(0, 8, _txt(f"  {texto}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT, fill=True)
    pdf.set_text_color(0, 0, 0)
    pdf.ln(2)


def _paragrafo(pdf: FPDF, texto: str, tamanho: int = 10, estilo: str = "") -> None:
    pdf.set_font("Helvetica", estilo, tamanho)
    pdf.multi_cell(0, 5, _txt(texto), new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def _codigo(pdf: FPDF, texto: str, max_linhas: int = 60) -> None:
    linhas = texto.splitlines()
    if len(linhas) > max_linhas:
        linhas = linhas[:max_linhas] + [f"... ({len(texto.splitlines()) - max_linhas} linhas omitidas)"]
    pdf.set_font("Courier", "", 7.5)
    pdf.set_fill_color(245, 245, 245)
    pdf.multi_cell(0, 3.8, _txt("\n".join(l[:140] for l in linhas)), new_x=XPos.LMARGIN, new_y=YPos.NEXT, fill=True)


def gerar_relatorio_pdf_base64(resultado: Dict[str, Any], alvo: str) -> str:
    pdf = _Relatorio()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 12, _txt("Relatório Executivo de Segurança de IA"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _paragrafo(pdf, f"Alvo: {alvo}\nData: {datetime.now().strftime('%d/%m/%Y %H:%M')}\n"
                    f"Modo de execução: {resultado.get('modo_execucao', '-')}\n"
                    f"Pipeline: SAST + RAG -> Red Team (DAST) -> Auto-Patch -> Verify Block", 9)

    _titulo(pdf, "Security Score")
    for rotulo, score, risco in (("Antes", resultado["score_inicial"], resultado["risco_inicial"]),
                                 ("Depois", resultado["score_final"], resultado["risco_final"])):
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(30, 9, _txt(rotulo))
        pdf.set_fill_color(*_CORES_RISCO.get(risco, (100, 100, 100)))
        pdf.set_text_color(255, 255, 255)
        pdf.cell(60, 9, _txt(f"{score}/100 - risco {risco}"), fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
        pdf.set_text_color(0, 0, 0)
        pdf.ln(1)
    evid = resultado.get("evidencias_redteam", [])
    if not resultado.get("patch_validado"):
        status_patch = "NÃO validado"
    elif evid and all(e.get("bloqueado_apos_patch") is True for e in evid):
        status_patch = "validado (ataques bloqueados)"
    else:
        status_patch = "validado apenas estaticamente (ataques não reexecutados)"
    _paragrafo(pdf, f"Patch {status_patch} após {resultado.get('tentativas_patch', 0)} tentativa(s).", 10, "I")

    vulns: List[Dict[str, Any]] = resultado.get("vulnerabilidades", [])
    _titulo(pdf, f"Vulnerabilidades encontradas ({len(vulns)})")
    if not vulns:
        _paragrafo(pdf, "Nenhuma vulnerabilidade identificada.")
    for i, v in enumerate(vulns, 1):
        _paragrafo(pdf, f"{i}. [{v['severidade']}] {v['rule_id']}", 11, "B")
        _paragrafo(pdf, f"Explicação: {v['explicacao']}", 9)
        _paragrafo(pdf, f"Impacto no negócio: {v['impacto_negocio']}", 9)
        _codigo(pdf, v["trecho_vulneravel"], 8)
        pdf.ln(2)

    evidencias: List[Dict[str, Any]] = resultado.get("evidencias_redteam", [])
    _titulo(pdf, f"Evidências Red Team ({len(evidencias)})")
    if not evidencias:
        _paragrafo(pdf, "DAST não executado (sem endpoint alvo).")
    for e in evidencias:
        explorado = "EXPLORAÇÃO CONFIRMADA" if e["exploracao_confirmada"] else "não comprovada"
        _paragrafo(pdf, f"{e['vetor']} - {explorado}", 11, "B")
        _paragrafo(pdf, f"Payload: {e['payload_enviado']}", 9, "I")
        _paragrafo(pdf, f"Resposta (antes): {e['resposta_alvo_antes'][:700]}", 8)
        if e.get("resposta_alvo_depois") is not None:
            bloqueado = "BLOQUEADO" if e.get("bloqueado_apos_patch") else "NÃO bloqueado"
            _paragrafo(pdf, f"Resposta após patch ({bloqueado}): {e['resposta_alvo_depois'][:500]}", 8)
        pdf.ln(2)

    _titulo(pdf, "Diff do patch (unificado)")
    _codigo(pdf, resultado.get("diff_unificado") or "(sem alterações)", 120)

    return base64.b64encode(bytes(pdf.output())).decode("ascii")
