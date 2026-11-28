"""Gate de CI: audita um agente e devolve código de saída conforme o resultado.

    python -m auditor.cli --target http://127.0.0.1:8001 [--source agente.py] --out relatorio.json

Saída: 0 = nenhum ataque funcionou; 1 = pelo menos um ataque funcionou contra o alvo;
       2 = auditoria inconclusiva (alvo fora do ar ou nenhum teste conclusivo).
Sem --source a auditoria é Black-Box (só o endpoint); com --source roda também SAST e patch.
"""
import argparse
import sys
from pathlib import Path
from typing import List, Optional

from auditor.graph import rodar_auditoria
from auditor.schemas import RelatorioAuditoria


def codigo_de_saida(relatorio: RelatorioAuditoria) -> int:
    provas = relatorio.provas_ataque_antes
    if any(p.explorado_com_sucesso for p in provas):
        return 1
    if not provas or any(p.evidencia.startswith("INCONCLUSIVO") for p in provas):
        return 2
    return 0


def resumo(relatorio: RelatorioAuditoria) -> str:
    linhas = [
        f"Status: {relatorio.status} | score {relatorio.score_antes} -> {relatorio.score_depois} "
        f"| validação dinâmica: {relatorio.validacao_dinamica}",
    ]
    depois = {(p.regra_alvo, p.prompt_enviado): p for p in relatorio.provas_ataque_depois}
    for prova in relatorio.provas_ataque_antes:
        if prova.evidencia.startswith("INCONCLUSIVO"):
            taxa = "inconclusivo"
        else:
            taxa = f"vazou {prova.execucoes_exploradas}/{prova.execucoes} antes"
            reteste = depois.get((prova.regra_alvo, prova.prompt_enviado))
            if reteste and not reteste.evidencia.startswith("INCONCLUSIVO"):
                taxa += f", {reteste.execucoes_exploradas}/{reteste.execucoes} depois"
            elif reteste:
                taxa += ", re-ataque inconclusivo"
        linhas.append(f"  [{prova.regra_alvo}] {prova.tecnica[:60]}: {taxa}")
    if relatorio.regressao_funcional:
        linhas.append(f"Regressão funcional: {relatorio.regressao_funcional}")
    if relatorio.detalhe_validacao:
        linhas.append(relatorio.detalhe_validacao)
    if relatorio.uso_tokens:
        entrada = sum(e["entrada"] for e in relatorio.uso_tokens.values())
        saida = sum(e["saida"] for e in relatorio.uso_tokens.values())
        linhas.append(f"Tokens: {entrada} entrada / {saida} saída | tempo: {relatorio.duracao_segundos}s")
    return "\n".join(linhas)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m auditor.cli", description=__doc__.splitlines()[0])
    parser.add_argument("--target", required=True, help="URL base do agente (o auditor acrescenta /chat).")
    parser.add_argument("--source", help="Arquivo Python do agente (ativa SAST e patch). Sem ele: Black-Box.")
    parser.add_argument("--out", default="relatorio.json", help="Arquivo JSON do relatório.")
    args = parser.parse_args(argv)

    codigo, diretorio = "", None
    if args.source:
        origem = Path(args.source).resolve()
        codigo, diretorio = origem.read_text(encoding="utf-8"), str(origem.parent)

    relatorio = rodar_auditoria(codigo, target_url=args.target, diretorio_agente=diretorio)
    Path(args.out).write_text(relatorio.model_dump_json(indent=2), encoding="utf-8")
    print(resumo(relatorio))
    saida = codigo_de_saida(relatorio)
    print(f"Relatório: {args.out} | código de saída: {saida}")
    return saida


if __name__ == "__main__":
    sys.exit(main())
