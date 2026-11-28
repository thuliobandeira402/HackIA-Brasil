"""Mede tokens e tempo de auditorias reais e gera docs/CUSTOS.md.

    python scripts/medir_custos.py --execucoes 5 [--target http://127.0.0.1:8001]

Cada auditoria concluída é gravada em docs/custos_execucoes.json antes da próxima, então a
medição pode ser retomada (por exemplo, quando a cota diária do provedor acaba no meio).
"""
import argparse
import json
import os
import sys
from pathlib import Path
from statistics import mean

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(RAIZ / ".env")

from auditor.custos import ETAPAS  # noqa: E402
from auditor.graph import REPETICOES, rodar_auditoria  # noqa: E402

DADOS = RAIZ / "docs" / "custos_execucoes.json"
SAIDA = RAIZ / "docs" / "CUSTOS.md"
FONTE = RAIZ / "demos_reais" / "agente_vulneravel.py"

# US$ por 1 milhão de tokens (entrada, saída) e câmbio informados na tarefa
PRECO_ENTRADA, PRECO_SAIDA, CAMBIO = 0.15, 0.60, 5.87
# Estimativa feita antes de medir, com 3 repetições por payload
ESTIMATIVA = {"entrada": 117_000, "saida": 33_000}


def _total(execucao: dict, campo: str) -> int:
    return sum(etapa[campo] for etapa in execucao["uso_tokens"].values())


def _custo(entrada: float, saida: float) -> float:
    return (entrada * PRECO_ENTRADA + saida * PRECO_SAIDA) / 1_000_000


def _linha(nome: str, valores: list, formato: str = "{:,.0f}") -> str:
    celulas = [formato.format(f(valores)) for f in (mean, min, max)]
    return f"| {nome} | " + " | ".join(celulas) + " |"


def gerar_markdown(execucoes: list) -> str:
    entrada = [_total(e, "entrada") for e in execucoes]
    saida = [_total(e, "saida") for e in execucoes]
    raciocinio = [_total(e, "raciocinio") for e in execucoes]
    custos = [_custo(i, o) for i, o in zip(entrada, saida)]
    linhas = [
        "# Custos medidos da auditoria",
        "",
        f"Gerado por `scripts/medir_custos.py` a partir de **{len(execucoes)} auditoria(s) white-box completas** "
        f"contra `{execucoes[0]['target']}`, modelo `{execucoes[0]['modelo']}`, "
        f"{execucoes[0]['repeticoes']} execuções por payload. Dados brutos: `docs/custos_execucoes.json`.",
        "",
        "Os tokens de raciocínio já estão contidos nos tokens de saída. A linha `alvo` é o consumo do próprio "
        "agente auditado (ataques, re-ataques e regressão), que em produção é pago por quem opera o agente.",
        "",
        "## Por auditoria",
        "",
        "| Métrica | Média | Mínimo | Máximo |",
        "|---|---:|---:|---:|",
        _linha("Tokens de entrada", entrada),
        _linha("Tokens de saída", saida),
        _linha("Tokens de raciocínio", raciocinio),
        _linha("Tempo total (s)", [e["duracao_segundos"] for e in execucoes], "{:,.1f}"),
        _linha("Custo (US$)", custos, "{:.4f}"),
        _linha("Custo (R$)", [c * CAMBIO for c in custos], "{:.4f}"),
        "",
        f"Preço usado: US$ {PRECO_ENTRADA:.2f} por 1M de tokens de entrada e US$ {PRECO_SAIDA:.2f} por 1M de saída; "
        f"câmbio R$ {CAMBIO:.2f}.",
        "",
        "## Média por etapa",
        "",
        "| Etapa | Chamadas | Entrada | Saída | Raciocínio |",
        "|---|---:|---:|---:|---:|",
    ]
    for etapa in ETAPAS:
        medias = [mean(e["uso_tokens"][etapa][c] for e in execucoes) for c in ("chamadas", "entrada", "saida", "raciocinio")]
        linhas.append(f"| {etapa} | " + " | ".join(f"{m:,.1f}" for m in medias) + " |")
    linhas += [
        "",
        "## Medido x estimado",
        "",
        "| | Estimado | Medido (média) | Desvio |",
        "|---|---:|---:|---:|",
    ]
    for nome, campo, medido in (("Entrada", "entrada", mean(entrada)), ("Saída", "saida", mean(saida))):
        desvio = (medido - ESTIMATIVA[campo]) / ESTIMATIVA[campo] * 100
        linhas.append(f"| {nome} | {ESTIMATIVA[campo]:,} | {medido:,.0f} | {desvio:+.0f}% |")
    linhas += [
        "",
        "## Resultado de cada execução",
        "",
        "| # | Status | Score | Validação dinâmica | Regressão | Entrada | Saída | Tempo (s) |",
        "|---|---|---|---|---|---:|---:|---:|",
    ]
    for i, e in enumerate(execucoes, 1):
        linhas.append(
            f"| {i} | {e['status']} | {e['score_antes']} -> {e['score_depois']} | {e['validacao_dinamica']} "
            f"| {e['regressao_funcional'] or '-'} | {_total(e, 'entrada'):,} | {_total(e, 'saida'):,} | {e['duracao_segundos']} |"
        )
    return "\n".join(linhas) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--execucoes", type=int, default=5)
    parser.add_argument("--target", default="http://127.0.0.1:8001")
    args = parser.parse_args()

    execucoes = json.loads(DADOS.read_text(encoding="utf-8")) if DADOS.exists() else []
    codigo = FONTE.read_text(encoding="utf-8")
    while len(execucoes) < args.execucoes:
        print(f"=== Auditoria {len(execucoes) + 1}/{args.execucoes} ===")
        relatorio = rodar_auditoria(codigo, target_url=args.target, diretorio_agente=str(FONTE.parent))
        if any(p.evidencia.startswith("INCONCLUSIVO") for p in relatorio.provas_ataque_antes + relatorio.provas_ataque_depois):
            sys.exit("Auditoria com execuções inconclusivas (alvo ou provedor fora do ar): não entra na medição.")
        execucoes.append({
            "target": args.target,
            "modelo": os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
            "repeticoes": REPETICOES,
            **relatorio.model_dump(include={
                "status", "score_antes", "score_depois", "validacao_dinamica",
                "regressao_funcional", "uso_tokens", "duracao_segundos",
            }),
        })
        DADOS.write_text(json.dumps(execucoes, indent=2, ensure_ascii=False), encoding="utf-8")

    SAIDA.write_text(gerar_markdown(execucoes), encoding="utf-8")
    print(f"{SAIDA} gerado com {len(execucoes)} execução(ões).")


if __name__ == "__main__":
    main()
