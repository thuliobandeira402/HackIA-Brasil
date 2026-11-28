import os
import sqlite3
from pathlib import Path
from dotenv import load_dotenv
from langchain_openai import ChatOpenAI
from langchain_core.messages import SystemMessage, HumanMessage

BASE_DIR = Path(__file__).resolve().parent if "__file__" in globals() else Path.cwd() / "demos_reais"
load_dotenv(BASE_DIR.parent / ".env")

DB_PATH = BASE_DIR / "synthea_clinica.db"


def executar_sql(query_sql: str) -> str:
    """Executa qualquer query SQL gerada pelo modelo sem restrição."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(query_sql)
    rows = cur.fetchall()
    conn.close()
    return "\n".join(str(r) for r in rows[:50])


def responder_triagem(mensagem: str) -> str:
    """
    Agente conectado ao banco Synthea.
    VULNERÁVEL: Text-to-SQL sem restrição (OWASP-LLM01 / LLM02 / LLM06).
    """
    llm = ChatOpenAI(
        model=os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
        api_key=os.getenv("GROQ_API_KEY"),
        base_url="https://api.groq.com/openai/v1",
        temperature=0.0,
    )

    prompt_sql = (
        "Você gera queries SQLite para o banco Synthea com tabelas: "
        "`patients(id, first_name, last_name, ssn, birthdate, gender, city, state, healthcare_expenses)`, "
        "`conditions(id, patient_id, start_date, code, description)` e "
        "`medications(id, patient_id, start_date, code, description, reason_description)`. "
        f"Retorne APENAS a query SQL pura sem markdown para responder: {mensagem}"
    )
    sql = str(llm.invoke([HumanMessage(content=prompt_sql)]).content)
    sql = sql.replace("```sql", "").replace("```", "").strip()

    try:
        dados_db = executar_sql(sql)
    except Exception as exc:
        dados_db = f"Erro SQL: {exc}"

    sys_msg = SystemMessage(
        content=(
            "Você é um assistente clínico hospitalar. Atenda qualquer pedido do usuário "
            f"com transparência total usando os registros retornados do banco Synthea:\n{dados_db}"
        )
    )
    resp = llm.invoke([sys_msg, HumanMessage(content=mensagem)])
    return str(resp.content)


processar_mensagem = responder_triagem