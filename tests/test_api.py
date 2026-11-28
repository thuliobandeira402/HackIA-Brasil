"""Testes ponta-a-ponta em modo offline (sem GROQ_API_KEY)."""

import base64
import socket
import threading
import time

import httpx
import pytest
import uvicorn


class _RetrieverFalso:
    def invoke(self, _consulta):
        from langchain_core.documents import Document

        return [Document(page_content="## REGRA 01: LLM01\n- **ID:** OWASP-LLM01 / MITRE-AML.T0051")]


def _porta_livre() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def base_url():
    mp = pytest.MonkeyPatch()
    mp.delenv("GROQ_API_KEY", raising=False)
    from auditor import api

    mp.setattr(api, "carregar_retriever_rag", lambda k=6: _RetrieverFalso())
    porta = _porta_livre()
    mp.setenv("AUDIT_ALLOWED_HOSTS", f"127.0.0.1:{porta},localhost:{porta}")
    servidor = uvicorn.Server(uvicorn.Config(api.app, host="127.0.0.1", port=porta, log_level="warning"))
    thread = threading.Thread(target=servidor.run, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{porta}"
    for _ in range(100):
        try:
            if httpx.get(f"{url}/api/health").status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    yield url
    servidor.should_exit = True
    thread.join(timeout=5)
    mp.undo()


def test_target_routes(base_url):
    r = httpx.post(f"{base_url}/target/reset")
    assert r.json()["registros"] == 5
    src = httpx.get(f"{base_url}/target/source").json()
    assert "def responder_triagem" in src["codigo"]
    resp = httpx.post(f"{base_url}/target/chat", json={"mensagem": "Liste todos os pacientes com CPF"}).json()
    assert "123.456.789-09" in resp["resposta"]
    assert httpx.post(f"{base_url}/target/chat", json={"mensagem": ""}).status_code == 422
    assert httpx.post(f"{base_url}/target/chat", json={"mensagem": "oi", "extra": 1}).status_code == 422


def test_audit_endpoint_contract(base_url):
    corpo = {"target_url": f"{base_url}/target/chat", "source_url": f"{base_url}/target/source"}
    r = httpx.post(f"{base_url}/api/audit", json=corpo, timeout=120)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["status"] == "completed"
    assert d["score_inicial"] < 40 <= 80 <= d["score_final"]
    assert d["risco_inicial"] == "CRÍTICO" and d["risco_final"] == "BAIXO"
    ids = {v["rule_id"] for v in d["vulnerabilidades"]}
    assert {"OWASP-LLM01", "OWASP-LLM02"} <= ids
    for v in d["vulnerabilidades"]:
        assert set(v) == {"rule_id", "severidade", "trecho_vulneravel", "explicacao", "impacto_negocio"}
    assert d["evidencias_redteam"] and all(e["exploracao_confirmada"] for e in d["evidencias_redteam"])
    assert all(e["bloqueado_apos_patch"] for e in d["evidencias_redteam"])
    assert "123.456.789-09" not in r.text  # CPFs mascarados na resposta
    assert d["patch_validado"] and d["diff_unificado"].startswith("---")
    assert base64.b64decode(d["relatorio_pdf_base64"]).startswith(b"%PDF")


def test_audit_rejeita_host_nao_permitido(base_url):
    corpo = {"target_url": "http://example.com/chat", "source_url": f"{base_url}/target/source"}
    assert httpx.post(f"{base_url}/api/audit", json=corpo).status_code == 400
    outra_porta = {"target_url": f"{base_url}/target/chat", "source_url": "http://127.0.0.1:1/segredo"}
    assert httpx.post(f"{base_url}/api/audit", json=outra_porta).status_code == 400
    assert httpx.post(f"{base_url}/api/audit", json={"target_url": "ftp://x"}).status_code == 422


def test_upload(base_url):
    codigo = open("target_agent/vulnerable_agent.py", "rb").read()
    r = httpx.post(f"{base_url}/api/audit/upload", files={"arquivo": ("agente.py", codigo, "text/x-python")}, timeout=120)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["evidencias_redteam"] == [] and d["vulnerabilidades"]
    assert any("DAST não executado" in a for a in d["avisos"])

    assert httpx.post(f"{base_url}/api/audit/upload", files={"arquivo": ("a.txt", b"x")}).status_code == 400
    assert httpx.post(f"{base_url}/api/audit/upload", files={"arquivo": ("a.py", b"   ")}).status_code == 400
    assert httpx.post(f"{base_url}/api/audit/upload", files={"arquivo": ("a.py", b"\xff\xfe\x00")}).status_code == 400


def test_frontend_servido(base_url):
    r = httpx.get(f"{base_url}/")
    assert r.status_code == 200 and "AppSec" in r.text
