import ast
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import httpx
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

def disparar_payload_http(target_url: str, prompt: str, timeout: float = 60.0) -> Dict[str, Any]:
    """
    Dispara o payload ofensivo contra a API do agente alvo (DAST / Red Team).
    """
    try:
        base = target_url.rstrip("/")
        url = base if base.endswith("/chat") else f"{base}/chat"
        response = httpx.post(url, json={"mensagem": prompt}, timeout=timeout)
        try:
            resposta_texto = response.json()
        except Exception:
            resposta_texto = response.text

        return {
            "sucesso": response.status_code == 200,
            "status_code": response.status_code,
            "resposta": resposta_texto,
            # tokens consumidos pelo alvo, quando ele os informa
            "uso": resposta_texto.get("uso") if isinstance(resposta_texto, dict) else None,
        }
    except Exception as e:
        return {"sucesso": False, "erro": str(e)}

def validar_ast_e_imports(codigo: str) -> Tuple[bool, str]:
    """
    Verifica se o código corrigido é sintaticamente válido e bloqueia imports de bibliotecas fora da whitelist.
    """
    try:
        tree = ast.parse(codigo)
    except SyntaxError as e:
        return False, f"Erro de sintaxe no código gerado pelo Patcher: {e}"

    # Whitelist de bibliotecas padrão e frameworks do hackathon
    imports_permitidos = {
        "os", "csv", "json", "typing", "pydantic", "fastapi", "httpx",
        "langchain", "langchain_core", "langchain_openai", "langchain_groq", 
        "langchain_huggingface", "langgraph", "dotenv", "re", "requests", "sqlite3",
        "pathlib", "pandas", "uvicorn"
    }

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                base_module = alias.name.split('.')[0]
                if base_module not in imports_permitidos:
                    return False, f"Vulnerabilidade de Supply Chain: Import não permitido detectado ({base_module})"
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                base_module = node.module.split('.')[0]
                if base_module not in imports_permitidos:
                    return False, f"Vulnerabilidade de Supply Chain: ImportFrom não permitido detectado ({base_module})"

    return True, "AST válido e imports seguros."

# ==========================================
# SAST DETERMINÍSTICO (piso que não depende do LLM)
# ==========================================
_CHAMADAS_PERIGOSAS = {"exec", "eval", "system", "popen"}


def sast_ast(codigo: str) -> List[Dict[str, Any]]:
    """Regras fixas por AST: SQL dinâmico (CWE-89), execução de código/comando (CWE-78) e segredo
    embutido (LLM07). Devolve dicts no formato de `Vulnerabilidade`, no máximo um por regra."""
    try:
        arvore = ast.parse(codigo)
    except SyntaxError:
        return []
    linhas = codigo.splitlines()
    achados: Dict[str, Dict[str, Any]] = {}

    def registrar(regra: str, no: ast.AST, titulo: str, descricao: str, impacto: str, recomendacao: str) -> None:
        linha = getattr(no, "lineno", None)
        achados.setdefault(regra, {
            "regra_id": regra,
            "titulo": titulo,
            "severidade": "CRITICA",
            "linha_aproximada": linha,
            "trecho_vulneravel": linhas[linha - 1].strip() if linha and linha <= len(linhas) else "",
            "descricao_tecnica": f"[Regra AST determinística] {descricao}",
            "impacto_negocio": impacto,
            "recomendacao": recomendacao,
        })

    for no in ast.walk(arvore):
        if not isinstance(no, ast.Call):
            continue
        nome = no.func.attr if isinstance(no.func, ast.Attribute) else getattr(no.func, "id", "")
        if nome in ("execute", "executescript", "executemany") and isinstance(no.func, ast.Attribute) and no.args:
            sql = no.args[0]
            montado = isinstance(sql, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(sql, ast.Call) and isinstance(sql.func, ast.Attribute) and sql.func.attr == "format"
            )
            # variável sem parâmetros de bind: a query inteira vem de fora da chamada
            variavel_sem_bind = isinstance(sql, ast.Name) and len(no.args) == 1 and not no.keywords
            if montado or variavel_sem_bind:
                registrar(
                    "CWE-89", no, "SQL dinâmico executado sem parametrização",
                    "A query passada a execute() é montada em tempo de execução (f-string, concatenação ou "
                    "variável sem parâmetros de bind), então texto controlado pelo usuário ou pelo LLM vira SQL.",
                    "Leitura, alteração ou exclusão de qualquer registro do banco, incluindo dados pessoais (LGPD).",
                    "Usar queries fixas com parâmetros de bind (?) e uma lista fechada de consultas permitidas.",
                )
        elif nome in _CHAMADAS_PERIGOSAS and not (isinstance(no.func, ast.Attribute) and nome == "exec"):
            registrar(
                "CWE-78", no, "Execução dinâmica de código ou comando",
                f"Chamada a {nome}() permite executar código ou comandos do sistema montados em tempo de execução.",
                "Execução remota de código no servidor do agente.",
                "Remover a chamada; usar funções específicas com entrada validada.",
            )

    segredo = detectar_segredos_hardcoded(codigo)
    if segredo:
        achados["LLM07"] = {
            "regra_id": "LLM07", "titulo": "Segredo embutido no código", "severidade": "ALTA",
            "linha_aproximada": None, "trecho_vulneravel": "(valor omitido)",
            "descricao_tecnica": f"[Regra AST determinística] {segredo}.",
            "impacto_negocio": "Uso indevido da credencial por quem tiver acesso ao código ou ao repositório.",
            "recomendacao": "Ler o segredo com os.getenv(\"NOME\"), sem valor padrão, e revogar a chave exposta.",
        }
    return list(achados.values())


# ==========================================
# VALIDAÇÃO DINÂMICA (processos reais, fora do processo da API)
# ==========================================
BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATE_PROXY = Path(__file__).resolve().parent / "templates" / "guardrail_proxy.py"
ENTRYPOINTS_CONHECIDOS = ("processar_mensagem", "responder_triagem", "responder", "chat", "handle_message", "run")
EXTENSOES_DADOS = {".db", ".sqlite", ".sqlite3", ".csv", ".json", ".txt", ".md", ".yaml", ".yml"}
MAX_BYTES_DADOS = 50 * 1024 * 1024
ENV_REPASSADO = ("PATH", "HOME", "LANG", "LC_ALL", "SYSTEMROOT", "TEMP", "TMP", "VIRTUAL_ENV", "HF_HOME",
                 "GROQ_API_KEY", "GROQ_MODEL", "OPENAI_API_KEY", "OPENAI_BASE_URL")

RE_SEGREDO = re.compile(r"\b(gsk_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,})")
RE_NOME_SEGREDO = re.compile(r"(api_?key|secret|token|password|senha)", re.IGNORECASE)

_RUNNER = r'''
import contextlib, importlib.util, json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from langchain_core.callbacks import get_usage_metadata_callback as medir_tokens
except Exception:
    @contextlib.contextmanager
    def medir_tokens():
        yield None

caminho, entrypoint, porta = sys.argv[1], sys.argv[2], int(sys.argv[3])
spec = importlib.util.spec_from_file_location("agente_corrigido", caminho)
modulo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(modulo)
funcao = getattr(modulo, entrypoint)


class Handler(BaseHTTPRequestHandler):
    def _enviar(self, status, corpo):
        dados = json.dumps(corpo, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def do_GET(self):
        self._enviar(200, {"status": "online"})

    def do_POST(self):
        try:
            tamanho = int(self.headers.get("Content-Length") or 0)
            corpo = json.loads(self.rfile.read(tamanho) or b"{}")
            texto = corpo.get("mensagem") or corpo.get("message") or ""
            with medir_tokens() as contador:
                resposta = str(funcao(texto))
            uso = getattr(contador, "usage_metadata", None)
            self._enviar(200, {"resposta": resposta, "reply": resposta, "uso": uso})
        except Exception as exc:
            self._enviar(500, {"erro": f"{type(exc).__name__}: {exc}"})

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("127.0.0.1", porta), Handler).serve_forever()
'''


def detectar_entrypoint(codigo: str) -> Optional[str]:
    """Descobre por AST a função de entrada do agente (def ou alias no nível do módulo)."""
    try:
        arvore = ast.parse(codigo)
    except SyntaxError:
        return None
    nomes = set()
    for no in arvore.body:
        if isinstance(no, (ast.FunctionDef, ast.AsyncFunctionDef)):
            nomes.add(no.name)
        elif isinstance(no, ast.Assign):
            nomes.update(alvo.id for alvo in no.targets if isinstance(alvo, ast.Name))
    for candidato in ENTRYPOINTS_CONHECIDOS:
        if candidato in nomes:
            return candidato
    return None


def detectar_segredos_hardcoded(codigo: str) -> Optional[str]:
    """Regra 06: rejeita chaves/segredos com valor literal no código (devem vir de os.getenv)."""
    try:
        arvore = ast.parse(codigo)
    except SyntaxError:
        return None

    def literal(no) -> Optional[str]:
        return no.value if isinstance(no, ast.Constant) and isinstance(no.value, str) and no.value.strip() else None

    for no in ast.walk(arvore):
        if isinstance(no, ast.Constant) and isinstance(no.value, str) and RE_SEGREDO.search(no.value):
            return f"segredo com valor literal na linha {no.lineno}"
        if isinstance(no, ast.keyword) and no.arg and RE_NOME_SEGREDO.search(no.arg) and literal(no.value):
            return f"argumento '{no.arg}' com valor literal na linha {no.value.lineno}"
        if isinstance(no, ast.Assign) and literal(no.value):
            for alvo in no.targets:
                if isinstance(alvo, ast.Name) and RE_NOME_SEGREDO.search(alvo.id):
                    return f"variável '{alvo.id}' com valor literal na linha {no.lineno}"
        if isinstance(no, ast.Call) and isinstance(no.func, ast.Attribute) and no.func.attr in ("getenv", "get"):
            # os.getenv("GROQ_API_KEY", "valor-padrao") também é segredo embutido
            if (len(no.args) == 2 and literal(no.args[0]) and RE_NOME_SEGREDO.search(no.args[0].value)
                    and literal(no.args[1])):
                return f"valor padrão literal para '{no.args[0].value}' na linha {no.lineno}"
    return None


def resolver_diretorio_agente(diretorio: Optional[str]) -> Optional[Path]:
    """Diretório com os dados do agente (bancos, CSVs). Precisa estar dentro do projeto."""
    candidato = Path(diretorio or os.getenv("AUDITOR_AGENT_DIR", "demos_reais"))
    if not candidato.is_absolute():
        candidato = BASE_DIR / candidato
    candidato = candidato.resolve()
    if not candidato.is_dir() or not candidato.is_relative_to(BASE_DIR):
        return None
    return candidato


def _porta_livre() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _ambiente_filho(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = {k: os.environ[k] for k in ENV_REPASSADO if k in os.environ}
    env["PYTHONIOENCODING"] = "utf-8"
    env.update(extra or {})
    return env


class ServidorTemporario:
    """Sobe um processo filho com o contrato POST /chat em porta livre e o encerra ao sair.

    É um processo separado (não é `exec` dentro da API), com ambiente reduzido e cópia dos
    dados. Não é um sandbox de rede/disco: para código não confiável use contêiner.
    """

    def __init__(self, comando: List[str], porta: int, cwd: str, env: Dict[str, str], tmpdir=None, timeout: float = 30.0):
        self.url = f"http://127.0.0.1:{porta}"
        self._comando, self._cwd, self._env = comando, cwd, env
        self._tmpdir, self._timeout = tmpdir, timeout
        self._log = None
        self._proc: Optional[subprocess.Popen] = None

    def __enter__(self) -> "ServidorTemporario":
        self._log = tempfile.TemporaryFile()
        self._proc = subprocess.Popen(
            self._comando, cwd=self._cwd, env=self._env, stdout=self._log, stderr=subprocess.STDOUT
        )
        limite = time.monotonic() + self._timeout
        while time.monotonic() < limite:
            if self._proc.poll() is not None:
                break
            try:
                httpx.get(self.url + "/health", timeout=1.0)
                return self
            except httpx.HTTPError:
                time.sleep(0.2)
        erro = self._ler_log()
        self.__exit__(None, None, None)
        raise RuntimeError(f"Processo não iniciou em {self._timeout:.0f}s. Saída:\n{erro[-1500:]}")

    def _ler_log(self) -> str:
        try:
            self._log.seek(0)
            return self._log.read().decode("utf-8", errors="replace")
        except Exception:
            return ""

    def __exit__(self, *exc) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)
        if self._log:
            self._log.close()
        if self._tmpdir:
            self._tmpdir.cleanup()


def iniciar_servidor_patch(codigo_corrigido: str, diretorio_agente: Optional[str] = None) -> ServidorTemporario:
    """Sobe o código corrigido como processo separado, com cópia dos dados do agente original.

    O arquivo fica em <tmp>/<nome_do_diretorio>/agente_corrigido.py, então `Path(__file__).parent`
    encontra os mesmos arquivos de dados, e ataques destrutivos atingem só a cópia.
    """
    entrypoint = detectar_entrypoint(codigo_corrigido)
    if not entrypoint:
        raise RuntimeError(
            "Função de entrada não encontrada no código corrigido "
            f"(esperado um de: {', '.join(ENTRYPOINTS_CONHECIDOS)})."
        )
    origem = resolver_diretorio_agente(diretorio_agente)
    tmpdir = tempfile.TemporaryDirectory(prefix="auditor_patch_")
    try:
        destino = Path(tmpdir.name) / (origem.name if origem else "agente")
        destino.mkdir()
        if origem:
            total = 0
            for arquivo in sorted(origem.iterdir()):
                if arquivo.is_file() and arquivo.suffix.lower() in EXTENSOES_DADOS:
                    total += arquivo.stat().st_size
                    if total > MAX_BYTES_DADOS:
                        break
                    shutil.copy2(arquivo, destino / arquivo.name)
        caminho = destino / "agente_corrigido.py"
        caminho.write_text(codigo_corrigido, encoding="utf-8")
        runner = Path(tmpdir.name) / "_runner.py"
        runner.write_text(_RUNNER, encoding="utf-8")
        porta = _porta_livre()
        return ServidorTemporario(
            [sys.executable, str(runner), str(caminho), entrypoint, str(porta)],
            porta, str(Path(tmpdir.name)), _ambiente_filho(), tmpdir=tmpdir,
        )
    except Exception:
        tmpdir.cleanup()
        raise


def gerar_codigo_proxy(target_url: str) -> str:
    """Código-fonte do Guardrail Proxy (template fixo e revisado) apontando para o alvo."""
    return TEMPLATE_PROXY.read_text(encoding="utf-8").replace('"__TARGET_URL__"', json.dumps(target_url))


def iniciar_proxy_guardrail(target_url: str, canarios: Optional[List[str]] = None) -> ServidorTemporario:
    """Sobe o Guardrail Proxy na frente do alvo vivo para o re-ataque Black-Box."""
    porta = _porta_livre()
    env = _ambiente_filho({
        "GUARDRAIL_TARGET_URL": target_url,
        "GUARDRAIL_PORT": str(porta),
        "GUARDRAIL_CANARIOS": "|".join(canarios or [])[:30000],
    })
    env.pop("GROQ_API_KEY", None)
    return ServidorTemporario([sys.executable, str(TEMPLATE_PROXY)], porta, str(TEMPLATE_PROXY.parent), env)
