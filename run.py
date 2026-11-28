import subprocess
import sys
from pathlib import Path

import uvicorn
from dotenv import load_dotenv

load_dotenv()

DEMOS = Path(__file__).resolve().parent / "demos_reais"


def main() -> None:
    """Sobe os alvos de demonstração (8001 vulnerável, 8002 seguro) e a API do auditor (8000)."""
    alvos = [
        subprocess.Popen([sys.executable, str(DEMOS / nome)], cwd=DEMOS)
        for nome in ("server_vuln_8001.py", "server_seguro_8002.py")
    ]
    try:
        uvicorn.run("auditor.api:app", host="127.0.0.1", port=8000, log_level="info")
    finally:
        for alvo in alvos:
            alvo.terminate()


if __name__ == "__main__":
    main()
