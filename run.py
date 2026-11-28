"""Ponto de entrada único: auditor (/api), alvo vulnerável (/target) e dashboard (/)."""

import uvicorn
from dotenv import load_dotenv

load_dotenv()

if __name__ == "__main__":
    uvicorn.run("auditor.api:app", host="127.0.0.1", port=8000, log_level="info")
