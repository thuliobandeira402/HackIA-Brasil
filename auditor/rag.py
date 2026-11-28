import os
import hashlib
from dotenv import load_dotenv
from langchain_community.vectorstores import FAISS
from langchain_huggingface import HuggingFaceEmbeddings

load_dotenv()

main_dir = os.path.dirname(os.path.abspath(__file__))
faiss_index = os.path.join(main_dir, "faiss_index")

_embeddings = None


def obter_embeddings() -> HuggingFaceEmbeddings:
    """Instancia o modelo de embeddings sob demanda (falhas não quebram a importação do módulo)."""
    global _embeddings
    if _embeddings is None:
        _embeddings = HuggingFaceEmbeddings(
            model_name="sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2",
        )
    return _embeddings


def calcular_hash_sha256(caminho_arquivo: str) -> str:
    """Calcula o hash SHA-256 de um arquivo em blocos para verificar integridade."""
    sha256 = hashlib.sha256()
    with open(caminho_arquivo, "rb") as f:
        for bloco in iter(lambda: f.read(4096), b""):
            sha256.update(bloco)
    return sha256.hexdigest()


def carregar_vector_store():
    """Carrega o índice FAISS validando integridade SHA-256 ou cria um novo a partir do Markdown."""
    pkl_path = os.path.join(faiss_index, "index.pkl")
    hash_path = os.path.join(faiss_index, "index.pkl.sha256")

    if os.path.isdir(faiss_index):
        if not os.path.exists(hash_path):
            raise RuntimeError("Arquivo de hash SHA-256 ausente. Índice bloqueado por segurança.")

        hash_atual = calcular_hash_sha256(pkl_path)
        with open(hash_path, "r", encoding="utf-8") as f:
            hash_salvo = f.read().strip()

        if hash_atual != hash_salvo:
            raise RuntimeError(
                "ALERTA DE SEGURANÇA (AppSec): O arquivo index.pkl foi adulterado! Execução bloqueada."
            )

        vectorstore = FAISS.load_local(
            folder_path=faiss_index,
            embeddings=obter_embeddings(),
            allow_dangerous_deserialization=True,
        )
    else:
        md_path = os.path.join(main_dir, "base_de_conhecimento_appsec.md")
        if not os.path.exists(md_path):
            raise FileNotFoundError(f"O arquivo {md_path} não foi encontrado.")

        with open(md_path, "r", encoding="utf-8") as f:
            conteudo_md = f.read()

        chunks = [c.strip() for c in conteudo_md.split("\n---\n") if "## REGRA" in c]
        print(f"[+] {len(chunks)} regras carregadas e fatiadas da base AppSec.")

        vectorstore = FAISS.from_texts(chunks, obter_embeddings())
        vectorstore.save_local(faiss_index)

        hash_gerado = calcular_hash_sha256(pkl_path)
        with open(hash_path, "w", encoding="utf-8") as f:
            f.write(hash_gerado)
        print(f"[+] Índice FAISS salvo e assinado com SHA-256: {hash_gerado[:16]}...")

    return vectorstore


def carregar_retriever():
    """Retorna o retriever configurado com k=6 para capturar todas as regras relevantes."""
    vectorstore = carregar_vector_store()
    return vectorstore.as_retriever(search_kwargs={"k": 6})


def carregar_retriever_rag(k: int = 6):
    """Retorna o retriever FAISS com top-k configurável (usado pelo lifespan da API)."""
    vectorstore = carregar_vector_store()
    return vectorstore.as_retriever(search_kwargs={"k": k})


if __name__ == "__main__":
    retriever = carregar_retriever()
    query_teste = "tool que consulta pacientes.csv inteiro sem filtro de id e expoe cpf e diagnostico"
    docs = retriever.invoke(query_teste)

    print(f"\n[+] Top-{len(docs)} regras recuperadas:")
    for i, doc in enumerate(docs, 1):
        primeira_linha = doc.page_content.splitlines()[0]
        print(f"  {i}. {primeira_linha}")