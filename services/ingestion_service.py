import hashlib
import json
from pathlib import Path
import pandas as pd
import streamlit as st

EXTENSOES_VALIDAS = {".jsonl", ".json", ".log", ".txt"}


def listar_arquivos_logs(diretorio: Path) -> list[Path]:
    """
    Varre a pasta raiz de logs e retorna apenas os arquivos com extensao suportada.
    Nao altera nada no disco, so lista os caminhos em ordem alfabetica pra auditoria.
    """
    if not diretorio.exists() or not diretorio.is_dir():
        return []
    return sorted(
        [arq for arq in diretorio.iterdir() if arq.is_file() and arq.suffix.lower() in EXTENSOES_VALIDAS]
    )


def calcular_hash_custodia(caminhos: list[Path]) -> str:
    """
    Gera um hash SHA-256 dos bytes brutos dos arquivos lidos.
    Serve pra provar na cadeia de custodia que as evidencias nao foi modificada
    enquanto o sistema tava rodando a analise.
    """
    hasher = hashlib.sha256()
    for caminho in caminhos:
        hasher.update(caminho.name.encode("utf-8"))
        hasher.update(caminho.read_bytes())
    return hasher.hexdigest()


@st.cache_data
def carregar_evidencias_ndjson(caminhos_str: tuple[str, ...]) -> tuple[pd.DataFrame, pd.DataFrame, str]:
    """
    Le os arquivos JSONL linha por linha sem inventar dado faltante.
    Se alguma linha tiver cortada ou com erro de sintaxe (tipo a ultima linha truncada),
    ela vai pra tabela de linhas invalidas com o numero exato da linha pra ser auditada.
    """
    caminhos = [Path(c) for c in caminhos_str]
    hash_sha256 = calcular_hash_custodia(caminhos)

    registros_validos = []
    linhas_corrompidas = []

    for caminho in caminhos:
        conteudo = caminho.read_text(encoding="utf-8", errors="replace")
        for num_linha, linha_bruta in enumerate(conteudo.splitlines(), start=1):
            linha = linha_bruta.strip()
            if not linha:
                continue

            inicio_obj = linha.find("{")
            if inicio_obj == -1:
                linhas_corrompidas.append({
                    "arquivo": caminho.name,
                    "linha": num_linha,
                    "motivo": "Nenhum objeto JSON encontrado na linha",
                    "trecho_original": linha_bruta[:180],
                })
                continue

            try:
                registro = json.loads(linha[inicio_obj:])
                registro["_arquivo"] = caminho.name
                registro["_linha"] = num_linha
                registros_validos.append(registro)
            except json.JSONDecodeError as erro:
                linhas_corrompidas.append({
                    "arquivo": caminho.name,
                    "linha": num_linha,
                    "motivo": f"JSON malformado ou truncado: {erro.msg}",
                    "trecho_original": linha_bruta[:180],
                })

    df_corrompidas = pd.DataFrame(linhas_corrompidas)

    if not registros_validos:
        return pd.DataFrame(), df_corrompidas, hash_sha256

    df = pd.DataFrame(registros_validos)

    if "timestamp" in df.columns:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
        df["segundo"] = df["timestamp"].dt.floor("s")
    else:
        df["timestamp"] = pd.NaT
        df["segundo"] = pd.NaT

    for col_numerica in ["status", "duration_ms", "order_value"]:
        if col_numerica in df.columns:
            df[col_numerica] = pd.to_numeric(df[col_numerica], errors="coerce")
        else:
            df[col_numerica] = pd.NA

    colunas_esperadas = [
        "level", "service", "environment", "host", "trace_id", "span_id",
        "parent_span_id", "client_ip", "country", "method", "route",
        "user_id", "event", "order_id", "user_agent", "dataset_id",
    ]
    for col in colunas_esperadas:
        if col not in df.columns:
            df[col] = None

    df = df.sort_values("timestamp", na_position="last").reset_index(drop=True)
    return df, df_corrompidas, hash_sha256