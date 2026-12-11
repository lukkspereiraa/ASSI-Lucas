import pandas as pd
import plotly.express as px


def calcular_kpis_auditoria(df: pd.DataFrame, total_corrompidas: int) -> dict:
    """
    Calcula os indicadores basicos do recorte atual sem estimar valores.
    Soma o valor financeiro apenas dos eventos onde a compra foi realmente concluida
    (purchase_completed) e conta as respostas HTTP de erro (4xx e 5xx).
    """
    total_eventos = len(df)
    total_falhas_http = int((df["status"] >= 400).sum()) if "status" in df.columns else 0
    taxa_falha = (total_falhas_http / total_eventos * 100) if total_eventos > 0 else 0.0

    vendas_ok = df[df["event"] == "purchase_completed"]
    receita_aprovada = float(vendas_ok["order_value"].sum(skipna=True)) if not vendas_ok.empty else 0.0
    rollbacks_estoque = int((df["event"] == "stock_released").sum())

    return {
        "total_eventos": total_eventos,
        "total_falhas_http": total_falhas_http,
        "taxa_falha": taxa_falha,
        "receita_aprovada": receita_aprovada,
        "rollbacks_estoque": rollbacks_estoque,
        "total_corrompidas": total_corrompidas,
    }


def gerar_grafico_servicos(df: pd.DataFrame):
    """
    Monta o grafico de barras empilhadas cruzando microsservico e nivel de log.
    Serve pra isolar rapido qual servico ta gerando erro critico (ERROR) ou aviso (WARN)
    sem misturar com o volume normal de operacao.
    """
    agrupado = df.groupby(["service", "level"], dropna=False).size().reset_index(name="quantidade")
    fig = px.bar(
        agrupado,
        x="service",
        y="quantidade",
        color="level",
        title="Volume de Eventos por Microsservico e Severidade",
        labels={"service": "Microsservico", "quantidade": "Qtd. de Registros", "level": "Nivel"},
        color_discrete_map={"INFO": "#2B6CB0", "WARN": "#D69E2E", "ERROR": "#C53030"},
    )
    return fig


def gerar_grafico_status(df: pd.DataFrame):
    """
    Cria o grafico de rosca com a contagem exata de cada codigo HTTP registrado.
    Ajuda a diferenciar erro de cliente/abuso (404, 429) de indisponibilidade interna
    nos servidores (500, 502, 503, 504).
    """
    status_limpo = df["status"].dropna().astype(int).astype(str).value_counts().reset_index()
    status_limpo.columns = ["status", "quantidade"]
    fig = px.pie(
        status_limpo,
        names="status",
        values="quantidade",
        title="Distribuicao de Codigos HTTP",
        hole=0.42,
    )
    return fig


def gerar_grafico_timeline(df: pd.DataFrame):
    """
    Plota a serie temporal agrupada por segundo e severidade.
    Permite enxergar se as falhas acontece em rajada junto com picos de acesso,
    o que ajuda a identificar efeito cascata ou disparo automatizado.
    """
    serie = df.dropna(subset=["segundo"]).groupby(["segundo", "level"]).size().reset_index(name="requisicoes")
    fig = px.line(
        serie,
        x="segundo",
        y="requisicoes",
        color="level",
        title="Linha do Tempo de Requisicoes por Segundo",
        labels={"segundo": "Horario (UTC)", "requisicoes": "Req/s", "level": "Nivel"},
        color_discrete_map={"INFO": "#2B6CB0", "WARN": "#D69E2E", "ERROR": "#C53030"},
    )
    return fig


def _classificar_user_agent(ua: str) -> str:
    """
    Agrupa a string bruta do user_agent nas plataformas reais presentes nas logs
    (Android App, iOS App, Chrome Desktop ou Safari Mobile) sem alterar o dado original.
    """
    if not isinstance(ua, str):
        return "Nao informado"
    if "EcommerceApp-Android" in ua:
        return "App Android"
    if "EcommerceApp-iOS" in ua:
        return "App iOS"
    if "Chrome" in ua:
        return "Web Chrome"
    if "Safari" in ua:
        return "Mobile Safari"
    return "Outro"


def gerar_grafico_origem_clientes(df: pd.DataFrame):
    """
    Cruza o pais de origem (country) com o tipo de cliente (user_agent).
    Da visibilidade sobre a distribuicao geografica do trafego pra apoiar a
    auditoria de controle de acesso e deteccao de acessos fora do padrao.
    """
    temp = df.dropna(subset=["country"]).copy()
    temp["plataforma"] = temp["user_agent"].apply(_classificar_user_agent)
    agrupado = temp.groupby(["country", "plataforma"]).size().reset_index(name="acessos")
    fig = px.bar(
        agrupado,
        x="country",
        y="acessos",
        color="plataforma",
        barmode="group",
        title="Origem Geografica por Pais e Plataforma",
        labels={"country": "Pais", "acessos": "Qtd. de Acessos", "plataforma": "Cliente"},
    )
    return fig


def gerar_grafico_latencia_hosts(df: pd.DataFrame):
    """
    Calcula a latencia media e o total de falhas HTTP por instancia (host).
    Serve pra auditar disponibilidade da infraestrutura e descobrir se tem algum
    container especifico gargalando ou concentrando erro sozinho.
    """
    temp = df.dropna(subset=["host", "duration_ms"]).copy()
    if temp.empty:
        return px.bar(title="Sem dados de host disponiveis para o filtro atual")

    temp["falha_http"] = (temp["status"] >= 400).astype(int)
    resumo = (
        temp.groupby(["host", "service"], as_index=False)
        .agg(
            latencia_media_ms=("duration_ms", "mean"),
            erros_http=("falha_http", "sum"),
            total_chamadas=("duration_ms", "count"),
        )
        .sort_values("latencia_media_ms", ascending=True)
    )
    resumo["latencia_media_ms"] = resumo["latencia_media_ms"].round(1)

    fig = px.bar(
        resumo,
        x="latencia_media_ms",
        y="host",
        color="service",
        orientation="h",
        text="erros_http",
        title="Latencia Media (ms) e Qtd. de Erros por Instancia (Host)",
        labels={
            "latencia_media_ms": "Latencia Media (ms)",
            "host": "Container / Host",
            "service": "Microsservico",
            "erros_http": "Erros HTTP",
        },
    )
    fig.update_traces(texttemplate="Erros: %{text}", textposition="outside")
    return fig