import pandas as pd
import streamlit as st


def detectar_viagem_impossivel(df: pd.DataFrame, janela_segundos: int = 3600) -> list[dict]:
    """
    Verifica se o mesmo user_id apareceu em paises diferentes dentro de um intervalo
    de tempo curto (padrao de 1 hora). Se acontecer, sinaliza possivel sequestro de
    sessao ou compartilhamento indevido de credencial.
    """
    alertas = []
    df_users = df.dropna(subset=["user_id", "country", "timestamp"]).sort_values(["user_id", "timestamp"]).copy()
    df_users["pais_anterior"] = df_users.groupby("user_id")["country"].shift(1)
    df_users["tempo_anterior"] = df_users.groupby("user_id")["timestamp"].shift(1)
    df_users["ip_anterior"] = df_users.groupby("user_id")["client_ip"].shift(1)
    df_users["diferenca_seg"] = (df_users["timestamp"] - df_users["tempo_anterior"]).dt.total_seconds()

    suspeitos = df_users[
        df_users["pais_anterior"].notna()
        & (df_users["country"] != df_users["pais_anterior"])
        & (df_users["diferenca_seg"] <= janela_segundos)
    ]

    for _, row in suspeitos.iterrows():
        alertas.append({
            "timestamp": row["timestamp"],
            "severidade": "CRITICA",
            "regra": "Viagem Impossivel (Impossible Travel)",
            "entidade": f"{row['user_id']} ({row['pais_anterior']} -> {row['country']})",
            "ip": f"{row['ip_anterior']} -> {row['client_ip']}",
            "trace_id": row["trace_id"],
            "referencia_log": f"{row['_arquivo']}:L{row['_linha']}",
            "detalhes": f"Mesmo usuario trocou de pais em {row['diferenca_seg']:.2f}s na rota {row['route']}",
        })
    return alertas


def detectar_anomalia_webhook(df: pd.DataFrame) -> list[dict]:
    """
    Audita chamadas na rota /payments/webhook.
    Num sistema seguro, webhook de pagamento vem apenas de servidor parceiro,
    nunca do aplicativo mobile ou navegador de um cliente.
    """
    alertas = []
    webhooks = df[
        (df["route"] == "/payments/webhook") | (df["event"] == "payment_webhook_received")
    ]

    for _, row in webhooks.iterrows():
        ua = str(row["user_agent"] or "")
        origem_cliente_final = ("ecommerceapp" in ua.lower()) or ("mozilla" in ua.lower())
        if origem_cliente_final:
            alertas.append({
                "timestamp": row["timestamp"],
                "severidade": "ALTA",
                "regra": "Webhook Acionado por Cliente Final",
                "entidade": f"{row['user_id']} | {row['service']}",
                "ip": row["client_ip"],
                "trace_id": row["trace_id"],
                "referencia_log": f"{row['_arquivo']}:L{row['_linha']}",
                "detalhes": f"Webhook recebido via {ua} a partir de {row['country']}",
            })
    return alertas


def detectar_bypass_checkout(df: pd.DataFrame) -> list[dict]:
    """
    Confere a integridade transacional apenas dos traces que tiveram compra concluida
    (purchase_completed), evitando processar consultas simples e deixando a busca rapida.
    """
    alertas = []
    compras = df[df["event"] == "purchase_completed"].dropna(subset=["trace_id"])
    if compras.empty:
        return alertas

    traces_de_compra = set(compras["trace_id"].unique().tolist())
    sub_checkout = df[df["trace_id"].isin(traces_de_compra)]

    for trace_id, grupo in sub_checkout.groupby("trace_id"):
        eventos = set(grupo["event"].dropna().tolist())
        linha_fim = grupo[grupo["event"] == "purchase_completed"].iloc[-1]

        if "payment_authorized" not in eventos:
            alertas.append({
                "timestamp": linha_fim["timestamp"],
                "severidade": "CRITICA",
                "regra": "Bypass de Pagamento no Checkout",
                "entidade": f"Pedido {linha_fim['order_id']} ({linha_fim['user_id']})",
                "ip": linha_fim["client_ip"],
                "trace_id": trace_id,
                "referencia_log": f"{linha_fim['_arquivo']}:L{linha_fim['_linha']}",
                "detalhes": "Evento purchase_completed registrado sem payment_authorized no mesmo trace",
            })

        if "stock_reserved" not in eventos:
            alertas.append({
                "timestamp": linha_fim["timestamp"],
                "severidade": "ALTA",
                "regra": "Venda Concluida Sem Reserva de Estoque",
                "entidade": f"Pedido {linha_fim['order_id']} ({linha_fim['user_id']})",
                "ip": linha_fim["client_ip"],
                "trace_id": trace_id,
                "referencia_log": f"{linha_fim['_arquivo']}:L{linha_fim['_linha']}",
                "detalhes": "Evento purchase_completed ocorreu sem stock_reserved previo",
            })

        valor = linha_fim["order_value"]
        if pd.isna(valor) or float(valor) <= 0:
            alertas.append({
                "timestamp": linha_fim["timestamp"],
                "severidade": "CRITICA",
                "regra": "Venda Concluida com Valor Zerado",
                "entidade": f"Pedido {linha_fim['order_id']} ({linha_fim['user_id']})",
                "ip": linha_fim["client_ip"],
                "trace_id": trace_id,
                "referencia_log": f"{linha_fim['_arquivo']}:L{linha_fim['_linha']}",
                "detalhes": f"purchase_completed registrado com order_value={valor}",
            })

    return alertas


def detectar_falhas_http_e_abuso(df: pd.DataFrame) -> list[dict]:
    """
    Varre os registros procurando codigos HTTP relevantes para auditoria:
    401/403 (acesso negado), 429 (rate limit), 5xx (falhas de servidor) e 404.
    """
    alertas = []

    for _, row in df[df["status"].isin([401, 403])].iterrows():
        alertas.append({
            "timestamp": row["timestamp"],
            "severidade": "ALTA",
            "regra": f"Acesso Nao Autorizado (HTTP {int(row['status'])})",
            "entidade": f"{row['user_id']} | {row['service']}",
            "ip": row["client_ip"],
            "trace_id": row["trace_id"],
            "referencia_log": f"{row['_arquivo']}:L{row['_linha']}",
            "detalhes": f"Evento: {row['event']} | {row['method']} {row['route']}",
        })

    for _, row in df[df["status"] == 429].iterrows():
        alertas.append({
            "timestamp": row["timestamp"],
            "severidade": "ALTA",
            "regra": "Abuso de API / Rate Limit (HTTP 429)",
            "entidade": f"{row['user_id']} | {row['service']}",
            "ip": row["client_ip"],
            "trace_id": row["trace_id"],
            "referencia_log": f"{row['_arquivo']}:L{row['_linha']}",
            "detalhes": f"Bloqueio em {row['method']} {row['route']} (Pais: {row['country']})",
        })

    for _, row in df[df["status"] >= 500].iterrows():
        alertas.append({
            "timestamp": row["timestamp"],
            "severidade": "ALTA",
            "regra": f"Falha Critica de Servidor (HTTP {int(row['status'])})",
            "entidade": f"{row['service']} ({row['host']})",
            "ip": row["client_ip"],
            "trace_id": row["trace_id"],
            "referencia_log": f"{row['_arquivo']}:L{row['_linha']}",
            "detalhes": f"Evento: {row['event']} | Pedido: {row['order_id']} | Latencia: {row['duration_ms']}ms",
        })

    for _, row in df[df["status"] == 404].iterrows():
        alertas.append({
            "timestamp": row["timestamp"],
            "severidade": "MEDIA",
            "regra": "Recurso Nao Encontrado (HTTP 404)",
            "entidade": f"{row['user_id']} | {row['service']}",
            "ip": row["client_ip"],
            "trace_id": row["trace_id"],
            "referencia_log": f"{row['_arquivo']}:L{row['_linha']}",
            "detalhes": f"Tentativa em {row['method']} {row['route']}",
        })

    return alertas


def detectar_cadastro_em_lote(df: pd.DataFrame, minimo_cadastros: int = 2) -> list[dict]:
    """
    Verifica se o mesmo endereco IP criou multiplas contas novas (/auth/register)
    dentro da janela analisada.
    """
    alertas = []
    cadastros = df[
        (df["event"] == "user_registered") | (df["route"] == "/auth/register")
    ].dropna(subset=["client_ip"])

    contagem = cadastros.groupby("client_ip")["user_id"].nunique()
    for ip in contagem[contagem >= minimo_cadastros].index:
        sub = cadastros[cadastros["client_ip"] == ip]
        novos_usuarios = sorted(sub["user_id"].dropna().unique().tolist())
        alertas.append({
            "timestamp": sub["timestamp"].min(),
            "severidade": "MEDIA",
            "regra": "Cadastros Multiplos no Mesmo IP",
            "entidade": f"{len(novos_usuarios)} contas criadas",
            "ip": ip,
            "trace_id": sub["trace_id"].iloc[0],
            "referencia_log": f"{sub['_arquivo'].iloc[0]}:L{sub['_linha'].iloc[0]}",
            "detalhes": f"Contas registradas pelo mesmo IP: {', '.join(novos_usuarios[:10])}",
        })
    return alertas


def detectar_multiplos_usuarios_por_ip(df: pd.DataFrame, minimo_usuarios: int = 3) -> list[dict]:
    """
    Identifica enderecos IP que operaram com varios user_id distintos no periodo.
    """
    alertas = []
    valido = df.dropna(subset=["client_ip", "user_id"])
    contagem = valido.groupby("client_ip")["user_id"].nunique()

    for ip in contagem[contagem >= minimo_usuarios].index:
        sub = valido[valido["client_ip"] == ip]
        usuarios = sorted(sub["user_id"].unique().tolist())
        alertas.append({
            "timestamp": sub["timestamp"].min(),
            "severidade": "MEDIA",
            "regra": "Multiplas Identidades no Mesmo IP",
            "entidade": f"{len(usuarios)} usuarios distintos",
            "ip": ip,
            "trace_id": sub["trace_id"].iloc[0],
            "referencia_log": f"{sub['_arquivo'].iloc[0]}:L{sub['_linha'].iloc[0]}",
            "detalhes": f"Usuarios vistos neste IP: {', '.join(usuarios[:10])}",
        })
    return alertas


@st.cache_data
def executar_auditoria_seguranca(df: pd.DataFrame) -> pd.DataFrame:
    """
    Orquestra todas as regras de deteccao de anomalias com cache para evitar
    reprocessamento pesado ao navegar entre as telas do painel.
    """
    colunas = ["timestamp", "severidade", "regra", "entidade", "ip", "trace_id", "referencia_log", "detalhes"]
    if df.empty:
        return pd.DataFrame(columns=colunas)

    todos_alertas = []
    todos_alertas.extend(detectar_viagem_impossivel(df))
    todos_alertas.extend(detectar_anomalia_webhook(df))
    todos_alertas.extend(detectar_bypass_checkout(df))
    todos_alertas.extend(detectar_falhas_http_e_abuso(df))
    todos_alertas.extend(detectar_cadastro_em_lote(df))
    todos_alertas.extend(detectar_multiplos_usuarios_por_ip(df))

    if not todos_alertas:
        return pd.DataFrame(columns=colunas)

    return pd.DataFrame(todos_alertas)[colunas].sort_values("timestamp").reset_index(drop=True)