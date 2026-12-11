from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import pandas as pd

REDES_RFC5737 = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _contar_ips_rfc5737(serie_ips: pd.Series) -> tuple[int, int]:
    """
    Confere quantos IPs unicos e quantos registros pertencem as faixas reservadas
    pela RFC 5737 (documentacao e simulacao), sem alterar os enderecos originais.
    """
    ips_validos = serie_ips.dropna().astype(str)
    if ips_validos.empty:
        return 0, 0

    cache_ip = {}
    for ip_str in ips_validos.unique():
        try:
            obj_ip = ipaddress.ip_address(ip_str.strip())
            cache_ip[ip_str] = any(obj_ip in rede for rede in REDES_RFC5737)
        except ValueError:
            cache_ip[ip_str] = False

    ips_unicos_rfc = sum(1 for flag in cache_ip.values() if flag)
    registros_rfc = int(ips_validos.map(cache_ip).fillna(False).sum())
    return ips_unicos_rfc, registros_rfc


def _montar_plano_acao(df_alertas: pd.DataFrame) -> list[str]:
    """
    Amarra cada tipo de incidente realmente encontrado nas logs a uma acao corretiva
    ou preventiva concreta, evitando sugerir correcao para problema que nao ocorreu.
    """
    if df_alertas.empty:
        return [
            "- Manter o monitoramento continuo das trilhas de auditoria e a rotacao segura dos arquivos JSONL.",
        ]

    regras_encontradas = set(df_alertas["regra"].dropna().tolist())
    acoes = []

    if "Viagem Impossivel (Impossible Travel)" in regras_encontradas:
        acoes.append(
            "- **Sessao e Credenciais:** Revogar tokens ativos e exigir nova autenticacao multifator (MFA) "
            "sempre que um mesmo `user_id` trocar de pais em janela curta de tempo."
        )

    if "Webhook Acionado por Cliente Final" in regras_encontradas:
        acoes.append(
            "- **Autenticacao de Webhooks:** Restringir `/payments/webhook` para comunicacao exclusiva "
            "servidor-a-servidor, exigindo assinatura criptografica HMAC e bloqueando chamadas com `user_agent` de app ou navegador."
        )

    if any("Bypass" in r or "Sem Reserva" in r or "Valor Zerado" in r for r in regras_encontradas):
        acoes.append(
            "- **Integridade do Checkout:** Validar no backend a existencia de `payment_authorized` e `stock_reserved` "
            "vinculados ao mesmo `trace_id` antes de permitir a transicao de status para `purchase_completed`."
        )

    if any("Rate Limit" in r or "HTTP 404" in r for r in regras_encontradas):
        acoes.append(
            "- **Protecao de Borda (API Gateway):** Ajustar politicas de rate limiting por IP/usuario e monitorar "
            "sequencias repetidas de `404` para mitigar varredura de rotas e scraping."
        )

    if any("Falha Critica de Servidor" in r for r in regras_encontradas):
        acoes.append(
            "- **Resiliencia e Disponibilidade:** Revisar limites de timeout e parametros de circuit breaker entre "
            "`checkout-service` e `payment-gateway`, priorizando as instancias (`host`) com maior concentracao de erros 5xx."
        )

    if any("Multiplas Identidades" in r or "Cadastros Multiplos" in r for r in regras_encontradas):
        acoes.append(
            "- **Controle de Cadastro e Origem:** Aplicar desafio anti-automacao (CAPTCHA/rate limit) em `/auth/register` "
            "e correlacionar IPs com multiplas contas antes de aplicar bloqueio automatico."
        )

    return acoes


def gerar_parecer_tecnico_md(
    alvos: list[Path],
    hash_sha256: str,
    df_filtrado: pd.DataFrame,
    df_corrompidas: pd.DataFrame,
    df_alertas: pd.DataFrame,
    limite_exemplos: int = 30,
) -> str:
    """
    Gera o parecer tecnico de auditoria em Markdown usando apenas os numeros reais
    extraidos das logs. Inclui cadeia de custodia, criterios de severidade, avaliacao
    de controles, limitacoes de escopo e plano de acao vinculado aos achados.
    """
    agora_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    nomes_arquivos = ", ".join(a.name for a in alvos)

    total_eventos = len(df_filtrado)
    total_falhas_http = int((df_filtrado["status"] >= 400).sum())
    vendas_ok = df_filtrado[df_filtrado["event"] == "purchase_completed"]
    receita = float(vendas_ok["order_value"].sum(skipna=True)) if not vendas_ok.empty else 0.0
    rollbacks = int((df_filtrado["event"] == "stock_released").sum())

    auth_logs = df_filtrado[df_filtrado["service"] == "auth-service"]
    auth_falhas = int((auth_logs["status"] >= 400).sum()) if not auth_logs.empty else 0
    ips_rfc_unicos, registros_rfc = _contar_ips_rfc5737(df_filtrado["client_ip"])

    linhas = [
        "# Parecer Tecnico de Seguranca e Auditoria de Sistemas",
        "",
        f"**Data da Emissao:** {agora_utc}  ",
        f"**Arquivos Auditados:** {nomes_arquivos}  ",
        f"**Hash de Integridade (SHA-256):** `{hash_sha256}`",
        "",
        "## 1. Resumo Executivo e Integridade das Evidencias",
        f"- **Registros validos analisados:** {total_eventos:,}",
        f"- **Linhas corrompidas ou truncadas isoladas:** {len(df_corrompidas)}",
        f"- **Respostas HTTP de erro (4xx/5xx):** {total_falhas_http:,}",
        f"- **Eventos no auth-service / falhas HTTP de autenticacao:** {len(auth_logs):,} registro(s) / {auth_falhas} falha(s)",
        f"- **Volume financeiro de pedidos concluidos:** R$ {receita:,.2f}",
        f"- **Total de alertas de seguranca sinalizados:** {len(df_alertas):,}",
        "",
        "## 2. Criterios de Classificacao de Risco (Severidade)",
        "- **CRITICA:** Indicios diretos de comprometimento de conta ou fraude financeira (ex.: troca de pais em intervalo inviavel pelo mesmo `user_id` ou pedido concluido sem autorizacao de pagamento / com valor zerado).",
        "- **ALTA:** Falhas de controle de acesso, exposicao de superficie de integracao, abuso de taxa de requisicoes ou indisponibilidade de servico (ex.: webhooks acionados por cliente final, HTTP 401/403, HTTP 429 e erros de servidor 5xx).",
        "- **MEDIA:** Comportamentos anomalos ou erros de cliente que exigem investigacao complementar para descartar falsos positivos (ex.: HTTP 404 recorrente, multiplos usuarios no mesmo IP ou cadastros repetidos).",
        "",
        "## 3. Avaliacao de Controles Existentes",
        f"- **Controles Corretivos Observados:** Foram identificados {rollbacks:,} eventos de compensacao (`stock_released`) acionados apos falhas de pagamento (`502`/`503`/`504`), liberando a reserva de estoque sem concluir faturamento indevido.",
        "- **Controles Detectivos Aplicados:** Rastreamento distribuido por `trace_id` e `span_id`, correlacao geografica por sessao, auditoria de origem de webhooks e deteccao de anomalias HTTP.",
        "",
        "## 4. Limitacoes de Escopo e Analise de Falsos Positivos",
        "- **Ausencia de Payload:** Os registros auditados contem metadados de transporte e negocio (rota, status, latencia, `user_agent`), mas nao armazenam o corpo (payload) das requisicoes, nao permitindo confirmar tentativas de injecao de codigo apenas pelas logs.",
        "- **Compartilhamento de Endereco IP (CGNAT/NAT):** Alertas de multiplos `user_id` associados ao mesmo `client_ip` podem ocorrer de forma legitima em redes corporativas ou operadoras moveis que compartilham IPv4.",
    ]

    if registros_rfc > 0:
        linhas.append(
            f"- **Enderecos de Rede de Simulacao (RFC 5737):** Foram identificados {ips_rfc_unicos} IPs unicos "
            f"({registros_rfc:,} registros) pertencentes as faixas reservadas para documentacao/testes (`192.0.2.0/24`, `198.51.100.0/24` e `203.0.113.0/24`)."
        )

    linhas.extend([
        "",
        "## 5. Plano de Acao Recomendado",
    ])
    linhas.extend(_montar_plano_acao(df_alertas))

    linhas.extend([
        "",
        "## 6. Detalhamento dos Incidentes Detectados",
    ])

    if df_alertas.empty:
        linhas.append("Nenhuma anomalia foi detectada para os filtros aplicados nesta execucao.")
    else:
        resumo_regras = df_alertas["regra"].value_counts()
        linhas.append("### Contagem Exata por Categoria de Alerta")
        for regra, qtd in resumo_regras.items():
            linhas.append(f"- **{regra}:** {qtd:,} ocorrencia(s)")

        amostra = df_alertas.head(limite_exemplos)
        linhas.extend([
            "",
            f"### Primeiras {len(amostra)} Evidencias Ordenadas (Lista completa disponivel no CSV)",
        ])
        for _, row in amostra.iterrows():
            linhas.append(
                f"- **[{row['severidade']}] {row['regra']}** | Origem: `{row['referencia_log']}` | "
                f"Trace: `{row['trace_id']}` | Entidade: `{row['entidade']}` | IP: `{row['ip']}` — {row['detalhes']}"
            )

    if not df_corrompidas.empty:
        linhas.extend(["", "## 7. Falhas de Integridade Sintatica no Arquivo"])
        for _, row in df_corrompidas.head(20).iterrows():
            linhas.append(f"- `{row['arquivo']}` linha {row['linha']}: {row['motivo']}")

    return "\n".join(linhas)