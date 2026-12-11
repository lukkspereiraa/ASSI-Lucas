import pandas as pd


def listar_traces_disponiveis(df: pd.DataFrame, apenas_com_alerta: bool = True) -> list[str]:
    """
    Retorna a lista de trace_id presentes no recorte.
    Quando o filtro de alerta ta marcado, traz so as transacoes onde houve WARN ou ERROR
    pra facilitar a investigacao forense.
    """
    if apenas_com_alerta:
        traces = df[df["level"].isin(["ERROR", "WARN"])]["trace_id"].dropna().unique().tolist()
        if traces:
            return traces
    return df["trace_id"].dropna().unique().tolist()


def reconstruir_fluxo_trace(df: pd.DataFrame, trace_id: str) -> tuple[pd.DataFrame, dict]:
    """
    Reconstroi passo a passo uma transacao distribuida usando o trace_id.
    Verifica tambem a integridade do estorno: se houve reserva de estoque (stock_reserved)
    seguida de erro no pagamento, confere se o sistema liberou o estoque (stock_released)
    e se nao houve cobranca indevida.
    """
    fluxo = df[df["trace_id"] == trace_id].sort_values("timestamp").copy()
    eventos = set(fluxo["event"].dropna().tolist())

    reservou_estoque = "stock_reserved" in eventos
    liberou_estoque = "stock_released" in eventos
    falhou_pagamento = (
        "checkout_payment_failed" in eventos
        or "payment_gateway_timeout" in eventos
        or "circuit_breaker_open" in eventos
    )
    concluiu_compra = "purchase_completed" in eventos

    if falhou_pagamento and reservou_estoque and liberou_estoque and not concluiu_compra:
        parecer_integridade = "Rollback integro (controle corretivo): falha no pagamento acionou liberacao de estoque sem faturamento."
    elif falhou_pagamento and reservou_estoque and not liberou_estoque:
        parecer_integridade = "Inconsistencia detectada: pagamento falhou mas o estoque reservado nao foi liberado."
    elif concluiu_compra:
        valor = fluxo.loc[fluxo["event"] == "purchase_completed", "order_value"].max()
        parecer_integridade = f"Transacao concluida normalmente com valor registrado de R$ {valor:,.2f}."
    else:
        parecer_integridade = "Fluxo simples ou consulta sem etapa de fechamento de pedido."

    resumo = {
        "qtd_spans": len(fluxo),
        "servicos_envolvidos": ", ".join(fluxo["service"].dropna().unique().tolist()),
        "parecer": parecer_integridade,
    }
    return fluxo, resumo