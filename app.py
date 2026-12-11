from pathlib import Path
import pandas as pd
import streamlit as st

from services.ingestion_service import carregar_evidencias_ndjson, listar_arquivos_logs
from services.analytics_service import (
    calcular_kpis_auditoria,
    gerar_grafico_latencia_hosts,
    gerar_grafico_origem_clientes,
    gerar_grafico_servicos,
    gerar_grafico_status,
    gerar_grafico_timeline,
)
from services.security_rules_service import executar_auditoria_seguranca
from services.tracing_service import listar_traces_disponiveis, reconstruir_fluxo_trace
from services.report_service import gerar_parecer_tecnico_md

st.set_page_config(
    page_title="SAD - Seguranca e Auditoria de Logs",
    layout="wide",
)

PASTA_LOGS = Path("logs")


@st.cache_data
def converter_dataframe_csv(df: pd.DataFrame) -> bytes:
    """
    Converte o DataFrame para bytes UTF-8 em formato CSV usando cache
    para evitar que a exportacao trave a interface em arquivos grandes.
    """
    return df.to_csv(index=False).encode("utf-8")


def renderizar_cabecalho_e_custodia(alvos: list[Path], total_validos: int, total_invalidos: int, hash_sha256: str) -> None:
    """
    Exibe o titulo do painel e o bloco de cadeia de custodia com o hash SHA-256
    dos arquivos carregados da pasta logs.
    """
    st.title("SAD - Seguranca e Auditoria de Logs")
    st.caption("Sistema de Apoio a Decisao para auditoria forense e deteccao de anomalias em microsservicos.")

    with st.expander("Integridade da Evidencia e Cadeia de Custodia (SHA-256)", expanded=False):
        st.code(f"SHA-256: {hash_sha256}", language="text")
        st.write(f"Arquivos auditados: {', '.join(a.name for a in alvos)}")
        st.write(f"Registros validos: {total_validos} | Linhas corrompidas ou truncadas: {total_invalidos}")


def main() -> None:
    """
    Funcao principal que coordena a interface.
    Carrega os dados da pasta ./logs, aplica os filtros laterais e chama apenas
    o servico correspondente a visao selecionada pelo auditor no menu superior.
    """
    arquivos = listar_arquivos_logs(PASTA_LOGS)
    if not arquivos:
        st.error(
            f"Nenhum arquivo de log encontrado em {PASTA_LOGS.resolve()}. "
            "Coloque os arquivos na pasta logs na raiz do projeto."
        )
        st.stop()

    st.sidebar.header("1. Evidencias (Pasta ./logs)")
    opcoes = ["Todos os arquivos da pasta logs/"] + [a.name for a in arquivos]
    escolha = st.sidebar.selectbox("Fonte de auditoria", opcoes)
    alvos = arquivos if escolha == "Todos os arquivos da pasta logs/" else [PASTA_LOGS / escolha]

    df, df_corrompidas, hash_sha256 = carregar_evidencias_ndjson(tuple(str(a) for a in alvos))
    renderizar_cabecalho_e_custodia(alvos, len(df), len(df_corrompidas), hash_sha256)

    if df.empty:
        st.error("Nenhum registro JSON valido foi encontrado nos arquivos selecionados.")
        st.stop()

    st.sidebar.header("2. Filtros de Investigacao")
    servicos = sorted(df["service"].dropna().unique().tolist())
    niveis = sorted(df["level"].dropna().unique().tolist())
    paises = sorted(df["country"].dropna().unique().tolist())

    servicos_sel = st.sidebar.multiselect("Microsservico", servicos, default=servicos)
    niveis_sel = st.sidebar.multiselect("Severidade (Level)", niveis, default=niveis)
    paises_sel = st.sidebar.multiselect("Pais", paises, default=paises)
    busca = st.sidebar.text_input("Buscar IP, User ID, Order ID ou Trace ID")

    df_filtrado = df[
        df["service"].isin(servicos_sel)
        & df["level"].isin(niveis_sel)
        & df["country"].isin(paises_sel)
    ].copy()

    if busca:
        mascara = (
            df_filtrado["client_ip"].astype(str).str.contains(busca, case=False, na=False)
            | df_filtrado["user_id"].astype(str).str.contains(busca, case=False, na=False)
            | df_filtrado["order_id"].astype(str).str.contains(busca, case=False, na=False)
            | df_filtrado["trace_id"].astype(str).str.contains(busca, case=False, na=False)
        )
        df_filtrado = df_filtrado[mascara]

    modulo_ativo = st.radio(
        "Modulo de Auditoria",
        [
            "Panorama e Graficos",
            "Alertas de Seguranca",
            "Rastreamento por Trace ID",
            "Integridade do Arquivo",
            "Parecer e Exportacao",
        ],
        horizontal=True,
    )

    st.divider()

    if modulo_ativo == "Panorama e Graficos":
        kpis = calcular_kpis_auditoria(df_filtrado, len(df_corrompidas))
        c1, c2, c3, c4, c5 = st.columns(5)
        c1.metric("Eventos Auditados", f"{kpis['total_eventos']:,}")
        c2.metric("Respostas 4xx/5xx", f"{kpis['total_falhas_http']} ({kpis['taxa_falha']:.1f}%)")
        c3.metric("Compras Concluidas", f"R$ {kpis['receita_aprovada']:,.2f}")
        c4.metric("Rollbacks Estoque", kpis["rollbacks_estoque"])
        c5.metric("Linhas Corrompidas", kpis["total_corrompidas"])

        col1, col2 = st.columns(2)
        with col1:
            st.plotly_chart(gerar_grafico_servicos(df_filtrado), use_container_width=True)
        with col2:
            st.plotly_chart(gerar_grafico_status(df_filtrado), use_container_width=True)

        col3, col4 = st.columns(2)
        with col3:
            st.plotly_chart(gerar_grafico_timeline(df_filtrado), use_container_width=True)
        with col4:
            st.plotly_chart(gerar_grafico_origem_clientes(df_filtrado), use_container_width=True)

        st.plotly_chart(gerar_grafico_latencia_hosts(df_filtrado), use_container_width=True)

    elif modulo_ativo == "Alertas de Seguranca":
        df_alertas = executar_auditoria_seguranca(df_filtrado)
        st.subheader(f"Anomalias e Incidentes Detectados ({len(df_alertas)})")
        if df_alertas.empty:
            st.info("Nenhuma anomalia encontrada para os filtros selecionados.")
        else:
            severidades = sorted(df_alertas["severidade"].unique().tolist())
            sev_sel = st.multiselect("Filtrar por Severidade", severidades, default=severidades)
            df_alertas_visivel = df_alertas[df_alertas["severidade"].isin(sev_sel)]

            st.dataframe(df_alertas_visivel, use_container_width=True, hide_index=True)
            st.download_button(
                "Baixar Relatorio de Alertas (CSV)",
                data=converter_dataframe_csv(df_alertas_visivel),
                file_name="alertas_auditoria_seguranca.csv",
                mime="text/csv",
            )

    elif modulo_ativo == "Rastreamento por Trace ID":
        st.subheader("Auditoria Ponta a Ponta da Transacao")
        so_alertas = st.checkbox("Mostrar apenas Trace IDs com WARN ou ERROR", value=True)
        lista_traces = listar_traces_disponiveis(df_filtrado, apenas_com_alerta=so_alertas)

        if not lista_traces:
            st.info("Nenhum trace disponivel para esse filtro.")
        else:
            trace_sel = st.selectbox("Selecione o Trace ID:", lista_traces)
            fluxo, resumo = reconstruir_fluxo_trace(df, trace_sel)

            m1, m2 = st.columns(2)
            m1.metric("Etapas (Spans) na Transacao", resumo["qtd_spans"])
            m2.write(f"**Servicos envolvidos:** {resumo['servicos_envolvidos']}")
            st.info(f"**Parecer de Integridade:** {resumo['parecer']}")

            colunas_visiveis = [
                "_arquivo", "_linha", "timestamp", "level", "service", "host",
                "method", "route", "status", "duration_ms", "event", "order_id",
                "order_value", "user_id", "client_ip", "country",
            ]
            st.dataframe(fluxo[colunas_visiveis], use_container_width=True, hide_index=True)

    elif modulo_ativo == "Integridade do Arquivo":
        st.subheader("Auditoria de Integridade Sintatica das Logs")
        if df_corrompidas.empty:
            st.success("Todas as linhas nao vazias dos arquivos lidos sao objetos JSON validos.")
        else:
            st.warning("As linhas abaixo apresentaram falha de sintaxe ou truncamento e foram isoladas sem alteracao:")
            st.dataframe(df_corrompidas, use_container_width=True, hide_index=True)

    elif modulo_ativo == "Parecer e Exportacao":
        df_alertas = executar_auditoria_seguranca(df_filtrado)
        parecer_md = gerar_parecer_tecnico_md(alvos, hash_sha256, df_filtrado, df_corrompidas, df_alertas)

        st.subheader("Geracao de Parecer Tecnico e Exportacao de Evidencias")
        col_b1, col_b2, col_b3 = st.columns(3)
        with col_b1:
            st.download_button(
                "Baixar Parecer Tecnico (Markdown)",
                data=parecer_md.encode("utf-8"),
                file_name="parecer_auditoria_seguranca.md",
                mime="text/markdown",
            )
        with col_b2:
            st.download_button(
                "Baixar Alertas Detectados (CSV)",
                data=converter_dataframe_csv(df_alertas),
                file_name="alertas_auditoria_seguranca.csv",
                mime="text/csv",
            )
        with col_b3:
            st.download_button(
                "Baixar Trilha Filtrada Completa (CSV)",
                data=converter_dataframe_csv(df_filtrado),
                file_name="trilha_auditoria_filtrada.csv",
                mime="text/csv",
            )

        st.divider()
        st.markdown(parecer_md)


if __name__ == "__main__":
    main()