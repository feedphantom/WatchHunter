"""WatchHunter Streamlit UI. All public-source requests require an explicit action."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime

import streamlit as st

from hunter_bridge import index_bundle, render_case_handoff
from hunter_common import load_bundle, render_brand_footer, safe_web_url, setup_page, t
from ui_states import (
    PRIMARY_SHORTCUT,
    empty_state,
    loading,
    render_ui_preferences,
    source_empty,
    source_unavailable,
    table_row_height,
)
from watchhunter import scheduler
from watchhunter.collector import collect, ensure_demo_rule
from watchhunter.core import PRIORITIES, STATUSES, Store, export_alerts, export_indicators, group_alerts
from watchhunter.correlation import correlate_alerts
from watchhunter.integration import index_saved_alerts
from watchhunter.notifications import (
    NotificationSettings,
    load_settings,
    notification_support,
    save_settings,
    send_test_notification,
)
from watchhunter.prior_mentions import render_prior_panel
from watchhunter.sources import DEFAULT_SOURCE_IDS, SOURCE_BY_ID, SOURCES
from watchhunter.user_feeds import MAX_FEED_ENTRIES, MAX_USER_FEEDS, feed_source_id, is_user_feed_source


def source_name(value, feed_names=None):
    if value == "demo":
        return t("DEMO ficticia", "Fictional DEMO")
    if value in SOURCE_BY_ID:
        return SOURCE_BY_ID[value].name
    if feed_names and value in feed_names:
        return feed_names[value]
    if is_user_feed_source(value):
        return t("Feed propio #", "Custom feed #") + value.split(":", 1)[1]
    return value


def feed_names(store):
    return {feed_source_id(feed["id"]): feed["name"] for feed in store.feeds()}


def priority_name(value):
    return {"high": t("Alta", "High"), "medium": t("Media", "Medium"), "low": t("Baja", "Low")}.get(value, value)


def status_name(value):
    return {"pending": t("Pendiente", "Pending"), "reviewed": t("Revisada", "Reviewed"),
            "dismissed": t("Descartada", "Dismissed")}.get(value, value)


def run_name(value):
    return {"success": t("Correcta", "Success"), "partial": t("Parcial · hay errores", "Partial · source errors"),
            "failed": t("Fallida", "Failed"), "running": t("En curso o interrumpida", "Running or interrupted")}.get(value, value)


def flash():
    message = st.session_state.pop("watch_message", None)
    if message:
        st.success(message)
    warning = st.session_state.pop("watch_warning", None)
    if warning:
        st.warning(warning)


def show_result(result):
    message = t("Consulta terminada", "Poll completed") + f": {result['events_seen']} " + t("registros", "records") + f", {result['events_new']} " + t("nuevos", "new") + f", {result['alerts_new']} " + t("alertas nuevas", "new alerts") + "."
    (st.success if result["ok"] else st.warning)(message)
    notifications = result.get("notifications") or {}
    if notifications.get("sent"):
        st.info(t("Notificaciones locales enviadas: ", "Local notifications sent: ") + str(notifications["sent"]))
    if notifications.get("failed"):
        st.warning(t("Notificación local no entregada (la consulta no se ha visto afectada): ",
                     "Local notification not delivered (collection was unaffected): ")
                   + "; ".join(notifications.get("errors") or []))
    for row in result["results"]:
        if row.get("index_error"):
            st.warning(t("Índice compartido no actualizado: ", "Shared index was not updated: ") + row["index_error"])
        if row["status"] == "error":
            source_unavailable(source_name(row["source"]), row["error"])
        elif not row["records"]:
            source_empty(source_name(row["source"]))


def schedule_controls(selected, names=None):
    st.markdown("#### " + t("Vigilancia en segundo plano", "Background monitoring"))
    current = scheduler.status()
    st.write(t("Estado", "Status") + ": **" + current["state"] + "** · PID: " + str(current.get("pid") or "—"))
    if current.get("error"):
        st.error(current["error"])
    columns = st.columns(3)
    interval = columns[0].number_input(t("Intervalo (segundos)", "Interval (seconds)"), min_value=60, max_value=604800, value=current.get("interval", 1800), step=60)
    columns[1].metric(t("Intentos del proceso", "Worker attempts"), current.get("attempts", 0))
    next_run = current.get("next_run")
    columns[2].write(t("Próxima ejecución (UTC): ", "Next run (UTC): ") + (datetime.fromtimestamp(next_run, UTC).isoformat(timespec="seconds") if next_run else "—"))
    st.caption(t("Último intento: ", "Last attempt: ") + str(current.get("last_attempt") or "—") + " · " + t("Última finalizada: ", "Last completed: ") + str(current.get("last_run") or "—"))
    demo = st.checkbox(t("Programar solo demo ficticia sin red", "Schedule fictional offline demo only"), value=bool(current.get("demo")), disabled=current.get("active", False))
    actions = st.columns(3)
    if actions[0].button(t("Iniciar vigilancia", "Start monitoring"), disabled=current.get("active", False) or (not selected and not demo), width="stretch"):
        try:
            state = scheduler.start(int(interval), selected, demo)
            st.session_state["watch_message"] = t("Estado del recolector: ", "Collector state: ") + state["state"]
            st.rerun()
        except (ValueError, sqlite3.Error, OSError) as error:
            st.error(str(error))
    if actions[1].button(t("Detener vigilancia", "Stop monitoring"), disabled=not current.get("active", False), width="stretch"):
        state = scheduler.stop()
        st.session_state["watch_message"] = t("Estado del recolector: ", "Collector state: ") + state["state"]
        st.rerun()
    if actions[2].button(t("Actualizar estado", "Refresh status"), width="stretch"):
        st.rerun()
    if current.get("active"):
        st.caption(t("Fuentes activas: ", "Active sources: ") + (t("DEMO ficticia", "Fictional DEMO") if current.get("demo") else ", ".join(source_name(s, names) for s in current.get("sources", []))))
    if current.get("last_result"):
        with st.expander(t("Resultado de la última ejecución programada", "Last scheduled run result")):
            show_result(current["last_result"])
    st.caption(t("El proceso continúa al cerrar esta pestaña o Streamlit. El intervalo empieza al terminar cada consulta. Para cambiar configuración, detén e inicia. Detener termina la fuente en curso; «stopping» puede durar hasta su timeout. Apagar o reiniciar el equipo detiene el proceso; vuelve a iniciarlo explícitamente.", "The worker continues after this tab or Streamlit closes. The interval starts after each poll completes. Stop and start to change settings. Stop lets the current source finish; ‘stopping’ may last until its timeout. Shutdown or reboot stops the worker; explicitly start it again."))


def notification_controls(store):
    st.markdown("#### " + t("Notificaciones locales", "Local notifications"))
    st.caption(t("Desactivadas por defecto. Si las activas, este equipo mostrará un aviso de escritorio solo cuando una consulta cree una alerta nueva que cumpla la prioridad y la puntuación mínimas. Sin servicios externos, webhooks ni telemetría: el texto no sale del equipo. Cada historia agrupada (objetivo + título, entre fuentes) se avisa una sola vez; la demo ficticia y las alertas ya guardadas no se notifican. La entrega es de mejor esfuerzo: el sistema puede suprimirla (p. ej. modo no molestar) sin que WatchHunter lo detecte.",
                 "Off by default. If you enable them, this computer shows a desktop notice only when a poll creates a new alert meeting the minimum priority and score. No external services, webhooks or telemetry: the text never leaves the computer. Each grouped story (target + title, across sources) is notified once; the fictional demo and already-stored alerts are not notified. Delivery is best-effort: the system may suppress it (e.g. do-not-disturb) without WatchHunter detecting that."))
    current = load_settings(store)
    supported, detail = notification_support()
    if supported:
        st.caption(t("Entrega local disponible en esta plataforma: ", "Local delivery available on this platform: ") + detail)
    else:
        st.warning(t("Entrega local no disponible en esta plataforma (", "Local delivery unavailable on this platform (") + detail +
                   t("). Puedes guardar la preferencia; las consultas seguirán funcionando sin avisos.",
                     "). You can still save the preference; polls keep working without notices."))
    columns = st.columns(3)
    enabled = columns[0].checkbox(t("Activar notificaciones locales", "Enable local notifications"), value=current.enabled)
    min_score = columns[1].number_input(t("Puntuación mínima (0–100)", "Minimum score (0–100)"),
                                        min_value=0, max_value=100, value=current.min_score, step=5)
    min_priority = columns[2].selectbox(t("Prioridad mínima", "Minimum priority"), list(PRIORITIES),
                                        index=PRIORITIES.index(current.min_priority), format_func=priority_name)
    actions = st.columns(2)
    if actions[0].button(t("Guardar notificaciones", "Save notifications"), width="stretch"):
        save_settings(store, NotificationSettings(enabled=bool(enabled), min_score=int(min_score),
                                                  min_priority=min_priority,
                                                  language=st.session_state.get("ui_language", "es")))
        st.session_state["watch_message"] = t("Preferencias de notificación guardadas en este equipo.",
                                              "Notification preferences saved on this computer.")
        st.rerun()
    if actions[1].button(t("Enviar notificación de prueba", "Send test notification"), width="stretch"):
        ok, reason = send_test_notification(st.session_state.get("ui_language", "es"))
        if ok:
            st.success(t("Notificación de prueba enviada a este equipo.", "Test notification sent to this computer."))
        else:
            st.warning(t("No se pudo entregar la notificación de prueba: ", "Test notification could not be delivered: ") + reason)


def overview(store):
    st.subheader(t("Tu vigilancia, de un vistazo", "Your monitoring at a glance"))
    stats = store.stats()
    for column, key, label in zip(st.columns(4), ("rules", "events", "alerts", "pending"),
                                 (t("Objetivos activos", "Active targets"), t("Eventos guardados", "Stored events"), t("Coincidencias", "Matches"), t("Pendientes", "Pending")), strict=False):
        column.metric(label, stats[key])
    st.caption(t("Los contadores incluyen la demo si se ha cargado. Una coincidencia indica una mención; requiere validación humana.", "Counts include the demo if loaded. A match indicates a mention and requires human validation."))
    st.divider()
    left, right = st.columns([1.5, 1])
    with left:
        st.markdown("#### " + t("Consultar fuentes públicas", "Poll public sources"))
        names = feed_names(store)
        enabled_feeds = [feed_source_id(feed["id"]) for feed in store.feeds(enabled_only=True)]
        options = [*SOURCE_BY_ID, *enabled_feeds]
        selected = st.multiselect(t("Fuentes a consultar", "Sources to poll"), options, default=[*DEFAULT_SOURCE_IDS, *enabled_feeds], format_func=lambda value: source_name(value, names))
        st.caption(t("La consulta manual usa el botón. Para sondeo continuo, inicia la vigilancia más abajo. Las fuentes opt-in (GitHub Security Advisories, sin clave pero con límite de peticiones) no vienen preseleccionadas: añádelas solo si quieres consultarlas.", "Use the button for a manual poll. Start monitoring below for continuous polling. Opt-in sources (GitHub Security Advisories, keyless but rate-limited) are not preselected: add them only if you want to poll them."))
        if st.button(t("Consultar ahora", "Poll now"), type="primary", disabled=not selected, width="stretch", shortcut=PRIMARY_SHORTCUT):
            with loading(t("fuentes seleccionadas", "selected sources")):
                result = collect(store, selected)
            st.session_state["watch_last_result"] = result
            st.rerun()
        result = st.session_state.get("watch_last_result")
        if result:
            show_result(result)
    with right:
        st.markdown("#### " + t("Prueba offline", "Offline trial"))
        st.write(t("Carga 3 avisos ficticios y el objetivo «DEMO · Acme». Dos avisos deberían coincidir. Puedes repetirlo sin duplicados.", "Load 3 fictional notices and the ‘DEMO · Acme’ target. Two notices should match. Repeating it creates no duplicates."))
        if st.button(t("Cargar demo sin red", "Load demo without network"), width="stretch"):
            ensure_demo_rule(store)
            st.session_state["watch_last_result"] = collect(store, demo=True)
            st.rerun()
    st.divider()
    schedule_controls(selected, names)
    st.divider()
    notification_controls(store)
    st.divider()
    st.markdown("#### " + t("Último estado de las fuentes", "Latest source status"))
    last = {}
    for run in store.runs(200):
        for result in run["results"]:
            last.setdefault(result["source"], result)
    for source in SOURCES:
        result = last.get(source.id)
        if not result:
            st.info(source.name + t(" · Sin consultar", " · Never polled"))
        elif result["status"] == "error":
            st.error(source.name + " · " + result["at"] + " · " + result["error"])
        else:
            st.write(f"✅ {source.name} · {result['records']} " + t("registros", "records") + " · " + result["at"])
    for feed in store.feeds():
        result = last.get(feed_source_id(feed["id"]))
        if not result:
            st.info(feed["name"] + t(" · Feed propio sin consultar", " · Custom feed never polled"))
        elif result["status"] == "error":
            st.error(feed["name"] + " · " + result["at"] + " · " + result["error"])
        else:
            st.write(f"✅ {feed['name']} · {result['records']} " + t("registros", "records") + " · " + result["at"])
    st.info(t("Se consultan instantáneas públicas, no un histórico completo. La primera consulta puede traer avisos antiguos; «nuevo» significa nuevo en tu base local.", "Public snapshots are collected, not a complete historical archive. The first poll can return old notices; ‘new’ means new to your local database."))


def targets(store):
    st.subheader(t("Objetivos y alias", "Targets and aliases"))
    st.write(t("Un objetivo puede agrupar una organización, producto, dominio o CVE y sus alias. Se busca texto literal, sin distinguir mayúsculas y con límites de palabra. Los dominios admiten subdominios reales.", "A target groups an organization, product, domain or CVE and its aliases. Matching uses literal text, case-insensitive word boundaries. Domain aliases include genuine subdomains."))
    with st.form("add_rule", clear_on_submit=True):
        name = st.text_input(t("Nombre del objetivo", "Target name"), max_chars=100, placeholder="Acme")
        terms = st.text_area(t("Términos y alias · uno por línea", "Terms and aliases · one per line"), height=130, placeholder="Acme\nexample.com\nAcme Gateway")
        priority = st.selectbox(t("Prioridad", "Priority"), list(PRIORITIES), index=1, format_func=priority_name)
        st.caption(t("De 1 a 30 términos, 2–160 caracteres. Evita alias demasiado genéricos. No se interpretan expresiones regulares.", "1–30 terms, 2–160 characters. Avoid overly broad aliases. Regular expressions are not interpreted."))
        if st.form_submit_button(t("Crear objetivo", "Create target"), type="primary"):
            try:
                store.add_rule(name, terms, priority)
                st.session_state["watch_message"] = t("Objetivo creado. Ya puedes consultar o reevaluar los eventos guardados.", "Target created. You can now poll sources or rematch stored events.")
                st.rerun()
            except (ValueError, sqlite3.IntegrityError) as error:
                st.error(t("No se pudo crear el objetivo: ", "Could not create target: ") + str(error))
    if st.button(t("Reevaluar eventos ya guardados", "Rematch stored events")):
        _, count = store.rematch()
        try:
            index_saved_alerts(store)
        except (ValueError, sqlite3.Error, OSError) as error:
            st.warning(t("Índice compartido no actualizado: ", "Shared index was not updated: ") + str(error))
        st.success(str(count) + t(" alertas creadas sobre material local. Las fechas de observación de la fuente no cambian.", " alerts created from local material. Source observation times remain unchanged."))
    rules = store.rules()
    if not rules:
        empty_state(t("Crea tu primer objetivo o carga la demo desde Resumen.", "Create your first target or load the demo from Overview."))
    for rule in rules:
        with st.expander(("🟢 " if rule["enabled"] else "⚪ ") + rule["name"], expanded=True):
            st.write(" · ".join(rule["terms"]))
            st.caption(t("Prioridad: ", "Priority: ") + priority_name(rule.get("priority", "medium")) + " · " + t("Creado: ", "Created: ") + rule["created_at"])
            priority_columns = st.columns([2, 1])
            new_priority = priority_columns[0].selectbox(t("Cambiar prioridad", "Change priority"), list(PRIORITIES),
                index=PRIORITIES.index(rule.get("priority", "medium")), format_func=priority_name, key=f"priority-{rule['id']}")
            if priority_columns[1].button(t("Guardar prioridad", "Save priority"), key=f"save-priority-{rule['id']}", disabled=new_priority == rule.get("priority", "medium")):
                store.set_rule_priority(rule["id"], new_priority)
                st.rerun()
            columns = st.columns([1, 2, 1])
            with columns[0]:
                if st.button(t("Desactivar", "Deactivate") if rule["enabled"] else t("Activar", "Activate"), key=f"enable-{rule['id']}"):
                    store.set_rule_enabled(rule["id"], not rule["enabled"])
                    st.rerun()
            with columns[1]:
                confirmed = st.checkbox(t("Confirmo borrar el objetivo y sus alertas", "Confirm deleting this target and its alerts"), key=f"delete-confirm-{rule['id']}")
            with columns[2]:
                if st.button(t("Borrar", "Delete"), key=f"delete-{rule['id']}", disabled=not confirmed):
                    result = store.delete_rule(rule["id"])
                    if result.get("index_error"):
                        st.session_state["watch_warning"] = t("Objetivo borrado; índice compartido no actualizado: ", "Target deleted; shared index was not updated: ") + result["index_error"]
                    st.rerun()
            st.caption(t("Desactivar detiene nuevas coincidencias y conserva las alertas. Borrar elimina las alertas de este objetivo; los eventos permanecen.", "Deactivation stops new matches and keeps alerts. Deletion removes this target’s alerts; stored events remain."))


def news(store):
    st.subheader(t("Novedades y revisión", "Updates and review"))
    filters = st.columns(4)
    names = feed_names(store)
    source = filters[0].selectbox(t("Fuente", "Source"), [None, *SOURCE_BY_ID, *names, "demo"], format_func=lambda value: t("Todas", "All") if value is None else source_name(value, names))
    status = filters[1].selectbox(t("Estado", "Status"), [None, *STATUSES], format_func=lambda value: t("Todos", "All") if value is None else status_name(value))
    rule_map = {rule["id"]: rule["name"] for rule in store.rules()}
    rule = filters[2].selectbox(t("Objetivo", "Target"), [None, *rule_map], format_func=lambda value: t("Todos", "All") if value is None else rule_map[value])
    demo = filters[3].selectbox(t("Datos", "Data"), ["live", "all", "demo"], format_func=lambda value: {"live": t("Solo fuentes públicas", "Public sources only"), "all": t("Incluir demo", "Include demo"), "demo": t("Solo demo ficticia", "Fictional demo only")}[value])
    query = st.text_input(t("Filtrar título o resumen", "Filter title or summary"))
    rows = store.alerts(source, status, rule, None if demo == "all" else demo == "demo")
    if query:
        rows = [row for row in rows if query.casefold() in (row["title"] + " " + row["summary"]).casefold()]
    groups = group_alerts(rows)
    st.caption(str(len(rows)) + t(" coincidencias visibles en ", " visible matches in ") + str(len(groups)) +
               t(" historias agrupadas · máximo 2000, ordenadas por puntuación de relevancia (prioridad, campo, recencia y corroboración entre fuentes). La exportación usa estos filtros.",
                 " grouped stories · maximum 2000, sorted by relevance score (priority, match field, recency and cross-source corroboration). Export uses these filters."))
    if not rows:
        empty_state(t("No hay coincidencias para estos filtros. Si cargaste la demo, selecciona «Solo demo ficticia».", "No matches for these filters. If you loaded the demo, select ‘Fictional demo only’."), filtered=True)
        return
    stories = [story for story in correlate_alerts(rows) if story["correlated"]]
    if stories:
        st.markdown("#### " + t("Historias correlacionadas (CVE / producto / IoC compartidos)", "Correlated stories (shared CVE / product / IoC)"))
        st.caption(t("Alertas enlazadas por compartir CVE, producto afectado o IoC candidato (los enlaces solo por producto exigen fechas a 90 días o menos). La puntuación combinada parte de la mejor alerta y suma fuentes distintas, tipos de entidad compartida y severidad alta/crítica del adaptador. Compartir una entidad no prueba que sea el mismo incidente: es una ayuda de revisión.",
                     "Alerts linked by a shared CVE, affected product or candidate IoC (product-only links require dates within 90 days). The combined score starts from the best alert and adds distinct sources, shared entity types and adapter high/critical severity. Sharing an entity does not prove the same incident: it is a review aid."))
        st.dataframe([{t("Puntuación combinada", "Combined score"): story["score"]["total"],
            t("Alertas", "Alerts"): len(story["alerts"]),
            t("Fuentes", "Sources"): ", ".join(source_name(source, names) for source in story["sources"]),
            t("Entidades compartidas", "Shared entities"): ", ".join(
                f"{entity['kind']}: {entity['value']}" for entity in story["shared_entities"][:6]),
            t("Título", "Title"): story["title"],
            t("Primera", "First"): story["first_at"], t("Última", "Last"): story["last_at"]}
            for story in stories], hide_index=True, width="stretch")
        story_choice = st.selectbox(t("Abrir historia correlacionada", "Open correlated story"), range(len(stories)),
            format_func=lambda index: f"{stories[index]['score']['total']} · {stories[index]['title'][:120]}")
        story = stories[story_choice]
        st.caption(t("Desglose de puntuación combinada: ", "Combined score breakdown: ") +
                   " · ".join(f"{key} {value}" for key, value in story["score"].items()))
        st.write(t("Timeline de la historia", "Story timeline"))
        st.dataframe([{t("Fecha", "Date"): item["at"] or t("Sin fecha", "No date"),
            t("Fuente", "Source"): source_name(item["source"], names),
            t("Título", "Title"): item["title"], t("Objetivo", "Target"): item["rule_name"],
            t("Estado", "Status"): status_name(item["status"])} for item in story["timeline"]],
            hide_index=True, width="stretch")
    else:
        st.caption(t("Sin historias correlacionadas en esta selección: ninguna alerta comparte CVE, producto o IoC con otra.", "No correlated stories in this selection: no alert shares a CVE, product or IoC with another."))
    st.dataframe([{t("Puntuación", "Score"): group["score"]["total"], t("Prioridad", "Priority"): priority_name(group["rule_priority"]),
        t("Objetivo", "Target"): group["rule_name"], t("Título", "Title"): group["title"],
        t("Fuentes", "Sources"): ", ".join(source_name(source, names) for source in group["sources"]),
        t("Estado", "Status"): status_name(group["alert"]["status"]),
        t("Última observación", "Last seen"): group["alert"]["last_seen"]} for group in groups], hide_index=True, width="stretch", row_height=table_row_height(), alt=t("Tabla de coincidencias agrupadas", "Grouped matches table"))
    st.caption(t("La puntuación (0–100) ordena la revisión; no es una severidad ni confirma un incidente. El detalle y la exportación conservan cada alerta por fuente.",
                 "The score (0–100) orders review; it is not a severity and does not confirm an incident. Detail and export keep every per-source alert."))
    try:
        bundle = export_alerts(rows)
        payload = json.dumps(bundle, ensure_ascii=False, indent=2)
        load_bundle(payload)
        st.download_button(t("Exportar coincidencias a CaseHunter (JSON)", "Export matches to CaseHunter (JSON)"), payload,
                           file_name="watchhunter-bundle.json", mime="application/json", width="stretch")
        st.download_button(t("Descargar indicadores candidatos para DetectionHunter (TXT)", "Download candidate indicators for DetectionHunter (TXT)"),
                           export_indicators(rows), file_name="watchhunter-indicators.txt", mime="text/plain", width="stretch")
        st.caption(t("El bundle ya lleva CVE, productos e IoC extraídos como entidades tipadas para CaseHunter y DetectionHunter. Son candidatos sin validar: revísalos antes de usarlos.",
                     "The bundle already carries extracted CVEs, products and IoCs as typed entities for CaseHunter and DetectionHunter. They are unvalidated candidates: review them before use."))
        try:
            index_bundle(bundle)
        except (ValueError, sqlite3.Error, OSError) as error:
            st.warning(t("Índice compartido no actualizado: ", "Shared index was not updated: ") + str(error))
        render_case_handoff(bundle, key="watchhunter_filtered_case", language=st.session_state.get("ui_language", "es"))
    except ValueError as error:
        st.error(t("Exportación no disponible; reduce los filtros: ", "Export unavailable; narrow the filters: ") + str(error))
    st.divider()
    by_id = {row["alert_id"]: row for row in rows}
    selected = st.selectbox(t("Abrir detalle", "Open detail"), list(by_id), format_func=lambda value: f"#{value} · {by_id[value]['title'][:140]}")
    row = by_id[selected]
    # Source text is untrusted: plain text prevents Markdown images/links fetching
    # remote content merely because an analyst opens the detail.
    st.text(row["title"])
    if row["is_demo"]:
        st.warning(t("DEMO · datos ficticios, sin incidente real.", "DEMO · fictional data, no real incident."))
    st.text(row["summary"] or t("Sin resumen proporcionado por la fuente.", "No summary supplied by the source."))
    url = safe_web_url(row["source_url"])
    if url:
        st.link_button(t("Abrir referencia pública", "Open public reference"), url)
    st.caption(t("Fecha publicada: ", "Published: ") + (row["event_at"] or t("No disponible", "Not available")) + " · " + t("Tipo: ", "Kind: ") + row["kind"])
    st.caption(t("Puntuación de relevancia: ", "Relevance score: ") + str(row["score"]["total"]) + "/100 · " +
               t("fuentes que corroboran: ", "corroborating sources: ") + ", ".join(source_name(s, names) for s in row["corroborating_sources"]))
    st.write(t("Motivo de coincidencia", "Match explanation"))
    st.dataframe(row["matches"], hide_index=True, width="stretch")
    extracted = row.get("entities") or {}
    entity_rows = [{t("Tipo", "Type"): item["type"], t("Valor", "Value"): item["value"], t("Campo", "Field"): item["field"]}
                   for group in ("cves", "products", "indicators") for item in extracted.get(group, [])]
    st.write(t("Entidades extraídas (CVE, productos afectados e IoC candidatos)", "Extracted entities (CVEs, affected products and candidate IoCs)"))
    if entity_rows:
        st.dataframe(entity_rows, hide_index=True, width="stretch")
    else:
        st.caption(t("Sin CVE, productos ni IoC detectados en el título o resumen.", "No CVEs, products or IoCs detected in the title or summary."))
    st.caption(t("Extracción automática del texto del aviso; no valida que un indicador sea malicioso ni atribuye actividad.",
                 "Automatic extraction from advisory text; it does not validate that an indicator is malicious or attribute activity."))
    render_prior_panel(row, language=st.session_state.get("ui_language", "es"))
    new_status = st.selectbox(t("Estado de revisión", "Review status"), list(STATUSES), index=STATUSES.index(row["status"]), format_func=status_name, key=f"review-{selected}-{row['status']}")
    if st.button(t("Guardar revisión", "Save review"), type="primary"):
        store.set_status(selected, new_status)
        try:
            index_saved_alerts(store, row["source"])
        except (ValueError, sqlite3.Error, OSError) as error:
            st.warning(t("Índice compartido no actualizado: ", "Shared index was not updated: ") + str(error))
        st.session_state["watch_message"] = t("Revisión guardada.", "Review saved.")
        st.rerun()
    with st.expander(t("Trazabilidad y evidencia normalizada", "Provenance and normalized evidence")):
        st.json({"event_id": row["id"], "alert_id": row["alert_id"], "source": row["source"],
                 "first_seen": row["first_seen"], "last_seen": row["last_seen"],
                 "alert_first_seen": row["alert_first_seen"], "alert_last_seen": row["alert_last_seen"],
                 "rule": row["rule_name"], "severity": row["severity"], "evidence": row["evidence"]})


def history(store):
    st.subheader(t("Historial de consultas", "Polling history"))
    st.caption(t("Últimas 200 ejecuciones locales. «Parcial» y «Fallida» indican errores; consulta el detalle. Una ejecución interrumpida puede permanecer «En curso».", "Latest 200 local runs. ‘Partial’ and ‘Failed’ indicate errors; inspect the detail. Interrupted runs can remain ‘Running’."))
    runs = store.runs(200)
    if not runs:
        st.info(t("Todavía no se ha consultado ninguna fuente.", "No sources have been polled yet."))
    for run in runs:
        label = f"#{run['id']} · {run['started_at']} · {run['mode'].upper()} · {run_name(run['status'])}"
        with st.expander(label, expanded=run == runs[0]):
            st.write(f"{run['events_seen']} " + t("registros recibidos", "records received") + f" · {run['events_new']} " + t("eventos nuevos", "new events") + f" · {run['alerts_new']} " + t("alertas nuevas", "new alerts"))
            st.caption(t("Finalizó: ", "Finished: ") + (run["finished_at"] or "—"))
            for result in run["results"]:
                if result["status"] == "error":
                    st.error(source_name(result["source"]) + " · " + result["error"])
                else:
                    st.write("✅ " + source_name(result["source"]) + f" · {result['records']} " + t("registros", "records") + f" · {result['seconds']} s")
            with st.expander(t("JSON de ejecución", "Run JSON")):
                st.json(run["results"])


def sources_page(store):
    st.subheader(t("Fuentes y alcance", "Sources and coverage"))
    last = {}
    for run in store.runs(200):
        for result in run["results"]:
            last.setdefault(result["source"], result)
    for source in SOURCES:
        with st.container(border=True):
            st.markdown("#### " + source.name + (t(" · opt-in", " · opt-in") if source.opt_in else ""))
            st.write(t(source.scope_es, source.scope_en))
            st.link_button(t("Endpoint público fijo", "Fixed public endpoint"), source.url)
            result = last.get(source.id)
            if result:
                (st.error if result["status"] == "error" else st.caption)(t("Último intento: ", "Last attempt: ") + result["at"] + " · " + (result.get("error") or f"{result['records']} " + t("registros", "records")))
            else:
                st.caption(t("Sin consultar · no se comprueba al abrir", "Never polled · not checked on startup"))
    st.markdown("#### " + t("Feeds propios RSS/Atom", "Custom RSS/Atom feeds"))
    st.write(t(f"Añade hasta {MAX_USER_FEEDS} feeds HTTPS de tu elección. Se consultan solo cuando los seleccionas en Resumen o los programas; máximo {MAX_FEED_ENTRIES} entradas y 2 MiB por feed, timeout 5/15 s y 2 redirecciones revalidadas. Se bloquean localhost y hosts que resuelvan a direcciones privadas o no públicas (SSRF). El contenido es no confiable y requiere corroboración.",
               f"Add up to {MAX_USER_FEEDS} HTTPS feeds of your choice. They are polled only when selected in Overview or scheduled; at most {MAX_FEED_ENTRIES} entries and 2 MiB per feed, 5/15 s timeout and 2 revalidated redirects. Localhost and hosts resolving to private or non-public addresses are blocked (SSRF). Content is untrusted and requires corroboration."))
    with st.form("add_feed", clear_on_submit=True):
        feed_name = st.text_input(t("Nombre del feed", "Feed name"), max_chars=100, placeholder="Vendor advisories")
        feed_url = st.text_input(t("URL HTTPS del feed RSS/Atom", "HTTPS RSS/Atom feed URL"), placeholder="https://example.org/advisories.xml")
        if st.form_submit_button(t("Añadir feed", "Add feed"), type="primary"):
            try:
                store.add_feed(feed_name, feed_url)
                st.session_state["watch_message"] = t("Feed guardado. Selecciónalo en Resumen para consultarlo.", "Feed saved. Select it in Overview to poll it.")
                st.rerun()
            except (ValueError, sqlite3.IntegrityError) as error:
                st.error(t("No se pudo guardar el feed: ", "Could not save feed: ") + str(error))
    feeds = store.feeds()
    if not feeds:
        st.info(t("Todavía no hay feeds propios.", "No custom feeds yet."))
    for feed in feeds:
        with st.container(border=True):
            st.markdown("#### " + ("🟢 " if feed["enabled"] else "⚪ ") + feed["name"])
            st.caption(feed["url"] + " · " + t("Creado: ", "Created: ") + feed["created_at"])
            columns = st.columns([1, 2, 1])
            with columns[0]:
                if st.button(t("Desactivar", "Deactivate") if feed["enabled"] else t("Activar", "Activate"), key=f"feed-enable-{feed['id']}"):
                    store.set_feed_enabled(feed["id"], not feed["enabled"])
                    st.rerun()
            with columns[1]:
                confirmed = st.checkbox(t("Confirmo borrar la definición del feed", "Confirm deleting this feed definition"), key=f"feed-delete-confirm-{feed['id']}")
            with columns[2]:
                if st.button(t("Borrar", "Delete"), key=f"feed-delete-{feed['id']}", disabled=not confirmed):
                    store.delete_feed(feed["id"])
                    st.rerun()
            result = last.get(feed_source_id(feed["id"]))
            if result:
                (st.error if result["status"] == "error" else st.caption)(t("Último intento: ", "Last attempt: ") + result["at"] + " · " + (result.get("error") or f"{result['records']} " + t("registros", "records")))
            st.caption(t("Borrar o desactivar no elimina eventos ni alertas ya guardados.", "Deleting or deactivating does not remove stored events or alerts."))
    with st.expander(t("Interpretar las coincidencias", "Interpreting matches")):
        st.write(t("Las menciones de víctimas son afirmaciones de terceros sin verificar. KEV refleja explotación conocida y no detecta activos vulnerables en tu red. Las menciones necesitan validación antes de considerarlas un incidente propio.", "Victim mentions are unverified third-party claims. KEV reflects known exploitation and does not detect vulnerable assets in your network. Mentions need validation before treating them as your own incident."))
    st.markdown("#### " + t("Recogida programada", "Scheduled collection"))
    st.write(t("Desde Resumen puedes iniciar, detener y revisar el proceso independiente de vigilancia. También puedes controlarlo por CLI. No se inicia automáticamente al abrir la interfaz.", "From Overview, start, stop and inspect the detached monitoring process. You can also control it with the CLI. Opening the UI does not start it automatically."))
    st.code('.\\.venv\\Scripts\\python.exe -m watchhunter.scheduler status', language="powershell")
    st.code('.\\.venv\\Scripts\\python.exe .\\collector.py --loop --interval 1800', language="powershell")
    st.code('.\\.venv\\Scripts\\python.exe .\\collector.py --once', language="powershell")
    st.caption(t("Base local: ", "Local database: ") + str(store.path))
    with st.expander(t("Límites de recogida", "Collection limits")):
        st.write(t("Solo endpoints HTTPS fijos, TLS verificado, tiempo de conexión 5 s y lectura 25 s por operación, máximo 8 MiB por respuesta, RSS limitado a 1000 entradas y Ransomwhere a los primeros 100 registros. Máximo 2 redirecciones HTTPS a hosts oficiales permitidos; DTD/ENTITY rechazadas. Los feeds propios tienen límites más estrictos (2 MiB, 200 entradas, solo HTTPS público, SSRF bloqueado). Las fuentes pueden cambiar o quedar inaccesibles; se registra el error sin simular datos.", "Fixed HTTPS endpoints only, verified TLS, 5 s connection and 25 s read-operation timeout, 8 MiB response cap, RSS limited to 1000 entries and Ransomwhere to the first 100 returned records. At most 2 HTTPS redirects to allowlisted official hosts; DTD/ENTITY declarations rejected. Custom feeds have stricter limits (2 MiB, 200 entries, public HTTPS only, SSRF blocked). Sources may change or become unavailable; failures are logged without simulated results."))


def main():
    setup_page("WatchHunter", "Vigilancia pública y coincidencias locales · Public monitoring and local matching", "📡")
    render_ui_preferences()
    store = Store()
    navigation = st.sidebar.radio(t("Espacio de trabajo", "Workspace"), ["overview", "targets", "news", "runs", "sources"],
        format_func=lambda value: {"overview": t("Resumen", "Overview"), "targets": t("Objetivos", "Targets"),
                                  "news": t("Novedades", "Updates"), "runs": t("Ejecuciones", "Runs"), "sources": t("Fuentes y alcance", "Sources and coverage")}[value])
    st.sidebar.caption(t("Los datos se guardan en este equipo. No hay consultas de red al abrir la aplicación.", "Data is saved on this computer. Opening the application makes no network requests."))
    flash()
    {"overview": overview, "targets": targets, "news": news, "runs": history, "sources": sources_page}[navigation](store)


    render_brand_footer("WatchHunter")


if __name__ == "__main__":
    main()
