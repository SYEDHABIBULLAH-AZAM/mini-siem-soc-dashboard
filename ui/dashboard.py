"""Streamlit views for the local SOC dashboard."""

import sqlite3
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from html import escape
from math import ceil
from pathlib import Path
from tempfile import TemporaryDirectory

import plotly.graph_objects as go
import streamlit as st

from detection.engine import StoredEvent, ThreatDetectionEngine
from ingestion.logs import ingest_file
from storage.sqlite import Alert, SQLiteStore
from storage.windows import WindowsMonitorStatus, WindowsSnapshot

DEMO_DATA = "Demo Data"
WINDOWS_DATA = "Local Windows Data"

SEVERITY_COLORS = {
    "critical": "#ff536f",
    "high": "#ff8298",
    "medium": "#ffc575",
    "low": "#51d9bb",
}
SEVERITY_MARKS = {"critical": "🟣", "high": "🔴", "medium": "🟠", "low": "🟢"}
SAMPLE_DIR = Path(__file__).resolve().parents[1] / "sample_data"

STYLE = Path(__file__).with_name("soc.css")


def _timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _rule_name(alert: Alert) -> str:
    return alert.rule.replace("_", " ").title()


def _severity_pill(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity.lower(), "#b2c4dc")
    return (f'<span class="soc-severity" style="color:{color}">'
            f'<span class="soc-dot" aria-hidden="true"></span>{escape(severity.title())}</span>')


def _empty(message: str) -> None:
    st.html(f'<div class="soc-empty">{escape(message)}</div>')


def _event_table(
    store: SQLiteStore, events: list[StoredEvent], snapshot: WindowsSnapshot | None = None
) -> None:
    event_ids = [event_id for event_id, _ in events]
    sample_ids = store.sample_event_ids(event_ids) if snapshot is None else set()
    details = snapshot.event_details(event_ids) if snapshot is not None else {}
    rows = []
    for event_id, event in events:
        row = {
            "Event ID": event_id,
            "Timestamp (UTC)": _timestamp(event.timestamp),
            "Source": event.source,
            "Event type": event.event_type,
            "Username": event.username,
            "Source IP": event.source_ip,
            "Hostname": event.hostname,
            "Outcome": event.outcome,
        }
        if snapshot is not None:
            metadata = details.get(event_id)
            row.update({
                "Windows event ID": metadata.event_id if metadata else None,
                "Record ID": metadata.record_id if metadata else None,
                "Logon type": metadata.logon_type if metadata else None,
            })
        else:
            row["Data origin"] = "Bundled sample" if event_id in sample_ids else "Unclassified"
        rows.append(row)
    columns = {
        "Event ID": st.column_config.NumberColumn(width=65, format="%d"),
        "Timestamp (UTC)": st.column_config.TextColumn(width=170, pinned=True),
        "Source": st.column_config.TextColumn(width=120),
        "Event type": st.column_config.TextColumn(width=85),
        "Username": st.column_config.TextColumn(width=120),
        "Source IP": st.column_config.TextColumn(width=135),
        "Hostname": st.column_config.TextColumn(width=125),
        "Outcome": st.column_config.TextColumn(width=75),
    }
    if snapshot is not None:
        columns.update({
            "Windows event ID": st.column_config.NumberColumn(width=140, format="%d"),
            "Record ID": st.column_config.NumberColumn(width=120, format="%d"),
            "Logon type": st.column_config.NumberColumn(width=100, format="%d"),
        })
    else:
        columns["Data origin"] = st.column_config.TextColumn(width=115)
    st.dataframe(
        rows,
        hide_index=True,
        width="stretch",
        column_config=columns,
        height=min(425, 36 + len(rows) * 35),
    )


def _chart(figure: go.Figure, *, key: str) -> None:
    figure.update_layout(
        template="plotly_dark",
        height=302,
        margin=dict(l=12, r=14, t=14, b=8),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#b4c4da", family="system-ui, sans-serif", size=11),
        legend=dict(orientation="h", yanchor="top", y=-.22, x=0),
        hoverlabel=dict(bgcolor="#142235", bordercolor="#314861", font_color="#edf5ff"),
        uirevision=key,
    )
    st.plotly_chart(
        figure, key=key, theme=None, width="stretch",
        config={"displaylogo": False, "modeBarButtonsToRemove": ["lasso2d", "select2d"]},
    )


def _activity_chart(buckets: list[tuple[str, int, int, int]], *, hourly: bool) -> go.Figure:
    dates = [datetime.fromisoformat(row[0]).replace(tzinfo=timezone.utc) for row in buckets]
    span = timedelta(hours=1) if hourly else timedelta(days=1)
    tick_format = "%d %b %y<br>%H:%M" if hourly else "%d %b %Y"
    hover_format = "%d %b %Y, %H:%M" if hourly else "%d %b %Y"
    span_ms = span / timedelta(milliseconds=1)
    figure = go.Figure()
    for index, name, color in (
        (1, "Successful logins", "#46d9c1"),
        (2, "Failed logins", "#ff8298"),
        (3, "Other events", "#7399c7"),
    ):
        figure.add_bar(
            name=name, x=dates, y=[row[index] for row in buckets], width=.67 * span_ms,
            marker_color=color, hovertemplate="%{y:,}<extra>%{fullData.name}</extra>",
        )
    figure.update_layout(
        barmode="stack", hovermode="x unified", bargap=.2,
        legend=dict(y=-.26),
    )
    # Date ticks advance by whole UTC buckets, so one label cannot repeat for
    # multiple ticks inside a single hour or day.
    periods = (dates[-1] - dates[0]) / span
    figure.update_xaxes(
        type="date", tickformat=tick_format, hoverformat=f"{hover_format} UTC", showgrid=False,
        tickmode="linear", tick0=dates[0], dtick=max(1, ceil(periods / 5)) * span_ms,
        automargin=True, ticklabeloverflow="hide past domain",
    )
    if len(dates) == 1:
        figure.update_xaxes(
            tickmode="array", tickvals=dates, ticktext=[dates[0].strftime(tick_format)],
            range=[dates[0] - span, dates[0] + span],
        )
    peak = max(sum(row[1:]) for row in buckets)
    figure.update_yaxes(
        rangemode="tozero", gridcolor="#25364b", zeroline=False, tickformat=",d",
        dtick=max(1, ceil(peak / 5)), automargin=True,
    )
    return figure


def _severity_chart(counts: dict[str, int]) -> go.Figure:
    levels = [key for key in SEVERITY_COLORS if key in counts]
    levels.extend(sorted(counts.keys() - SEVERITY_COLORS.keys()))
    figure = go.Figure(go.Pie(
        labels=[level.title() for level in levels], values=[counts[level] for level in levels],
        hole=.73, sort=False, direction="clockwise", textinfo="none",
        marker=dict(colors=[SEVERITY_COLORS.get(level, "#91a5c1") for level in levels],
                    line=dict(color="#101a28", width=3)),
        hovertemplate="%{label}<br>%{value:,} alerts (%{percent})<extra></extra>",
    ))
    figure.add_annotation(
        text=f"<b>{sum(counts.values()):,}</b><br><span style='font-size:12px'>Alerts</span>",
        x=.5, y=.5, showarrow=False, font=dict(size=25, color="#edf5ff"),
    )
    return figure


def _overview(store: SQLiteStore, snapshot: WindowsSnapshot | None) -> None:
    total, failures, ips, samples = store.event_kpis()
    alert_counts = dict(store.alert_totals_by_severity())
    if snapshot is None:
        st.caption(f"{samples:,} tagged sample events · UTC" if samples else "Stored file imports · UTC")
    metrics = (
        ("Total events", total, "", "≋"),
        ("Total alerts", sum(alert_counts.values()), "teal", "⚑"),
        ("High-severity alerts", alert_counts.get("high", 0), "high", "!"),
        ("Failed logins", failures, "failures", "×"),
        ("Unique source IPs", ips, "teal", "⌘"),
    )
    cards = "".join(
        f'<div class="soc-kpi {accent}"><div class="soc-kpi-label">{label}</div>'
        f'<span class="soc-icon" aria-hidden="true">{icon}</span>'
        f'<div class="soc-kpi-value">{count:,}</div></div>'
        for label, count, accent, icon in metrics
    )
    st.markdown(f'<div class="soc-kpis">{cards}</div>', unsafe_allow_html=True)

    timeline, severity = st.columns([7, 4], gap="medium")
    with timeline, st.container(border=True, key="soc_panel_activity"):
        st.subheader("Authentication activity", anchor=False)
        interval = st.radio(
            "Time interval (UTC)", ["Hourly", "Daily"], index=1, horizontal=True,
            key="activity_interval",
        )
        hourly = interval == "Hourly"
        buckets = store.authentication_activity(hourly=hourly)
        if buckets:
            _chart(_activity_chart(buckets, hourly=hourly), key=f"activity_{interval.lower()}")
        else:
            _empty("Import a log file to see activity." if snapshot is None
                   else "The local Windows database contains no events.")
    with severity, st.container(border=True, key="soc_panel_severity"):
        st.subheader("Threat severity", anchor=False)
        st.caption("Distribution across stored alerts")
        if alert_counts:
            _chart(_severity_chart(alert_counts), key="severity_distribution")
        else:
            _empty("No alerts have been recorded.")

    recent, sources = st.columns([7, 4], gap="medium")
    with recent, st.container(border=True, key="soc_panel_recent"):
        st.subheader("Recent security alerts", anchor=False)
        alerts = store.list_alerts(limit=5)
        if alerts:
            rows = []
            for alert_id, alert in alerts:
                color = SEVERITY_COLORS.get(alert.severity.lower(), "#91a5c1")
                origin = f" · {escape(alert.source_ip)}" if alert.source_ip else ""
                rows.append(
                    f'<div class="soc-alert" style="--item-color:{color}">'
                    f'<div class="soc-alert-line"><strong>{escape(_rule_name(alert))}</strong>'
                    f'{_severity_pill(alert.severity)}</div>'
                    f'<div class="soc-meta soc-mono">{_timestamp(alert.timestamp)} UTC'
                    f'{origin} · #{alert_id} · {escape(alert.status)}</div></div>'
                )
            st.html(f'<div class="soc-timeline">{"".join(rows)}</div>')
        else:
            _empty("No recent alerts.")
    with sources, st.container(border=True, key="soc_panel_sources"):
        st.subheader("Suspicious source IPs", anchor=False)
        st.caption("Ranked by linked alerts")
        ranked = store.top_alert_ips()
        if ranked:
            peak = ranked[0][1]
            items = []
            for ip, count, high in ranked:
                suffix = "alert" if count == 1 else "alerts"
                items.append(
                    f'<div class="soc-rank"><div class="soc-rank-line">'
                    f'<strong class="soc-mono">{escape(ip)}</strong><strong>{count:,} {suffix}</strong></div>'
                    f'<div class="soc-rank-track" aria-hidden="true">'
                    f'<div class="soc-rank-fill" style="width:{count / peak:.2%}"></div></div>'
                    f'<div class="soc-meta">{high:,} high severity</div></div>'
                )
            st.html("".join(items))
        else:
            _empty("No alerts have an associated source IP.")

    with st.container(border=True, key="soc_panel_timeline"):
        st.subheader("Latest event activity", anchor=False)
        events = store.list_events(limit=5)
        if events:
            timeline_rows = []
            for _, event in events:
                color = {"failure": "#ff8298", "success": "#46d9c1"}.get(
                    event.outcome.casefold(), "#7399c7"
                )
                label = f"{event.event_type.replace('_', ' ').title()} · {event.outcome.title()}"
                details = " · ".join(value for value in (
                    event.username, event.source_ip, event.hostname or event.source,
                ) if value)
                timeline_rows.append(
                    f'<div class="soc-alert" style="--item-color:{color}"><div class="soc-alert-line">'
                    f'<strong>{escape(label)}</strong><span class="soc-meta soc-mono">'
                    f'{_timestamp(event.timestamp)} UTC</span></div>'
                    f'<div class="soc-meta">{escape(details)}</div></div>'
                )
            st.html(f'<div class="soc-timeline">{"".join(timeline_rows)}</div>')
        else:
            _empty("No recent activity.")


def _alerts(store: SQLiteStore, snapshot: WindowsSnapshot | None) -> None:
    with st.container(border=True, key="soc_panel_alert_filters"):
        severity_column, status_column = st.columns(2, gap="medium")
        severity = severity_column.selectbox("Severity", [None, "Critical", "High", "Medium", "Low"],
                                             format_func=lambda value: value or "All severities")
        status = status_column.selectbox("Status", [None, "Open", "Investigating", "Closed"],
                                         format_func=lambda value: value or "All statuses")
    alerts = dict(store.list_alerts(severity=severity, status=status, limit=200))
    if not alerts:
        _empty("No alerts match these filters.")
        return
    count = f"{len(alerts):,} matching alerts" if len(alerts) < 200 else "Showing 200 newest matching alerts"
    st.caption(count)
    st.dataframe(
        [
            {
                "Alert ID": alert_id, "Timestamp (UTC)": _timestamp(alert.timestamp),
                "Rule": _rule_name(alert),
                "Severity": f"{SEVERITY_MARKS.get(alert.severity.lower(), '⚪')} {alert.severity.title()}",
                "Status": alert.status, "Accounts": ", ".join(alert.usernames),
                "Source IP": alert.source_ip,
            }
            for alert_id, alert in alerts.items()
        ],
        hide_index=True,
        width="stretch",
        column_config={
            "Alert ID": st.column_config.NumberColumn(width="small", format="%d"),
            "Timestamp (UTC)": st.column_config.TextColumn(width=185, pinned=True),
            "Rule": st.column_config.TextColumn(width=225),
            "Severity": st.column_config.TextColumn(width=110),
            "Status": st.column_config.TextColumn(width=105),
            "Accounts": st.column_config.TextColumn(width=170),
            "Source IP": st.column_config.TextColumn(width=155),
        },
    )
    with st.container(border=True, key="soc_panel_evidence"):
        st.subheader("Alert investigation", anchor=False)
        alert_id = st.selectbox(
            "Inspect alert", list(alerts),
            format_func=lambda value: f"#{value} · {_rule_name(alerts[value])}",
        )
        alert = alerts[alert_id]
        meta = f"{_timestamp(alert.timestamp)} UTC · {alert.status}"
        if alert.source_ip:
            meta += f" · {alert.source_ip}"
        st.html(f'<div class="soc-evidence">{_severity_pill(alert.severity)}'
                f'<span class="soc-meta soc-mono">{escape(meta)}</span></div>')
        st.text(alert.message)
        evidence = store.list_alert_evidence(alert_id)
        if evidence:
            st.caption(f"{len(evidence)} linked evidence events")
            _event_table(store, evidence, snapshot)
        else:
            _empty("This alert has no linked events.")


def _event_explorer(store: SQLiteStore, snapshot: WindowsSnapshot | None) -> None:
    with st.container(border=True, key="soc_panel_event_filters"):
        query_column, limit_column = st.columns([3, 1], gap="medium")
        search = query_column.text_input("Search events", placeholder="Username, IP, hostname, or outcome")
        limit = limit_column.selectbox("Maximum results", [100, 250, 500], index=1)
    events = store.list_events(search=search, limit=limit + 1)
    if not events:
        _empty("No events match your search." if search else "No stored events yet.")
        return
    st.caption(f"Showing {min(len(events), limit):,} newest matches"
               f"{'. Refine your search for more specific results.' if len(events) > limit else '.'}")
    _event_table(store, events[:limit], snapshot)


def _ingestion(store: SQLiteStore) -> None:
    import_column, details_column = st.columns([7, 4], gap="medium")
    with import_column, st.form("log_import"):
        st.subheader("Import security logs", anchor=False)
        upload = st.file_uploader("Security log file", type=["csv", "jsonl", "ndjson"],
                                  label_visibility="collapsed")
        submitted = st.form_submit_button("Import and scan", type="primary")
    with details_column, st.container(border=True, key="soc_panel_ingestion_details"):
        st.subheader("Import requirements", anchor=False)
        st.text("CSV, JSON Lines, or NDJSON · UTF-8")
        st.caption("Use timestamps with a timezone. Accepted events are stored in the local Demo Data database.")
    if not submitted:
        return
    if upload is None:
        st.info("Choose a log file to import.")
        return
    try:
        with TemporaryDirectory() as directory:
            contents = upload.getvalue()
            suffix = Path(upload.name).suffix.lower()
            path = Path(directory) / ("upload" + suffix)
            path.write_bytes(contents)
            result = ingest_file(path)
        sample = any(
            candidate.read_bytes() == contents
            for candidate in SAMPLE_DIR.glob(f"*{suffix}")
            if candidate.is_file()
        )
    except (OSError, ValueError):
        st.error("The file could not be read. Check its format, encoding, and CSV headers.")
        return

    left, right = st.columns(2)
    left.metric("Accepted records", result.accepted_count)
    right.metric("Rejected records", result.rejected_count)
    if result.rejections:
        st.dataframe(
            [{"Line": item.line_number, "Reason": item.reason} for item in result.rejections],
            hide_index=True,
            width="stretch",
        )
    if result.events:
        with st.spinner("Saving events and running detection…"):
            try:
                imported = store.import_events(
                    sha256(contents).hexdigest(), result.events, sample=sample
                )
            except sqlite3.Error:
                st.error("The database could not save this upload.")
                return
            try:
                ThreatDetectionEngine().detect_and_store(store, store.list_events(limit=None))
            except sqlite3.Error:
                st.warning("The events were saved, but the alert scan did not finish.")
                return
        if imported:
            origin = "bundled sample" if sample else "imported"
            st.success(f"Saved {result.accepted_count:,} {origin} events and completed the alert scan.")
        else:
            st.info("This file was already imported. The alert scan was refreshed.")


PAGES = {
    "Overview": ("◈", "Security overview", "Monitor authentication activity and detected threats."),
    "Alerts": ("⚑", "Alert queue", "Filter findings and review the events behind each alert."),
    "Event Explorer": ("⌕", "Event explorer", "Search normalized security events and inspect their fields."),
    "Ingestion": ("⇪", "Log ingestion", "Import and validate authentication logs for analysis."),
}


def render_sidebar() -> tuple[str, str]:
    st.html(STYLE)
    st.sidebar.html(
        '<div class="soc-brand"><span class="soc-brand-mark" aria-hidden="true">◈</span>'
        '<div><div class="soc-brand-name">Mini SIEM</div>'
        '<div class="soc-brand-label">Security Operations Center</div></div></div>'
    )
    source = st.sidebar.selectbox("Data source", [DEMO_DATA, WINDOWS_DATA], key="soc_source")
    page = st.sidebar.radio(
        "Navigation", list(PAGES), format_func=lambda name: f"{PAGES[name][0]}   {name}",
        key="soc_navigation",
    )
    st.sidebar.divider()
    scope = "Private Windows view · UTC" if source == WINDOWS_DATA else "Demo workspace · UTC"
    st.sidebar.html(
        f'<span class="soc-scope"><span class="soc-dot" aria-hidden="true"></span>{scope}</span>'
    )
    _, title, subtitle = PAGES[page]
    st.title(title, anchor=False)
    st.caption(subtitle)
    return source, page


def _monitor_panel(collected_at: datetime | None, status: WindowsMonitorStatus | None) -> None:
    state = status.display_state() if status else "stopped"
    stale = status is not None and status.state != "stopped" and not status.is_recent()
    status_style = "stale" if stale and state == "stopped" else state
    status_text = f"Collector {state}" if status else "Collector stopped · Manual snapshots"
    heartbeat = _timestamp(status.heartbeat_at) + " UTC" if status else "Unavailable"
    latest = _timestamp(collected_at) + " UTC" if collected_at else "Unavailable"
    interval = f"{status.interval_seconds} s" if status else "Manual"
    st.html(
        f'<div class="soc-pulse" aria-label="Local Windows collector status">'
        f'<div><div class="soc-status-label">Local Windows Data</div>'
        f'<div class="soc-status-value soc-{status_style}">'
        f'<span class="soc-dot" aria-hidden="true"></span>{status_text}</div></div>'
        f'<div><div class="soc-status-label">Last heartbeat</div>'
        f'<div class="soc-status-value soc-mono">{heartbeat}</div></div>'
        f'<div><div class="soc-status-label">Last successful collection</div>'
        f'<div class="soc-status-value soc-mono">{latest}</div></div>'
        f'<div><div class="soc-status-label">Poll interval</div>'
        f'<div class="soc-status-value soc-mono">{interval}</div></div></div>'
    )
    if stale:
        st.warning("The collector heartbeat is stale.")
    if status and status.error:
        st.warning(status.error)


def render_dashboard(
    store: SQLiteStore, page: str, snapshot: WindowsSnapshot | None = None,
    *, public_demo: bool = False,
) -> None:
    if public_demo:
        st.caption("Public demo · Bundled synthetic logs only")
    if snapshot is not None:
        _monitor_panel(snapshot.latest_collection(), snapshot.monitor_status())

    if page == "Ingestion":
        if public_demo:
            st.info("The public demo uses bundled sample logs. File uploads are available in local sessions.")
        elif snapshot is None:
            _ingestion(store)
        else:
            st.info("Run the monitor in its own PowerShell window. File uploads go to Demo Data.")
            st.code(r".\.ven\Scripts\python.exe -B -m ingestion.windows_monitor --interval 30",
                    language="powershell")
        return

    views = {"Overview": _overview, "Alerts": _alerts, "Event Explorer": _event_explorer}
    views[page](store, snapshot)
