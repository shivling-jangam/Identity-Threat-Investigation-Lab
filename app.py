from pathlib import Path
import json

import pandas as pd
import streamlit as st

from identity_lab.event_loader import load_events
from identity_lab.detector import run_detections
from identity_lab.correlator import correlate_findings
from identity_lab.mitre_mapping import enrich_findings


BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "data" / "raw" / "identity_events.json"
REPORTS_DIR = BASE_DIR / "reports"

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


st.set_page_config(
    page_title="Identity Threat Investigation Lab",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


st.markdown("""
<style>
.main {
    background-color: #0e1117;
}
[data-testid="stMetric"] {
    background-color: #171d29;
    padding: 18px;
    border-radius: 10px;
    border: 1px solid #263247;
}
h1, h2, h3 {
    color: #e6edf3;
}
</style>
""", unsafe_allow_html=True)


@st.cache_data(show_spinner="Analyzing identity events...")
def load_dashboard_data():
    events = load_events(str(DATASET_PATH))
    raw_findings = run_detections(events)
    findings = enrich_findings(raw_findings)
    cases = correlate_findings(findings)

    return events, findings, cases


st.sidebar.title("🛡️ Identity SOC")
st.sidebar.caption("Security Operations Dashboard")

if st.sidebar.button("🔄 Refresh dashboard"):
    st.cache_data.clear()
    st.rerun()

try:
    events, findings, cases = load_dashboard_data()
except Exception as error:
    st.error(f"Unable to load dashboard data: {error}")
    st.stop()


st.title("🛡️ Identity Threat Investigation Lab")
st.caption(
    "SOC Analyst Dashboard | Entra ID | Active Directory | Microsoft 365"
)

st.warning(
    "TRAINING ENVIRONMENT: This dashboard uses synthetic laboratory "
    "events. It does not display live Microsoft tenant telemetry."
)

# Sidebar filters
st.sidebar.divider()
st.sidebar.subheader("Alert Filters")

selected_severities = st.sidebar.multiselect(
    "Select severity",
    SEVERITY_ORDER,
    default=SEVERITY_ORDER,
)

visible_findings = [
    finding for finding in findings
    if finding["severity"] in selected_severities
]

visible_cases = [
    case for case in cases
    if case["severity"] in selected_severities
]


# KPI section
st.subheader("Security Overview")

col1, col2, col3, col4 = st.columns(4)

with col1:
    st.metric("Total Events", len(events))

with col2:
    st.metric("Total Alerts", len(findings))

with col3:
    st.metric("Investigation Cases", len(cases))

with col4:
    critical_count = sum(
        case["severity"] == "CRITICAL" for case in cases
    )
    st.metric("Critical Cases", critical_count)


# Dashboard tabs
overview_tab, alerts_tab, cases_tab, mitre_tab, reports_tab = st.tabs(
    [
        "📊 Overview",
        "🚨 Alerts",
        "🔎 Investigations",
        "🎯 MITRE ATT&CK",
        "📁 Reports",
    ]
)


# OVERVIEW
with overview_tab:
    st.subheader("Alert Severity Distribution")

    left, right = st.columns(2)

    with left:
        severity_counts = pd.Series(
            [finding["severity"] for finding in findings]
        ).value_counts().reindex(SEVERITY_ORDER, fill_value=0)

        st.bar_chart(severity_counts)

    with right:
        source_counts = pd.Series(
            [event["source"] for event in events]
        ).value_counts()

        st.subheader("Events by Source")
        st.bar_chart(source_counts)

    st.subheader("Recent Security Findings")

    if visible_findings:
        recent = sorted(
            visible_findings,
            key=lambda item: item["timestamp"],
            reverse=True,
        )

        recent_data = [
            {
                "Rule": item["rule_id"],
                "Severity": item["severity"],
                "User": item["user"],
                "Source IP": item["source_ip"],
                "Description": item["description"],
            }
            for item in recent
        ]

        st.dataframe(
            pd.DataFrame(recent_data),
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No alerts match the selected severity filters.")


# ALERTS
with alerts_tab:
    st.subheader("Identity Threat Alerts")

    if visible_findings:
        alert_data = [
            {
                "Rule ID": item["rule_id"],
                "Severity": item["severity"],
                "User": item["user"],
                "Source IP": item["source_ip"],
                "Description": item["description"],
                "Evidence": ", ".join(item["event_ids"]),
                "MITRE": item["mitre"]["technique_id"],
            }
            for item in visible_findings
        ]

        st.dataframe(
            pd.DataFrame(alert_data),
            width="stretch",
            hide_index=True,
        )

        selected_rule = st.selectbox(
            "Inspect detection rule",
            sorted(set(item["rule_id"] for item in visible_findings)),
        )

        for item in visible_findings:
            if item["rule_id"] == selected_rule:
                st.markdown(f"### {item['rule_id']} — {item['severity']}")
                st.write(item["description"])
                st.write("User:", item["user"])
                st.write("Source IP:", item["source_ip"])
                st.write("Evidence:", ", ".join(item["event_ids"]))
                st.json(item["mitre"])
                break
    else:
        st.info("No alerts match the selected filters.")


# INVESTIGATIONS
with cases_tab:
    st.subheader("Identity Investigation Cases")

    if visible_cases:
        case_data = [
            {
                "Case ID": case["case_id"],
                "User": case["user"],
                "Severity": case["severity"],
                "Source IP": case["source_ip"],
                "Related Alerts": case["alert_count"],
                "Status": case["status"],
            }
            for case in visible_cases
        ]

        st.dataframe(
            pd.DataFrame(case_data),
            width="stretch",
            hide_index=True,
        )

        selected_case_id = st.selectbox(
            "Select an investigation case",
            [case["case_id"] for case in visible_cases],
        )

        selected_case = next(
            case for case in visible_cases
            if case["case_id"] == selected_case_id
        )

        st.markdown(f"### Case: {selected_case['case_id']}")

        c1, c2, c3 = st.columns(3)

        c1.metric("Severity", selected_case["severity"])
        c2.metric("Related Alerts", selected_case["alert_count"])
        c3.metric("Status", selected_case["status"])

        st.write("User:", selected_case["user"])
        st.write("Source IP:", selected_case["source_ip"])
        st.write("Detection Rules:", ", ".join(selected_case["rule_ids"]))
        st.write(
            "Evidence Event IDs:",
            ", ".join(selected_case["evidence_event_ids"]),
        )
        st.write("First Alert:", selected_case["first_alert_at"])
        st.write("Last Alert:", selected_case["last_alert_at"])

    else:
        st.info("No investigation cases match the selected filters.")


# MITRE ATT&CK
with mitre_tab:
    st.subheader("MITRE ATT&CK Technique Mapping")

    mitre_data = [
        {
            "Rule": item["rule_id"],
            "Technique ID": item["mitre"]["technique_id"],
            "Technique": item["mitre"]["technique_name"],
            "Tactic": item["mitre"]["tactic"],
            "Confidence": item["mitre"]["confidence"],
            "Rationale": item["mitre"]["rationale"],
        }
        for item in visible_findings
    ]

    if mitre_data:
        st.dataframe(
            pd.DataFrame(mitre_data),
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No MITRE mappings available for the selected filters.")


# REPORTS
with reports_tab:
    st.subheader("Investigation Reports")

    report_files = sorted(REPORTS_DIR.glob("IDENTITY-*.json"))

    if report_files:
        report_names = [file.name for file in report_files]

        selected_report = st.selectbox(
            "Select investigation report",
            report_names,
        )

        report_path = REPORTS_DIR / selected_report

        with report_path.open("r", encoding="utf-8") as file:
            report = json.load(file)

        st.json(report)

        st.download_button(
            label="⬇️ Download JSON Report",
            data=json.dumps(report, indent=4),
            file_name=selected_report,
            mime="application/json",
        )

    else:
        st.info(
            "No reports found. Generate them using: "
            "python -m identity_lab.report_generator"
        )


# RAW EVENTS
with st.expander("View Raw Identity Events"):
    st.dataframe(
        pd.DataFrame(events),
        width="stretch",
        hide_index=True,
    )


st.divider()

st.caption(
    "Identity Threat Investigation Lab | Python + Streamlit | "
    "Synthetic Security Data | SOC Analyst Portfolio Project"
)
