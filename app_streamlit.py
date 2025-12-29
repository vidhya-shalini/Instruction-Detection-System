import os
import subprocess
import pandas as pd
import streamlit as st

# =============================================
# BASIC CONFIG
# =============================================
st.set_page_config(
    page_title="ML-IDS Dashboard",
    layout="centered",
    page_icon="🚨",
)

st.markdown(
    """
    <style>
    /* Main app and sidebar background: dark navy */
    .stApp {
        background-color: #020617;
    }
    section[data-testid="stSidebar"] {
        background-color: #020617;
    }

    /* Center block width + spacing */
    .block-container {
        padding-top: 1rem;
        padding-bottom: 1rem;
        max-width: 1100px;
    }

    /* Sidebar text: light */
    section[data-testid="stSidebar"] * {
        color: #e5e7eb !important;
    }

    /* Main text: light */
    .stMarkdown, .stText, .stHeader, .stSubheader, .stCaption,
    label, p, h1, h2, h3, h4, h5, h6 {
        color: #e5e7eb !important;
    }

    /* ---- BUTTONS (Generate Report, Download PDF/Excel/CSV) ---- */
    button[kind="primary"], button[kind="secondary"], .stDownloadButton button {
        background-color: #0f172a !important;
        color: #e5e7eb !important;
        border: 1px solid #38bdf8 !important;
    }
    button[kind="primary"]:hover, button[kind="secondary"]:hover, .stDownloadButton button:hover {
        background-color: #1e293b !important;
        color: #ffffff !important;
        border-color: #38bdf8 !important;
    }

    /* ---- METRICS (Key Metrics + Feedback Counts) ----
       st.metric structure:
       div[data-testid="stMetric"] > label          -> label text
       div[data-testid="stMetric"] > div > div      -> value text
       div[data-testid="stMetric"] span             -> delta text
    */
    div[data-testid="stMetric"] {
        background-color: #020617 !important;
        color: #ffffff !important;
    }
    div[data-testid="stMetric"] > label {
        color: #e5e7eb !important;   /* label: Total Alerts, Mean Risk, etc. */
    }
    div[data-testid="stMetric"] > div > div {
        color: #ffffff !important;   /* metric value: 166166, 0.717, etc. */
    }
    div[data-testid="stMetric"] span {
        color: #f97316 !important;   /* delta (if any) – orange */
    }

    /* ---- TABLES: white background + black text ---- */
    div[data-testid="stDataFrame"] div[role="grid"] {
        background-color: #ffffff !important;
        color: #000000 !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


st.sidebar.title("Hybrid ML-IDS")
page = st.sidebar.radio(
    "🔍 Navigation",
    [
        "📈 Overview",
        "🚨 Alerts",
        "💬 Feedback",
        "⚙️ Settings",
        "📊 Reports",
    ]
)

st.sidebar.markdown("---")
st.sidebar.caption(r"Developed by VIDHYASHALINI")

# =============================================
# PAGE: OVERVIEW
# =============================================
if page == "📈 Overview":
    st.header("📈 Overview")
    st.write(
        "This page shows high-level IDS statistics like total flows, attack ratio, "
        "and baseline vs hybrid performance."
    )

    summary_path = "logs/Project_Report_Summary.csv"
    if os.path.exists(summary_path):
        st.subheader("Project Summary Table")
        summary_df = pd.read_csv(summary_path, index_col=0)
        st.dataframe(summary_df, use_container_width=True, height=350)
    else:
        st.info("No summary found yet. Generate a report from the Reports page.")

# =============================================
# PAGE: ALERTS
# =============================================
elif page == "🚨 Alerts":
    st.header("🚨 Alerts")
    st.write("This page displays hybrid IDS alerts with risk scores and basic stats.")

    alerts_path = "logs/hybrid_alerts_sample.csv"
    if os.path.exists(alerts_path):
        alerts_df = pd.read_csv(alerts_path)

        st.subheader("Hybrid Alerts (Sample)")
        st.dataframe(alerts_df.head(200), use_container_width=True, height=350)

        st.markdown("---")
        st.subheader("Basic Alert Statistics")

        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.metric("Total Alerts", len(alerts_df))
        with col2:
            st.metric("Mean Risk", f"{alerts_df['risk'].mean():.3f}")
        with col3:
            st.metric("Max Risk", f"{alerts_df['risk'].max():.3f}")
        with col4:
            st.metric("Min Risk", f"{alerts_df['risk'].min():.3f}")
    else:
        st.warning("No alerts file found at logs/hybrid_alerts_sample.csv.")

# =============================================
# PAGE: FEEDBACK
# =============================================
elif page == "💬 Feedback":
    st.header("💬 Feedback")
    st.write("This page shows feedback entries (True Attack / False Positive).")

    feedback_path = "logs/feedback_log.csv"
    if os.path.exists(feedback_path):
        feedback_df = pd.read_csv(feedback_path)

        st.subheader("Feedback Log")
        st.dataframe(feedback_df, use_container_width=True, height=350)

        st.markdown("---")
        st.subheader("Feedback Counts")

        true_count = int((feedback_df["user_feedback"] == "T").sum())
        false_count = int((feedback_df["user_feedback"] == "F").sum())

        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Total Feedback", len(feedback_df))
        with col2:
            st.metric("True Attack (T)", true_count)
        with col3:
            st.metric("False Positive (F)", false_count)
    else:
        st.info("No feedback file found at logs/feedback_log.csv.")

# =============================================
# PAGE: SETTINGS
# =============================================
elif page == "⚙️ Settings":
    st.header("⚙️ Settings")
    st.write(
        "Use this page for configuration like thresholds, rule parameters, "
        "or toggles."
    )

    st.subheader("Hybrid Threshold (example control)")
    current_threshold = st.slider(
        "Hybrid risk threshold",
        min_value=0.0,
        max_value=1.0,
        value=0.7,
        step=0.01,
    )
    

# =============================================
# PAGE: REPORTS & DOWNLOADS
# =============================================
elif page == "📊 Reports":
    st.header("📊 Project Reports & Downloads")
    st.write("Generate and download your IDS reports here.")
    st.markdown("---")

    # 1. Generate Report
    st.subheader("1. Generate Comprehensive Report")

    if st.button("🔄 Generate Report Now", use_container_width=True):
        with st.spinner("Generating report... please wait"):
            try:
                result = subprocess.run(
                    ["python", "07_generate_project_report.py"],
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                if result.returncode == 0:
                    st.success("Report generated successfully.")
                    with st.expander("Show script output (text)", expanded=False):
                        st.code(result.stdout, language="bash")
                else:
                    st.error("Error while generating report.")
                    with st.expander("Show error details", expanded=True):
                        st.code(result.stderr, language="bash")
            except Exception as e:
                st.error(f"Failed to run report script: {e}")

    st.markdown("---")

    # 2. Download Files
    st.subheader("2. Download Reports")

    col1, col2, col3 = st.columns(3)

    # 2.1 PDF
    with col1:
        st.markdown("**PDF Report**")
        pdf_path = "logs/Hybrid_IDS_Project_Report.pdf"
        if os.path.exists(pdf_path):
            with open(pdf_path, "rb") as f:
                pdf_bytes = f.read()
            st.download_button(
                label="📄 Download PDF",
                data=pdf_bytes,
                file_name="Hybrid_IDS_Project_Report.pdf",
                mime="application/pdf",
                use_container_width=True,
            )
            size_kb = os.path.getsize(pdf_path) / 1024
            st.caption(f"Size: {size_kb:.1f} KB")
        else:
            st.warning("PDF not found. Generate report first.")

    # 2.2 Excel
    with col2:
        st.markdown("**Excel Report**")
        excel_path = "logs/Hybrid_IDS_Project_Report.xlsx"
        if os.path.exists(excel_path):
            with open(excel_path, "rb") as f:
                excel_bytes = f.read()
            st.download_button(
                label="📊 Download Excel",
                data=excel_bytes,
                file_name="Hybrid_IDS_Project_Report.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                use_container_width=True,
            )
            size_kb = os.path.getsize(excel_path) / 1024
            st.caption(f"Size: {size_kb:.1f} KB")
        else:
            st.warning("Excel not found. Generate report first.")

    # 2.3 CSV
    with col3:
        st.markdown("**CSV Summary**")
        csv_path = "logs/Project_Report_Summary.csv"
        if os.path.exists(csv_path):
            with open(csv_path, "r") as f:
                csv_text = f.read()
            st.download_button(
                label="📋 Download CSV",
                data=csv_text,
                file_name="Project_Report_Summary.csv",
                mime="text/csv",
                use_container_width=True,
            )
            size_kb = os.path.getsize(csv_path) / 1024
            st.caption(f"Size: {size_kb:.1f} KB")
        else:
            st.warning("CSV not found. Generate report first.")

    st.markdown("---")

    # 3. Summary Table Preview
    st.subheader("3. Report Summary")

    summary_path = "logs/Project_Report_Summary.csv"
    if os.path.exists(summary_path):
        try:
            summary_df = pd.read_csv(summary_path, index_col=0)
            st.dataframe(summary_df, use_container_width=True, height=350)
        except Exception as e:
            st.error(f"Error loading summary CSV: {e}")
    else:
        st.info("No summary available. Generate a report first.")

    st.markdown("---")

    # 4. Key Metrics at a Glance
    st.subheader("4. Key Metrics")

    alerts_path = "logs/hybrid_alerts_sample.csv"
    col_a, col_b, col_c, col_d = st.columns(4)
    if os.path.exists(alerts_path):
        try:
            alerts_df = pd.read_csv(alerts_path)
            with col_a:
                st.metric("Total Alerts", len(alerts_df))
            with col_b:
                st.metric("Mean Risk", f"{alerts_df['risk'].mean():.3f}")
            with col_c:
                st.metric("Max Risk", f"{alerts_df['risk'].max():.3f}")
            with col_d:
                st.metric("Min Risk", f"{alerts_df['risk'].min():.3f}")
        except Exception as e:
            st.error(f"Could not load alerts data: {e}")
    else:
        st.info("Alerts data not found (logs/hybrid_alerts_sample.csv).")

    st.markdown("---")

    # 5. Project Novelty
    st.subheader("5. Project Novelty")

    novelty_points = [
        "Hybrid detection: Combines ML (RandomForest) and rule-based logic to reduce false positives.",
        "Encrypted-traffic friendly: Uses only flow-level metadata (no payload), suitable for HTTPS/VPN.",
        "Explainable alerts: Each alert has a risk score, top contributing features, and a reason text.",
        "Interactive feedback loop: Analyst marks alerts T/F; feedback drives threshold tuning.",
        "Lab-friendly prototype: Lightweight Streamlit dashboard for small networks and teaching.",
    ]
    for i, point in enumerate(novelty_points, start=1):
        st.write(f"{i}. {point}")
