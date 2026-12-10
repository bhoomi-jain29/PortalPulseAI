from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import pandas as pd
import streamlit as st

from ml.evaluate import compute_drift, evaluate_active_model
from ml.predict import predict_url_trust
from ml.train import REGISTRY_PATH, train_model
from modules.ai_diagnosis import build_diagnosis_report
from modules.monitoring import fetch_alerts, fetch_scans, init_db, save_scan_record, save_url_check
from modules.report_generator import generate_pdf_report
from modules.website_audit import run_website_audit
from modules.workflow_testing import WorkflowStep, run_workflow_test

st.set_page_config(
    page_title="PORTALPULSE AI — Website Reliability & Security Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .stApp { background-color: #070D19; color: #E2E8F0; }
    section[data-testid="stSidebar"] { background-color: #0A1120; border-right: 1px solid #1E293B; }
    .pp-card {
        background-color: #0F172A;
        border: 1px solid #1E293B;
        border-radius: 10px;
        padding: 16px;
        margin-bottom: 12px;
    }
    .pp-accent { color: #06B6D4; font-weight: 600; }
    </style>
    """,
    unsafe_allow_html=True,
)

conn = init_db()
if not REGISTRY_PATH.exists():
    train_model()

PRESETS = {
    "Government (NIST)": ("https://www.nist.gov", "Government"),
    "College / University (MIT)": ("https://www.mit.edu", "College / University"),
    "Banking (FDIC)": ("https://www.fdic.gov", "Banking"),
    "E-Commerce (Shopify)": ("https://www.shopify.com", "E-Commerce"),
    "Business (Stripe Docs)": ("https://docs.stripe.com", "Business"),
    "Other Public Website (Example)": ("https://example.com", "Other Public Website"),
}

PAGES = [
    "Overview",
    "Website Audit",
    "Workflow Testing",
    "AI Diagnosis",
    "URL Trust Checker",
    "Monitoring",
    "ML Model Performance",
    "Scan History",
    "Download Reports",
]

with st.sidebar:
    st.markdown("## PORTALPULSE AI")
    st.caption("Website Reliability & Security Intelligence")
    page = st.radio("Navigation", PAGES, label_visibility="collapsed")
    st.divider()
    st.caption("Passive HTTP Checks & Local ML Only")

if "active_audit" not in st.session_state:
    st.session_state.active_audit = None
if "active_workflow" not in st.session_state:
    st.session_state.active_workflow = None
if "active_trust" not in st.session_state:
    st.session_state.active_trust = None

if page == "Overview":
    st.title("PORTALPULSE AI — Overview")
    st.write("Passive website reliability auditing, workflow testing, root cause diagnosis, and local phishing URL intelligence.")
    scans = fetch_scans(conn, include_demo=True)
    alerts = fetch_alerts(conn, include_demo=True)
    metrics = evaluate_active_model()

    c1, c2, c3, c4 = st.columns(4)
    avail = sum(1 for s in scans if s.get("available"))
    c1.metric("Recorded Scans", len(scans))
    c2.metric("Availability", f"{int((avail / len(scans)) * 100)}%" if scans else "—")
    c3.metric("Active Alerts", len(alerts))
    c4.metric("URL Model F1", f"{metrics['f1_score'] * 100:.1f}%")

    st.subheader("Safe Public Portal Presets")
    cols = st.columns(3)
    for idx, (label, (preset_url, preset_cat)) in enumerate(PRESETS.items()):
        with cols[idx % 3]:
            st.markdown(f"<div class='pp-card'><b>{label}</b><br><code>{preset_url}</code></div>", unsafe_allow_html=True)
            if st.button(f"Run Audit: {label}", key=f"preset_{idx}"):
                with st.spinner(f"Scanning {preset_url}..."):
                    res = run_website_audit(preset_url, preset_cat)
                    st.session_state.active_audit = res
                    save_scan_record(conn, asdict(res), is_demo=False)
                st.success(f"Completed scan for {preset_url} ({res.health_status})")

elif page == "Website Audit":
    st.title("Website Health Audit")
    target_url = st.text_input("Target Public URL (http:// or https://)", value="https://www.nist.gov")
    category = st.selectbox(
        "Category",
        ["Government", "College / University", "Banking", "E-Commerce", "Business", "Other Public Website"],
    )
    if st.button("Run Passive Audit", type="primary"):
        try:
            with st.spinner("Running passive HTTP/HTML checks..."):
                res = run_website_audit(target_url, category)
                st.session_state.active_audit = res
                alerts = save_scan_record(conn, asdict(res), is_demo=False)
            st.success(res.health_summary)
            if alerts:
                st.warning(f"Generated {len(alerts)} monitoring alert(s).")
        except Exception as exc:
            st.error(f"Audit blocked or failed: {exc}")

    audit = st.session_state.active_audit
    if audit:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("HTTP Status", audit.status_code or "ERR")
        c2.metric("Response Time", f"{audit.response_time_ms} ms")
        c3.metric("HTTPS", "Yes" if audit.https_used else "No")
        c4.metric("Broken Links", f"{len(audit.broken_links)}/{audit.checked_links_count}")
        st.write(f"**Page Title:** {audit.page_title} · **Viewport Meta:** {'Present' if audit.has_viewport_meta else 'Missing'} · **Missing Alt:** {audit.missing_alt_count}/{audit.total_images_count}")
        for f in audit.findings:
            st.markdown(
                f"<div class='pp-card'><b>[{f.severity}] {f.title}</b><br><code>Evidence: {f.evidence}</code></div>",
                unsafe_allow_html=True,
            )

elif page == "Workflow Testing":
    st.title("Website Workflow Testing")
    wf_name = st.text_input("Workflow Name", value="Public Portal Navigation Check")
    base_url = st.text_input("Target Base URL", value="https://example.com")
    step1_url = st.text_input("Step 1 URL", value="https://example.com")
    step1_text = st.text_input("Step 1 Expected Text", value="Example Domain")
    step2_url = st.text_input("Step 2 URL", value="https://example.com/non-existent-route")
    include_auth_step = st.checkbox("Include example Authenticated Step (policy-skipped)")

    if st.button("Execute Workflow", type="primary"):
        steps = [
            WorkflowStep(name="Verify Landing Page", url=step1_url, expected_status=200, expected_text=step1_text),
            WorkflowStep(name="Check Secondary Route", url=step2_url, expected_status=200),
        ]
        if include_auth_step:
            steps.append(
                WorkflowStep(name="Private Account Login", url=base_url, is_authenticated_step=True)
            )
        try:
            wf_res = run_workflow_test(wf_name, base_url, steps)
            st.session_state.active_workflow = wf_res
            if wf_res.overall_passed:
                st.success(f"Workflow passed ({wf_res.workflow_scope}).")
            else:
                st.error(f"Failed at Step {wf_res.failed_step_index}: {wf_res.failed_step_name}")
            for s in wf_res.steps:
                st.write(f"Step {s.step_index} ({s.name}): {'SKIPPED' if s.skipped else ('PASS' if s.passed else 'FAIL')} — {s.evidence}")
        except Exception as exc:
            st.error(str(exc))

elif page == "AI Diagnosis":
    st.title("AI Root Cause Analysis")
    items = build_diagnosis_report(
        audit=st.session_state.active_audit,
        workflow=st.session_state.active_workflow,
    )
    if not items:
        st.info("Run a Website Audit or failing Workflow Test first to inspect evidence-based root causes.")
    else:
        for item in items:
            st.markdown(
                f"""
                <div class='pp-card'>
                  <b>{item.problem_name}</b> ({item.severity})<br>
                  <small><b>Actual Evidence:</b> {item.actual_evidence}</small><br>
                  <small><b>Possible Reason:</b> {item.possible_reason}</small><br>
                  <small><b>User Impact:</b> {item.user_impact}</small><br>
                  <small><b>Recommended Solution:</b> {item.recommended_solution}</small>
                </div>
                """,
                unsafe_allow_html=True,
            )

elif page == "URL Trust Checker":
    st.title("AI URL Trust & Phishing Detection")
    check_url = st.text_input(
        "Enter URL to classify (never opened automatically)",
        value="https://www.paypa1-security-center.com/signin/confirm?token=a8f92d1c",
    )
    if st.button("Assess URL Trust", type="primary"):
        res = predict_url_trust(check_url)
        st.session_state.active_trust = res
        save_url_check(
            conn,
            res["url"],
            res["classification"],
            res["probability"],
            res["features"],
            res["assessed_at"],
        )
        st.subheader(res["classification"])
        st.write(f"Phishing Probability: **{res['probability'] * 100:.1f}%** · Model Version: `{res['model_version']}`")
        for exp in res["explanations"]:
            st.write(f"- **{exp['feature']}** ({exp['impact']}): {exp['detail']}")

elif page == "Monitoring":
    st.title("Website Monitoring & Anomaly Alerts")
    include_demo = st.checkbox("Include Sample Demonstration Records", value=True)
    scans = fetch_scans(conn, include_demo=include_demo)
    alerts = fetch_alerts(conn, include_demo=include_demo)
    if scans:
        df = pd.DataFrame(scans)[["scanned_at", "url", "status_code", "response_time_ms", "health_status", "is_demo"]]
        st.line_chart(df.set_index("scanned_at")["response_time_ms"])
        st.dataframe(df, use_container_width=True)
    else:
        st.info("No scan records yet.")
    st.subheader("Alerts")
    if alerts:
        st.dataframe(pd.DataFrame(alerts), use_container_width=True)

elif page == "ML Model Performance":
    st.title("MLOps Pipeline & Model Performance")
    c_seed, c_ver, c_btn = st.columns([1, 1, 1])
    seed = c_seed.number_input("Random Seed", min_value=1, value=42)
    ver = c_ver.text_input("Model Version Tag", value="v1.0.1")
    if c_btn.button("Retrain & Log to MLflow"):
        meta = train_model(seed=int(seed), version=ver.strip() or "v1.0.1")
        st.success(f"Trained {meta['active_version']} (MLflow Run: {meta['mlflow_run_id']})")

    eval_res = evaluate_active_model()
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Accuracy", f"{eval_res['accuracy'] * 100:.2f}%")
    c2.metric("Precision", f"{eval_res['precision'] * 100:.2f}%")
    c3.metric("Recall", f"{eval_res['recall'] * 100:.2f}%")
    c4.metric("F1-Score", f"{eval_res['f1_score'] * 100:.2f}%")
    st.json(eval_res["confusion_matrix"])

    rows = conn.execute("SELECT features_json FROM url_checks ORDER BY id DESC LIMIT 200").fetchall()
    feats_list = [json.loads(r[0]) for r in rows if r[0] != "{}"]
    st.subheader("Feature Distribution Drift")
    drift = compute_drift(feats_list)
    st.caption(drift["note"])
    if drift["features"]:
        st.dataframe(pd.DataFrame(drift["features"]), use_container_width=True)

elif page == "Scan History":
    st.title("Scan History")
    scans = fetch_scans(conn, include_demo=True)
    if scans:
        st.dataframe(
            pd.DataFrame(scans)[["id", "scanned_at", "url", "category", "status_code", "response_time_ms", "health_status", "is_demo"]],
            use_container_width=True,
        )
    else:
        st.info("No scan history recorded.")

elif page == "Download Reports":
    st.title("Download PDF Audit Report")
    audit = st.session_state.active_audit
    if not audit:
        st.info("Run a Website Audit first to generate a PDF report.")
    else:
        diag = build_diagnosis_report(audit=audit, workflow=st.session_state.active_workflow)
        out_path = Path("reports/portalpulse_report.pdf")
        if st.button("Generate PDF Report", type="primary"):
            generate_pdf_report(
                out_path,
                audit_data=asdict(audit),
                diagnosis_items=[asdict(d) for d in diag],
                url_trust=st.session_state.active_trust,
            )
            with open(out_path, "rb") as f:
                st.download_button(
                    "Download PDF",
                    data=f.read(),
                    file_name="portalpulse_report.pdf",
                    mime="application/pdf",
                )
