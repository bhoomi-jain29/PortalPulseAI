# PORTALPULSE AI
### AI-Powered Website Reliability & Security Intelligence Platform

PortalPulse AI analyzes public websites (government, college/university, banking, e-commerce, business, and general portals) for availability, latency, HTTPS redirects, broken links, accessibility indicators, multi-step public workflows, root-cause diagnostics, phishing URL trust, and historical monitoring.

---

## Key Modules

1. **Website Health Audit (`modules/website_audit.py`)**: Passive HTTP/HTTPS checks with SSRF validation (blocks localhost, private CIDRs, link-local metadata IPs, and unsafe redirects), bounded same-domain link checks, mobile viewport, and image/form accessibility metrics.
2. **Website Workflow Testing (`modules/workflow_testing.py`)**: Sequential public-page journey checks isolating authenticated/OTP steps under policy guardrails.
3. **AI Root Cause Diagnosis (`modules/ai_diagnosis.py`)**: Evidence-grounded deterministic diagnosis engine (plus optional server-side Gemini enrichment in the TypeScript dashboard).
4. **AI URL Trust & Phishing Detection (`modules/phishing_detection.py`, `ml/`)**: 17 lexical/structural URL features, Scikit-learn `StandardScaler + LogisticRegression` pipeline, MLflow experiment tracking, model versioning, and incoming feature drift monitoring.
5. **Monitoring & Scan History (`modules/monitoring.py`)**: SQLite persistence separating live monitoring scans from demonstration baselines, with latency/availability anomaly alerts.
6. **PDF Report Generator (`modules/report_generator.py`)**: Generates technical PDF audit reports via `fpdf2`.

---

## Exact Windows Setup Commands (PowerShell / CMD)

```powershell
# 1. Navigate into the Python project directory
cd PortalPulseAI

# 2. Create and activate a virtual environment
python -m venv .venv
.venv\Scripts\activate

# 3. Install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt

# 4. Train and evaluate the ML model (logs metrics & artifacts to MLflow)
python -m ml.train
python -m ml.evaluate

# 5. Run automated tests
pytest -v tests/

# 6. Launch the Streamlit dashboard
streamlit run app.py
```

Optional — Inspect MLflow experiment runs locally:
```powershell
mlflow ui --backend-store-uri ./mlruns
```

---

## Docker Containerization

```powershell
cd PortalPulseAI
docker build -t portalpulse-ai .
docker run -p 8501:8501 portalpulse-ai
```
Open `http://localhost:8501` in your browser.

---

## GitHub Upload & Automated CI

```powershell
cd PortalPulseAI
git init
git add .
git commit -m "Initial commit: PortalPulse AI reliability, security & MLOps platform"
git branch -M main
git remote add origin https://github.com/<YOUR_USERNAME>/PortalPulseAI.git
git push -u origin main
```
GitHub Actions (`.github/workflows/ci.yml`) will automatically install dependencies, train and evaluate the model, and run `pytest -v tests/` on every push and pull request.

---

## Live Deployment on Streamlit Community Cloud

1. Push the `PortalPulseAI` repository to GitHub (ensuring `app.py` and `requirements.txt` are at the repository root, or point Main file path to `PortalPulseAI/app.py`).
2. Visit [share.streamlit.io](https://share.streamlit.io) and sign in with GitHub.
3. Click **New app**, select your repository and branch (`main`), and set **Main file path** to `app.py` (or `PortalPulseAI/app.py` if pushing the parent folder).
4. If adding any optional API keys later, store them in **App Settings → Secrets**—never commit secrets into source code.
5. Click **Deploy**.

---

## Verification Scope Note

- **Tested in this workspace**: Full TypeScript/React + Express + SQLite + Node ML engine compilation, linting, live passive scanning, workflow verification, URL trust scoring, drift checks, and Python syntax compilation (`py_compile`) across all `PortalPulseAI/` Python modules.
- **For local/CI execution**: Installing Python packages from `requirements.txt` (`streamlit`, `scikit-learn`, `mlflow`, `pytest`, `fpdf2`), running `pytest -v tests/`, and building the Docker image require an environment with `pip` / Docker (included in the commands above and automated in `.github/workflows/ci.yml`).
