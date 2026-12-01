# CloudChangeGuard

**Predictive Cloud Security and Attack-Path Analysis System**

CloudChangeGuard identifies dangerous cloud infrastructure changes before deployment by analyzing GCP configurations, Terraform plans, state diffs, misconfigurations, and attack paths.

> **Current Status:** Phase 1 Foundation + Read-Only GCP Cloud Asset Inventory Integration (`GET /api/v1/inventory`). Terraform parsing, PostgreSQL persistence, attack-path analysis, and security scoring remain scheduled for upcoming phases.

---

## Technology Stack

### Backend
- **Python 3.11**
- **FastAPI** – REST API framework
- **Uvicorn** – ASGI server
- **Pydantic / pydantic-settings** – Schema validation and environment configuration
- **NetworkX** – Installed for future attack-path graph analysis
- **Pytest / HTTPX** – Automated backend API testing

### Frontend
- **React.js (Vite, JavaScript)**
- **Axios** – HTTP client for FastAPI communication
- **Recharts** – Data visualization library
- **Lucide React** – Security & UI iconography

### Planned Tooling (Future Phases)
- **Google Cloud Platform (GCP)** – Read-only asset & IAM discovery (Phase 2+)
- **Terraform CLI** – Plan generation & JSON inspection (Phase 3+; not required for Phase 1)
- **GitHub Actions** – Automated pre-deployment security gating (Phase 6)

---

## Folder Structure

```text
CloudChangeGuard/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── v1/
│   │   │   │   ├── inventory.py
│   │   │   │   └── system.py
│   │   │   └── routes.py
│   │   ├── core/
│   │   │   ├── config.py
│   │   │   └── exceptions.py
│   │   ├── schemas/
│   │   │   ├── inventory.py
│   │   │   └── system.py
│   │   ├── services/
│   │   │   ├── gcp_inventory_service.py
│   │   │   └── system_service.py
│   │   └── main.py
│   ├── tests/
│   │   ├── test_gcp_live.py
│   │   ├── test_inventory.py
│   │   └── test_system.py
│   ├── .env.example
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── Header.jsx
│   │   │   ├── ModuleReadinessChart.jsx
│   │   │   └── Sidebar.jsx
│   │   ├── pages/
│   │   │   ├── OverviewPage.jsx
│   │   │   └── SectionPlaceholderPage.jsx
│   │   ├── services/
│   │   │   └── api.js
│   │   ├── App.jsx
│   │   ├── index.css
│   │   └── main.jsx
│   ├── .env.example
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── docs/
│   └── README.md
├── terraform/
│   └── README.md
├── .gitignore
└── README.md
```

---

## Installation Instructions

### Prerequisites
- Python 3.11+
- Node.js 20+ and npm
- Git

### 1. Backend Setup

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

### 2. Frontend Setup

```powershell
cd frontend
npm install
Copy-Item .env.example .env
```

---

## Running the Application Locally

Use **two separate terminals**:

### Terminal 1 – Start the Backend (FastAPI)

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- Backend Root: `http://localhost:8000/`
- Health Check: `http://localhost:8000/health`
- System Info: `http://localhost:8000/api/v1/system/info`
- GCP Inventory: `http://localhost:8000/api/v1/inventory`
- Interactive API Docs: `http://localhost:8000/docs`

### Terminal 2 – Start the Frontend (React + Vite)

```powershell
cd frontend
npm run dev
```

- Frontend Dashboard: `http://localhost:5173/`

---

## GCP Integration & Windows ADC Setup

CloudChangeGuard connects to Google Cloud Platform in **read-only** mode using the official `google-cloud-asset` client and **Windows Application Default Credentials (ADC)**. No service-account JSON keys or hardcoded tokens are used.

### Prerequisites
- Target GCP project (e.g. `cloudguardchange-516413`)
- `cloudasset.googleapis.com` API enabled on the project
- IAM role `roles/cloudasset.viewer` assigned to your Google account
- Google Cloud SDK (`gcloud`) installed on Windows

### Configure Windows ADC

```powershell
gcloud auth login
gcloud config set project cloudguardchange-516413
gcloud auth application-default login
```

This creates local ADC credentials at:
`%APPDATA%\gcloud\application_default_credentials.json`

### Configure Environment Variables

In `backend/.env` (copied from `backend/.env.example`, never committed to Git):

```env
GCP_PROJECT_ID=cloudguardchange-516413
GCP_INVENTORY_MODE=real
```

### Switching Between `real` and `mock` Modes

- **`GCP_INVENTORY_MODE=real`**: Queries the live GCP Cloud Asset Inventory API using Windows ADC. If ADC credentials are missing/expired or GCP returns a permission/API error, the endpoint returns an explicit HTTP error (`401`/`403`/`404`/`502`/`503`) and **never** silently falls back to mock data.
- **`GCP_INVENTORY_MODE=mock`**: Returns deterministic sample resources for offline local development without contacting GCP.

### Testing the Inventory Endpoint

With the backend running:

```powershell
Invoke-RestMethod http://localhost:8000/api/v1/inventory | ConvertTo-Json -Depth 5
```

Optional asset-type filtering:

```powershell
Invoke-RestMethod "http://localhost:8000/api/v1/inventory?asset_types=serviceusage.googleapis.com/Service" | ConvertTo-Json -Depth 5
```

---

## Running Tests & Builds

### Backend Unit & Error-Handling Tests (Mocked GCP, Offline-Safe)

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

### Manual Real-GCP Connectivity Test

Skipped during normal `pytest` runs so offline/CI tests never depend on live credentials. To run it manually against real GCP via Windows ADC:

```powershell
cd backend
$env:RUN_GCP_LIVE_TESTS="1"
.\.venv\Scripts\python.exe -m pytest tests/test_gcp_live.py -v
```

### Frontend Production Build

```powershell
cd frontend
npm run build
```

---

## Current Implementation Status

- **Phase 1 & GCP Inventory Integration (Complete):**
  - Modular FastAPI backend with `/`, `/health`, `/api/v1/system/info`, and `/api/v1/inventory`
  - Read-only GCP Cloud Asset Inventory integration via Windows ADC (`google-cloud-asset`)
  - Normalized inventory schema (`project_id`, `collection_timestamp`, `total_resource_count`, `resource_types`, `resource_names`, `locations`, and `resources` with `state` where available)
  - Explicit error handling for ADC, permission, project, and API failures (no silent mock fallback)
  - Automated mocked `pytest` suite plus opt-in live GCP connectivity test
  - React dashboard with dark navy/blue security theme and live `/health` connectivity status
- **Upcoming Phases (Pending Approval):**
  - PostgreSQL persistence
  - Terraform plan parsing & state diff engine
  - NetworkX attack-path graph & security risk scoring
  - GitHub Actions pre-deployment gate
