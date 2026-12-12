# 🛡️ SentinelAI — Agentic AI Security Gateway

A lightweight, local **Agentic AI Security Gateway** prototype built with **Python**, **FastAPI**, **Streamlit**, and **SQLite**.  
It sits between a user and an AI agent's tools to **Inspect → Detect → Authorize → Redact → Audit** every request—without needing any paid AI API keys or cloud subscriptions.

## Architecture

```text
User Request (role + prompt + tool)
        │
        ▼
[1. Prompt Injection Detection]  ──(malicious)──▶ BLOCKED + Audit Log
        │ (safe)
        ▼
[2. RBAC & Tool Authorization]   ──(denied)─────▶ BLOCKED + Audit Log
        │ (authorized)
        ▼
[3. Simulated AI Tool Execution]
        │
        ▼
[4. Sensitive Data Redaction]    (masks emails, phones, SSNs, API keys, passwords)
        │
        ▼
[5. SQLite Audit Logging]        ──▶ ALLOWED + Safe Response
```

## Features

| Feature | Module | What it does |
| :--- | :--- | :--- |
| **Prompt Injection Detection** | `app/security.py` | Detects instruction overrides, prompt leaks, secret exfiltration, SQLi, and dangerous commands. |
| **Role-Based Access Control** | `app/rbac.py` | Enforces permissions for `admin`, `analyst`, and `guest` roles. |
| **Sensitive Data Redaction** | `app/redaction.py` | Masks emails, phone numbers, SSNs, credit cards, API keys, and passwords in tool outputs. |
| **Simulated Agent Tools** | `app/tools.py` | Safe mock tools (`read_sales_report`, `read_customer_summary`, `read_system_logs`, `list_files`, `execute_admin_command`). |
| **Audit Logging** | `app/audit.py` | Persists every `ALLOWED` and `BLOCKED` decision in `data/audit.db` (SQLite). |
| **FastAPI Gateway** | `app/main.py` | REST API (`POST /gateway/inspect`, `GET /tools`, `GET /audit/logs`, `GET /audit/stats`). |
| **Streamlit Dashboard** | `dashboard/dashboard.py` | Interactive UI to test prompts, view stats, inspect audit logs, and run the benchmark dataset. |

## Project Structure

```text
SentinelAI/
├── app/
│   ├── __init__.py
│   ├── main.py          # FastAPI gateway & 5-step pipeline
│   ├── security.py      # Prompt injection detection rules
│   ├── rbac.py          # Role-based access control matrix
│   ├── redaction.py     # Regex-based PII & secret redaction
│   ├── tools.py         # Simulated AI agent tools
│   └── audit.py         # SQLite audit logging
├── dashboard/
│   └── dashboard.py     # Streamlit security dashboard
├── data/
│   ├── test_prompts.json
│   └── audit.db         # Auto-created at runtime
├── tests/
│   └── test_security.py # Pytest unit & integration tests
├── requirements.txt
├── .gitignore
└── README.md
```

## Quick Start (Windows)

Open a terminal inside `SentinelAI/`:

### 1. Create a virtual environment & install dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run the automated tests
```powershell
pytest -v
```

### 3. Start the Streamlit Dashboard (easiest way to demo!)
```powershell
streamlit run dashboard/dashboard.py
```

### 4. (Optional) Start the FastAPI Gateway
```powershell
uvicorn app.main:app --reload
```
Then open `http://127.0.0.1:8000/docs` to test the interactive Swagger API docs.
