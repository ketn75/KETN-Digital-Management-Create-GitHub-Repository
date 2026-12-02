# KETN Digital Management

Flask digital agency website and business-management portal.

Includes public pages, service catalogue, portfolio, inquiry capture, client registration/login, client dashboard, and admin management for clients, projects, quotes, invoices, inquiries, services, portfolio, files and company settings.

## Deploy
This repository includes `render.yaml` for a separate Render Blueprint. The Blueprint creates a Frankfurt web service with a persistent disk for SQLite and uploads. Review the plan and configure `ADMIN_INITIAL_PASSWORD` before approving the first sync. The persistent disk and Starter web service are paid Render resources.

## Local development
```bash
python -m venv venv
# Windows: venv\\Scripts\\activate
# macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Health endpoint: `/health`
