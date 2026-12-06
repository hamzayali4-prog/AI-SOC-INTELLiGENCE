# AI SOC INTELLIGENCE — On-Premises Deployment & Integration Guide

## 1. Architecture Overview
AI SOC INTELLIGENCE is a modular enterprise Security Operations Center platform built for on-premises deployment with future hybrid support:
- **Frontend**: React 19, TypeScript, Vite, Tailwind CSS, Recharts, Lucide Icons
- **Backend**: Express REST API (`/api/v1/*`), WebSocket real-time telemetry stream (`/ws`), scrypt password hashing, AES-256-GCM credential vault, RBAC enforcement, immutable audit logging
- **Persistence**: Built-in SQLite (`node:sqlite`) for single-node/preview runtime + PostgreSQL 16 schema (`deploy/postgres/001_initial_schema.sql`) for containerized Docker production
- **AI Engine**: Server-side `@google/genai` (`gemini-4-hydrogen`) or configurable on-premises OpenAI-compatible Local LLM (`Ollama` / `vLLM`) with prompt-injection fencing and approved RAG knowledge retrieval

## 2. Running Locally
1. Copy `.env.example` to `.env` and populate `GEMINI_API_KEY` (or configure `LOCAL_LLM_ENDPOINT` for air-gapped environments).
2. Install dependencies: `npm install`
3. Start the full-stack server: `npm run dev`
4. Open `http://localhost:3000` and complete the one-time **Initial Administrator Setup** (or sign in using `SOC_ADMIN_PASSWORD` if configured in `.env`).

## 3. On-Premises Docker Deployment
1. Export required environment variables (`POSTGRES_PASSWORD`, `SOC_SESSION_SECRET`, and optionally `GEMINI_API_KEY` or `LOCAL_LLM_ENDPOINT`).
2. Launch the stack:
   ```bash
   docker compose -f deploy/docker-compose.yml up -d --build
   ```
3. Verify service health:
   ```bash
   curl -f http://localhost/api/v1/health
   ```
4. Schedule backups via `deploy/backup.sh`.

## 4. Required SIEM Permissions
- **Wazuh**: Dedicated read-only API role with `agents:read`, `security:read`, `cluster:read`, and `wazuh-alerts-*` indexer read access.
- **Splunk**: Service account bearer token with `search`, `list_inputs`, `indexes_list`, and optional HTTP Event Collector (HEC) ingest token.
- **Microsoft Sentinel**: Entra ID App Registration with `Microsoft Sentinel Reader` and `Log Analytics Reader` roles scoped to the target workspace.
