# 🛡️ ZeroShield AI

### AI-Powered Cybersecurity Platform for Zero-Day Threat Detection

Maintained by [@hridayachandak](https://github.com/hridayachandak).

---

## 🚀 Overview

**ZeroShield AI** is a modern full-stack cybersecurity platform that simulates a real-world **Security Operations Center (SOC)**. It provides real-time threat monitoring, AI-based anomaly detection, attack simulation, automated response handling, and system-wide activity tracking.

The platform is designed with a futuristic UI and integrates frontend and backend systems for a **live, interactive security dashboard experience**.

---

## ✨ Key Features

### 🔐 Authentication

* Secure login & registration system
* JWT-based authentication (planned/implemented)
* Protected dashboard routes

---

### 📊 Dashboard

* Risk score monitoring
* Active threats tracking
* Endpoint monitoring
* Real-time charts:

  * Traffic patterns
  * API activity
  * Risk trends

---

### 🧠 AI Threat Detection

* Behavioral anomaly detection
* Confidence & deviation metrics
* Real-time threat alerts

---

### ⚔️ Attack Simulation Engine

* Simulate:

  * API Injection attacks
  * DDoS traffic spikes
  * Lateral movement
* Vulnerability scoring
* Mitigation suggestions

---

### 🛡️ Response Engine

* Isolate compromised services
* Block suspicious IPs
* Live system status updates

---

### 🌐 Threat Intelligence Feed

* CVE-based threat updates
* Severity classification (Critical / High / Medium)
* Source tracking (MITRE, NVD, etc.)

---

### 📜 Logs & Activity

* Filterable logs:

  * API
  * Auth
  * System
  * Threat
* Real-time activity monitoring

---

### 🔔 Notification System

* Sidebar notification panel
* Toast alerts for real-time events
* Unread notification tracking

---

## 🧱 Tech Stack

### Frontend

* React (Vite)
* TypeScript & JavaScript (mixed)
* Tailwind CSS
* Radix UI components
* Recharts (for data visualization)

### Backend

* Node.js (custom backend structure)
* API services (modular)
* Simulation engine
* AI engine (mock/simulated)

---

## 📁 Project Structure

```bash
ZeroShield-AI/
│
├── frontend/
│   ├── src/
│   │   ├── assets/                # Images & icons
│   │   ├── components/            # UI + layout components
│   │   │   ├── ui/
│   │   │   ├── Sidebar.jsx
│   │   │   ├── AppSidebar.tsx
│   │   │   ├── DashboardLayout.tsx
│   │   │   ├── NotificationDropdown.jsx
│   │   │   └── LandingPage.tsx
│   │   │
│   │   ├── context/               # Global state
│   │   │   ├── AuthContext.jsx
│   │   │   └── NotificationContext.jsx
│   │   │
│   │   ├── hooks/                 # Custom hooks
│   │   │   ├── use-mobile.tsx
│   │   │   └── use-toast.ts
│   │   │
│   │   ├── lib/                   # Utilities & mock data
│   │   │   ├── mock-data.ts
│   │   │   └── utils.ts
│   │   │
│   │   ├── pages/                 # Main pages
│   │   │   ├── Dashboard.tsx
│   │   │   ├── ThreatDetection.tsx
│   │   │   ├── AttackSimulation.tsx
│   │   │   ├── ResponseEngine.tsx
│   │   │   ├── ThreatIntel.tsx
│   │   │   ├── LogsActivity.tsx
│   │   │   ├── LoginPage.tsx
│   │   │   └── LandingPage.tsx
│   │   │
│   │   ├── services/
│   │   │   └── api.ts             # Central API handler
│   │   │
│   │   ├── App.tsx
│   │   └── main.jsx
│   │
│   ├── index.html
│   └── package.json
│
├── routes/                        # Backend API routes
├── models/                        # Data models
├── ai-engine.js                   # AI logic (mock)
├── simulation-engine.js           # Attack simulation logic
├── data-layer.js                  # Data handling
├── package.json
│
└── README.md
```

---

## ⚙️ Installation & Setup

### 🔹 1. Clone the Repository

```bash
git clone https://github.com/hridayachandak/ZeroShield-AI.git
cd zeroshield-ai
```

---

### 🔹 2. Setup Frontend

```bash
cd frontend
npm install
npm run dev
```

Frontend runs at:

```
http://localhost:5173
```

---

### 🔹 3. Setup Backend

```bash
npm install
node server.js   # or your main backend file
```

Backend runs at:

```
http://127.0.0.1:8000
```

---

## 🔗 API Integration

Frontend uses a centralized API handler:

```ts
frontend/src/services/api.ts
```

Handles:

* All API calls
* Error handling
* Token management

---

## 🔄 Real-Time Features

* WebSocket integration (planned/optional)
* Used for:

  * Threat alerts
  * Notifications
  * Live dashboard updates

---

## 🧪 Development Notes

* Currently uses **mock data**
* Can be replaced with real backend APIs
* Notification & WebSocket system can be extended

### Real-time Windows Endpoint Monitoring

The Endpoint Monitoring page supports account-owned Windows 10/11 devices enrolled with the separate Node.js agent in [`agent/`](./agent/README.md). Set a unique `JWT_SECRET` and `MONGODB_URI` in an untracked root `.env` file (see [`.env.example`](./.env.example)) before starting the backend. The backend loads that file with dotenv; user authentication and private device socket rooms are unavailable when `JWT_SECRET` is not configured.

The frontend API base can be changed with `VITE_API_URL` in `frontend/.env` (see [`frontend/.env.example`](./frontend/.env.example)); `VITE_SOCKET_URL` is optional. Generate an enrollment code after signing in, run the agent's interactive enrollment command on your own Windows device, and install its visible current-user logon task only after enrollment. Agent credentials are DPAPI protected on that Windows profile and hashed by the backend. Non-loopback agent connections require HTTPS.

Agent telemetry history is retained for 30 days. Defender and Firewall checks are read-only and opt-in through `ZERO_SHIELD_SECURITY_CHECKS=1`; unsupported checks are labeled unavailable rather than treated as protection events.

### AI Analysis (separate from Threat Detection)

The protected `/app/ai-analysis` page investigates existing MongoDB threat and endpoint-event records. It does not create detections. It provides threat investigations, chronological event correlation, device behavioral trends, an evidence-scoped ZeroShield assistant, report generation/export, and owner-filtered analysis history. The existing `/app/threats` page remains the separate detection view.

All analysis routes require the existing user JWT and restrict threat, event, device, and history queries by the authenticated owner:

* `GET /api/analysis/overview`
* `GET /api/analysis/threats`
* `POST /api/analysis/threats/:threatId/investigate`
* `POST /api/analysis/correlate`
* `POST /api/analysis/ask`
* `GET /api/analysis/behavior?deviceId=<owned-device-id>&days=30`
* `POST /api/analysis/reports`
* `GET /api/analysis/history` and `GET /api/analysis/history/:analysisId`

Analysis history, reports, assistant answers, and correlation runs are stored in the existing `AnalysisHistory` collection. Threat investigation risk scoring is transparent and is a prioritization aid, not a probability or confirmation of compromise. Event relationships are labeled confirmed only for direct event references or matching process/hash identity; time proximity and other weaker metadata are labeled possible. Empty evidence is reported as unavailable rather than filled with sample findings. DEMO source labels are preserved.

Without an LLM configured, assistant responses use deterministic evidence templates. To enable the configured OpenAI-compatible provider, set `LLM_API_URL`, `LLM_API_KEY`, and `LLM_MODEL` in the root `.env`; provider failures fall back to templates. Never put credentials in frontend configuration. The Python Isolation Forest contributes behavioral insights only when a trained per-device baseline is ready; otherwise the page labels ML as not ready and displays stored-event trends.

Install the declared ML dependencies with `pip install -r ml-engine\requirements.txt`. Train a device baseline using the authenticated `POST /api/threats/analysis/train` endpoint with `{ "deviceId": "<owned-device-id>" }`. Baselines require at least 100 clean live samples; demo and suspicious samples are excluded from training.

### Global Threat Intelligence

The Threat Intelligence page uses the existing Express backend and MongoDB. Configure `MONGODB_URI`, `JWT_SECRET`, `CORS_ORIGINS`, and optionally `NVD_API_KEY` in the root `.env` (see [`.env.example`](./.env.example)). The existing MongoDB localhost URI is used if `MONGODB_URI` is omitted. The backend collects CISA KEV, recent NVD CVEs, The Hacker News, and BleepingComputer every 30 minutes and serves cached records under `/api/threat-intelligence`; dashboard reads do not fetch external feeds. A manual source refresh is rate-limited to one request per client every five minutes.

Start the backend and frontend in separate PowerShell terminals:

```powershell
Set-Location C:\ZeroShield-AI
npm start
```

```powershell
Set-Location C:\ZeroShield-AI\frontend
npm run dev
```

Verify the API and cached feeds:

```powershell
curl.exe http://127.0.0.1:3000/api/health
curl.exe http://127.0.0.1:3000/api/threat-intelligence/status
curl.exe http://127.0.0.1:3000/api/threat-intelligence/stats
curl.exe "http://127.0.0.1:3000/api/threat-intelligence/kev?limit=10&page=1"
curl.exe "http://127.0.0.1:3000/api/threat-intelligence/vulnerabilities?severity=critical&source=NVD&limit=10"
curl.exe "http://127.0.0.1:3000/api/threat-intelligence/news?limit=10"
curl.exe "http://127.0.0.1:3000/api/threat-intelligence?type=vulnerability&limit=10&page=1"
curl.exe -X POST http://127.0.0.1:3000/api/threat-intelligence/refresh
```

The refresh endpoint uses a 30-second timeout for each HTTP request and respects NVD's unauthenticated rate limit, so an NVD multi-page collection can take longer than 30 seconds. It reports source failures without inventing data and updates the MongoDB cache. For non-default frontend ports, add the exact Vite origin to `CORS_ORIGINS` and restart the backend. See [the source and API notes](./threat-intel/README.md).

---

## 🚀 Future Improvements

* Real AI/ML integration
* Role-based access control (RBAC)
* Cloud deployment (AWS / Vercel / Render)
* Database integration (MongoDB / PostgreSQL)
* Advanced analytics dashboard

---
## 👩‍💻 Team Members

Shreya Chowdhury | Prakriti Sarkar | Srijita Biswas


---

## ⭐ Acknowledgment

Inspired by modern SOC dashboards and enterprise cybersecurity tools.
