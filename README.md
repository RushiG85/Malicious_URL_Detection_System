# 🛡️ Malicious URL Detection System

<div align="center">

![Python](https://img.shields.io/badge/Python-3.14.3-blue?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.141-009688?style=flat-square&logo=fastapi&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.9-F7931E?style=flat-square&logo=scikitlearn&logoColor=white)
![Tests](https://img.shields.io/badge/tests-62%20passing-brightgreen?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)

**A production-grade, real-time phishing and malicious URL detection system powered by Machine Learning, rule-based security analysis, and threat intelligence enrichment.**

[Features](#-features) · [Architecture](#-architecture) · [Quick Start](#-quick-start) · [API Reference](#-api-reference) · [Chrome Extension](#-chrome-extension) · [Project Structure](#-project-structure)

</div>

---

## ✨ Features

| Category | Capability |
|---|---|
| 🤖 **ML Model** | Random Forest V7.4 — 41 URL features, trained on real phishing datasets |
| 🔍 **Rule Engine** | 15+ security checks: IP detection, punycode, brand impersonation, executable extensions, open redirects |
| 🌐 **Threat Intel** | Google Safe Browsing v4 API integration with 5-minute result cache |
| 📅 **Domain Age** | WHOIS-based domain registration age check with 30-minute cache |
| ⚡ **Async Pipeline** | `/api/analyze` runs ML + Safe Browsing + WHOIS concurrently via `asyncio.gather()` |
| 🛡️ **Trusted Domain Safeguard** | 250+ trusted registered domains protected from false positives |
| 🏠 **Hosting Platform Detection** | GitHub Pages, Netlify, Vercel, Firebase etc. treated as user-controlled (not auto-trusted) |
| 💾 **Scan History** | SQLite-backed scan history with auto-pruning at 10,000 rows |
| 💬 **Feedback Loop** | `POST /api/feedback` endpoint stores false-positive/negative reports for retraining |
| 🔒 **Rate Limiting** | 60 requests/minute per IP via slowapi |
| 🌍 **Dashboard** | Full-featured web dashboard with live scan, history, and statistics |
| 🧩 **Chrome Extension** | Real-time URL scanning on every page visit |

---

## 🚀 Quick Start

### Prerequisites

- Python **3.14.3**
- Google Chrome (for the extension)

### 1. Clone & set up environment

```bash
git clone https://github.com/your-username/malicious-url-detection.git
cd malicious-url-detection

python -m venv malicious_url_env
# Windows
malicious_url_env\Scripts\activate

pip install -r backend/requirements.txt
```

### 2. Configure (optional — for full threat intel)

```bash
# Create .env in the project root
echo GOOGLE_SAFE_BROWSING_API_KEY=your_key_here > .env
```

> Without the key the system still works fully — Google Safe Browsing checks are silently skipped.

### 3. Start the backend

```bash
uvicorn backend.app.main:app --reload 
```

### 4. Open the dashboard

Navigate to **http://localhost:8000/dashboard/**

---

## 🧠 ML Model — V7.4

| Property | Value |
|---|---|
| Algorithm | Random Forest Classifier |
| Feature count | 41 URL features |
| Training data | PhiUSIIL + OpenPhish + Tranco benign URLs |
| Malicious threshold | 0.50 (probability) |
| Final classification | Hybrid: ML + 15 rule checks + trusted-domain safeguard |

### 41 Feature Groups

| Group | Features |
|---|---|
| **Hostname** | length, subdomain count, dot count, hyphen count, digit/letter ratios, entropy, label count, max label length |
| **Domain** | suspicious keywords, punycode, suspicious TLD, IP address, brand impersonation, structural suspiciousness |
| **Path** | length, depth, keyword count/ratio, entropy, double-slash, encoded chars |
| **URL** | total length, query presence, fragment, @ symbol, custom port, javascript/data scheme |
| **Brand** | known brand count, brand in subdomain |

---

## 🧩 Chrome Extension

The extension scans every URL you visit and shows a colour-coded badge:

| Badge | Meaning |
|---|---|
| 🟢 **SAFE** | No malicious indicators detected |
| 🟡 **SUSPICIOUS** | Caution — review before proceeding |
| 🔴 **MALICIOUS** | Strong phishing or malware indicators |

### Installation

1. Open Chrome → `chrome://extensions/`
2. Enable **Developer mode** (top right toggle)
3. Click **Load unpacked**
4. Select the `backend/app/extension/` folder

---

## 🔐 Security Design

- **Trusted-domain safeguard** — 250+ known legitimate domains are protected from ML false positives. Structural danger signals (IP host, punycode, `@` in authority) can still override the safeguard.
- **Hosting platform isolation** — GitHub Pages, Netlify, Vercel, Firebase etc. are never auto-trusted because they serve user-controlled content.
- **LRU result cache** — The last 512 unique URL predictions are cached in memory to prevent redundant ML inference on repeated scans.
- **Rate limiting** — 60 requests/minute per IP on all mutation endpoints.
- **Model integrity** — SHA-256 of the `.pkl` file is computed at startup and exposed in `/health` for auditing.
- **Security headers** — `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` added to every response.

---
