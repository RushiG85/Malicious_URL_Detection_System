# 🛡️ Malicious URL Detection System

<div align="center">

![Python](https://img.shields.io/badge/Python-3.11+-blue?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688?style=flat-square&logo=fastapi&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.4+-F7931E?style=flat-square&logo=scikitlearn&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)

</div>

---

## What is this?

A real-time URL security scanner that tells you whether a website link is **safe, suspicious, or malicious** — before you click it. It uses a machine learning model trained on over **650,000 URLs**, combined with rule-based checks and live threat feeds, to catch phishing sites, malware links, and scam domains. It comes with a **web dashboard** for scanning URLs manually and a **Chrome extension** that scans every page you visit automatically.

No external AI service is required — everything runs locally on your machine.

---

## ✨ Features

| | Capability |
|---|---|
| 🤖 **ML Model** | Random Forest V7.4 — 42 URL features, trained on 657K real URLs |
| ⚙️ **Rule Engine** | 20+ security rules: IP detection, brand impersonation, C2 paths, injection patterns, DGA detection |
| 🌐 **Threat Intel** | Google Safe Browsing v4 + URLhaus live threat feed |
| 📅 **Domain Intelligence** | RDAP registration age, DNS resolution, TLS certificate checks |
| 🔎 **INCONCLUSIVE Verdict** | Returns "uncertain" instead of guessing SAFE when ML confidence is low |
| 🛡️ **Trusted Domain Guard** | 250+ known legitimate domains protected from false positives |
| 💾 **Scan History** | SQLite-backed history with statistics |
| 🌍 **Dashboard** | Web UI for scanning URLs, viewing history and stats |
| 🧩 **Chrome Extension** | Real-time scanning on every page visit |

---

## 🚀 Quick Start

### Prerequisites

- Python **3.11+**
- Google Chrome (for the extension)

### 1. Clone the repo

```bash
git clone https://github.com/RushiG85/Malicious_URL_Detection_System.git
cd Malicious_URL_Detection_System
```

### 2. Create and activate a virtual environment

```bash
# Windows
python -m venv Malicious_URL_Detection
Malicious_URL_Detection\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure API keys (optional)

Create a `.env` file in the project root:

```
GOOGLE_SAFE_BROWSING_API_KEY=your_key_here
```

> Without this key the system still works fully — Google Safe Browsing checks are silently skipped.

### 5. Train the ML model

The trained model file is not included in the repo (it's 300 MB). You must train it once before starting the server.

**Step 1 — Run the benchmark** (compares all models, saves report — ~10 min):
```bash
python ml/training/benchmark_models.py
```

**Step 2 — Train and save the production model** (~5 min):
```bash
python ml/training/train_model_v7_4.py
```

**Step 3 — Validate the model** (optional sanity check):
```bash
python ml/training/validate_model_v7_4.py
```

### 6. Start the server

```bash
python -m uvicorn backend.app.main:app --reload
```

### 7. Open the dashboard

Go to: **http://127.0.0.1:8000/dashboard/**

---

## 🧩 Chrome Extension — Installation

1. Open Chrome and go to `chrome://extensions/`
2. Turn on **Developer mode** (toggle in the top-right corner)
3. Click **Load unpacked**
4. Select the folder: `backend/app/extension/`
5. The shield icon will appear in your Chrome toolbar

The extension scans every URL you visit and shows a result:

| Verdict | Meaning |
|---|---|
| 🟢 **SAFE** | No threats detected |
| 🟡 **SUSPICIOUS** | Proceed with caution |
| 🔴 **MALICIOUS** | Strong phishing or malware indicators — do not proceed |
| 🔵 **INCONCLUSIVE** | Not enough evidence to decide — treat with caution |

> **Note:** The server must be running (`uvicorn ...`) for the extension to work.

---

## 🧠 ML Model — V7.4 Results

The model was trained on **657,128 URLs** and tested on a completely separate **121,905 URLs** that it never saw during training (zero hostname overlap).

### Training Data

| Source | Count | Label |
|---|---|---|
| Base dataset (PhiUSIIL + curated) | 584,132 | Mixed |
| OpenPhish real-world phishing | 240 | Malicious |
| Tranco top-domain list | 30,000 | Legitimate |
| Generated hard negatives | 120,000 | Legitimate |
| Generated hard malicious examples | 50,000 | Malicious |
| **Total training URLs** | **657,128** | |
| **Holdout test URLs** | **121,905** | |

### Model Performance (on true holdout — never seen during training)

| Metric | Score |
|---|---|
| **Accuracy** | **98.27%** |
| **Precision** | **96.89%** |
| **Recall (Phishing caught)** | **92.34%** |
| **F1 Score** | **94.56%** |
| **False Positive Rate** | **0.58%** |

> **What this means in plain terms:**
> - Out of 100 phishing URLs, the model catches **92**
> - Out of 100 safe URLs, it only wrongly flags **less than 1**

### 42 Features Used

| Group | Features |
|---|---|
| **Hostname** | length, subdomain count, dot count, hyphen count, digit/letter ratios, entropy, label count, max label length, **hostname entropy** |
| **Domain** | suspicious keywords, punycode, suspicious TLD, IP address, brand impersonation, structural pattern |
| **Path** | length, depth, keyword count/ratio, entropy, double-slash, encoded characters |
| **URL** | total length, query, fragment, @ symbol, custom port, javascript/data scheme |
| **Brand** | known brand count, brand in subdomain |

---

## ⚙️ Environment Variables

| Variable | Required | Description |
|---|---|---|
| `GOOGLE_SAFE_BROWSING_API_KEY` | Optional | Enables Google Safe Browsing threat checks |
| `URLHAUS_AUTH_KEY` | Optional | Higher rate limits on URLhaus threat feed |
| `JWT_SECRET_KEY` | Optional | Custom JWT secret (auto-generated if not set) |

---

## 📄 License

MIT License — free to use, modify, and distribute.
