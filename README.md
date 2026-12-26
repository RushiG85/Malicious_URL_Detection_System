# URL Shield | Malicious URL Detection V1.0

URL Shield checks links for phishing and other threats. Scan a URL in the dashboard or use the Chrome extension to check pages while browsing.

## Run locally

Use Git and 64-bit Python. The local reference environment uses **CPython 3.14.3 on Windows**. Run all commands from the repository root. If you already have this folder, skip the clone and open a terminal in it.

```bash
git clone https://github.com/RushiG85/Malicious_URL_Detection_System.git
cd Malicious_URL_Detection_System
```

**Windows PowerShell**

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip check
```

If PowerShell blocks activation, use `.\.venv\Scripts\python.exe` in place of `python` in subsequent commands. No execution policy change is needed.

**macOS or Linux** (alternative setup)

```bash
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip check
```
### Install the model

Git excludes the model binary. If either file below is missing, get the matching V1.0 pair from the project maintainer or [train and validate a model](#train-and-validate).

- `ml/saved_models/url_model_v1_0.joblib`
- `ml/saved_models/url_model_v1_0.json`

### Start the server

```bash
python -m uvicorn backend.app.main:app --reload
```

Check that [health](http://127.0.0.1:8000/health) shows `healthy`, then open the [dashboard](http://127.0.0.1:8000/dashboard/). Keep the server running while scanning. Press **Ctrl+C** to stop it.

For Chrome, open `chrome://extensions`, enable **Developer mode**, click **Load unpacked** and select `backend/app/extension/`.

## V1.0 model results

The [saved results](ml/saved_models/url_model_v1_0.json) measure the ML model alone. The full scanner also uses the checks below.

| Test URLs | Accuracy | Precision | Recall | F1 | False positive rate |
|---:|---:|---:|---:|---:|---:|
| 120,000 | 96.92% | 98.14% | 93.56% | 95.79% | 1.07% |

The model flagged 799 of 75,000 benign URLs and missed 2,899 of 45,000 malicious URLs.

## How URL detection works

Random Forest, XGBoost and LightGBM analyze URL structure. Character models check patterns in the hostname, path, query and full URL. V1.0 combines their predictions with a precision specialist and uses an ML threshold of 0.45.

| Check | Default weight |
|---|---:|
| ML prediction | 50% |
| URL rules | 20% |
| Threat intelligence | 15% |
| HTML inspection | 10% |
| Domain age | 5% |

URL rules take over the threat intelligence share when providers are unavailable. They also take over the HTML share if inspection fails and the browser provides no usable evidence.

Scores of **0-49** are safe, **50-84** suspicious and **85-100** malicious. Confirmed threats and strong phishing evidence can override the score. Insufficient evidence can produce an **inconclusive** result.

## Train and validate

Training uses five files under `ml/dataset/`. V1.0 selected 800,000 unique URLs for training (640,000), calibration (20,000), threshold tuning (20,000) and testing (120,000).

| File | Read | Selected |
|---|---:|---:|
| prepared/training_urls_v3.csv | 573,001 | 350,955 |
| real_world/mixed/malicious_phish.csv | 544,168 | 288,062 |
| real_world/mixed/phishing_site_urls.csv | 66,301 | 54,597 |
| real_world/benign/tranco.csv | 785,500 | 106,385 |
| real_world/malicious/openphish.txt | 300 | 1 |

```bash
python ml/training/train_model_v1_0.py
python ml/training/validate_model_v1_0.py
```

Training saves a candidate under `ml/saved_models/candidates/<sha256>/`. Validation selects the only candidate or the installed model if there are no candidates. With multiple candidates, append `--sha256` and the checksum printed by training to the validation command.

To deploy a validated candidate, copy its two files into `ml/saved_models/`, set `MODEL_SHA256` in [model_registry.py](backend/app/services/model_registry.py) to the trusted checksum and restart the server.
