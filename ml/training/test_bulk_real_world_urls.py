"""
Bulk URL testing for the Malicious URL Detection project.
Run from project root:
    python ml/training/test_bulk_real_world_urls.py

Submits URL strings to the local API only. It never opens URLs in a browser.
Synthetic phishing examples use reserved .test domains (RFC 2606).
"""
import argparse
import csv
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

try:
    import requests
except ImportError:
    print("Install requests: python -m pip install requests")
    sys.exit(1)

CASES = []

def add(category, expected, urls):
    CASES.extend({"category": category, "expected": expected, "url": u} for u in urls.split())

# Popular legitimate sites. Expected labels are test expectations, not guarantees.
add("legitimate_search_technology", "SAFE", """
https://www.google.com/ https://www.bing.com/ https://search.yahoo.com/
https://duckduckgo.com/ https://www.baidu.com/ https://www.microsoft.com/
https://www.apple.com/ https://www.amazon.com/ https://www.ibm.com/
https://www.oracle.com/ https://www.intel.com/ https://www.nvidia.com/
https://www.adobe.com/ https://www.samsung.com/ https://www.sony.com/
https://www.dell.com/ https://www.hp.com/ https://www.lenovo.com/
https://www.cisco.com/ https://www.mozilla.org/ https://chatgpt.com/
""")
add("legitimate_developer_cloud", "SAFE", """
https://github.com/ https://gitlab.com/ https://bitbucket.org/
https://stackoverflow.com/ https://developer.mozilla.org/ https://docs.python.org/3/
https://pypi.org/ https://www.npmjs.com/ https://nodejs.org/
https://www.docker.com/ https://kubernetes.io/ https://www.tensorflow.org/
https://pytorch.org/ https://scikit-learn.org/ https://fastapi.tiangolo.com/
https://www.djangoproject.com/ https://code.visualstudio.com/ https://www.jetbrains.com/
https://cloud.google.com/ https://azure.microsoft.com/ https://aws.amazon.com/
https://www.cloudflare.com/ https://vercel.com/ https://www.netlify.com/
""")
add("legitimate_social_communication", "SAFE", """
https://www.linkedin.com/ https://www.facebook.com/ https://www.instagram.com/
https://www.youtube.com/ https://www.reddit.com/ https://www.pinterest.com/
https://www.snapchat.com/ https://www.tiktok.com/ https://discord.com/
https://www.whatsapp.com/ https://telegram.org/ https://www.messenger.com/
https://x.com/ https://zoom.us/ https://teams.microsoft.com/
""")
add("legitimate_shopping_travel", "SAFE", """
https://www.ebay.com/ https://www.walmart.com/ https://www.target.com/
https://www.etsy.com/ https://www.shopify.com/ https://www.aliexpress.com/
https://www.booking.com/ https://www.airbnb.com/ https://www.expedia.com/
https://www.tripadvisor.com/ https://www.uber.com/ https://www.lyft.com/
https://www.flipkart.com/ https://www.myntra.com/ https://www.ajio.com/
https://www.ikea.com/
""")
add("legitimate_finance_banking", "SAFE", """
https://www.paypal.com/ https://www.visa.com/ https://www.mastercard.com/
https://www.americanexpress.com/ https://www.fidelity.com/ https://www.schwab.com/
https://www.nasdaq.com/ https://www.nyse.com/ https://www.bankofamerica.com/
https://www.jpmorganchase.com/ https://www.hsbc.com/ https://www.barclays.co.uk/
https://www.sbi.co.in/ https://www.hdfcbank.com/ https://www.icicibank.com/
https://www.axisbank.com/ https://www.kotak.com/
""")
add("legitimate_education_reference", "SAFE", """
https://www.wikipedia.org/ https://www.britannica.com/ https://www.coursera.org/
https://www.edx.org/ https://www.udemy.com/ https://www.khanacademy.org/
https://www.mit.edu/ https://www.harvard.edu/ https://www.stanford.edu/
https://www.cam.ac.uk/ https://www.ox.ac.uk/ https://www.nature.com/
https://www.science.org/ https://arxiv.org/ https://scholar.google.com/
""")
add("legitimate_news_government_health", "SAFE", """
https://www.bbc.com/ https://www.reuters.com/ https://apnews.com/
https://www.theguardian.com/ https://www.nytimes.com/ https://www.washingtonpost.com/
https://www.cnn.com/ https://www.npr.org/ https://www.aljazeera.com/
https://www.indiatoday.in/ https://www.thehindu.com/ https://indianexpress.com/
https://www.ndtv.com/ https://www.india.gov.in/ https://www.digitalindia.gov.in/
https://uidai.gov.in/ https://www.incometax.gov.in/ https://www.gst.gov.in/
https://www.rbi.org.in/ https://www.npci.org.in/ https://www.usa.gov/
https://www.gov.uk/ https://www.gov.au/ https://www.canada.ca/
https://europa.eu/ https://www.who.int/ https://www.cdc.gov/
https://www.nih.gov/ https://www.nhs.uk/ https://www.mayoclinic.org/
""")

# Hosting platforms must not be automatically trusted; SUSPICIOUS or MALICIOUS is expected.
add("user_content_hosting", "REVIEW", """
https://sites.google.com/ https://sites.google.com/view/example-login/
https://example.amazonaws.com/login https://login-example.s3.amazonaws.com/index.html
https://tenant.sharepoint.com/example https://company-my.sharepoint.com/personal/example
https://example.github.io/login/ https://user-pages.gitlab.io/account/
https://example.web.app/login https://example.firebaseapp.com/verify
https://example.netlify.app/signin https://example.vercel.app/account/verify
https://example.pages.dev/login
""")

# Synthetic phishing-style fixtures use reserved .test names; they are never visited.
add("synthetic_phishing_brand_impersonation", "REVIEW", """
https://google-account-verify.test/login https://google-security-alert.test/verify
https://goog1e-login.test/account https://g00gle-support.test/secure
https://paypal-account-check.test/verify https://paypa1-security.test/login
https://paypal-billing-update.test/confirm https://apple-id-verification.test/signin
https://apple-security-check.test/account https://icloud-password-reset.test/login
https://microsoft-account-alert.test/verify https://micros0ft-login.test/secure
https://office365-password-check.test/signin https://outlook-account-recovery.test/login
https://amazon-order-refund.test/confirm https://amaz0n-account-security.test/login
https://amazon-payment-update.test/verify https://facebook-security-check.test/login
https://faceb00k-account-alert.test/verify https://instagram-bluebadge-check.test/login
https://instagram-security-review.test/verify https://netflix-payment-failed.test/update
https://netflix-account-confirm.test/login https://linkedin-identity-check.test/verify
https://github-token-expired.test/login https://dropbox-storage-alert.test/verify
https://docusign-document-review.test/sign https://zoom-meeting-auth.test/login
https://steam-wallet-security.test/verify https://bank-account-validation.test/login
https://secure-online-banking.test/verify https://hdfc-account-update.test/login
https://sbi-kyc-update.test/verify https://icici-security-alert.test/login
https://upi-refund-claim.test/collect https://delivery-fee-payment.test/track
https://courier-parcel-hold.test/confirm https://tax-refund-claim.test/submit
https://government-subsidy-apply.test/login
""")

# Parsing, normalization, IP, query, port, path and suspicious-TLD cases.
add("url_edge_cases", "REVIEW", """
https://accounts.google.com?email=a@b.com
https://example.com/path?next=https://other.example/login
https://example.com/login?redirect=%2Faccount
https://example.com/account/verify#section
https://example.com:8443/login http://example.test:8080/account
https://sub.login.example.test/secure
https://login.example.test@evil.test/account
https://example.test/path%2Flogin https://example.test/download.exe
https://example.test/secure/banking/account
https://example.test/free-account-bonus https://example.test/verify-your-account-now
www.google.com google.co.in amazon.co.uk //example.test/login
http://127.0.0.1/login http://192.168.1.10/login
http://[::1]/login http://3232235786/login http://0x7f.0.0.1/login
http://evil.test:8080/ https://example.test/path.zip
""")
add("synthetic_suspicious_patterns", "REVIEW", """
https://secure-login-account.test/ https://account-verification.test/
https://password-expired.test/reset https://payment-confirmation.test/checkout
https://free-gift-card.test/claim https://banking-support.test/customer/login
https://xn--pple-43d.test/login https://xn--googl-fsa.test/verify
https://google.com.evil.test/login https://paypal.com.evil.test/signin
https://microsoft.com.evil.test/account https://amazon.com.evil.test/order
https://login-google.example.test/secure https://support-paypal.invalid/verify
""")

def get_status(data):
    value = data.get("status") or data.get("prediction") or data.get("risk_level")
    value = str(value or "UNKNOWN").strip().upper()
    if value in ("PHISHING", "DANGEROUS"):
        return "MALICIOUS"
    return value

def main():
    parser = argparse.ArgumentParser(description="Bulk-test URLs against the local API.")
    parser.add_argument("--api", default="http://127.0.0.1:8000/api/analyze")
    parser.add_argument("--timeout", type=float, default=15)
    parser.add_argument("--delay", type=float, default=0.05)
    parser.add_argument("--output-dir", default="test_results")
    args = parser.parse_args()

    health_url = args.api.rsplit("/api/", 1)[0] + "/health"
    print("=" * 72)
    print("MALICIOUS URL DETECTOR - BULK URL TEST")
    print(f"API: {args.api}")
    print(f"Cases: {len(CASES)}")
    print("URLs are submitted to the local API only; none are opened.")
    print("=" * 72)
    try:
        health = requests.get(health_url, timeout=args.timeout)
        health.raise_for_status()
        print("Backend health:", health.text)
    except requests.RequestException as exc:
        print("Cannot reach backend. Start FastAPI first.")
        print(exc)
        return 2

    results = []
    counts = Counter()
    passed = failed = errors = 0

    for i, case in enumerate(CASES, 1):
        row = {
            "number": i, "category": case["category"], "url": case["url"],
            "expected": case["expected"], "actual": "ERROR",
            "risk_score": "", "safety_score": "", "ml_prediction": "",
            "ml_phishing_probability": "", "decision_source": "",
            "reasons": "", "result": "ERROR", "error": "",
        }
        try:
            response = requests.post(
                args.api, json={"url": case["url"]}, timeout=args.timeout
            )
            response.raise_for_status()
            data = response.json()
            actual = get_status(data)
            row["actual"] = actual
            row["risk_score"] = data.get("risk_score", "")
            row["safety_score"] = data.get("safety_score", "")
            row["ml_prediction"] = data.get("ml_prediction", "")
            row["ml_phishing_probability"] = data.get(
                "ml_phishing_probability_percent",
                data.get("ml_phishing_probability", "")
            )
            row["decision_source"] = data.get("final_decision_source", "")
            reasons = data.get("reasons", [])
            row["reasons"] = " | ".join(map(str, reasons)) if isinstance(reasons, list) else str(reasons)
            counts[actual] += 1
            expected = case["expected"]
            ok = actual in ("SUSPICIOUS", "MALICIOUS") if expected == "REVIEW" else actual == expected
            row["result"] = "PASS" if ok else "FAIL"
            if ok:
                passed += 1
            else:
                failed += 1
            print(f"[{i:03}/{len(CASES)}] {row['result']:<4} {actual:<10} "
                  f"risk={str(row['risk_score']):>3}  {case['url'][:68]}")
        except (requests.RequestException, ValueError) as exc:
            row["error"] = str(exc)
            errors += 1
            print(f"[{i:03}/{len(CASES)}] ERROR {case['url'][:55]} :: {exc}")
        results.append(row)
        if args.delay:
            time.sleep(args.delay)

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output = out_dir / f"bulk_url_test_results_{stamp}.csv"
    with output.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0]))
        writer.writeheader()
        writer.writerows(results)

    completed = len(CASES) - errors
    print("\n" + "=" * 72)
    print("SUMMARY")
    print(f"Total URLs: {len(CASES)} | API responses: {completed}")
    print(f"PASS: {passed} | FAIL: {failed} | ERRORS: {errors}")
    if completed:
        print(f"Pass rate: {passed / completed * 100:.2f}%")
    print("Actual classifications:", dict(counts))
    print("CSV report:", output.resolve())
    print("Note: expected labels are test expectations, not ground-truth guarantees.")
    return 0 if errors == 0 else 1

if __name__ == "__main__":
    raise SystemExit(main())
