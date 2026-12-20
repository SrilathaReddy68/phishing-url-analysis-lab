import base64, os, re, subprocess, sys
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests

API_KEY = os.environ.get("VT_API_KEY")

def refang(url):
    # turns hxxp://evil[.]com into http://evil.com
    return url.replace("hxxp", "http").replace("[.]", ".").strip()

def vt_lookup(url):
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    r = requests.get(
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        headers={"x-apikey": API_KEY}, timeout=20)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json()["data"]["attributes"]["last_analysis_stats"]

def domain_age_days(domain):
    out = subprocess.run(["whois", domain], capture_output=True,
                         text=True, timeout=30).stdout
    m = re.search(r"(?:Creation Date|created):\s*(\S+)", out, re.I)
    if not m:
        return None
    try:
        created = datetime.fromisoformat(m.group(1).replace("Z", "+00:00"))
    except ValueError:
        return None
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - created).days

def main():
    if not API_KEY:
        sys.exit("Set your key first: export VT_API_KEY='your-key'")
    if len(sys.argv) < 2:
        sys.exit("Usage: python scripts/url_check.py <url>")
    url = refang(sys.argv[1])
    domain = urlparse(url).hostname or ""
    stats = vt_lookup(url)
    age = domain_age_days(domain)

    print(f"URL:          {url}")
    print(f"Domain:       {domain}")
    print(f"Domain age:   {age if age is not None else 'unknown'} days")
    print(f"VirusTotal:   {stats if stats else 'not scanned before'}")

    malicious = (stats or {}).get("malicious", 0)
    if malicious >= 3:
        verdict = "LIKELY MALICIOUS"
    elif malicious > 0 or (age is not None and age < 30):
        verdict = "SUSPICIOUS"
    else:
        verdict = "NO DETECTIONS (not proof it is safe)"
    print(f"Verdict:      {verdict}")

main()
