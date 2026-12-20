# Incident Report: Sample 01

**Date analyzed:** 2026-12-13

**Source:** URLhaus (abuse.ch) recent URLs list
**URL (defanged):** hxxp://210[.]208[.]110[.]147:45888/i

## Summary
Raw-IP URL on a non-standard port, flagged malicious by VirusTotal.
Verdict: likely malicious (malware distribution).

## Analysis
- Host type: IP address (no domain, so no registration age)
- Port / path: 45888, /i
- VirusTotal: 14 malicious, 0 suspicious, 33 undetected, 46 harmless
- WHOIS: IP in block 210.208.96.0 - 210.208.127.255, netname TTN-TW 
(Taiwan Telecommunication Network Services Co., LTD.); a second record lists TFN-NET (Taiwan Mobile). Country: TW.
- URLhaus status: Online; first listed 2026-12-13 14:23 UTC
- URLhaus tag: Mozi (as classified by URLhaus; not independently confirmed)
- File type: not recorded

## Verdict
Likely malicious. Confidence: high.

## IOCs
- URL: hxxp://210[.]208[.]110[.]147:45888/i
- IP: 210[.]208[.]110[.]147

## Mapping
MITRE ATT&CK: T1105 (Ingress Tool Transfer)

## Recommendation
- Block the IP and URL at the proxy or firewall.
- Search logs for connections to this IP and isolate any host that
  contacted it.
- Report to the network's abuse contact and to abuse.ch.

## Evidence
- screenshots/sample-01-real-url.png
- evidence/sample-01-whois-summary.txt
- screenshots/sample-01-urlhaus-listing.png
