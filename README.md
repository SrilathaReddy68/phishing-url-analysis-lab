# Phishing & URL Analysis Lab

A hands-on lab for analyzing suspicious URLs, built on a VirtualBox VM
(Lubuntu) with a Python enrichment script.

## What it does
- scripts/url_check.py takes a defanged URL, queries VirusTotal,
  checks domain age through WHOIS, and prints a verdict.
- reports/ holds one incident report per analyzed sample.
- evidence/ and screenshots/ hold the supporting evidence.

## Methodology
Passive analysis only: lookups through VirusTotal and WHOIS, with no
visits to malicious URLs. All indicators are defanged.

## Tools
Python, VirusTotal API, WHOIS, URLhaus, MITRE ATT&CK.

## Setup
Set your VirusTotal key as an environment variable and never commit it:
export VT_API_KEY='your-key'

## Samples
- Sample 01: raw-IP malware URL (listed on URLhaus), likely malicious
