# Phishing Email Analysis Lab

**Analyst:** Adam Sawas  
**Tools Used:** PhishTool, Any.run, Python  
**Emails Analyzed:** 15  
**Malicious Identified:** 5  
**Date:** June 2026

---

## Overview

This project documents a hands-on phishing email analysis lab simulating the first-response workflow of a SOC Analyst. Using PhishTool and Any.run, I analyzed 15 real-world phishing email samples, extracted indicators of compromise (IOCs), and documented findings in structured triage reports. I also developed a Python script to automate email header parsing and flag suspicious indicators.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| PhishTool | Email header analysis, sender reputation, URL inspection |
| Any.run | Dynamic sandbox analysis of suspicious URLs and attachments |
| Python | Automated header parsing and IOC detection |

---

## What I Analyzed

- Email headers — From, Reply-To, Received, SPF/DKIM/DMARC
- Sender domain legitimacy and brand impersonation
- Source IP reputation
- Embedded URLs and redirect chains
- Urgency tactics and social engineering patterns

---

## Key Findings

### Malicious Emails (5/15)

| Sample | Impersonated Brand | Source IP | Tactic |
|--------|-------------------|-----------|--------|
| 01 | PayPal | 185.220.101.45 | Account suspension, credential harvesting |
| 02 | Microsoft | 91.243.44.12 | Fake sign-in alert, credential harvesting |
| 03 | Amazon | 194.165.16.78 | Fake order, payment harvesting |
| 04 | Bank of America | 77.91.124.55 | Account locked, identity theft |
| 05 | IRS | 45.142.212.100 | Fake tax refund, financial data harvesting |

### Common Attack Patterns Observed

- **Domain spoofing** — Fraudulent domains mimicking trusted brands (paypal-secure-verify.net, microsoftalert-signin.com)
- **Character substitution** — Replacing letters with lookalikes (paypa1, amaz0n)
- **Reply-To mismatch** — From and Reply-To domains intentionally different to redirect responses
- **Urgency language** — "Immediate action required", "Account suspended", "Unusual activity"
- **Suspicious TLDs** — Use of .xyz, .net, .ru instead of legitimate .com domains

### Safe Emails (10/15)

Legitimate emails from GitHub, Google, PayPal, Amazon, Apple, Spotify, LinkedIn, Slack, Zoom, and Dropbox — all with valid SPF, DKIM, and DMARC records and clean headers.

---

## Python Script

`email_header_parser.py` automates the triage process by:

- Extracting From, Reply-To, Subject, and source IP from raw email headers
- Detecting brand impersonation via domain analysis
- Flagging Reply-To mismatches
- Checking source IPs against a known malicious IP list
- Scanning URLs for suspicious patterns using regex
- Returning a verdict with a numbered list of indicators found

### Running the Script

```bash
python3 email_header_parser.py
```

### Example Output

```
PHISHING EMAIL HEADER ANALYZER
Analyst: Adam Sawas

[INFO] From:      support@paypal-secure-verify.net
[INFO] Reply-To:  noreply@paypa1-alerts.com
[INFO] Subject:   Urgent: Your PayPal Account Has Been Limited
[INFO] Source IP: 185.220.101.45
[INFO] URLs found: 1

[ANALYSIS RESULTS]
  Verdict: SUSPICIOUS / MALICIOUS (6 indicators found)

  [1] Domain 'paypal-secure-verify.net' impersonates 'paypal'
  [2] Subject references 'paypal' but sender domain is suspicious
  [3] Reply-To mismatch detected
  [4] IP 185.220.101.45 is in the known malicious list
  [5] URL contains known malicious domain
  [6] Suspicious URL pattern detected: secure-verify
```

---

## IOC List

See `reports/ioc_list.txt` for the full list of malicious IPs, domains, and URLs extracted during this investigation.

---

## MITRE ATT&CK Techniques Observed

| Technique ID | Name |
|-------------|------|
| T1566.001 | Phishing: Spearphishing Attachment |
| T1566.002 | Phishing: Spearphishing Link |
| T1598.003 | Phishing for Information: Spearphishing Link |
| T1078 | Valid Accounts (credential harvesting intent) |

---

## Skills Demonstrated

- Email header analysis and IOC extraction
- Phishing triage and incident documentation
- Dynamic malware analysis using sandboxing tools
- Python scripting for security automation
- SOC analyst first-response workflow
