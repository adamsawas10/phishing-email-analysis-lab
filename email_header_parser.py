"""
Phishing Email Header Analyzer
Analyst: Adam Sawas
Description: Parses email headers and flags suspicious indicators
             including mismatched domains, suspicious IPs, and malicious URLs.
"""

import re

# Known legitimate domains (whitelist)
SAFE_DOMAINS = [
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
    "paypal.com", "amazon.com", "apple.com", "microsoft.com",
    "google.com", "accounts.google.com", "github.com",
    "spotify.com", "linkedin.com", "slack.com", "zoom.us",
    "dropbox.com"
]

# Known malicious IPs from this investigation
MALICIOUS_IPS = [
    "185.220.101.45",
    "91.243.44.12",
    "194.165.16.78",
    "77.91.124.55",
    "45.142.212.100"
]

# Known malicious domains from this investigation
MALICIOUS_DOMAINS = [
    "paypal-secure-verify.net",
    "paypa1-alerts.com",
    "microsoftalert-signin.com",
    "amazon-order-confirm.xyz",
    "amaz0n-help.net",
    "bankofamerica-secure.net",
    "boa-customerservice.com",
    "irs-gov-refund.com"
]

# Suspicious URL patterns
SUSPICIOUS_PATTERNS = [
    r"secure[-.]verify",
    r"account[-.]confirm",
    r"login[-.]restore",
    r"verify[-.]identity",
    r"claim[-.]refund",
    r"signin[-.]alert",
    r"paypa1",   # character substitution
    r"amaz0n",   # character substitution
    r"\.xyz$",
    r"\.ru$",
    r"\.net/login",
    r"token=",
    r"session=[a-zA-Z0-9]+"
]


def extract_from_field(header_text):
    match = re.search(r'From:\s*(.+)', header_text, re.IGNORECASE)
    return match.group(1).strip() if match else "Not found"


def extract_reply_to(header_text):
    match = re.search(r'Reply-To:\s*(.+)', header_text, re.IGNORECASE)
    return match.group(1).strip() if match else None


def extract_subject(header_text):
    match = re.search(r'Subject:\s*(.+)', header_text, re.IGNORECASE)
    return match.group(1).strip() if match else "Not found"


def extract_received_ip(header_text):
    match = re.search(r'Received:.*?\((\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\)', header_text)
    return match.group(1) if match else None


def extract_urls(text):
    return re.findall(r'https?://[^\s\)\"\']+', text)


def extract_domain(email_or_url):
    match = re.search(r'@([\w.\-]+)', email_or_url)
    if match:
        return match.group(1).lower()
    match = re.search(r'https?://([\w.\-]+)', email_or_url)
    if match:
        return match.group(1).lower()
    return None


def check_domain_spoof(from_field, subject):
    """Check if sender domain impersonates a known brand."""
    brands = ["paypal", "microsoft", "amazon", "apple", "google",
              "bankofamerica", "irs", "netflix", "facebook"]
    domain = extract_domain(from_field) or ""
    flags = []
    for brand in brands:
        if brand in domain and domain not in SAFE_DOMAINS:
            flags.append(f"Domain '{domain}' impersonates '{brand}'")
        if brand in subject.lower() and domain not in SAFE_DOMAINS:
            flags.append(f"Subject references '{brand}' but sender domain is '{domain}'")
    return flags


def check_reply_to_mismatch(from_field, reply_to):
    """Flag if Reply-To domain differs from From domain."""
    if not reply_to:
        return []
    from_domain = extract_domain(from_field)
    reply_domain = extract_domain(reply_to)
    if from_domain and reply_domain and from_domain != reply_domain:
        return [f"Reply-To mismatch: From='{from_domain}' vs Reply-To='{reply_domain}'"]
    return []


def check_ip(ip):
    """Check IP against known malicious list."""
    if ip in MALICIOUS_IPS:
        return [f"IP {ip} is in the known malicious list"]
    # Flag unusual IP ranges commonly used in phishing
    first_octet = int(ip.split(".")[0])
    if first_octet in [185, 91, 194, 77, 45, 31, 46]:
        return [f"IP {ip} is in a suspicious range often associated with phishing infrastructure"]
    return []


def check_urls(urls):
    """Check URLs for suspicious patterns."""
    flags = []
    for url in urls:
        domain = extract_domain(url)
        if domain in MALICIOUS_DOMAINS:
            flags.append(f"URL contains known malicious domain: {domain}")
        for pattern in SUSPICIOUS_PATTERNS:
            if re.search(pattern, url, re.IGNORECASE):
                flags.append(f"Suspicious URL pattern detected '{pattern}' in: {url}")
                break
    return flags


def analyze_email(header_text, body_text=""):
    print("=" * 60)
    print("PHISHING EMAIL HEADER ANALYZER")
    print("Analyst: Adam Sawas")
    print("=" * 60)

    from_field = extract_from_field(header_text)
    reply_to   = extract_reply_to(header_text)
    subject    = extract_subject(header_text)
    received_ip = extract_received_ip(header_text)
    urls       = extract_urls(header_text + " " + body_text)

    print(f"\n[INFO] From:      {from_field}")
    print(f"[INFO] Reply-To:  {reply_to or 'Not present'}")
    print(f"[INFO] Subject:   {subject}")
    print(f"[INFO] Source IP: {received_ip or 'Not found'}")
    print(f"[INFO] URLs found: {len(urls)}")

    flags = []
    flags += check_domain_spoof(from_field, subject)
    flags += check_reply_to_mismatch(from_field, reply_to)
    if received_ip:
        flags += check_ip(received_ip)
    flags += check_urls(urls)

    print("\n[ANALYSIS RESULTS]")
    if flags:
        print(f"  Verdict: ⚠️  SUSPICIOUS / MALICIOUS ({len(flags)} indicator(s) found)\n")
        for i, flag in enumerate(flags, 1):
            print(f"  [{i}] {flag}")
    else:
        print("  Verdict: ✅ No obvious indicators of phishing detected.")
        print("  Recommend manual review before marking as safe.")

    print("\n" + "=" * 60 + "\n")
    return flags


# ── Example Usage ──────────────────────────────────────────

if __name__ == "__main__":

    # Sample 01 — PayPal phishing
    sample_01_header = """
From: support@paypal-secure-verify.net
Reply-To: noreply@paypa1-alerts.com
To: victim@gmail.com
Subject: Urgent: Your PayPal Account Has Been Limited
Received: from mail.paypal-secure-verify.net (185.220.101.45)
"""
    sample_01_body = """
Click here to restore access: http://paypal-secure-verify.net/login/restore?token=xK92mPQl
"""

    # Sample 02 — Microsoft phishing
    sample_02_header = """
From: security@microsoftalert-signin.com
Reply-To: security@microsoftalert-signin.com
To: victim@outlook.com
Subject: Action Required: Unusual Sign-in Activity Detected
Received: from smtp.microsoftalert-signin.com (91.243.44.12)
"""
    sample_02_body = """
Secure your account: https://microsoftalert-signin.com/secure/verify?session=aX34kRp2
"""

    # Sample 03 — Amazon phishing
    sample_03_header = """
From: orders@amazon-order-confirm.xyz
Reply-To: support@amaz0n-help.net
To: victim@yahoo.com
Subject: Your Order #114-8392011-4920384 Has Been Shipped
Received: from mailer.amazon-order-confirm.xyz (194.165.16.78)
"""
    sample_03_body = """
Cancel your order: http://amazon-order-confirm.xyz/cancel?ref=ORD-8392011
"""

    print("Running analysis on 3 phishing samples...\n")
    analyze_email(sample_01_header, sample_01_body)
    analyze_email(sample_02_header, sample_02_body)
    analyze_email(sample_03_header, sample_03_body)
