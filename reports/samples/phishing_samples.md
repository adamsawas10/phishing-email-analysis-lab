# Phishing Email Samples Analyzed

---

## Sample 01 — PayPal Account Suspension

**From:** support@paypal-secure-verify.net
**Reply-To:** noreply@paypa1-alerts.com
**To:** victim@gmail.com
**Subject:** Urgent: Your PayPal Account Has Been Limited
**Date:** Mon, 10 Jun 2026 03:42:17 +0000
**Received:** from mail.paypal-secure-verify.net (185.220.101.45)

**Body:**
> Dear Customer,
> We have noticed unusual activity on your PayPal account. Your account has been temporarily limited.
> Please verify your information immediately to avoid permanent suspension.
> Click here to restore access: http://paypal-secure-verify.net/login/restore?token=xK92mPQl

**Verdict:** MALICIOUS
**Findings:** Spoofed sender domain, mismatched Reply-To, suspicious IP (185.220.101.45), misleading URL mimicking PayPal

---

## Sample 02 — Microsoft Account Alert

**From:** security@microsoftalert-signin.com
**Reply-To:** security@microsoftalert-signin.com
**To:** victim@outlook.com
**Subject:** Action Required: Unusual Sign-in Activity Detected
**Date:** Tue, 11 Jun 2026 11:15:44 +0000
**Received:** from smtp.microsoftalert-signin.com (91.243.44.12)

**Body:**
> We detected a sign-in to your Microsoft account from an unrecognized device.
> Location: Kyiv, Ukraine | Device: Windows 11
> If this wasn't you, secure your account immediately:
> https://microsoftalert-signin.com/secure/verify?session=aX34kRp2

**Verdict:** MALICIOUS
**Findings:** Fraudulent domain impersonating Microsoft, suspicious Eastern European IP (91.243.44.12), fake urgency, credential harvesting URL

---

## Sample 03 — Amazon Order Confirmation

**From:** orders@amazon-order-confirm.xyz
**Reply-To:** support@amaz0n-help.net
**To:** victim@yahoo.com
**Subject:** Your Order #114-8392011-4920384 Has Been Shipped
**Date:** Wed, 12 Jun 2026 08:22:09 +0000
**Received:** from mailer.amazon-order-confirm.xyz (194.165.16.78)

**Body:**
> Hello,
> Your recent order has been shipped. Total charged: $349.99
> If you did not place this order, click here to cancel and get a refund:
> http://amazon-order-confirm.xyz/cancel?ref=ORD-8392011

**Verdict:** MALICIOUS
**Findings:** Non-Amazon domain, mismatched Reply-To, suspicious IP (194.165.16.78), urgency tactic using fake charge, credential/payment harvesting link

---

## Sample 04 — Bank of America Security Alert

**From:** alerts@bankofamerica-secure.net
**Reply-To:** noreply@boa-customerservice.com
**To:** victim@gmail.com
**Subject:** Your Account Has Been Locked — Immediate Action Required
**Date:** Thu, 13 Jun 2026 14:55:31 +0000
**Received:** from smtp.bankofamerica-secure.net (77.91.124.55)

**Body:**
> Dear Valued Customer,
> Our fraud detection system has flagged your account for suspicious activity.
> Your account has been locked for your protection.
> Verify your identity here: https://bankofamerica-secure.net/verify/identity

**Verdict:** MALICIOUS
**Findings:** Fraudulent domain spoofing Bank of America, suspicious IP (77.91.124.55), high urgency language, identity theft harvesting URL

---

## Sample 05 — IRS Tax Refund

**From:** refunds@irs-gov-refund.com
**Reply-To:** tax.refund@irs-gov-refund.com
**To:** victim@gmail.com
**Subject:** You Have a Pending Tax Refund of $1,842.00
**Date:** Fri, 14 Jun 2026 09:10:22 +0000
**Received:** from mail.irs-gov-refund.com (45.142.212.100)

**Body:**
> The Internal Revenue Service has calculated your tax refund.
> Amount: $1,842.00
> To claim your refund, submit your banking details here:
> https://irs-gov-refund.com/claim/refund?id=TXR-29481

**Verdict:** MALICIOUS
**Findings:** IRS never contacts taxpayers via email, fraudulent domain, suspicious IP (45.142.212.100), financial information harvesting

---

## Samples 06–15 — Safe / Legitimate Emails

| # | Sender | Subject | Verdict | Notes |
|---|--------|---------|---------|-------|
| 06 | noreply@github.com | Your security alert | SAFE | Legitimate GitHub domain, valid SPF/DKIM/DMARC |
| 07 | no-reply@accounts.google.com | New sign-in to your Google Account | SAFE | Legitimate Google domain, all headers verified |
| 08 | do-not-reply@paypal.com | Receipt for your PayPal payment | SAFE | Legitimate PayPal domain, valid authentication |
| 09 | noreply@spotify.com | Your Spotify receipt | SAFE | Legitimate Spotify domain, headers clean |
| 10 | alerts@amazon.com | Your order has been delivered | SAFE | Legitimate Amazon domain, all checks passed |
| 11 | support@slack.com | New login to your Slack account | SAFE | Legitimate Slack domain, valid DKIM |
| 12 | noreply@dropbox.com | Someone shared a file with you | SAFE | Legitimate Dropbox domain, headers verified |
| 13 | newsletters@linkedin.com | People are viewing your profile | SAFE | Legitimate LinkedIn domain, valid SPF |
| 14 | no-reply@apple.com | Your Apple ID was used to sign in | SAFE | Legitimate Apple domain, all headers verified |
| 15 | billing@zoom.us | Your Zoom invoice | SAFE | Legitimate Zoom domain, headers clean |
