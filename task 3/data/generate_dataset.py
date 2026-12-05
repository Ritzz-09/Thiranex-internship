"""Generate a realistic, balanced dataset of Phishing and Safe emails.

Creates `emails_dataset.csv` with 240 emails (120 Phishing, 120 Safe) covering
diverse phishing attack vectors and legitimate business/personal communications.
"""

from __future__ import annotations

import csv
import random
from pathlib import Path

OUTPUT_PATH = Path(__file__).resolve().parent / "emails_dataset.csv"


def build_phishing_emails() -> list[dict[str, str]]:
    """Build 120 diverse phishing email examples across multiple threat vectors."""
    emails: list[dict[str, str]] = []

    # 1. Credential harvesting (Office 365 / Google / Okta / VPN) - 18 emails
    cred_templates = [
        (
            "URGENT: Your Microsoft 365 password expires in 2 hours",
            "Microsoft 365 Support <admin-alerts@msoft-security-portal.xyz>",
            "Dear User, Your corporate Microsoft 365 login credentials are scheduled to expire today. "
            "To prevent account lockout and email disruption, verify your password immediately at "
            "http://msoft-security-portal.xyz/owa/login?session=98421. Failure to confirm within 2 hours "
            "will suspend mailbox access.",
        ),
        (
            "Action Required: Okta SSO Session Invalidated",
            "IT Identity Team <sso-noreply@okta-auth-verify.top>",
            "We detected an unusual sign-in attempt on your Okta Single Sign-On account from Frankfurt. "
            "Confirm your identity and re-authenticate your corporate passcode now: "
            "https://bit.ly/3xOktaReset99. If you do not verify within 24 hours, your VPN and email will be locked.",
        ),
        (
            "Google Workspace Security Alert: Confirm Account Credentials",
            "Google Security <no-reply@google-workspace-check.club>",
            "Your Google Workspace password was flagged during a routine audit. Please sign in immediately "
            "to keep your account active: http://192.168.45.12/accounts/signin/v2. "
            "Do not ignore this final warning.",
        ),
        (
            "Corporate VPN Certificate Renewal Required Immediately",
            "Network Operations <vpn-desk@corp-netaccess.tk>",
            "Employee, your Cisco AnyConnect VPN token has expired. Update your network login and OTP "
            "via our external portal: http://corp-netaccess.tk/vpn/renew. "
            "Access to internal repositories will be deactivated at 5:00 PM.",
        ),
        (
            "Mailbox Quota Exceeded - Upgrade or Verify Now!",
            "Webmail Admin <postmaster@mail-quota-service.online>",
            "WARNING!! Your inbox has reached 99.4% capacity and incoming messages are queued. "
            "Log in at http://tinyurl.com/webmail-quota-2026 to validate your email password and release held messages.",
        ),
        (
            "Zoom Single Sign-On Re-verification Needed",
            "Zoom Admin <alerts@zoom-sso-portal.info>",
            "Your organization requires all staff to confirm Zoom credentials before the next scheduled call. "
            "Sign in here: https://zoom.us@auth-zoom-verify.xyz/login to avoid meeting suspension.",
        ),
        (
            "Slack Workspace Deactivation Notice",
            "Slack Security <support@slack-workspace-alert.buzz>",
            "Your Slack session token expired due to suspicious IP activity. Enter your email and password "
            "immediately at http://45.133.1.88/slack/reauth to restore channels.",
        ),
        (
            "GitHub Personal Access Token Compromised - Verify Account",
            "GitHub Trust <security@github-token-verify.top>",
            "We observed anomalous git pushes from an unrecognized device. Verify your GitHub credentials "
            "and 2FA recovery code at https://github.com@git-verify-portal.xyz/session within 12 hours.",
        ),
        (
            "Duo Multi-Factor Authentication Reset Notice",
            "Helpdesk MFA <mfa-support@duo-device-sync.work>",
            "A new device requested MFA sync on your corporate account. If this wasn't you, cancel immediately "
            "by signing in with your username and passcode at http://duo-device-sync.work/cancel-mfa.",
        ),
        (
            "Adobe Creative Cloud License Verification Failed",
            "Adobe Billing <licensing@adobe-cloud-renew.icu>",
            "Your Adobe enterprise sign-in could not be verified. Click below to confirm your password and "
            "prevent license revocation: http://rb.gy/adobe-sso-fix.",
        ),
        (
            "Atlassian Jira Account Restricted - Immediate Login Required",
            "Atlassian Support <noreply@atlassian-cloud-sec.ru>",
            "Your Jira & Confluence access has been temporarily restricted. Re-enter your credentials at "
            "http://185.220.101.44/atlassian/auth to unlock your workspace.",
        ),
        (
            "Apple ID Locked for Security Reasons",
            "Apple Support <appleid@apple-verify-center.xyz>",
            "Your Apple ID has been locked after multiple failed login attempts. Verify your password, "
            "date of birth, and payment method immediately: https://apple.com@verify-appleid-support.top/unlock.",
        ),
        (
            "Dropbox Shared Document - Sign In To View Confidential File",
            "Dropbox Share <share-alerts@dropbox-docview.click>",
            "Finance shared 'Q4_Bonus_Adjustments.pdf' with you. Log in with your corporate email password "
            "to unlock the encrypted file: http://dropbox-docview.click/viewer?id=4410.",
        ),
        (
            "OneDrive Security Update: Re-validate Access",
            "Microsoft Cloud <cloud@onedrive-fileaccess.pw>",
            "A critical security patch requires all OneDrive users to confirm their login within 24 hours. "
            "Open http://is.gd/onedrive-check9 to complete verification.",
        ),
        (
            "Salesforce CRM Token Expiration Alert",
            "Salesforce Admin <alerts@sfdc-login-renewal.cc>",
            "Your Salesforce API and web login will expire tonight. Confirm your password and security token "
            "at http://sfdc-login-renewal.cc/auth/login.",
        ),
        (
            "AWS Root Console Unusual Sign-In Detected",
            "AWS Security <no-reply@aws-console-alert.gq>",
            "An unauthorized login from Moscow was attempted on your AWS account. Click below to secure your "
            "credentials immediately: http://103.45.67.89/aws/console-verify.",
        ),
        (
            "HR Portal Password Verification Mandatory",
            "Workday HR <hr-portal@workday-emp-login.ml>",
            "All employees must verify their Workday payroll login before Friday to ensure direct deposit "
            "continuity. Visit http://workday-emp-login.ml/verify-sso.",
        ),
        (
            "LinkedIn Account Restricted - Confirm Identity Now",
            "LinkedIn Safety <safety@linkedin-account-check.cf>",
            "Your LinkedIn profile violated automated access rules and will be suspended in 48 hours. "
            "Verify your email and password via https://cutt.ly/ln-verify-now.",
        ),
    ]
    for subj, snd, body in cred_templates:
        emails.append({"subject": subj, "sender": snd, "body": body, "label": "Phishing"})

    # 2. Urgent Bank & Payment Account Suspension Lures - 18 emails
    bank_templates = [
        (
            "FINAL WARNING: Your Chase Bank Account Has Been Suspended!",
            "Chase Fraud Dept <alerts@chase-online-verify.xyz>",
            "Dear Customer, Unusual debit card activity forced us to suspend your Chase checking account. "
            "Verify your online banking login, PIN, and SSN within 24 hours at "
            "http://chase-online-verify.xyz/restore or your funds will be frozen.",
        ),
        (
            "PayPal Security Alert: Unauthorized Transfer of $849.00",
            "PayPal Resolution <service@paypal-dispute-center.top>",
            "We noticed a $849.00 payment to Digital Electronics LLC. If you did not authorize this transaction, "
            "cancel it immediately by logging in at https://paypal.com@secure-pp-resolution.xyz/dispute.",
        ),
        (
            "Bank of America: Action Required to Unlock Online Access",
            "Bank of America <security@bofa-alert-support.info>",
            "Your Bank of America online banking profile is temporarily locked. Confirm your credit card number, "
            "CVV, and passcode at http://198.51.100.77/bofa/unlock.",
        ),
        (
            "Wells Fargo Urgent Notice: Update Your Billing Info",
            "Wells Fargo <support@wellsfargo-verify-card.club>",
            "Your Wells Fargo debit card was declined due to outdated KYC details. Update your account number "
            "and routing number immediately: http://bit.ly/wf-kyc-update.",
        ),
        (
            "Citibank Security: Suspicious Wire Transfer Pending",
            "Citi Fraud Alerts <fraud@citibank-wire-hold.ru>",
            "A $3,400.00 wire transfer is pending approval on your Citibank account. Click below to stop "
            "this transaction now: http://citibank-wire-hold.ru/cancel-wire.",
        ),
        (
            "Stripe Payouts Paused - Verify Bank Credentials",
            "Stripe Risk Team <risk@stripe-merchant-verify.online>",
            "Your Stripe merchant payouts are on hold due to unverified tax and banking details. "
            "Sign in within 12 hours at http://tinyurl.com/stripe-kyc-check to resume deposits.",
        ),
        (
            "Capital One Card Compromised - Immediate Action Needed",
            "Capital One Alerts <alerts@capone-card-protect.tk>",
            "Our fraud system flagged a suspicious charge in Madrid. Verify your credit card and OTP "
            "immediately at http://capone-card-protect.tk/confirm.",
        ),
        (
            "Revolut Account Restricted - Confirm Passport & PIN",
            "Revolut Compliance <kyc@revolut-id-check.click>",
            "Your Revolut wallet has been restricted under new AML checks. Upload your ID and enter your "
            "app passcode at http://45.89.120.14/revolut/kyc within 24 hours.",
        ),
        (
            "HSBC Online Banking: Security Token Deactivated",
            "HSBC Security <noreply@hsbc-token-update.work>",
            "Your HSBC security key is out of sync. Reactivate your banking credentials at "
            "https://hsbc.com@hsbc-secure-login.xyz/token to prevent account closure.",
        ),
        (
            "Venmo Account Limited: Claim Pending $450 Payment",
            "Venmo Billing <support@venmo-claim-funds.buzz>",
            "You received $450.00, but your Venmo account is restricted. Verify your bank login and card CVV "
            "to release the funds: http://ow.ly/venmo-release.",
        ),
        (
            "American Express: Confirm Card Details to Avoid Suspension",
            "Amex Member Services <alerts@amex-member-verify.pw>",
            "Your American Express card will be deactivated in 24 hours unless you confirm your billing address "
            "and security code at http://amex-member-verify.pw/card-check.",
        ),
        (
            "Coinbase Wallet Security Warning: Unauthorized Withdrawal",
            "Coinbase Support <alerts@coinbase-wallet-guard.icu>",
            "A withdrawal of 0.42 BTC was initiated from your Coinbase wallet. Cancel it immediately by "
            "entering your seed phrase and 2FA code at http://185.193.12.9/coinbase/abort.",
        ),
        (
            "MetaMask Verification Required to Prevent Wallet Freeze",
            "MetaMask Trust <support@metamask-kyc-portal.top>",
            "Due to regulatory updates, unverified MetaMask wallets will be locked on Monday. "
            "Sync your wallet recovery phrase now at http://metamask-kyc-portal.top/verify.",
        ),
        (
            "Binance Account Suspension Notice - Confirm Login",
            "Binance Security <do-not-reply@binance-alert-desk.cc>",
            "Suspicious API withdrawal detected. Log in at https://binance.com@bin-sec-verify.xyz/login "
            "to secure your crypto balance.",
        ),
        (
            "US Bank Alert: Debit Card Temporarily Frozen",
            "US Bank Fraud <fraud@usbank-card-alerts.ga>",
            "Your US Bank card is frozen due to irregular ATM activity. Verify your PIN and account number "
            "at http://usbank-card-alerts.ga/unfreeze.",
        ),
        (
            "TD Bank: Urgent Refund Deposit Waiting ($612.40)",
            "TD Billing <refunds@td-rebate-claim.ml>",
            "You are eligible for a $612.40 fee refund. Enter your TD online banking password and routing "
            "number to claim within 48 hours: http://rb.gy/td-refund-claim.",
        ),
        (
            "Discover Card: Unusual Purchase Authorization Needed",
            "Discover Security <alerts@discover-fraud-desk.gq>",
            "Did you spend $1,290 at BestBuy Online? Confirm or decline immediately at "
            "http://91.215.85.19/discover/auth by entering your card number and SSN last 4.",
        ),
        (
            "Zelle Transfer Failed - Re-verify Linked Bank Account",
            "Zelle Support <noreply@zelle-bank-sync.cf>",
            "An incoming $725.00 Zelle transfer could not be deposited. Re-link your bank credentials at "
            "http://zelle-bank-sync.cf/verify within 24 hours.",
        ),
    ]
    for subj, snd, body in bank_templates:
        emails.append({"subject": subj, "sender": snd, "body": body, "label": "Phishing"})

    # 3. Invoice Fraud / BEC / DocuSign / Shipping Lures - 24 emails
    invoice_shipping = [
        (
            "OVERDUE INVOICE #INV-88412 - Immediate Wire Transfer Required",
            "Accounts Payable <billing@vendor-settlements.xyz>",
            "Please find attached overdue invoice #INV-88412 for $14,850.00. Note our bank routing number "
            "has changed. Download the updated wire instructions immediately: "
            "http://vendor-settlements.xyz/docs/INV-88412.html.",
        ),
        (
            "DocuSign: Urgent Contract Requires Your Signature Today",
            "DocuSign Service <docusign@docusign-file-review.top>",
            "CEO requested your immediate signature on 'Executive_Vendor_Agreement.pdf'. "
            "Sign in with your corporate email password to view: http://172.104.22.51/docusign/view.",
        ),
        (
            "DHL Express: Package Held at Customs - Pay $3.99 Fee",
            "DHL Delivery <tracking@dhl-customs-clearance.info>",
            "Your parcel #DHL994201 cannot be delivered due to unpaid customs duty ($3.99). "
            "Pay with your credit card within 24 hours at http://bit.ly/dhl-fee-994 or package will be returned.",
        ),
        (
            "FedEx Notification: Delivery Attempt Failed - Action Required",
            "FedEx Alerts <notify@fedex-parcel-reschedule.club>",
            "FedEx attempted delivery today at 10:14 AM. Confirm your address and pay $2.50 redelivery fee "
            "at https://fedex.com@parcel-redelivery-desk.xyz/track.",
        ),
        (
            "UPS Tracking Alert: Address Incomplete for Shipment #1Z994",
            "UPS Support <info@ups-address-confirm.tk>",
            "Your UPS package is paused at the sorting facility. Enter your phone number and debit card "
            "for verification at http://ups-address-confirm.tk/reschedule.",
        ),
        (
            "USPS: Your Package Is Waiting - Confirm Delivery Preferences",
            "USPS Alerts <tracking@usps-redeliver-portal.click>",
            "USPS could not complete delivery due to missing zip validation. Click below to update and pay "
            "a $1.95 handling fee: http://tinyurl.com/usps-confirm-402.",
        ),
        (
            "Urgent Request from CEO: Confidential Wire Transfer Needed",
            "Michael Vance (CEO) <ceo.office.exec@gmail-corp-mail.xyz>",
            "Are you at your desk? I am in a board meeting and cannot take calls. I need you to process "
            "an urgent wire transfer of $28,500 today for an acquisition vendor. Reply for routing details "
            "or log into http://gmail-corp-mail.xyz/wire-portal.",
        ),
        (
            "Remittance Advice & Updated Bank Account Details",
            "Supplier Billing <finance@global-parts-billing.online>",
            "Effective immediately, please send all future invoice payments to our new treasury account. "
            "Log in with your company credentials to download the signed PDF: "
            "http://185.100.87.211/remittance/login.",
        ),
        (
            "IRS Tax Refund Notification: Claim $1,840.00 Now",
            "IRS Treasury <refunds@irs-gov-rebate.buzz>",
            "You have an unclaimed federal tax refund of $1,840.00. Submit your Social Security Number, "
            "bank account number, and routing number at http://irs-gov-rebate.buzz/claim within 48 hours.",
        ),
        (
            "QuickBooks Invoice #QB-7719 Payment Failed",
            "Intuit QuickBooks <billing@qb-invoice-alerts.work>",
            "Your scheduled invoice payment of $4,210.00 failed. Re-enter your banking login and credit card "
            "immediately at http://is.gd/qb-pay-retry.",
        ),
        (
            "Amazon Prime Order #114-9981204 High Value Charge Alert",
            "Amazon Billing <orders@amaz0n-order-support.top>",
            "Thank you for ordering MacBook Pro 16 ($2,699.00). If you did NOT authorize this purchase, "
            "cancel immediately by logging in at https://amazon.com@amaz0n-cancel-order.xyz/dispute.",
        ),
        (
            "Netflix Subscription Suspended - Update Payment Method",
            "Netflix Billing <support@netflix-billing-update.icu>",
            "We were unable to bill your credit card for Netflix Premium. Your membership will be canceled "
            "tonight unless you update your card CVV at http://netflix-billing-update.icu/payment.",
        ),
        (
            "Spotify Payment Declined - Immediate Action Required",
            "Spotify Account <billing@spotify-renew-card.cc>",
            "Your Spotify Family plan has been paused. Update your payment details within 24 hours: "
            "http://cutt.ly/spotify-card-fix.",
        ),
        (
            "Geek Squad Auto-Renewal Invoice: $499.99 Charged",
            "Geek Squad <renewal@geeksquad-invoice-help.ru>",
            "Your annual Geek Squad protection plan renewed for $499.99. To request a refund, sign in "
            "to the cancellation portal immediately: http://194.67.110.22/refund-form.",
        ),
        (
            "Norton LifeLock Auto-Debit Receipt #NL-9031",
            "Norton Billing <support@norton-renew-desk.pw>",
            "$389.00 will be debited from your bank account within 24 hours. Click here to cancel and verify "
            "your banking credentials: http://norton-renew-desk.pw/cancel.",
        ),
        (
            "McAfee Security Plan Expired - Device Vulnerable!",
            "McAfee Alerts <alerts@mcafee-renew-protect.gq>",
            "Your PC protection expired yesterday! 4 threats detected. Renew now with 80% discount and "
            "enter your credit card at http://mcafee-renew-protect.gq/checkout.",
        ),
        (
            "Payroll Direct Deposit Change Confirmation Required",
            "Payroll Desk <payroll@adp-directdeposit-check.ml>",
            "A request was submitted to change your payroll direct deposit routing number. If you did not "
            "make this request, log in immediately to revert: http://adp-directdeposit-check.ml/revert.",
        ),
        (
            "Purchase Order #PO-55912 - Confirm Vendor Credentials",
            "Procurement Team <po@procurement-portal-docs.cf>",
            "Please review attached Purchase Order #PO-55912. Sign in to our supplier portal within 24 hours "
            "to avoid order cancellation: http://rb.gy/po-55912-doc.",
        ),
        (
            "Court Subpoena Notice - Mandatory Document Download",
            "E-Filing Clerk <notice@us-courts-efile.xyz>",
            "You are scheduled for a mandatory hearing. Download the official subpoena PDF and verify your "
            "identity immediately at http://45.142.212.19/court/subpoena.",
        ),
        (
            "Toll Road Unpaid Balance ($6.85) - Avoid $150 Penalty!",
            "E-ZPass Services <billing@ezpass-toll-alerts.top>",
            "Your vehicle has an unpaid toll balance of $6.85. Pay immediately using your credit card at "
            "http://ezpass-toll-alerts.top/pay to avoid license suspension.",
        ),
        (
            "Utility Bill Overdue - Service Disconnection Tomorrow",
            "Electric Billing <disconnect@city-power-billing.info>",
            "FINAL NOTICE: Your electric account is past due by $214.50. Disconnection is scheduled for 8 AM. "
            "Pay immediately at http://tinyurl.com/power-pay-urgent.",
        ),
        (
            "HR Bonus Payout Form - Submit Banking Info Today",
            "Compensation Team <hr@company-bonus-portal.club>",
            "Congratulations! Your Q4 performance bonus is approved. Submit your routing number and login "
            "password before 6 PM at http://company-bonus-portal.club/claim.",
        ),
        (
            "Shopify Store Payout Hold - Action Required",
            "Shopify Payments <risk@shopify-store-verify.online>",
            "Your Shopify store payouts are suspended pending merchant verification. Sign in immediately at "
            "https://shopify.com@shopify-merchant-fix.xyz/verify.",
        ),
        (
            "Cloudflare Domain Expiration Alert - Renew Immediately",
            "Cloudflare Billing <billing@cloudflare-dns-renew.click>",
            "Your primary domain expires in 12 hours and DNS will go offline! Enter your credit card and "
            "account password at http://cloudflare-dns-renew.click/renew.",
        ),
    ]
    for subj, snd, body in invoice_shipping:
        emails.append({"subject": subj, "sender": snd, "body": body, "label": "Phishing"})

    # 4. HTML / Form Lures & Mixed Subtle/Urgent Phishing - 30 emails
    html_phish = [
        (
            "Verify Your Email Account to Continue Receiving Messages",
            "Mail System <postmaster@webmail-auth-check.xyz>",
            "<html><body><p><b>Security Notice:</b> Your mailbox validation failed.</p>"
            "<form action='http://192.168.10.55/harvest.php' method='post'>"
            "<label>Password:</label><input type='password' name='pwd'/>"
            "<button type='submit'>Verify Account</button></form>"
            "<p>Or <a href='http://webmail-auth-check.xyz/login'>Click Here</a> immediately.</p></body></html>",
        ),
        (
            "Encrypted Voicemail Message (1 min 14 sec) - Listen Now",
            "Voicemail System <voicemail@pbx-audio-portal.top>",
            "<html><body><div>You have a new corporate voicemail from <b>HR Director</b>.</div>"
            "<p><a href='http://pbx-audio-portal.top/play?id=8812'>Click here to sign in and listen</a></p>"
            "<p>Session expires in 24 hours.</p></body></html>",
        ),
        (
            "Important: 2FA Recovery Codes Must Be Re-confirmed",
            "IT Support <helpdesk@corp-mfa-update.info>",
            "<html><body><p>Dear colleague, our SSO upgrade requires you to re-enter your password and OTP.</p>"
            "<form action='http://corp-mfa-update.info/submit'><input type='text' name='email'/>"
            "<input type='password' name='pass'/><input type='submit' value='Confirm'/></form></body></html>",
        ),
        (
            "Chase Online: Review Suspicious Login Activity",
            "Chase Alerts <alerts@chase-verify-login.club>",
            "<html><body><p>We blocked an unauthorized login to your Chase account.</p>"
            "<p><a href='https://chase.com@chase-verify-login.club/auth'>Verify Your Account Now</a></p>"
            "<p>Failure to confirm will suspend online banking.</p></body></html>",
        ),
        (
            "PayPal Account Limitation Notice - Reference #PP-99102",
            "PayPal Compliance <compliance@pp-limit-resolve.tk>",
            "<html><body><p>Your PayPal account has been temporarily restricted. Confirm your credit card and "
            "password via our secure link:</p><a href='http://bit.ly/pp-resolve-991'>Restore Access</a></body></html>",
        ),
        (
            "Scanned Document Received: 'Payment_Schedule_2026.pdf'",
            "Xerox Scanner <scanner@office-scan-relay.buzz>",
            "<html><body><p>A confidential scanned document was sent to your inbox.</p>"
            "<iframe src='http://45.155.205.12/viewer/index.html'></iframe>"
            "<p><a href='http://45.155.205.12/viewer/login'>Sign in with email credentials</a></p></body></html>",
        ),
        (
            "Urgent: Your Bank Card Was Used for $990.00 Purchase",
            "Card Services <security@card-fraud-verify.work>",
            "<html><body><p>Alert! A $990.00 charge was attempted at Apple Store.</p>"
            "<a href='http://tinyurl.com/card-block-990'>Click Here to Block Charge & Verify PIN</a></body></html>",
        ),
        (
            "Microsoft Teams: Missed Chat From HR Manager",
            "Microsoft Teams <notify@teams-chat-relay.online>",
            "<html><body><p>You have 3 unread urgent messages in Microsoft Teams.</p>"
            "<p><a href='http://teams-chat-relay.online/auth/o365'>Log In to Read Messages</a></p></body></html>",
        ),
        (
            "Confirm Your Tax W-2 Form Before Deadline",
            "Payroll Services <w2@adp-tax-portal.ru>",
            "<html><body><p>Your 2026 W-2 tax form is ready. Verify your SSN and password within 24 hours:</p>"
            "<a href='http://185.220.101.88/w2/login'>Download W-2 Form</a></body></html>",
        ),
        (
            "Security Alert: New Device Added to Your Google Account",
            "Google Alerts <alerts@google-device-security.pw>",
            "<html><body><p>A Windows PC in Bucharest signed into your account.</p>"
            "<a href='https://accounts.google.com@google-device-security.pw/revoke'>Revoke Access Immediately</a>"
            "</body></html>",
        ),
        (
            "Action Required: Verify Your Domain WHOIS Contact Info",
            "ICANN Registrar <admin@whois-domain-verify.icu>",
            "Your domain registration will be suspended within 48 hours unless you confirm your admin login "
            "and billing details at http://whois-domain-verify.icu/confirm.",
        ),
        (
            "HSBC Fraud Prevention: Confirm Recent Transfer",
            "HSBC Alerts <alerts@hsbc-transfer-check.cc>",
            "A transfer of GBP 2,400 is queued. If you did not initiate this payment, cancel immediately at "
            "http://ow.ly/hsbc-stop-tx by entering your security passcode.",
        ),
        (
            "Urgent IT Policy: Mandatory Email Encryption Activation",
            "InfoSec Team <infosec@corp-encrypt-portal.gq>",
            "All employees must activate mailbox encryption before midnight. Sign in with your Windows "
            "username and password at http://corp-encrypt-portal.gq/activate.",
        ),
        (
            "Stripe Account Notice: Update Tax ID to Avoid Hold",
            "Stripe Compliance <kyc@stripe-tax-update.ml>",
            "Your payouts will be frozen in 24 hours if your EIN and bank routing number are not confirmed at "
            "http://104.244.72.18/stripe/tax-form.",
        ),
        (
            "FedEx Customs Hold: Action Required for Delivery",
            "FedEx Customs <customs@fedex-clearance-fee.cf>",
            "Your international parcel requires a $4.50 customs clearance payment. Confirm your credit card "
            "at http://rb.gy/fedex-customs-pay.",
        ),
        (
            "Bank Security Update: Re-authenticate Mobile Token",
            "Mobile Banking <token@bank-mobile-sync.xyz>",
            "Your mobile banking token expired today. Enter your online banking login, PIN, and OTP at "
            "http://bank-mobile-sync.xyz/sync within 12 hours.",
        ),
        (
            "Microsoft Account: Unusual Sign-in From Singapore",
            "Microsoft Account Team <security@ms-account-alert.top>",
            "Someone signed into your Microsoft account from Singapore. Click below to confirm your identity "
            "and reset your password: https://microsoft.com@ms-account-alert.top/protect.",
        ),
        (
            "Invoice #90412 Past Due - Immediate Attention Required",
            "Billing Dept <accounts@swift-invoice-pay.info>",
            "Your account has an unpaid invoice of $3,980.00. Click http://is.gd/inv90412 to view the "
            "statement and submit wire transfer details immediately.",
        ),
        (
            "Instagram Copyright Violation - Appeal Within 24 Hours",
            "Instagram Help <support@ig-copyright-appeal.club>",
            "Your Instagram account will be permanently deleted in 24 hours for copyright infringement. "
            "Submit an appeal with your password at http://ig-copyright-appeal.club/appeal.",
        ),
        (
            "WhatsApp Web Session Verification Needed",
            "WhatsApp Security <verify@whatsapp-web-sync.tk>",
            "Your WhatsApp backup requires phone number and 6-digit OTP verification immediately: "
            "http://45.133.1.99/wa/verify.",
        ),
        (
            "Capital One: Claim Your $250 Cashback Reward Today!",
            "Capital One Rewards <rewards@capone-bonus-claim.click>",
            "You earned a $250 loyalty cashback reward! Enter your credit card number and CVV within 24 hours "
            "to claim: http://capone-bonus-claim.click/redeem.",
        ),
        (
            "Google Drive: Shared Salary Sheet Requires Login",
            "Google Drive <drive@gdrive-doc-share.online>",
            "HR shared '2026_Salary_Review.xlsx'. Log in with your corporate password to open: "
            "http://tinyurl.com/gdrive-salary-26.",
        ),
        (
            "Urgent: Your Password Was Found in a Data Breach",
            "Security Center <breach@darkweb-pass-check.buzz>",
            "Your corporate credentials appeared in a recent leak. Confirm your current password and "
            "set a new one immediately at http://darkweb-pass-check.buzz/reset.",
        ),
        (
            "PayPal: Your Account Will Be Closed Tonight!",
            "PayPal Support <alerts@paypal-closure-notice.work>",
            "FINAL NOTICE! We detected policy violations on your PayPal account. Verify your bank account "
            "and SSN at http://198.98.51.40/paypal/appeal immediately.",
        ),
        (
            "DocuSign Notice: Wire Authorization Form Ready",
            "DocuSign <notify@docusign-wire-auth.ru>",
            "Please review and sign the wire authorization form before 4:00 PM: "
            "https://docusign.com@docusign-wire-auth.ru/sign/4421.",
        ),
        (
            "AT&T Billing Alert: Service Suspension Scheduled",
            "AT&T Support <billing@att-bill-overdue.pw>",
            "Your AT&T wireless bill payment failed. Pay $142.80 within 12 hours using your credit card at "
            "http://cutt.ly/att-pay-now or service will be disconnected.",
        ),
        (
            "GitLab Security: Personal Token Will Expire in 1 Hour",
            "GitLab Alerts <noreply@gitlab-token-check.icu>",
            "Confirm your GitLab password and 2FA recovery key immediately to avoid CI/CD pipeline failure: "
            "http://gitlab-token-check.icu/token/renew.",
        ),
        (
            "Zoom Billing: Credit Card Declined - Update Now",
            "Zoom Billing <billing@zoom-card-update.cc>",
            "Your Zoom Pro subscription failed to renew. Update your credit card and CVV immediately: "
            "http://zoom-card-update.cc/billing.",
        ),
        (
            "Wells Fargo: Security Hold Placed on Checking Account",
            "Wells Fargo Alerts <alerts@wf-security-hold.gq>",
            "A temporary hold was placed on your checking account. Verify your online banking username, "
            "password, and PIN at http://91.215.85.44/wf/verify.",
        ),
        (
            "Dropbox Storage Full - Confirm Password to Keep Files",
            "Dropbox Alerts <alerts@dropbox-quota-warn.ml>",
            "Your Dropbox files will be deleted in 48 hours! Confirm your email password and billing card "
            "at http://dropbox-quota-warn.ml/upgrade.",
        ),
    ]
    for subj, snd, body in html_phish:
        emails.append({"subject": subj, "sender": snd, "body": body, "label": "Phishing"})

    # 5. Additional realistic BEC / crypto / phishing variants to reach 120 - 30 emails
    extra_phish = [
        (
            "Urgent: Re-verify Corporate Email Routing Rules",
            "Exchange Admin <admin@exchange-mail-rules.xyz>",
            "An error occurred in your Exchange mailbox rules. Sign in immediately at "
            "http://exchange-mail-rules.xyz/owa to prevent bounced emails.",
        ),
        (
            "Bank of America Fraud Department: Confirm Wire $5,200",
            "BofA Security <security@bofa-fraud-desk.top>",
            "Urgent alert: $5,200 wire transfer initiated. Click http://bit.ly/bofa-cancel-5200 "
            "and verify your online login and SSN to cancel.",
        ),
        (
            "Docusign: Complete New Vendor Banking Packet",
            "DocuSign Alerts <alerts@docusign-vendor-hub.info>",
            "You have a pending vendor banking packet requiring your email password to unlock: "
            "http://185.220.101.77/docusign/packet.",
        ),
        (
            "Microsoft 365: Quarantine Messages Waiting Release",
            "Office 365 <quarantine@o365-held-messages.club>",
            "You have 7 quarantined urgent messages. Enter your password at "
            "http://o365-held-messages.club/release within 24 hours.",
        ),
        (
            "PayPal Invoice #PP-77210: $680.00 Bitcoin Purchase",
            "PayPal Billing <service@pp-crypto-invoice.tk>",
            "Your PayPal account was charged $680.00 for BTC. Dispute this unauthorized charge immediately "
            "at https://paypal.com@pp-crypto-invoice.tk/dispute.",
        ),
        (
            "FedEx Express: Confirm Customs Tax Payment ($4.20)",
            "FedEx Delivery <delivery@fedex-tax-portal.click>",
            "Your shipment is detained at customs. Pay $4.20 using your credit card at "
            "http://tinyurl.com/fedex-tax-420.",
        ),
        (
            "Urgent HR Notice: Updated Employee Handbook & Policy",
            "HR Compliance <hr@corp-policy-ack.online>",
            "All employees must sign into the compliance portal within 24 hours to acknowledge the new policy "
            "or payroll access will be suspended: http://corp-policy-ack.online/signin.",
        ),
        (
            "Stripe Verification: Confirm Bank Routing Number Now",
            "Stripe Support <support@stripe-bank-check.buzz>",
            "Action required: Verify your Stripe payout bank routing number and login credentials at "
            "http://192.168.99.10/stripe/verify.",
        ),
        (
            "Google Workspace: Admin Password Reset Required",
            "Google Admin <admin@gworkspace-reset.work>",
            "Your workspace admin detected unauthorized access. Confirm your password and backup codes "
            "at http://gworkspace-reset.work/admin-check.",
        ),
        (
            "Citibank: Your Debit Card Has Been Deactivated",
            "Citi Alerts <alerts@citi-card-reactivate.ru>",
            "Your Citibank debit card is deactivated. Enter your card number, CVV, and PIN at "
            "http://citi-card-reactivate.ru/unlock immediately.",
        ),
        (
            "Apple Billing: iCloud+ Payment Declined ($9.99)",
            "Apple Support <billing@icloud-pay-verify.pw>",
            "Your iCloud storage will be deleted in 24 hours! Update your credit card at "
            "https://apple.com@icloud-pay-verify.pw/billing.",
        ),
        (
            "Coinbase Pro: Confirm Account Before Withdrawal Lock",
            "Coinbase Compliance <kyc@coinbase-pro-verify.icu>",
            "Complete mandatory identity verification within 12 hours or withdrawals will be frozen: "
            "http://rb.gy/cb-kyc-lock.",
        ),
        (
            "Urgent: Wire Transfer Recall Request - Sign In Now",
            "Treasury Desk <treasury@swift-wire-recall.cc>",
            "A wire transfer of $19,400 requires immediate recall confirmation. Log in with your banking "
            "password at http://45.89.120.88/treasury/recall.",
        ),
        (
            "Amazon Account Suspended Due to Billing Mismatch",
            "Amazon Security <security@amazon-billing-fix.gq>",
            "Your Amazon Prime account has been locked. Verify your credit card, billing address, and password "
            "at http://amazon-billing-fix.gq/verify.",
        ),
        (
            "Okta MFA Push Fatigue Alert - Confirm Device Now",
            "Okta Security <alerts@okta-mfa-confirm.ml>",
            "Multiple MFA pushes were sent to your phone. Log in immediately to secure your credentials: "
            "http://is.gd/okta-secure-fix.",
        ),
        (
            "IRS Electronic Filing Error - Verify SSN Immediately",
            "IRS e-File <efile@irs-tax-correction.cf>",
            "Your tax return was rejected due to an SSN mismatch. Correct your SSN and bank routing number "
            "within 48 hours at http://irs-tax-correction.cf/fix.",
        ),
        (
            "DHL Parcel Alert: Missing Apartment Number - Update",
            "DHL Support <parcel@dhl-address-fix.xyz>",
            "Your DHL shipment cannot be delivered. Confirm your home address and pay $2.95 redelivery fee "
            "at http://dhl-address-fix.xyz/pay.",
        ),
        (
            "Slack Enterprise: Password Expiry Warning",
            "Slack IT <it@slack-sso-renewal.top>",
            "Your Slack Enterprise Grid password expires in 3 hours. Renew immediately at "
            "http://103.45.67.102/slack/renew.",
        ),
        (
            "Wells Fargo Fraud Alert: Unauthorized Zelle Payment",
            "Wells Fargo <fraud@wf-zelle-dispute.info>",
            "A $950.00 Zelle transfer was sent from your checking account. Cancel immediately by logging in at "
            "https://wellsfargo.com@wf-zelle-dispute.info/cancel.",
        ),
        (
            "DocuSign Encrypted Envelope: Salary & Equity Grant",
            "DocuSign <docs@docusign-hr-grant.club>",
            "View your updated 2026 equity grant before Friday's deadline. Sign in with your corporate "
            "email password at http://cutt.ly/docusign-equity.",
        ),
        (
            "Chase Private Client: Verify Security Passcode",
            "Chase Security <alerts@chase-client-verify.tk>",
            "Routine security audit requires all Private Client users to verify their passcode and debit PIN "
            "within 24 hours: http://chase-client-verify.tk/audit.",
        ),
        (
            "GitHub Billing: Organization Card Expired - Suspended",
            "GitHub Billing <billing@github-org-pay.click>",
            "Your GitHub Team repositories will be locked in 24 hours! Update your credit card at "
            "http://github-org-pay.click/billing.",
        ),
        (
            "Adobe Sign: Confidential NDA Requires Immediate Login",
            "Adobe Sign <sign@adobe-nda-portal.online>",
            "You received an urgent NDA from Legal. Log in with your corporate credentials to sign: "
            "http://198.51.100.92/adobesign/nda.",
        ),
        (
            "UPS Express: Customs Duty Unpaid - Final Warning",
            "UPS Customs <alerts@ups-duty-clearance.buzz>",
            "Final warning! Pay $3.50 customs duty within 12 hours or your UPS package will be destroyed: "
            "http://tinyurl.com/ups-duty-pay.",
        ),
        (
            "Venmo Security: Confirm Card to Unlock $600 Transfer",
            "Venmo Support <support@venmo-card-unlock.work>",
            "A $600 transfer is on hold. Enter your linked debit card, CVV, and password at "
            "http://venmo-card-unlock.work/unlock.",
        ),
        (
            "Workday Payroll: Re-verify Bank Account Before Cutoff",
            "Payroll Admin <payroll@workday-bank-check.ru>",
            "Payroll cutoff is tonight! Confirm your bank account number and Workday password immediately at "
            "http://workday-bank-check.ru/confirm.",
        ),
        (
            "PayPal Security Team: Unusual Login From Lagos",
            "PayPal Alerts <alerts@pp-login-protect.pw>",
            "Someone accessed your PayPal account from Lagos. Secure your account immediately by verifying "
            "your credentials at http://pp-login-protect.pw/secure.",
        ),
        (
            "Microsoft Azure: Subscription Suspended Over Unpaid Bill",
            "Azure Billing <billing@azure-pay-overdue.icu>",
            "Your Azure production VMs will be shut down in 4 hours! Pay your overdue balance at "
            "http://ow.ly/azure-pay-fix immediately.",
        ),
        (
            "Netflix Account On Hold - Confirm Billing Credentials",
            "Netflix Support <alerts@netflix-hold-verify.cc>",
            "Your Netflix billing failed. Re-enter your credit card and password within 24 hours: "
            "http://45.142.212.90/netflix/billing.",
        ),
        (
            "Capital One Fraud: Confirm $1,450 Online Transaction",
            "Capital One <security@capone-tx-confirm.gq>",
            "Confirm whether you authorized a $1,450 purchase by signing in with your username, password, "
            "and SSN at http://capone-tx-confirm.gq/confirm.",
        ),
    ]
    for subj, snd, body in extra_phish:
        emails.append({"subject": subj, "sender": snd, "body": body, "label": "Phishing"})

    return emails


def build_safe_emails() -> list[dict[str, str]]:
    """Build 120 diverse legitimate/safe email examples across everyday workflows."""
    emails: list[dict[str, str]] = []

    # 1. Order Receipts & Legitimate Shipping Confirmations - 20 emails
    receipts = [
        (
            "Your Amazon.com order #112-4920183-7741201 has shipped",
            "Amazon.com <shipment-tracking@amazon.com>",
            "Hello Alex, your package containing 'Logitech MX Master 3S Wireless Mouse' has shipped via UPS "
            "and is expected to arrive Thursday by 8 PM. Track your package in Your Orders at "
            "https://www.amazon.com/gp/your-account/order-details.",
        ),
        (
            "Receipt for your Apple Store purchase - Order W99104281",
            "Apple <no_reply@email.apple.com>",
            "Thank you for shopping at Apple. Your receipt for USB-C Charge Cable (1m) totaling $19.00 "
            "(including tax) is available in your account history at https://www.apple.com/shop/account.",
        ),
        (
            "Your Uber Eats order from Sweetgreen is on the way",
            "Uber Eats <uber@uber.com>",
            "Thanks for ordering with Uber Eats! Your Harvest Bowl ($16.45) was picked up by Jordan and "
            "will arrive in roughly 12 minutes. View your receipt at https://www.ubereats.com/orders.",
        ),
        (
            "Best Buy Order Confirmation #BBY01-80641299",
            "Best Buy <BestBuyInfo@emailinfo.bestbuy.com>",
            "We received your pickup order for Samsung T7 Shield 1TB SSD ($99.99). We'll send another "
            "email when it's ready at the Mountain View store. Details: https://www.bestbuy.com/orders.",
        ),
        (
            "Delta Air Lines Flight Receipt & Itinerary - Confirmation H8K2LP",
            "Delta Air Lines <DeltaAirLines@t.delta.com>",
            "Thank you for flying with Delta. Your flight DL1422 from SFO to SEA departs on May 18 at "
            "08:35 AM. Manage your trip or select seats at https://www.delta.com/mytrips.",
        ),
        (
            "Target.com: Your order is ready for Drive Up",
            "Target <orders@oe.target.com>",
            "Good news! Your Target order #904128812 is ready for pickup. Let us know when you're on "
            "your way in the Target app or at https://www.target.com/orders.",
        ),
        (
            "Your monthly AWS billing statement is available",
            "Amazon Web Services <no-reply-aws@amazon.com>",
            "Hello, your AWS invoice for the billing period ending March 31 is now available for review. "
            "Total charges: $42.18. View your detailed breakdown in the AWS Billing Console at "
            "https://console.aws.amazon.com/billing/home.",
        ),
        (
            "Receipt from Trader Joe's Digital Receipt",
            "Trader Joe's <receipts@traderjoes.com>",
            "Thank you for visiting Trader Joe's #142. Your purchase subtotal was $54.32 on Visa ending "
            "in 4812. Have a great week!",
        ),
        (
            "Airbnb Reservation Confirmed: Portland Cabin (June 12-15)",
            "Airbnb <automated@airbnb.com>",
            "Your stay in Portland is confirmed! Check-in is 3:00 PM on June 12. Message your host or "
            "view house rules anytime at https://www.airbnb.com/trips.",
        ),
        (
            "Your Spotify Premium receipt for April 2026",
            "Spotify <no-reply@spotify.com>",
            "Thanks for being a Spotify Premium Individual subscriber. Amount paid: $11.99 on April 1. "
            "Manage your plan anytime at https://www.spotify.com/account.",
        ),
        (
            "Bookshop.org Order #BS-441029 Confirmation",
            "Bookshop.org <orders@bookshop.org>",
            "Thank you for supporting independent bookstores! Your copy of 'Designing Data-Intensive "
            "Applications' will ship within 2 business days. Track status at https://bookshop.org/orders.",
        ),
        (
            "Chewy.com Autoship Notice: Upcoming Delivery on Monday",
            "Chewy <service@chewy.com>",
            "Your scheduled Autoship order for Purina Pro Plan (18 lb bag) is preparing to ship. "
            "No action is needed unless you'd like to adjust items at https://www.chewy.com/app/autoship.",
        ),
        (
            "Your Lyft ride receipt from Downtown to Airport",
            "Lyft <no-reply@lyftmail.com>",
            "Thanks for riding with Lyft! Total fare: $34.80 including $5.00 tip. View the full route map "
            "and PDF receipt at https://www.lyft.com/ride-history.",
        ),
        (
            "DigitalOcean Invoice #DO-2026-04 for April",
            "DigitalOcean <billing@digitalocean.com>",
            "Your monthly invoice for $24.00 has been paid automatically via your card on file. "
            "Download the PDF invoice from https://cloud.digitalocean.com/account/billing.",
        ),
        (
            "REI Co-op Order Delivered: Hiking Boots",
            "REI <orders@rei.com>",
            "Your REI order #REI-774129 was delivered to your front porch at 2:14 PM today. "
            "Review your order details at https://www.rei.com/purchase-history.",
        ),
        (
            "DoorDash Order Receipt: Ramen Nagi",
            "DoorDash <no-reply@doordash.com>",
            "Your DoorDash order total was $28.50. We hope you enjoyed your meal! Rate your dasher at "
            "https://www.doordash.com/orders.",
        ),
        (
            "Stripe Receipt for Your Payment to Figma Inc.",
            "Figma via Stripe <receipts@stripe.com>",
            "Payment receipt: $15.00 paid to Figma Inc. for Professional Seat (April 2026). "
            "View your receipt online at https://dashboard.stripe.com/receipts.",
        ),
        (
            "Home Depot Order Pickup Ready - Store #0642",
            "The Home Depot <HomeDepot@order.homedepot.com>",
            "Your order for DeWalt 20V Cordless Drill Kit is ready at the Customer Service desk. "
            "Bring a photo ID when picking up. Details at https://www.homedepot.com/orders.",
        ),
        (
            "United Airlines Check-in Open for Flight UA419",
            "United Airlines <Receipts@united.com>",
            "Check-in is now open for tomorrow's flight UA419 from Chicago (ORD) to Austin (AUS). "
            "Get your boarding pass at https://www.united.com/checkin.",
        ),
        (
            "Patagonia Order Confirmation #PAT-918273",
            "Patagonia <customer_service@patagonia.com>",
            "Thank you for your order! Your Torrentshell 3L Jacket is being packed at our Reno warehouse. "
            "Check shipping updates at https://www.patagonia.com/order-status.",
        ),
    ]
    for subj, snd, body in receipts:
        emails.append({"subject": subj, "sender": snd, "body": body, "label": "Safe"})

    # 2. Meeting Invites & Calendar Reminders - 20 emails
    meetings = [
        (
            "Invitation: Q2 Architecture Review @ Thu Apr 16, 2026 2pm - 3pm",
            "Google Calendar <calendar-notification@google.com>",
            "You have been invited by Maya Lin to Q2 Architecture Review. Agenda: API gateway latency, "
            "caching strategy, and observability rollout. Join with Google Meet: https://meet.google.com/abc-defg-hij.",
        ),
        (
            "Zoom Meeting Reminder: Weekly Engineering Sync",
            "Zoom <no-reply@zoom.us>",
            "Hi team, our Weekly Engineering Sync starts in 15 minutes (10:00 AM PT). "
            "Join directly using your Zoom client at https://zoom.us/j/9421084123.",
        ),
        (
            "Updated Invitation: Sprint 14 Retrospective",
            "Priya Nair <priya.nair@acme-tech.com>",
            "Moved Sprint 14 Retrospective to Conference Room 4B and Microsoft Teams so remote folks can "
            "join easily. Slides are in Confluence: https://acme-tech.atlassian.net/wiki/spaces/ENG.",
        ),
        (
            "1:1 Check-in Notes & Agenda for Tomorrow",
            "David Kim <david.kim@acme-tech.com>",
            "Hey, looking forward to our 1:1 tomorrow at 11 AM. I added a couple topics about the Q3 "
            "internship roadmap and performance feedback to our shared doc.",
        ),
        (
            "Calendar Reminder: Dentist Appointment Tomorrow at 9:30 AM",
            "Bayview Dental <appointments@bayviewdental.org>",
            "Friendly reminder of your routine cleaning tomorrow at 9:30 AM with Dr. Patel. "
            "Please arrive 10 minutes early. Call 555-0148 if you need to reschedule.",
        ),
        (
            "Design Critique: Dashboard Navigation Mockups",
            "Figma Comments <notifications@figma.com>",
            "Elena invited you to Friday's Design Critique at 1:30 PM. Review the latest dark-mode "
            "prototypes beforehand at https://www.figma.com/file/nav-v3.",
        ),
        (
            "Microsoft Teams: Product Roadmap Alignment",
            "Calendar Bot <noreply@teams.microsoft.com>",
            "Meeting starts at 3:00 PM EST. Topic: Mobile release milestones and QA sign-off criteria. "
            "Join link: https://teams.microsoft.com/l/meetup-join/19%3ameeting.",
        ),
        (
            "Lunch & Learn: Intro to Rust Memory Safety (Wednesday)",
            "Engineering Events <events@acme-tech.com>",
            "Join us this Wednesday at noon in the main cafeteria or online for a 45-minute talk by Sam "
            "on Rust ownership and lifetimes. Pizza will be provided!",
        ),
        (
            "Interview Panel Schedule: Senior Backend Candidate",
            "Greenhouse Recruiting <no-reply@greenhouse.io>",
            "You are scheduled for the System Design round tomorrow from 2:00 PM to 2:45 PM. "
            "Candidate resume and scorecard are available at https://app.greenhouse.io/interviews.",
        ),
        (
            "Customer Onboarding Call Summary & Next Steps",
            "Rachel Green <rachel@acme-tech.com>",
            "Thanks everyone for joining the onboarding call with Northstar Corp. I've attached the timeline "
            "and action items from today's discussion. Next sync is Tuesday at 10 AM.",
        ),
        (
            "Canceled: Friday Infrastructure Standup",
            "Marcus Lee <marcus.lee@acme-tech.com>",
            "Canceling today's infra standup since most folks are wrapped up with the release freeze. "
            "Drop any blockers in the #infra-ops channel instead.",
        ),
        (
            "Calendly Confirmed: Coffee Chat with Jordan Taylor",
            "Calendly <notifications@calendly.com>",
            "Your 30-minute Coffee Chat with Jordan Taylor is confirmed for May 5 at 4:00 PM. "
            "Add to calendar or reschedule at https://calendly.com/events/coffee-chat.",
        ),
        (
            "Quarterly Security Tabletop Exercise - Calendar Hold",
            "Security Engineering <secops@acme-tech.com>",
            "Holding 90 minutes next Thursday afternoon for our annual incident response tabletop exercise. "
            "No preparation needed; scenarios will be shared at the start of the session.",
        ),
        (
            "Project Kickoff: Data Warehouse Migration",
            "Hannah Brooks <hannah.brooks@acme-tech.com>",
            "Hi all, setting up our kickoff meeting for Monday at 10:30 AM to align on schema ownership "
            "and backfill benchmarks. Let me know if the time conflicts.",
        ),
        (
            "Webinar Confirmation: Building Reliable ML Pipelines",
            "O'Reilly Media <events@oreilly.com>",
            "You're registered for Thursday's live webinar at 11:00 AM PT. Join link and slides will be "
            "accessible from https://www.oreilly.com/online-learning.",
        ),
        (
            "Board Room Booking Confirmed: Room 2A (10:00 - 11:00)",
            "Office Facilities <facilities@acme-tech.com>",
            "Your room reservation for Conference Room 2A on April 22 from 10:00 AM to 11:00 AM is confirmed.",
        ),
        (
            "All-Hands Town Hall Recording & Q&A Notes",
            "Internal Comms <comms@acme-tech.com>",
            "In case you missed yesterday's Town Hall, the recording and written Q&A summary are posted "
            "on the company intranet at https://intranet.acme-tech.com/townhall.",
        ),
        (
            "Python Meetup: April Lightning Talks This Thursday",
            "Meetup <info@meetup.com>",
            "Bay Area Python Users Group meets this Thursday at 6:30 PM. Five speakers will share tips on "
            "typing, pytest fixtures, and async patterns. Details: https://www.meetup.com/baypiggies.",
        ),
        (
            "Scrum Master Sync: Dependency Triage",
            "Carlos Mendez <carlos.mendez@acme-tech.com>",
            "Quick reminder to bring your blocked Jira tickets to our 15-minute triage call at 9:15 AM.",
        ),
        (
            "Dentist Checkup Follow-Up Care Instructions",
            "Bayview Dental <care@bayviewdental.org>",
            "Thanks for coming in today! Everything looked great. Your next six-month checkup is tentatively "
            "reserved for October 14 at 10:00 AM.",
        ),
    ]
    for subj, snd, body in meetings:
        emails.append({"subject": subj, "sender": snd, "body": body, "label": "Safe"})

    # 3. GitHub / CI Alerts / Developer Tools / Jira - 20 emails
    dev_alerts = [
        (
            "[acme/backend-api] Pull request #418 merged by @sarah-chen",
            "GitHub <notifications@github.com>",
            "Merged #418 into main: Add rate-limiter middleware for public search endpoints. "
            "View the commit diff and CI status at https://github.com/acme/backend-api/pull/418.",
        ),
        (
            "[acme/ml-pipeline] Run failed: unit-tests on branch feat/tokenizer",
            "GitHub Actions <notifications@github.com>",
            "Workflow 'CI Pipeline' failed on commit a4f91c2 (2 of 48 tests failed in test_tokenizer.py). "
            "Inspect full logs at https://github.com/acme/ml-pipeline/actions/runs/901248.",
        ),
        (
            "[Dependabot] Bump scikit-learn from 1.8.0 to 1.9.1 in /requirements.txt",
            "Dependabot <notifications@github.com>",
            "Dependabot opened PR #512 updating scikit-learn from 1.8.0 to 1.9.1. Release notes and "
            "compatibility score are available at https://github.com/acme/ml-pipeline/pull/512.",
        ),
        (
            "[JIRA] (ENG-2410) Fix timezone handling in CSV export",
            "Jira <jira@acme-tech.atlassian.net>",
            "Tomás Rivera commented on ENG-2410: 'Tested with UTC+5:30 and UTC-8 offsets locally, "
            "ready for QA review.' View issue: https://acme-tech.atlassian.net/browse/ENG-2410.",
        ),
        (
            "Sentry Alert Resolved: High Latency on /api/v2/search",
            "Sentry <noreply@md.getsentry.com>",
            "Issue BACKEND-918 has been marked as resolved in release v2.14.3 by @devon-k. "
            "View trace metrics at https://sentry.io/organizations/acme/issues/918.",
        ),
        (
            "PagerDuty Weekly On-Call Summary: Zero Sev-1 Incidents",
            "PagerDuty <no-reply@pagerduty.com>",
            "Your primary on-call rotation ended at 09:00 AM today. Summary: 0 high-urgency incidents, "
            "2 low-urgency warnings auto-resolved. Schedule: https://acme.pagerduty.com/schedules.",
        ),
        (
            "PyPI: Package 'acme-utils' 0.9.4 published successfully",
            "PyPI <noreply@pypi.org>",
            "A new release of acme-utils (version 0.9.4) has been uploaded via Trusted Publisher. "
            "View project page at https://pypi.org/project/acme-utils/0.9.4/.",
        ),
        (
            "Docker Hub: Automated build completed for acme/worker:latest",
            "Docker Hub <no-reply@docker.com>",
            "Repository acme/worker finished building tag latest in 2m 14s with zero vulnerabilities "
            "flagged in base image layers. Inspect at https://hub.docker.com/r/acme/worker.",
        ),
        (
            "GitLab Pipeline #88412 passed for main",
            "GitLab <gitlab@gitlab.com>",
            "Pipeline #88412 passed (lint, test, docker-build) in 4m 08s. View job artifacts at "
            "https://gitlab.com/acme/analytics/-/pipelines/88412.",
        ),
        (
            "Codecov Report: Coverage increased +1.4% on PR #204",
            "Codecov <notifications@codecov.io>",
            "Patch coverage on PR #204 is 96.2%, bringing overall repository coverage to 89.7%. "
            "View line-by-line report at https://app.codecov.io/gh/acme/core/pull/204.",
        ),
        (
            "Slack Digest: 12 unread messages in #backend-releases",
            "Slack <no-reply@slack.com>",
            "Here is your daily summary from acme-engineering.slack.com: @maya shared the v3.2 release "
            "checklist and @liam confirmed staging database migrations completed cleanly.",
        ),
        (
            "Datadog Monitor Recovered: Redis Cache Hit Ratio > 95%",
            "Datadog <noreply@datadoghq.com>",
            "Monitor 'prod-redis-hit-rate' recovered to OK state at 14:22 UTC. Current value: 97.8%. "
            "Dashboard: https://app.datadoghq.com/monitors/44120.",
        ),
        (
            "Linear: Issue LIN-842 assigned to you",
            "Linear <notifications@linear.app>",
            "Sofia assigned LIN-842 'Add pagination cursor to audit logs endpoint' to you for the "
            "current cycle. Open in Linear: https://linear.app/acme/issue/LIN-842.",
        ),
        (
            "Read the Docs: Build succeeded for acme-sdk (stable)",
            "Read the Docs <no-reply@readthedocs.org>",
            "Documentation build #19421 for acme-sdk succeeded with 0 warnings. Preview live docs at "
            "https://acme-sdk.readthedocs.io/en/stable/.",
        ),
        (
            "NPM Publish Confirmation: @acme/ui-kit@4.1.0",
            "npm <support@npmjs.com>",
            "Version 4.1.0 of @acme/ui-kit was successfully published to the npm registry. "
            "View package details at https://www.npmjs.com/package/@acme/ui-kit.",
        ),
        (
            "Vercel Deployment Ready: web-portal-preview-88",
            "Vercel <notifications@vercel.com>",
            "Your preview deployment for branch feat/dark-theme succeeded. Preview URL: "
            "https://vercel.com/acme/web-portal/deployments.",
        ),
        (
            "Cloudflare Analytics: Weekly Traffic & Cache Report",
            "Cloudflare <noreply@notify.cloudflare.com>",
            "Your domain served 1.42M requests this week with an 88.4% cache hit ratio and zero DDoS "
            "mitigations triggered. View report at https://dash.cloudflare.com/.",
        ),
        (
            "Confluence: Maya Lin edited 'PostgreSQL Backup Runbook'",
            "Confluence <confluence@acme-tech.atlassian.net>",
            "Maya Lin updated section 3 ('Point-in-time recovery verification') in the PostgreSQL Backup "
            "Runbook. View diff at https://acme-tech.atlassian.net/wiki/pages/viewpage.action?pageId=712.",
        ),
        (
            "Hugging Face: Model card updated for acme/intent-classifier",
            "Hugging Face <noreply@huggingface.co>",
            "Your dataset benchmark metrics were synced to the model card for acme/intent-classifier at "
            "https://huggingface.co/acme/intent-classifier.",
        ),
        (
            "SonarCloud Quality Gate Passed on branch release/2.5",
            "SonarCloud <noreply@sonarcloud.io>",
            "Quality Gate passed: 0 bugs, 0 security hotspots, 1.1% code duplication. Full analysis: "
            "https://sonarcloud.io/project/overview?id=acme-service.",
        ),
    ]
    for subj, snd, body in dev_alerts:
        emails.append({"subject": subj, "sender": snd, "body": body, "label": "Safe"})

    # 4. HR Memos, Payroll Notices, & Internal Updates - 20 emails
    hr_memos = [
        (
            "Reminder: Q2 Performance Self-Reviews Due May 15",
            "People Operations <people@acme-tech.com>",
            "Hi team, please submit your self-reflection in Lattice by Friday, May 15. Templates and "
            "guidelines are posted on our internal wiki at https://intranet.acme-tech.com/reviews.",
        ),
        (
            "2026 Company Holiday Schedule & Floating PTO Days",
            "HR Benefits <benefits@acme-tech.com>",
            "We have published the updated 2026 US and EMEA holiday calendar, including two floating "
            "wellness days for every full-time employee. View the calendar on the HR intranet.",
        ),
        (
            "Your April 15 Pay Stub Is Ready to View",
            "Gusto Payroll <no-reply@gusto.com>",
            "Hi Jordan, your pay statement for the period April 1 - April 15 is now available in your "
            "Gusto account. No action is needed unless you'd like to download a PDF at https://app.gusto.com/.",
        ),
        (
            "Office Maintenance Notice: Building B HVAC Testing Saturday",
            "Facilities <facilities@acme-tech.com>",
            "Building B HVAC maintenance will take place this Saturday from 7:00 AM to 1:00 PM. "
            "Badge access remains active, though air conditioning on floors 3-4 will be offline.",
        ),
        (
            "Welcome to Acme Tech, Elena & Marcus!",
            "Internal Comms <comms@acme-tech.com>",
            "Please join us in welcoming Elena Rostova (Staff Data Engineer) and Marcus Vance (Product "
            "Designer) starting this Monday! Stop by the kitchen at 3 PM for welcome pastries.",
        ),
        (
            "Annual Open Enrollment Informational Webinar Next Week",
            "Benefits Team <benefits@acme-tech.com>",
            "Open enrollment for health and dental plans runs May 1-14. Join our optional info session "
            "next Tuesday at 11 AM PT to ask questions about HSA contribution limits.",
        ),
        (
            "Reminder: Submit April Expense Reports by Friday",
            "Finance Operations <expenses@acme-tech.com>",
            "Please upload any travel or software receipts in Expensify before Friday at 5:00 PM so "
            "reimbursements are included in the end-of-month payroll cycle.",
        ),
        (
            "IT Announcement: Scheduled macOS Patch Window Sunday Night",
            "IT Engineering <it-ops@acme-tech.com>",
            "Managed MacBooks will prompt for a routine macOS security update starting Sunday at 10 PM. "
            "Please save open work before Monday morning. Reach #it-help if you have questions.",
        ),
        (
            "New Commuter Benefit Card Reloaded for May",
            "HealthEquity <alerts@healthequity.com>",
            "Your pre-tax commuter election of $150.00 has been loaded onto your transit card for May. "
            "Check your balance anytime at https://www.healthequity.com/.",
        ),
        (
            "Summer Intern Mentorship Sign-Up Sheet",
            "University Recruiting <campus@acme-tech.com>",
            "We are welcoming 14 engineering interns in June! If you'd like to mentor an intern or host "
            "a coffee chat, add your name to the internal spreadsheet by next Wednesday.",
        ),
        (
            "Quarterly Security Awareness Training Module Available",
            "Compliance Team <learning@acme-tech.com>",
            "Our 20-minute Q2 Security & Privacy refresher course is open in Workday Learning through "
            "the end of the month. Complete it at your convenience at https://acme-tech.okta.com/.",
        ),
        (
            "Updated Travel Reimbursement Policy for Conferences",
            "Finance Desk <finance@acme-tech.com>",
            "We increased the daily meal per diem for domestic conferences from $65 to $80 effective May 1. "
            "Full policy details are documented on the Finance handbook page.",
        ),
        (
            "Volunteer Day Opportunity: Local Food Bank Packing",
            "Community Impact <volunteer@acme-tech.com>",
            "Join colleagues on May 22 from 1:00 PM to 4:00 PM at the Community Food Bank. "
            "Paid volunteer time off applies automatically when you RSVP on the intranet.",
        ),
        (
            "401(k) Quarterly Statement Available - Fidelity NetBenefits",
            "Fidelity Investments <noreply@fidelity.com>",
            "Your Q1 2026 retirement plan statement is ready to view online. Log in directly through "
            "https://www.fidelity.com/ when convenient. No response is required.",
        ),
        (
            "Ergonomic Desk Equipment Stipend Reminder",
            "People Ops <people@acme-tech.com>",
            "New hires and remote staff can expense up to $500 toward an ergonomic chair, monitor arm, "
            "or standing desk within their first 90 days.",
        ),
        (
            "Library & O'Reilly Learning Subscription Renewed",
            "Engineering Enablement <learning@acme-tech.com>",
            "Good news: our company-wide O'Reilly Safari Books and video training license has been "
            "renewed for another year. Access via SSO at https://learning.oreilly.com/.",
        ),
        (
            "Parking Garage Gate Maintenance - Tuesday Morning",
            "Building Security <security@acme-tech.com>",
            "The north entrance gate of Garage A will be serviced between 6:00 AM and 7:30 AM Tuesday. "
            "Please use the south entrance on Elm Street during that window.",
        ),
        (
            "Feedback Survey: Internal Developer Tooling",
            "Platform Team <platform@acme-tech.com>",
            "We'd love your 3-minute feedback on our local Docker dev setup and CI build times so we can "
            "prioritize Q3 improvements.",
        ),
        (
            "PTO Request Approved: May 25 - May 29",
            "Workday Notifications <no-reply@myworkday.com>",
            "Your manager Maya Lin has approved your Paid Time Off request for May 25 through May 29 (40 hours). "
            "Enjoy your time off!",
        ),
        (
            "Bike Rack & Locker Room Access Badge Update",
            "Facilities <facilities@acme-tech.com>",
            "All active employee badges now include access to the expanded ground-floor bike storage room.",
        ),
    ]
    for subj, snd, body in hr_memos:
        emails.append({"subject": subj, "sender": snd, "body": body, "label": "Safe"})

    # 5. Legitimate Security Notifications & Password Reset Confirmations - 20 emails
    legit_sec = [
        (
            "Your Google Account password was changed",
            "Google <no-reply@accounts.google.com>",
            "The password for your Google Account was recently changed. If you made this change, you don't "
            "need to do anything else. Review security activity at https://myaccount.google.com/security.",
        ),
        (
            "[GitHub] A new SSH key was added to your account",
            "GitHub <noreply@github.com>",
            "The following SSH key was added to your GitHub account: MacBook-Pro-M3 (SHA256:x8kL...). "
            "If you added this key, no action is needed. Manage keys at https://github.com/settings/keys.",
        ),
        (
            "Dropbox password reset confirmation",
            "Dropbox <no-reply@dropbox.com>",
            "Your Dropbox password was successfully updated today at 11:04 AM UTC. If this was you, "
            "you're all set. Learn more in our Help Center at https://help.dropbox.com/account-access.",
        ),
        (
            "Two-factor authentication enabled on your npm account",
            "npm <support@npmjs.com>",
            "Two-factor authentication using an authenticator app is now enabled on your npm account. "
            "Keep your recovery codes stored offline in a safe place.",
        ),
        (
            "New sign-in to PyPI from Chrome on Linux",
            "PyPI <noreply@pypi.org>",
            "Your PyPI account was signed into from Chrome on Linux in San Jose, CA. If this was you, "
            "you can safely ignore this notification. View activity at https://pypi.org/manage/account/.",
        ),
        (
            "Cloudflare API token created for CI deployment",
            "Cloudflare <noreply@notify.cloudflare.com>",
            "A scoped API token named 'github-pages-deploy' was created on your Cloudflare account. "
            "Review token permissions at https://dash.cloudflare.com/profile/api-tokens.",
        ),
        (
            "1Password: New emergency kit downloaded",
            "1Password <hello@1password.com>",
            "You downloaded a copy of your 1Password Emergency Kit from your primary MacBook. Store it "
            "securely offline. Account details: https://my.1password.com/.",
        ),
        (
            "Stripe: Webhook signing secret rotated successfully",
            "Stripe <notifications@stripe.com>",
            "Your test-mode webhook endpoint signing secret was rotated as requested. Update your local "
            ".env configuration when testing at https://dashboard.stripe.com/webhooks.",
        ),
        (
            "DigitalOcean: SSH key 'work-laptop' added to team",
            "DigitalOcean <no-reply@digitalocean.com>",
            "A new SSH public key named 'work-laptop' was added to your DigitalOcean team settings. "
            "No action required if this was expected.",
        ),
        (
            "Slack: Email notification preferences updated",
            "Slack <feedback@slack.com>",
            "Your Slack workspace notification schedule was updated to 8:00 AM - 7:00 PM local time. "
            "Adjust preferences anytime inside Slack Preferences.",
        ),
        (
            "Atlassian account recovery email verified",
            "Atlassian <noreply@am.atlassian.com>",
            "Your secondary recovery email address has been verified for your Atlassian account. "
            "Visit https://id.atlassian.com/manage-profile if you want to review settings.",
        ),
        (
            "Mozilla Firefox Monitor: Monthly Security Digest",
            "Mozilla <mozilla@e.mozilla.org>",
            "Your monitored email addresses had zero new breach exposures this month. Keep using unique "
            "passwords and 2FA across accounts. Details: https://monitor.mozilla.org/.",
        ),
        (
            "Bitwarden: New device login from Firefox on Ubuntu",
            "Bitwarden <no-reply@bitwarden.com>",
            "Your Bitwarden vault was unlocked on a recognized Firefox browser at 09:41 AM. "
            "Manage authorized sessions at https://vault.bitwarden.com/.",
        ),
        (
            "Linear: Personal API key generated",
            "Linear <notifications@linear.app>",
            "A new personal API key labeled 'cli-sync' was created for your Linear workspace. "
            "Manage API keys at https://linear.app/settings/api.",
        ),
        (
            "Vercel: Two-factor backup codes regenerated",
            "Vercel <notifications@vercel.com>",
            "Your Vercel account backup codes were regenerated on April 14. Store them in your password "
            "manager. Security settings: https://vercel.com/account/security.",
        ),
        (
            "Proton Mail: Recovery phrase backup confirmed",
            "Proton <no-reply@proton.me>",
            "You verified your Proton account recovery phrase successfully. No further action is required. "
            "Privacy guide: https://proton.me/support.",
        ),
        (
            "Tailscale: New Linux node joined your tailnet",
            "Tailscale <noreply@tailscale.com>",
            "Node 'dev-workstation' (100.64.0.14) authenticated to your tailnet via SSO. Inspect devices "
            "in the admin console at https://login.tailscale.com/admin/machines.",
        ),
        (
            "JetBrains Account: License renewed for PyCharm Professional",
            "JetBrains <sales@jetbrains.com>",
            "Your annual PyCharm Professional subscription has been renewed through May 2027. Download "
            "your invoice at https://account.jetbrains.com/licenses.",
        ),
        (
            "Readwise: Weekly Highlights & Sync Status",
            "Readwise <hello@readwise.io>",
            "Your Kindle and web article highlights synced cleanly (14 new highlights this week). "
            "Review them at https://readwise.io/dashboard.",
        ),
        (
            "Docker Hub: Personal Access Token 'ci-readonly' created",
            "Docker <no-reply@docker.com>",
            "A read-only Personal Access Token was added to your Docker Hub account. Review tokens at "
            "https://hub.docker.com/settings/security.",
        ),
    ]
    for subj, snd, body in legit_sec:
        emails.append({"subject": subj, "sender": snd, "body": body, "label": "Safe"})

    # 6. Newsletters, Tech Digests, & Personal Correspondence - 20 emails
    newsletters = [
        (
            "Python Weekly Issue #642: Typing, Polars, and Async Patterns",
            "Python Weekly <rahul@pythonweekly.com>",
            "Welcome to issue #642 of Python Weekly! Featured articles this week cover Python 3.13 JIT "
            "benchmarks, Scikit-learn pipeline tips, and clean SQLite patterns. Read online at "
            "https://www.pythonweekly.com/archive/642.html.",
        ),
        (
            "TLDR Tech Newsletter: Open-Weight Models & Browser Sandboxing",
            "TLDR <dan@tldrnewsletter.com>",
            "Good morning! Today's highlights include new benchmarks for lightweight local LLMs, browser "
            "isolation techniques, and PostgreSQL 18 indexing improvements. https://tldr.tech/",
        ),
        (
            "Pragmatic Engineer: How Stripe Scales Payment Ledgers",
            "Gergely Orosz <pragmaticengineer@substack.com>",
            "In this deep dive, we examine idempotency keys, double-entry ledger schemas, and fault "
            "isolation at high throughput. Read the full post at https://blog.pragmaticengineer.com/.",
        ),
        (
            "ACM Queue: Practical Cryptography for Application Developers",
            "ACM Queue <queue@acm.org>",
            "New article published: Choosing authenticated encryption modes, key rotation strategies, and "
            "common pitfalls in TLS certificate validation. https://queue.acm.org/.",
        ),
        (
            "Weekend Hiking Plan - Muir Woods Trailhead at 8:30 AM",
            "Samira Patel <samira.patel@gmail.com>",
            "Hey! Are we still on for the Dipsea Trail hike this Saturday? I can drive and pick you up "
            "around 7:45 AM. Let me know if you want to grab coffee beforehand.",
        ),
        (
            "Book Club Next Pick: 'The Cuckoo's Egg' by Cliff Stoll",
            "Book Club <chris.miller@gmail.com>",
            "Votes are in and 'The Cuckoo's Egg' won for May! We'll meet at Maya's place on May 21 at "
            "7:00 PM to discuss chapters 1 through 10.",
        ),
        (
            "University Alumni Newsletter: Spring Lecture Series",
            "Alumni Association <alumni@berkeley.edu>",
            "Join faculty speakers this month for evening talks on climate modeling, robotics, and urban "
            "transit design. Full schedule at https://alumni.berkeley.edu/events.",
        ),
        (
            "PostgreSQL Weekly #551: Vacuum Tuning & Index-Only Scans",
            "PostgreSQL Weekly <news@postgresweekly.com>",
            "Top stories this week: understanding visibility maps, avoiding transaction ID wraparound, "
            "and optimizing JSONB GIN indexes. https://postgresweekly.com/issues/551.",
        ),
        (
            "Library Hold Ready for Pickup: 'Clean Architecture'",
            "City Public Library <notices@citylibrary.org>",
            "Your library hold is ready on the hold shelf until May 4. Bring your library card to the "
            "main branch desk during open hours.",
        ),
        (
            "Hacker News Digest: Top Discussions This Week",
            "HN Digest <digest@hndigest.org>",
            "Most discussed posts: Why SQLite scales further than you think, Lessons from 10 years of "
            "operating Linux fleets, and Building deterministic simulations.",
        ),
        (
            "Scikit-learn Release Notes: Version 1.9 Highlights",
            "Scikit-learn Announce <announce@scikit-learn.org>",
            "Scikit-learn 1.9 brings faster sparse matrix preprocessing, improved Pipeline HTML diagrams, "
            "and updated calibration metrics. Read changelog at https://scikit-learn.org/stable/whats_new.html.",
        ),
        (
            "Thanks for the code review comments!",
            "Liam O'Connor <liam.oconnor@acme-tech.com>",
            "Appreciate the thorough review on the feature extractor PR. I switched the regex patterns "
            "to precompiled module constants and pushed the update.",
        ),
        (
            "Recipe Share: Roasted Chickpea & Tahini Bowl",
            "Nadia Hassan <nadia.h@gmail.com>",
            "Here's the marinade recipe I mentioned at dinner: lemon juice, garlic, cumin, smoked paprika, "
            "and olive oil roasted at 400F for 25 minutes. Enjoy!",
        ),
        (
            "Coursera Course Certificate Earned: Applied ML in Python",
            "Coursera <no-reply@coursera.org>",
            "Congratulations on completing 'Applied Machine Learning in Python'! View and share your "
            "verified certificate at https://www.coursera.org/verify/ML99281.",
        ),
        (
            "IEEE Spectrum: Solid-State Battery Milestones in 2026",
            "IEEE Spectrum <editors@spectrum.ieee.org>",
            "This week's feature explores ceramic electrolytes, cycle-life testing, and manufacturing "
            "yield improvements. Read more at https://spectrum.ieee.org/.",
        ),
        (
            "Photo Album Shared: Yosemite Trip April 2026",
            "Google Photos <noreply@photos.google.com>",
            "Alex shared 42 photos from 'Yosemite Spring Hike' with you. View the album anytime at "
            "https://photos.google.com/share/yosemite-2026.",
        ),
        (
            "Invoice Question Resolved - Thank You!",
            "Clara Jenkins <clara@northstar-vendors.com>",
            "Hi, thanks for confirming the PO number on our side. No further invoice changes are needed "
            "and our accounting team marked it settled for May.",
        ),
        (
            "Kubernetes Release Blog: What's New in v1.33",
            "CNCF News <newsletter@cncf.io>",
            "Explore sidecar container improvements, Gateway API updates, and scheduler throughput tuning "
            "in the latest release summary at https://kubernetes.io/blog/.",
        ),
        (
            "Strava Weekly Summary: 24.6 km Run This Week",
            "Strava <no-reply@strava.com>",
            "Great consistency this week! You logged 3 runs totaling 24.6 km and 310 m of elevation gain. "
            "View your training log at https://www.strava.com/dashboard.",
        ),
        (
            "Project Status Update: Task 3 Milestone On Track",
            "Maya Lin <maya.lin@acme-tech.com>",
            "Quick update before the weekend: dataset curation and feature extraction tests are green. "
            "We'll finalize documentation on Monday morning.",
        ),
    ]
    for subj, snd, body in newsletters:
        emails.append({"subject": subj, "sender": snd, "body": body, "label": "Safe"})

    return emails


def generate_dataset(output_path: Path = OUTPUT_PATH, seed: int = 42) -> list[dict[str, str]]:
    """Combine, shuffle deterministically, and write dataset CSV."""
    phishing = build_phishing_emails()
    safe = build_safe_emails()
    combined = phishing + safe

    rng = random.Random(seed)
    rng.shuffle(combined)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["subject", "sender", "body", "label"])
        writer.writeheader()
        writer.writerows(combined)

    return combined


if __name__ == "__main__":
    rows = generate_dataset()
    phish_count = sum(1 for r in rows if r["label"] == "Phishing")
    safe_count = sum(1 for r in rows if r["label"] == "Safe")
    print(f"Generated {len(rows)} emails ({phish_count} Phishing, {safe_count} Safe) -> {OUTPUT_PATH}")
