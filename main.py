import email
from email import policy
import os
import dkim
import re
import base64
import requests
from dotenv import load_dotenv

load_dotenv()
VT_API_KEY = os.getenv("VT_API_KEY")

def verify_dkim(file_path):
    """Reads the raw bytes of the email and verifies the DKIM signature."""
    try:
        with open(file_path, 'rb') as f:
            raw_email = f.read()
        return dkim.verify(raw_email)
    except Exception as e:
        return False

def extract_urls(text):
    """Uses Regex to find all http/https URLs in a block of text."""
    url_pattern = re.compile(r'https?://[^\s<>"]+')
    urls = re.findall(url_pattern, text)
    return list(set(urls)) # Remove duplicates

def check_virustotal(url):
    """Queries the VirusTotal v3 API to get the reputation of a URL."""
    if not VT_API_KEY:
        return "[-] Error: VT_API_KEY not found in .env file."

    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    
    headers = {
        "accept": "application/json",
        "x-apikey": VT_API_KEY
    }
    
    try:
        response = requests.get(endpoint, headers=headers)
        if response.status_code == 200:
            stats = response.json()['data']['attributes']['last_analysis_stats']
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            
            if malicious > 0 or suspicious > 0:
                return f"[MALICIOUS] Flagged by {malicious} vendors!"
            return "[CLEAN] No malicious vendors found."
                
        elif response.status_code == 404:
            return "[UNTESTED] URL not found in database."
        elif response.status_code == 401:
            return "[-] Error: Invalid API Key."
        else:
            return f"[-] API Error: {response.status_code}"
    except Exception as e:
        return f"[-] Request failed: {e}"

def analyze_email(file_path):
    """Parses the email, runs DKIM checks, and scans payloads."""
    if not os.path.exists(file_path):
        print(f"[-] Error: File not found at {file_path}")
        return

    with open(file_path, 'rb') as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    print("==========================================")
    print("      AUTOMATED PHISHING ANALYZER         ")
    print("==========================================\n")

    print("[+] PHASE 1: Header Extraction")
    print(f"    Subject: {msg.get('Subject')}")
    print(f"    From: {msg.get('From')}")
    print(f"    Date: {msg.get('Date')}\n")

    print("[+] PHASE 2: Identity Verification (DKIM)")
    if msg.get('DKIM-Signature'):
        print("    Querying public DNS and verifying signature...")
        if verify_dkim(file_path):
            print("    >>> [PASS] Signature VALID. Identity confirmed.")
        else:
            print("    >>> [FAIL] Signature INVALID. Possible Spoofing!")
    else:
        print("    [-] No DKIM Signature found.\n")

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try:
                    body = part.get_content()
                    break
                except:
                    pass
    else:
        body = msg.get_content()

    print("\n[+] PHASE 3: Payload Analysis (VirusTotal)")
    if not body:
        print("    [-] Could not extract readable text for analysis.")
        return

    found_urls = extract_urls(body)
    if not found_urls:
        print("    >>> No URLs found in the email body.")
    else:
        print(f"    Found {len(found_urls)} unique URL(s). Querying Threat Intelligence...\n")
        for url in found_urls:
            display_url = url[:60] + "..." if len(url) > 60 else url
            print(f"    -> Target: {display_url}")
            reputation = check_virustotal(url)
            print(f"       Result: {reputation}\n")

    print("==========================================")
    print("            ANALYSIS COMPLETE             ")
    print("==========================================")

if __name__ == "__main__":
    # Create a list of the files you want to scan
    target_files = [
        "data/test_email.eml",
        "data/paypal_email.eml"
    ]

    for target in target_files:
        print(f"\n[>>>] INITIATING SCAN FOR: {target} [<<<]\n")
        analyze_email(target)
        print("\n" * 2)