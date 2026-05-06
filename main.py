import email
from email import policy
import os
import dkim
import re
import base64
import requests
import time
import glob
from dotenv import load_dotenv

# --- SETUP ---
load_dotenv()
VT_API_KEY = os.getenv("VT_API_KEY")
MAX_URLS_TO_SCAN = 3  # Protects against VirusTotal free-tier rate limits

# --- CORE FUNCTIONS ---
def verify_dkim(file_path: str) -> bool:
    """Reads the raw bytes of the email and mathematically verifies the DKIM signature."""
    try:
        with open(file_path, 'rb') as f:
            raw_email = f.read()
        return dkim.verify(raw_email)
    except Exception as e:
        print(f"    [-] DKIM Error: {e}")
        return False

def extract_urls(text: str) -> list:
    """Uses Regex to find all http/https URLs, returning a deduplicated list."""
    url_pattern = re.compile(r'https?://[^\s<>"]+')
    urls = list(set(re.findall(url_pattern, text)))
    return urls

def check_virustotal(url: str) -> str:
    """Queries the VirusTotal API to get the vendor reputation of a URL."""
    if not VT_API_KEY:
        return "[-] Error: VT_API_KEY not found in .env file."

    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    
    headers = {
        "accept": "application/json",
        "x-apikey": VT_API_KEY
    }
    
    try:
        response = requests.get(endpoint, headers=headers, timeout=10)
        
        if response.status_code == 200:
            stats = response.json()['data']['attributes']['last_analysis_stats']
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            
            if malicious > 0 or suspicious > 0:
                return f"[MALICIOUS] Flagged by {malicious} security vendors!"
            return "[CLEAN] No malicious vendors found."
                
        elif response.status_code == 404:
            return "[UNTESTED] URL not found in database (Likely a custom tracking link)."
        elif response.status_code == 401:
            return "[-] Error: Invalid API Key."
        elif response.status_code == 429:
            return "[-] Error: API Rate Limit Exceeded. Slow down."
        else:
            return f"[-] API Error: HTTP {response.status_code}"
    except requests.exceptions.RequestException as e:
        return f"[-] Network Request failed: {e}"

# --- ANALYZER ENGINE ---
def analyze_email(file_path: str) -> None:
    """Main execution flow: Parses email, runs DKIM checks, and scans payloads."""
    if not os.path.exists(file_path):
        print(f"[-] FATAL ERROR: File not found at {file_path}")
        return

    try:
        with open(file_path, 'rb') as f:
            msg = email.message_from_binary_file(f, policy=policy.default)
    except Exception as e:
        print(f"[-] FATAL ERROR: Could not parse email file. {e}")
        return

    print("==========================================")
    print("      AUTOMATED PHISHING ANALYZER V2.0    ")
    print("==========================================\n")

    # 1. Routing Headers
    print("[+] PHASE 1: Header Extraction")
    print(f"    Subject: {msg.get('Subject', 'N/A')}")
    print(f"    From: {msg.get('From', 'N/A')}")
    print(f"    Date: {msg.get('Date', 'N/A')}\n")

    # 2. Identity Verification
    print("[+] PHASE 2: Identity Verification (DKIM)")
    if msg.get('DKIM-Signature'):
        print("    Querying public DNS and verifying signature...")
        if verify_dkim(file_path):
            print("    >>> [PASS] Signature VALID. Identity confirmed.")
        else:
            print("    >>> [FAIL] Signature INVALID. Possible Spoofing!")
    else:
        print("    [-] No DKIM Signature found.\n")

    # 3. Payload Extraction
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                body = part.get_content()
                break
    else:
        body = msg.get_content()

    # 4. Threat Intelligence
    print("\n[+] PHASE 3: Payload Analysis (VirusTotal)")
    if not body:
        print("    [-] Could not extract readable text for analysis.")
        return

    found_urls = extract_urls(body)
    if not found_urls:
        print("    >>> No URLs found in the email body.")
    else:
        print(f"    Found {len(found_urls)} unique URL(s).")
        
        # Rate-limiting protection
        urls_to_scan = found_urls[:MAX_URLS_TO_SCAN]
        if len(found_urls) > MAX_URLS_TO_SCAN:
            print(f"    [!] Limiting scan to first {MAX_URLS_TO_SCAN} URLs to prevent API rate-limiting...\n")
            
        for i, url in enumerate(urls_to_scan):
            display_url = url[:60] + "..." if len(url) > 60 else url
            print(f"    -> Target [{i+1}/{len(urls_to_scan)}]: {display_url}")
            
            reputation = check_virustotal(url)
            print(f"       Result: {reputation}\n")
            
            # Add a small delay between requests to be gentle on the free API
            if i < len(urls_to_scan) - 1:
                time.sleep(1)

    print("==========================================")
    print("            ANALYSIS COMPLETE             ")
    print("==========================================\n")

if __name__ == "__main__":
    target_directory = "data"
    print(f"[>>>] INITIATING BATCH INGESTION FROM: {target_directory}/ [<<<]\n")

    # Automatically find all .eml files in the data folder
    target_files = glob.glob(os.path.join(target_directory, "*.eml"))

    if not target_files:
        print("[-] No .eml files found in the target directory.")
    else:
        print(f"[+] Found {len(target_files)} email(s) in queue. Starting pipeline...\n")
        
        for target in target_files:
            print(f"[*] Extracting: {target}")
            analyze_email(target)
            print("\n" + "="*42 + "\n")