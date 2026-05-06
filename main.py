import email
from email import policy
import os

def parse_eml(file_path):
    """Parses an .eml file and extracts headers and body content."""
    
    if not os.path.exists(file_path):
        print(f"[-] Error: File not found at {file_path}")
        return

    with open(file_path, 'rb') as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    print("=== EMAIL PARSING RESULTS ===\n")

    print("[+] Basic Information:")
    print(f"Subject: {msg.get('Subject')}")
    print(f"From: {msg.get('From')}")
    print(f"To: {msg.get('To')}")
    print(f"Date: {msg.get('Date')}\n")

    dkim_header = msg.get('DKIM-Signature')
    print("[+] Cryptographic Headers:")
    if dkim_header:
        # Replacing newlines to print cleanly on one line for the console
        clean_dkim = dkim_header.replace('\n', '').replace('\r', '').strip()
        print(f"DKIM-Signature Found: {clean_dkim[:80]}... [Truncated for readability]\n")
    else:
        print("[-] No DKIM-Signature header found.\n")

    print("[+] Message Body Extract:")
    body = ""
    
    # Emails can be multipart (HTML and Text). We want the plain text.
    if msg.is_multipart():
        for part in msg.walk():
            # Look specifically for the plain text payload
            if part.get_content_type() == "text/plain":
                try:
                    body = part.get_content()
                    break # Stop after finding the first text block
                except Exception as e:
                    body = f"Error decoding text: {e}"
    else:
        # If it's not multipart, just grab the payload
        body = msg.get_content()

    if body:
        print(f"{body[:250]}...\n")
    else:
        print("[-] Could not extract plaintext body.\n")


if __name__ == "__main__":
    target_file = "data/test_email.eml"
    parse_eml(target_file)