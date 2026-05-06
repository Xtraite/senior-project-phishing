\# Automated Phishing and DKIM Analysis Utility



\## Overview

Email spoofing and sophisticated phishing campaigns remain primary vectors for cyberattacks. Often, users cannot easily distinguish between a legitimate sender and a spoofed domain. 



This project is a lightweight, automated Python utility designed to act as a localized Threat Intelligence pipeline. It ingests raw `.eml` files, mathematically verifies the sender's identity using cryptographic DNS records, and scans the payload for malicious links.



\## Core Features

\* \*\*Automated Batch Ingestion:\*\* Automatically scans directories for `.eml` files and processes them in sequence.

\* \*\*Cryptographic Identity Verification:\*\* Parses `DKIM-Signature` headers, queries the global DNS system for the sender's public key, and runs RSA-SHA256 math to mathematically prove the email was not spoofed.

\* \*\*Threat Intelligence Integration:\*\* Uses Regular Expressions (Regex) to extract hidden URLs from the email payload and securely queries the VirusTotal v3 API to determine vendor reputation.

\* \*\*Rate-Limit Protection:\*\* Built-in safeguards to prevent API throttling during bulk processing.



\## Prerequisites

\* Python 3.x

\* A free \[VirusTotal API Key](https://www.virustotal.com/)



\## Installation \& Setup

1\. Clone the repository:

&#x20;  ```bash

&#x20;  git clone \[https://github.com/Xtraite/dkim-phishing-analyzer.git](https://github.com/YOUR\_USERNAME/dkim-phishing-analyzer.git)

&#x20;  cd dkim-phishing-analyzer

