# Web-Based DNS Recon & Security Dashboard

## Overview
This is a **web-based DNS reconnaissance and security analysis tool** built with **Python (Flask)**.  
It allows you to scan any domain for:

- DNS records (A, MX, NS)  
- Zone transfer vulnerabilities  
- Generates downloadable security reports  
- Displays results in a clean, professional dashboard  

This project is designed for learning **cybersecurity, DNS analysis, and web app development**.  

---

## Features

- **DNS Reconnaissance**: Fetches A, MX, and NS records for any domain.  
- **Zone Transfer Check**: Detects if a domain allows AXFR zone transfers (green = secure, red = vulnerable).  
- **Professional Dashboard UI**: Clean dark theme, card-based layout, loading animation.  
- **Scan Timestamp**: Records the time of each scan.  
- **Downloadable Reports**: Export results as a text report for analysis.  

---

## Tech Stack

- **Backend**: Python 3, Flask, dnspython  
- **Frontend**: HTML, CSS (dark theme, responsive cards)  
- **Version Control**: Git, GitHub  

---

## Installation

1. Clone the repository:

```bash
git clone https://github.com/Jahir129/dns-recon-security-dashboard.git
cd dns-recon-security-dashboard

# 1. Clone the repo
git clone https://github.com/Jahir129/dns-recon-security-dashboard.git
cd dns-recon-security-dashboard

# 2. Create a virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows use: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the app
python app.py

# 5. Open in your browser
http://127.0.0.1:5000

Usage

Enter a domain name in the input field (e.g., example.com).

Click Scan.

View DNS records and zone transfer status on the dashboard.

Optionally, download the scan report using the Download Report button.
