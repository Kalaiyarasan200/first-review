import requests
from bs4 import BeautifulSoup, Comment
from urllib.parse import urljoin, urlparse
import re

# -------- INPUT URL --------
url = input("Enter target URL (with https/http): ").strip()

try:
    response = requests.get(url, timeout=10)
    response.raise_for_status()
except Exception as e:
    print("Error accessing URL:", e)
    exit()

soup = BeautifulSoup(response.text, "html.parser")
parsed = urlparse(url)

# -------- Sensitive File Paths --------
sensitive_files = {
    ".env": "Environment File Exposure (Credential Leak)",
    ".git/HEAD": "Git Repository Exposure (Source Code Leak)",
    "config.php": "Configuration File Exposure",
    "backup.zip": "Backup File Exposure",
    "database.sql": "Database Dump Exposure"
}

# =========================================================
# RESOURCE LINK ANALYSIS
# =========================================================

print("\n========== RESOURCE LINK ANALYSIS ==========")

# HTML Page
print("\n🌐 HTML Page")
print("Main HTML Page :", url)

# -------- CSS FILES --------
print("\n🎨 CSS Files Found")
css_links = set()

for link in soup.find_all("link", rel="stylesheet"):
    href = link.get("href")
    if href:
        css_links.add(urljoin(url, href))

if css_links:
    for css in css_links:
        print(css)
else:
    print("No CSS files found")

# -------- JAVASCRIPT FILES --------
print("\n⚙️ JavaScript Files Found")
js_links = set()

for script in soup.find_all("script"):
    src = script.get("src")
    if src:
        js_links.add(urljoin(url, src))

if js_links:
    for js in js_links:
        print(js)
else:
    print("No JS files found")

# -------- INTERNAL LINKS --------
print("\n🔗 Internal Page Links")
internal_links = set()

for a in soup.find_all("a", href=True):
    link = urljoin(url, a["href"])
    if parsed.netloc in urlparse(link).netloc:
        internal_links.add(link)

if internal_links:
    for link in internal_links:
        print(link)
else:
    print("No internal links found")

# -------- EXTERNAL LINKS --------
print("\n🌍 External Links")
external_links = set()

for a in soup.find_all("a", href=True):
    link = urljoin(url, a["href"])
    if parsed.netloc not in urlparse(link).netloc:
        external_links.add(link)

if external_links:
    for link in external_links:
        print(link)
else:
    print("No external links found")

# =========================================================
# VULNERABILITY SCANNING
# =========================================================

print("\n========== EFFECTIVE VULNERABILITY SCAN ==========")

# -------- Sensitive File Exposure --------
print("\n[+] Checking Sensitive Files...\n")

found_sensitive = False
for file, threat in sensitive_files.items():
    test_url = urljoin(url, file)

    try:
        res = requests.get(test_url, timeout=5)

        if res.status_code == 200 and len(res.text) > 50:
            found_sensitive = True
            print("⚠ Vulnerability Found")
            print("URL :", test_url)
            print("Threat Type :", threat)
            print("-" * 40)

    except:
        pass

if not found_sensitive:
    print("✔ No Effective Sensitive File Exposure Found")

# -------- HTML Comment Secrets --------
print("\n[+] Checking HTML Comments...\n")

comments = soup.find_all(string=lambda text: isinstance(text, Comment))

found_comment = False
for comment in comments:
    if any(keyword in comment.lower() for keyword in ["password", "secret", "api", "token"]):
        found_comment = True
        print("⚠ Sensitive Information in HTML Comment")
        print("Comment :", comment)
        print("Threat Type : Information Disclosure")
        print("-" * 40)

if not found_comment:
    print("✔ No Sensitive Comment Found")

# -------- Security Header Check --------
print("\n[+] Checking Security Headers...\n")

headers = response.headers

missing_headers = {
    "X-Frame-Options": "Clickjacking Attack",
    "Content-Security-Policy": "Cross Site Scripting (XSS)",
    "Strict-Transport-Security": "SSL Strip Attack"
}

found_header = False
for header, attack in missing_headers.items():
    if header not in headers:
        found_header = True
        print("⚠ Missing Security Header :", header)
        print("Possible Attack :", attack)
        print("-" * 40)

if not found_header:
    print("✔ All Important Security Headers Present")

# -------- Form Injection Risk --------
print("\n[+] Checking Forms for Injection Risk...\n")

forms = soup.find_all("form")
found_form = False

for form in forms:
    action = form.get("action")
    method = form.get("method", "get").lower()

    if method == "get":
        found_form = True
        print("⚠ Form uses GET Method (Injection Risk)")
        print("Form Action :", action)
        print("Threat Type : SQL Injection / Parameter Manipulation")
        print("-" * 40)

if not found_form:
    print("✔ No Risky Forms Detected")

print("\n========== SCAN COMPLETED ==========")
