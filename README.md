# ClickJackHunter
Automates clickjacking detection + gives ready-to-use exploit PoC

A lightweight Python tool to detect **Clickjacking vulnerabilities** by analyzing security headers and generating a **Proof of Concept (PoC)** exploit.

---

## 🚀 Features

* 🔍 Detects Clickjacking protection using:

  * `X-Frame-Options`
  * `Content-Security-Policy (frame-ancestors)`
* 📊 Provides clear verdict:

  * PROTECTED
  * PARTIAL
  * VULNERABLE
  * POTENTIALLY VULNERABLE
* 🧠 Explains reasoning behind the result
* 💣 Generates ready-to-use **Clickjacking PoC HTML**
* 🌐 Handles redirects automatically

---

## 🛠️ Requirements

* Python 3.x
* Required library:

  ```bash
  pip install requests
  ```

---

## 📥 Installation

```bash
git clone https://github.com/yourusername/clickjack-checker.git
cd clickjack-checker
pip install -r requirements.txt
```

---

## ▶️ Usage

Run the script:

```bash
python3 clickjack_check.py
```

Enter target URL:

```bash
Enter target URL: example.com
```

---

## 📌 Example Output

```
=== https://example.com ===
Final URL     : https://example.com
Status        : 200
X-Frame-Options: SAMEORIGIN
CSP (line 1)  : default-src 'self'
frame-ancestors: 'self'
Verdict       : PROTECTED (same-origin only)
Why           : X-Frame-Options: 'SAMEORIGIN'
```

---

## 💣 PoC Generation

If the site is vulnerable, the tool outputs an HTML PoC:

```html
<!-- Clickjacking PoC -->
<iframe src="https://target.com"></iframe>
```

### How to use:

1. Save output as `poc.html`
2. Open in a browser (different origin)
3. Test clickjacking behavior

---

## 🧪 Detection Logic

| Protection Mechanism          | Result                 |
| ----------------------------- | ---------------------- |
| `X-Frame-Options: DENY`       | Fully Protected        |
| `X-Frame-Options: SAMEORIGIN` | Same-origin only       |
| `CSP frame-ancestors 'none'`  | Fully Protected        |
| `CSP frame-ancestors *`       | Vulnerable             |
| No protection headers         | Potentially Vulnerable |

---

## ⚠️ Disclaimer

This tool is for **educational and authorized security testing only**.
Do NOT use against systems without permission.

---

## 👨‍💻 Author

Developed for security researchers, bug bounty hunters, and pentesters.

---

## ⭐ Contribute

Feel free to:

* Fork the repo
* Add enhancements (async scanning, multi-target, reporting)
* Submit a PR 🚀

---
