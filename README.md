# People OSINT Console

Modern dashboard for checking a person's public online footprint — no subscriptions, account signups or API keys required*

People OSINT Console puts all the messy, unorganized data that you get from using multiple tools in one spot. Email address, username, full name, location, phone number, profile link, or photo (or a combination of any of those) and the app runs matching lookups in parallel, plots a visual chart, and generates a  Target Profile report you can filter, export, and print.

Works natively on Windows (`PeopleOSINTConsole.exe`) and Android (`PeopleOSINT-android.apk`).

**Download the latest release:** [GitHub Releases](https://github.com/PeterPotter1980/people-osint-console/releases)

---

Zero Sign-Up & Zero API Keys

What I found when trying to use many of the "people search" tools was that they would eventually lock some info behind a paywall, require signing up for an account, and/or force you to enter an API key to use the tools.  I hated that.

People OSINT Console was just a personal project to combine all of the actually free, publicly accessible sources and tools into one place with one easy search.

- No accounts to create and no login requirements.
- No paid API keys or subscriptions required to get full results.
- Everything runs locally on your PC or Android device — your searches stay on your machine.
- **Optional AI summaries:** The built-in intelligence engine works completely without AI keys or without adding any Ai models, but if you want an AI-written narrative summary, you can optionally point **Agent Settings** to local **Ollama** (free, offline) or your own cloud AI key (OpenAI / compatible, Anthropic, Google Gemini, or OpenRouter).
- **Note: regardless of whether you decide to add your own key or use a local model for the summary, that is only for the summary.  All of the scans and tools themselves run completely indepedant of any artificial intelligence.

---
<img width="923" height="266" alt="Screenshot 2026-12-04 174214" src="https://github.com/user-attachments/assets/13dfc006-b571-4cf5-97a1-03d5b5b7da16" />
<img width="923" height="364" alt="Screenshot 2026-12-04 174424" src="https://github.com/user-attachments/assets/6bb0add2-8a9f-4792-ac07-6c0d4bbe3329" />
<img width="276" height="428" alt="Screenshot 2026-12-04 175027" src="https://github.com/user-attachments/assets/5d0bb396-87b0-406b-81c5-d1ff8c56c381" />
<img width="911" height="428" alt="Screenshot 2026-12-04 174454" src="https://github.com/user-attachments/assets/892d0c75-956b-4e8e-b41d-246968c56486" />
<img width="947" height="428" alt="Screenshot 2026-12-04 174836" src="https://github.com/user-attachments/assets/12dd1d94-6cbe-4807-a764-7c657dd94618" />
<img width="947" height="411" alt="Screenshot 2026-12-04 174520" src="https://github.com/user-attachments/assets/4fcd696a-6c07-47fe-80e2-2e2da09d66cc" />
<img width="947" height="350" alt="Screenshot 2026-12-04 174549" src="https://github.com/user-attachments/assets/ba29f637-51b5-43b6-b4ad-a0eff755be04" />
<img width="947" height="422" alt="Screenshot 2026-12-04 174802" src="https://github.com/user-attachments/assets/94550e88-4c9b-4720-8978-09fb262d6c59" />
<img width="908" height="354" alt="Screenshot 2026-12-04 174728" src="https://github.com/user-attachments/assets/577556a4-f6b4-4297-bdc6-ce9ebb8f7246" />
<img width="872" height="310" alt="Screenshot 2026-12-04 174657" src="https://github.com/user-attachments/assets/717207bf-0610-4388-aeae-c3835cd3c626" />
<img width="947" height="428" alt="Screenshot 2026-12-04 174626" src="https://github.com/user-attachments/assets/b2083328-547e-4c99-b884-0cc1ec6c5142" />

Using proven Open-Source Tools (and slightly modifying them to weed out some of the noise)

A big part of this project is giving credit where it's due. The Windows console wraps well-known open-source tools built by the security and OSINT community so you don't have to juggle a dozen command-line windows:

- Usernames & Accounts: [Maigret](https://github.com/soxoj/maigret), [Sherlock](https://github.com/sherlock-project/sherlock), [Holehe](https://github.com/megadose/holehe), [Social-Analyzer](https://github.com/qeeqbox/social-analyzer), [User-Scanner](https://github.com/kaifcodec/user-scanner), [Socialscan](https://github.com/iojw/socialscan), [GHunt](https://github.com/mxrch/GHunt), [Instaloader](https://github.com/instaloader/instaloader)
- Phones: [PhoneInfoga](https://github.com/sundowndev/phoneinfoga), [Ignorant](https://github.com/megadose/ignorant), and [Google libphonenumber](https://github.com/google/libphonenumber) (via `phonenumbers`)
- Web Archives, Video & Photos:** [Waybackpy](https://github.com/akamhy/waybackpy), [yt-dlp](https://github.com/yt-dlp/yt-dlp), and [ExifTool](https://exiftool.org/)

Running these tools raw often produces messy output, broken links, or false matches. It quickly turns into a massive amount of unrelated data and people that have no relation to the intended target, which makes the process time consuming and difficult.  I invested a fairly substantial amount of work into making their results cleaner and far more reliable:

- Stopped recursive handle spirals: Some of the scanners chase every username they stumble across, turning one person's lookup into hundreds of unrelated strangers. The scope has been locked down to match  rules so the results come out as your actual target.
  
- Fixed broken parsers & filtered out noise: Patched output parsers, stripped out known false-positive sites, bot walls, and dead pages, and verify every clickable link live before showing it in the final profile report.
  
- Built-in automatic fallbacks: When an external service rate-limits or stalls, the console adapts automatically. One example is falling back to the Archive.org Availability API when Wayback Machine throttles requests, and running Sherlock in offline mode (`sherlock --local`) so scans don't hang on remote list fetches.

---

** Custom Tools I added that I could not find anywhere else **

Alongside the community tools, People OSINT Console includes custom-built scanners and an on-device analysis engine.  No signing up for anything, it is ready to go immediately and zero keys.

1. 5-Source Breach & Exposure Checker
Checks five public exposure sources in parallel: **XposedOrNot**, **LeakCheck Public**, **Hudson Rock** (infostealer intelligence), redacted **ProxyNova COMB** lookups, and **GitHub / Grep.app** public code leaks. For safety and privacy, this reports **exposure metadata only** (breach names, dates, and what types of fields were exposed) — it never displays raw passwords.

2. Web People Search & Public Records
Pairs a Yahoo-primary passive web search (with DuckDuckGo support) with direct queries to free public and academic registries:
- **US Public & Professional Records:** OpenFEC (campaign contributions), CMS NPI (healthcare provider registry), and SEC EDGAR (corporate filings)
- **Academic & Reference Databases:** ORCID, OpenAlex, PubMed, Crossref, Wikidata, and Wikipedia
- **Smart Name Inference:** Enter an email like `first.last@domain.com`, and the app automatically infers the likely full name so public-record and web searches can run without extra typing.

3. PGP Keyservers, Rich Verified Profiles & Domain Intel
- **OpenPGP Keyservers:** Queries **Ubuntu**, **Proton**, and **VKS** keyservers to surface real names, alternate email addresses, and public keys.
- **Rich Verified Profiles:** Pulls structured profile data directly from **Keybase**, **Bluesky**, **Mastodon**, **GitLab**, and **GitHub `.patch`** commit history.
- **Domain Intel:** Checks **DNS** (MX, SPF, DMARC, BIMI), **WHOIS / RDAP**, and **WebFinger** records for custom email domains and personal websites.

4. Zero-Key Intelligence Analyzer & Visual Dossier
Instead of dumping walls of raw text, the built-in analyzer correlates everything into an easy-to-read dossier:
- **0–100 Identity Match Score** on every finding so strong matches stand out immediately from weak leads.
- **Cross-Platform Avatar Photo Matching (`dHash`):** Compares profile pictures visually across sites to link accounts even when someone uses different usernames.
- **Cross-Account Attribute Clusters:** Groups shared names, bios, locations, emails, and links appearing across multiple platforms.
- **Unified Target Profile & Dossier Confidence Score:** Summarizes the strongest confirmed details alongside visual charts (confidence donut, category breakdown, and entity correlation graph).
- **Verified-Only Filter:** One toggle hides unconfirmed noise so you only see verified hits.
- **Flexible Exports:** Save or share your report as **Markdown**, **HTML**, **JSON**, or **Print / PDF**.

5. Optional Auto-Pivot Option Prior to Scan & Manual Pivots After Scans Including Recommended Google Dork Pivots Based on Initial Scan Results

---

## Quick Start

### Windows (`PeopleOSINTConsole.exe`)

1. Download **`PeopleOSINTConsole.exe`** from the [Releases](https://github.com/PeterPotter1980/people-osint-console/releases) page.

2. **Double-click** `PeopleOSINTConsole.exe` — the console starts locally and opens in your web browser automatically.

3. **Start scanning right away:** All built-in custom scanners (breach exposure, public records, web people search, PGP keyservers, rich profiles, domain intel, and offline phone lookup) work immediately with zero extra setup.

4. Add the optional community CLI tools in one click: Click the **Install Missing Prerequisites** button inside the app's setup banner (or run `PeopleOSINTConsole.exe --install-deps` in a terminal) to automatically install `maigret`, `sherlock`, `holehe`, `phoneinfoga`, `exiftool`, and the rest of the external tools.

5. Optional extras
   - Gmail enrichment: If you want deeper Google account lookups, run `ghunt login` once in a terminal after prerequisites are installed.
   - AI-written summaries: Open **Agent Settings** inside the app to connect a local **Ollama** model or paste your own OpenAI, Anthropic, Gemini, or OpenRouter key.

---

## Android (`PeopleOSINT-android.apk`)

1. Download PeopleOSINT-android.apk from the [Releases](https://github.com/PeterPotter1980/people-osint-console/releases) page on your phone and install it (allow installing apps from your browser/files app if prompted).

2. Open People OSINT Console — no PC, no remote server, and no Termux required.

Everything runs directly on your device:
- 16 built-in on-device scanners covering emails, usernames, names, locations, phone numbers, URLs, and public records.
- Native Photo EXIF & GPS Picker: Pick any photo from your phone to inspect camera metadata and embedded GPS coordinates.
- Share Dossier: Send your formatted report directly through Android's native share sheet.
- 1-Tap Wipe Sessions: Instantly erase all saved searches and cached dossiers from your device.

---

### Running from Source (Optional — For Developers)

If you'd rather run the Python app directly or build the Windows executable yourself:

```bash
pip install -r requirements.txt
python app.py
```

The dashboard opens at `http://127.0.0.1:8765`. To build a standalone Windows executable:

```bash
python -m PyInstaller --noconfirm PeopleOSINTConsole.spec
```

---

## Responsible Use

People OSINT Console only queries **passive, publicly accessible information** — it does not bypass logins, scrape private accounts, or display leaked passwords. Please use it responsibly: audit your own online presence, help friends or family with their consent, or conduct authorized research and investigations in accordance with local laws and platform terms.
