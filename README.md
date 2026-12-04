# People OSINT Console

**A single, modern dashboard for checking a person's public online footprint — with zero subscriptions, zero accounts, and zero API keys required.**

Whether you want to audit your own digital exposure, help a family member see what's public about them (with their permission), or run authorized research, People OSINT Console pulls scattered public clues into one place. Drop in whatever you have — an **email address, username, full name, location, phone number, profile link, or photo** — and the app runs matching lookups in parallel, plots visual charts, and builds a single **Target Profile** report you can filter and export.

Works natively on **Windows** (`PeopleOSINTConsole.exe`) and **Android** (`PeopleOSINT-android.apk`).

> **Download the latest release:** [GitHub Releases](https://github.com/PeterPotter1980/people-osint-console/releases)

---

## Why Zero Sign-Up & Zero API Keys?

Most "people search" websites take public information and lock it behind recurring subscriptions, dark-pattern upsells, or credit packs. On the flip side, many technical OSINT suites ask you to register for a dozen developer portals and paste in paid API keys before you can run your first search.

People OSINT Console is built around a simpler idea: **it should work out of the box using only free, publicly accessible sources.**

- No accounts to create and no login walls.
- No paid API keys or subscriptions required to get full results.
- Everything runs locally on your PC or Android device — your searches stay on your machine.
- **Optional AI summaries:** The built-in intelligence engine works completely without AI keys, but if you want an AI-written narrative summary, you can optionally point **Agent Settings** to local **Ollama** (free, offline) or your own cloud AI key (OpenAI / compatible, Anthropic, Google Gemini, or OpenRouter).

---

## Standing on the Shoulders of Open-Source Tools (and Making Them Easier to Trust)

A big part of this project is giving credit where it's due. The Windows console wraps well-known open-source tools built by the security and OSINT community so you don't have to juggle a dozen command-line windows:

- **Usernames & Accounts:** [Maigret](https://github.com/soxoj/maigret), [Sherlock](https://github.com/sherlock-project/sherlock), [Holehe](https://github.com/megadose/holehe), [Social-Analyzer](https://github.com/qeeqbox/social-analyzer), [User-Scanner](https://github.com/kaifcodec/user-scanner), [Socialscan](https://github.com/iojw/socialscan), [GHunt](https://github.com/mxrch/GHunt), [Instaloader](https://github.com/instaloader/instaloader)
- **Phones:** [PhoneInfoga](https://github.com/sundowndev/phoneinfoga), [Ignorant](https://github.com/megadose/ignorant), and [Google libphonenumber](https://github.com/google/libphonenumber) (via `phonenumbers`)
- **Web Archives, Video & Photos:** [Waybackpy](https://github.com/akamhy/waybackpy), [yt-dlp](https://github.com/yt-dlp/yt-dlp), and [ExifTool](https://exiftool.org/)

Running these tools raw often produces messy output, broken links, or false matches. We put significant work into making their results cleaner and far more reliable:

- **Stopped recursive handle spirals:** Some scanners chase every username they stumble across, turning one person's lookup into hundreds of unrelated strangers. We locked down scope and matching rules so results stay focused on your actual target.
- **Fixed broken parsers & filtered out noise:** We patched output parsers, stripped out known false-positive sites, bot walls, and dead pages, and **verify every clickable link live before showing it in the report**.
- **Built-in automatic fallbacks:** When an external service rate-limits or stalls, the console adapts automatically — for example, falling back to the Archive.org Availability API when Wayback Machine throttles requests, and running Sherlock in offline mode (`sherlock --local`) so scans don't hang on remote list fetches.

---

## What We Built From Scratch

Alongside the community tools, People OSINT Console includes our own custom-built scanners and an on-device analysis engine — all zero-key and ready the moment you open the app:

### 1. 5-Source Breach & Exposure Checker
Checks five public exposure sources in parallel: **XposedOrNot**, **LeakCheck Public**, **Hudson Rock** (infostealer intelligence), redacted **ProxyNova COMB** lookups, and **GitHub / Grep.app** public code leaks. For safety and privacy, this reports **exposure metadata only** (breach names, dates, and what types of fields were exposed) — it **never displays raw passwords**.

### 2. Web People Search & Public Records
Pairs a Yahoo-primary passive web search (with DuckDuckGo support) with direct queries to free public and academic registries:
- **US Public & Professional Records:** OpenFEC (campaign contributions), CMS NPI (healthcare provider registry), and SEC EDGAR (corporate filings)
- **Academic & Reference Databases:** ORCID, OpenAlex, PubMed, Crossref, Wikidata, and Wikipedia
- **Smart Name Inference:** Enter an email like `first.last@domain.com`, and the app automatically infers the likely full name so public-record and web searches can run without extra typing.

### 3. PGP Keyservers, Rich Verified Profiles & Domain Intel
- **OpenPGP Keyservers:** Queries **Ubuntu**, **Proton**, and **VKS** keyservers to surface real names, alternate email addresses, and public keys.
- **Rich Verified Profiles:** Pulls structured profile data directly from **Keybase**, **Bluesky**, **Mastodon**, **GitLab**, and **GitHub `.patch`** commit history.
- **Domain Intel:** Checks **DNS** (MX, SPF, DMARC, BIMI), **WHOIS / RDAP**, and **WebFinger** records for custom email domains and personal websites.

### 4. Zero-Key Intelligence Analyzer & Visual Dossier
Instead of dumping walls of raw text, the built-in analyzer correlates everything into an easy-to-read dossier:
- **0–100 Identity Match Score** on every finding so strong matches stand out immediately from weak leads.
- **Cross-Platform Avatar Photo Matching (`dHash`):** Compares profile pictures visually across sites to link accounts even when someone uses different usernames.
- **Cross-Account Attribute Clusters:** Groups shared names, bios, locations, emails, and links appearing across multiple platforms.
- **Unified Target Profile & Dossier Confidence Score:** Summarizes the strongest confirmed details alongside visual charts (confidence donut, category breakdown, and entity correlation graph).
- **Verified-Only Filter:** One toggle hides unconfirmed noise so you only see verified hits.
- **Flexible Exports:** Save or share your report as **Markdown**, **HTML**, **JSON**, or **Print / PDF**.

---

## Quick Start

### Windows (`PeopleOSINTConsole.exe`)

1. Download **`PeopleOSINTConsole.exe`** from the [Releases](https://github.com/PeterPotter1980/people-osint-console/releases) page.
2. **Double-click** `PeopleOSINTConsole.exe` — the console starts locally and opens in your web browser automatically.
3. **Start scanning right away:** All built-in custom scanners (breach exposure, public records, web people search, PGP keyservers, rich profiles, domain intel, and offline phone lookup) work immediately with zero extra setup.
4. **Add the optional community CLI tools in one click:** Click the **Install Missing Prerequisites** button inside the app's setup banner (or run `PeopleOSINTConsole.exe --install-deps` in a terminal) to automatically install `maigret`, `sherlock`, `holehe`, `phoneinfoga`, `exiftool`, and the rest of the external tools.
5. **Optional extras:**
   - **Gmail enrichment:** If you want deeper Google account lookups, run `ghunt login` once in a terminal after prerequisites are installed.
   - **AI-written summaries:** Open **Agent Settings** inside the app to connect a local **Ollama** model or paste your own OpenAI, Anthropic, Gemini, or OpenRouter key.

---

### Android (`PeopleOSINT-android.apk`)

1. Download **`PeopleOSINT-android.apk`** from the [Releases](https://github.com/PeterPotter1980/people-osint-console/releases) page on your phone and install it (allow installing apps from your browser/files app if prompted).
2. Open **People OSINT Console** — **no PC, no remote server, and no Termux required.**

Everything runs directly on your device:
- **16 built-in on-device scanners** covering emails, usernames, names, locations, phone numbers, URLs, and public records.
- **Native Photo EXIF & GPS Picker:** Pick any photo from your phone to inspect camera metadata and embedded GPS coordinates.
- **Share Dossier:** Send your formatted report directly through Android's native share sheet.
- **1-Tap Wipe Sessions:** Instantly erase all saved searches and cached dossiers from your device.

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
