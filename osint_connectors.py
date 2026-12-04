"""Zero-API-key, async high-precision OSINT connectors for people-osint-console.

Provides async entry points & helpers:
1. infer_name_from_email(email)
2. run_pgp_keyservers(email, log_cb)
3. run_rich_profiles(username, email="", log_cb=None)
4. run_public_records(full_name, location="", log_cb=None)
5. run_breach_darkweb(email="", username="", log_cb=None)
6. run_web_people_search(full_name="", location="", email="", log_cb=None)
7. run_domain_intel(email="", url="", log_cb=None)
8. compute_image_dhash / fetch_avatar_dhashes (64-bit perceptual avatar matching)
9. validate_finding_urls(findings, seeds_map) (with verify_soft404_candidates alias)
"""

from __future__ import annotations

import asyncio
import datetime
import html
import io
import re
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, quote, quote_plus, unquote, urlencode, urlparse, urlunparse

import httpx

LogCallback = Optional[Callable[[str], Awaitable[Any]]]

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
SEC_UA = "PeopleOSINTConsole/1.0 (osint-research@example.com)"
CHESS_UA = "PeopleOSINTConsole/1.0 (contact: osint-research@example.com)"
POLITE_UA = "PeopleOSINTConsole/1.0 (https://github.com/osint; osint-research@example.com)"

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
HTML_TAG_RE = re.compile(r"<[^>]+>")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

US_STATES: Dict[str, str] = {
    "AL": "AL", "ALABAMA": "AL",
    "AK": "AK", "ALASKA": "AK",
    "AZ": "AZ", "ARIZONA": "AZ",
    "AR": "AR", "ARKANSAS": "AR",
    "CA": "CA", "CALIFORNIA": "CA",
    "CO": "CO", "COLORADO": "CO",
    "CT": "CT", "CONNECTICUT": "CT",
    "DE": "DE", "DELAWARE": "DE",
    "DC": "DC", "DISTRICT OF COLUMBIA": "DC",
    "FL": "FL", "FLORIDA": "FL",
    "GA": "GA", "GEORGIA": "GA",
    "HI": "HI", "HAWAII": "HI",
    "ID": "ID", "IDAHO": "ID",
    "IL": "IL", "ILLINOIS": "IL",
    "IN": "IN", "INDIANA": "IN",
    "IA": "IA", "IOWA": "IA",
    "KS": "KS", "KANSAS": "KS",
    "KY": "KY", "KENTUCKY": "KY",
    "LA": "LA", "LOUISIANA": "LA",
    "ME": "ME", "MAINE": "ME",
    "MD": "MD", "MARYLAND": "MD",
    "MA": "MA", "MASSACHUSETTS": "MA",
    "MI": "MI", "MICHIGAN": "MI",
    "MN": "MN", "MINNESOTA": "MN",
    "MS": "MS", "MISSISSIPPI": "MS",
    "MO": "MO", "MISSOURI": "MO",
    "MT": "MT", "MONTANA": "MT",
    "NE": "NE", "NEBRASKA": "NE",
    "NV": "NV", "NEVADA": "NV",
    "NH": "NH", "NEW HAMPSHIRE": "NH",
    "NJ": "NJ", "NEW JERSEY": "NJ",
    "NM": "NM", "NEW MEXICO": "NM",
    "NY": "NY", "NEW YORK": "NY",
    "NC": "NC", "NORTH CAROLINA": "NC",
    "ND": "ND", "NORTH DAKOTA": "ND",
    "OH": "OH", "OHIO": "OH",
    "OK": "OK", "OKLAHOMA": "OK",
    "OR": "OR", "OREGON": "OR",
    "PA": "PA", "PENNSYLVANIA": "PA",
    "RI": "RI", "RHODE ISLAND": "RI",
    "SC": "SC", "SOUTH CAROLINA": "SC",
    "SD": "SD", "SOUTH DAKOTA": "SD",
    "TN": "TN", "TENNESSEE": "TN",
    "TX": "TX", "TEXAS": "TX",
    "UT": "UT", "UTAH": "UT",
    "VT": "VT", "VERMONT": "VT",
    "VA": "VA", "VIRGINIA": "VA",
    "WA": "WA", "WASHINGTON": "WA",
    "WV": "WV", "WEST VIRGINIA": "WV",
    "WI": "WI", "WISCONSIN": "WI",
    "WY": "WY", "WYOMING": "WY",
}

US_STATE_CODES = set(US_STATES.values())
US_STATE_CODE_TO_NAME: Dict[str, str] = {
    code: name.title()
    for name, code in US_STATES.items()
    if len(name) > 2
}

RESERVED_EMAIL_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "test.com",
    "localhost",
    "invalid",
}

FREE_EMAIL_PROVIDERS = {
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "att.net",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "icloud.com",
    "me.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "comcast.net",
    "sbcglobal.net",
    "verizon.net",
}

GENERIC_EMAIL_NAME_TOKENS = {
    "noreply",
    "donotreply",
    "admin",
    "administrator",
    "support",
    "info",
    "contact",
    "sales",
    "billing",
    "help",
    "helpdesk",
    "service",
    "services",
    "team",
    "office",
    "webmaster",
    "postmaster",
    "mailer",
    "daemon",
    "security",
    "privacy",
    "abuse",
    "notifications",
    "notification",
    "newsletter",
    "no",
    "reply",
    "do",
    "not",
    "mail",
    "email",
    "user",
    "guest",
    "root",
}

SOFT404_TITLE_PHRASES = (
    "page not found",
    "404 not found",
    "404 error",
    "error 404",
    "not found",
    "user not found",
    "profile not found",
    "account not found",
    "member not found",
    "page doesn't exist",
    "page does not exist",
    "this page isn't available",
    "parece que esta página não existe",
    "página não encontrada",
    "pagina no encontrada",
    "seite nicht gefunden",
    "page introuvable",
    "closed user",
    "client challenge",
    "just a moment",
    "checking your browser",
    "making sure you're not a bot",
    "making sure you’re not a bot",
    "attention required",
    "access denied",
    "undefined |",
    "wikimedia error",
    "verify you are human",
    "are you a robot",
    "bot detection",
    "security check",
    "ddos-guard",
)

SOFT404_EXACT_TITLES = {
    "404",
    "not found",
    "filtered",
    "log in",
    "login",
    "sign in",
    "signin",
    "sign up",
    "facebook",
    "facebook - log in or sign up",
    "dailymotion",
    "instagram",
    "error",
    "reddit",
    "reddit - dive into anything",
    "reddit - the heart of the internet",
    "twitch",
    "spotify",
    "spotify – web player",
    "spotify - web player",
    "spotify – web player: music for everyone",
    "x",
    "twitter",
    "x / twitter",
    "tiktok",
    "pinterest",
    "linkedin",
    "linkedin: log in or sign up",
    "get a shelf",
    "odysee",
    "instapaper",
    "tryhackme",
    "hubski",
    "authorstream",
}

SOFT404_BODY_PHRASES = (
    "sorry, this page isn't available",
    "sorry, that page doesn't exist",
    "this account doesn't exist",
    "this account has been suspended",
    "nobody on reddit goes by that name",
    "the page you requested was not found",
    "parece que esta página não existe",
    "the user you are looking for does not exist",
    "we couldn't find the page you were looking for",
    "we could not find the page you were looking for",
    "hmm...this page doesn’t exist",
    "hmm...this page doesn't exist",
    "no such user",
)

LOGIN_REDIRECT_SEGMENTS = (
    "/login",
    "/signin",
    "/sign-in",
    "/sign_in",
    "/signup",
    "/sign-up",
    "/register",
    "/accounts/login",
    "/auth",
    "/.stile/challenge",
    "/404",
    "/not-found",
    "/notfound",
    "/error",
    "/suspended",
)

API_OR_NON_HTML_URL_SEGMENTS = (
    "/api/",
    "/v1/",
    "/v2/",
    "/v3/",
    "/v4/",
    "special:centralauth",
)

USERNAME_SCANNER_SOURCES = {
    "sherlock",
    "maigret",
    "social-analyzer",
    "user-scanner",
}

SEARCH_ENGINE_INTERNAL_DOMAINS = (
    "duckduckgo.com",
    "yahoo.com",
    "bing.com",
    "google.com",
    "microsoft.com",
    "yimg.com",
    "w3.org",
    "doubleclick.net",
    "googlesyndication.com",
    "bingj.com",
    "msn.com",
)


async def _log(log_cb: LogCallback, message: str) -> None:
    if not log_cb:
        return
    try:
        res = log_cb(message)
        if asyncio.iscoroutine(res):
            await res
    except Exception:
        pass


def _dedup_preserve(items: List[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for item in items:
        val = (item or "").strip()
        if not val:
            continue
        key = val.lower()
        if key not in seen:
            seen.add(key)
            out.append(val)
    return out


def _dedup_timeline(items: List[Dict[str, str]]) -> List[Dict[str, str]]:
    seen = set()
    out: List[Dict[str, str]] = []
    for item in items:
        d = (item.get("date") or "").strip()
        e = (item.get("event") or "").strip()
        if not d or not e:
            continue
        key = (d, e.lower())
        if key not in seen:
            seen.add(key)
            out.append({"date": d, "event": e})
    return out


def _epoch_to_date(val: Any, is_ms: bool = False) -> str:
    try:
        ts = float(val)
        if is_ms or ts > 1e11:
            ts /= 1000.0
        if ts <= 0:
            return ""
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return ""


def _iso_to_date(val: Any) -> str:
    s = str(val or "").strip()
    m = re.match(r"^(\d{4}-\d{2}-\d{2})", s)
    return m.group(1) if m else ""


def _clean_html_text(raw: str) -> str:
    if not raw:
        return ""
    text = html.unescape(raw)
    text = HTML_TAG_RE.sub(" ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _parse_us_state(location: str) -> str:
    """Extract a 2-letter US state code from a free-form location string."""
    if not location:
        return ""
    cleaned = location.strip()
    upper = cleaned.upper()
    if upper in US_STATE_CODES:
        return upper
    if upper in US_STATES:
        return US_STATES[upper]

    # Check comma/space separated parts from right to left (e.g. "Austin, TX 78701")
    parts = [p.strip() for p in re.split(r"[,;/|]+", cleaned) if p.strip()]
    for part in reversed(parts):
        p_up = part.upper()
        if p_up in US_STATES:
            return US_STATES[p_up]
        # Strip trailing ZIP code or country ("TX 78701" -> "TX")
        tokens = re.findall(r"[A-Za-z]+", p_up)
        if not tokens:
            continue
        if len(tokens) >= 2:
            two_word = f"{tokens[0]} {tokens[1]}"
            if two_word in US_STATES:
                return US_STATES[two_word]
        for tok in tokens:
            if tok in US_STATE_CODES:
                return tok
        for tok in tokens:
            if tok in US_STATES:
                return US_STATES[tok]
    return ""


def _split_full_name(full_name: str) -> Tuple[str, str]:
    tokens = [t for t in re.split(r"\s+", (full_name or "").strip()) if t]
    if not tokens:
        return "", ""
    if len(tokens) == 1:
        return tokens[0], ""
    return tokens[0], tokens[-1]


def _parse_hkp_uid(raw_uid: str) -> Tuple[str, List[str]]:
    """Parse an HKP UID string like 'Jane Doe (Work) <jane@example.com>'."""
    decoded = unquote(raw_uid or "").strip()
    emails = [e.lower() for e in EMAIL_RE.findall(decoded)]
    # Remove <email> and (comment) to extract display name
    name_part = re.sub(r"<[^>]*>", "", decoded)
    name_part = re.sub(r"\([^)]*\)", "", name_part)
    name_part = re.sub(r"\s+", " ", name_part).strip(" -:,;")
    if name_part and "@" not in name_part and len(name_part) >= 2:
        return name_part, _dedup_preserve(emails)
    return "", _dedup_preserve(emails)


def _parse_hkp_mr_blocks(text: str) -> List[Dict[str, Any]]:
    """Parse machine-readable HKP index output into key blocks."""
    keys: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("pub:"):
            parts = line.split(":")
            current = {
                "keyid": parts[1] if len(parts) > 1 else "",
                "algo": parts[2] if len(parts) > 2 else "",
                "bits": parts[3] if len(parts) > 3 else "",
                "created": _epoch_to_date(parts[4]) if len(parts) > 4 else "",
                "flags": parts[6] if len(parts) > 6 else "",
                "uids": [],
                "names": [],
                "emails": [],
            }
            keys.append(current)
        elif line.startswith("uid:") and current is not None:
            parts = line.split(":")
            raw_uid = parts[1] if len(parts) > 1 else ""
            name, emails = _parse_hkp_uid(raw_uid)
            current["uids"].append(unquote(raw_uid))
            if name:
                current["names"].append(name)
            current["emails"].extend(emails)
    return keys


# ---------------------------------------------------------------------------
# 1. PGP Keyservers Connector
# ---------------------------------------------------------------------------

async def run_pgp_keyservers(email: str, log_cb: LogCallback = None) -> dict:
    """Query Ubuntu HKP, Proton HKP, and OpenPGP VKS for email -> real name & alt emails."""
    email = (email or "").strip()
    result: Dict[str, Any] = {
        "findings": [],
        "names": [],
        "emails": [],
        "timeline": [],
    }
    if not email or "@" not in email:
        await _log(log_cb, "[pgp-keyservers] Skipped: no valid email provided.")
        return result

    email_low = email.lower()
    await _log(log_cb, f"[pgp-keyservers] Querying OpenPGP keyservers for {email}...")

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(10.0, connect=6.0),
        follow_redirects=True,
        headers={"User-Agent": DEFAULT_UA},
    ) as client:

        async def _query_ubuntu() -> None:
            url = (
                "https://keyserver.ubuntu.com/pks/lookup"
                f"?op=index&options=mr&exact=on&search={quote_plus(email)}"
            )
            try:
                resp = await client.get(url)
                if resp.status_code != 200 or "pub:" not in resp.text:
                    await _log(log_cb, f"[pgp-keyservers] Ubuntu HKP: no keys (HTTP {resp.status_code})")
                    return
                blocks = _parse_hkp_mr_blocks(resp.text)
                matched = [
                    b for b in blocks
                    if any(e.lower() == email_low for e in b["emails"])
                ]
                if not matched:
                    await _log(log_cb, "[pgp-keyservers] Ubuntu HKP: keys returned but none matched exact email.")
                    return

                found_names: List[str] = []
                found_emails: List[str] = []
                key_summaries: List[str] = []
                for b in matched[:10]:
                    found_names.extend(b["names"])
                    found_emails.extend(b["emails"])
                    short_id = b["keyid"][-16:] if b["keyid"] else "unknown"
                    created = b["created"]
                    if created:
                        result["timeline"].append({
                            "date": created,
                            "event": f"OpenPGP key {short_id} created (Ubuntu HKP)",
                        })
                    revoked = " [revoked]" if "r" in (b["flags"] or "").lower() else ""
                    key_summaries.append(f"0x{short_id}{revoked}" + (f" ({created})" if created else ""))

                names_dedup = _dedup_preserve(found_names)
                emails_dedup = _dedup_preserve(found_emails)
                alt_emails = [e for e in emails_dedup if e.lower() != email_low]
                result["names"].extend(names_dedup)
                result["emails"].extend(emails_dedup)

                meta_parts = [f"{len(matched)} PGP key(s): {', '.join(key_summaries[:3])}"]
                if names_dedup:
                    meta_parts.append(f"UID Name(s): {', '.join(names_dedup[:3])}")
                if alt_emails:
                    meta_parts.append(f"Alt Email(s): {', '.join(alt_emails[:4])}")

                result["findings"].append({
                    "platform": "Ubuntu HKP (OpenPGP)",
                    "handle": email,
                    "url": f"https://keyserver.ubuntu.com/pks/lookup?search={quote_plus(email)}&fingerprint=on&op=index",
                    "metadata": " | ".join(meta_parts),
                    "confidence": "Confirmed",
                    "source": "pgp-keyservers",
                    "category": "Identity/Crypto",
                })
                await _log(
                    log_cb,
                    f"[pgp-keyservers] Ubuntu HKP: {len(matched)} key(s), "
                    f"{len(names_dedup)} name(s), {len(alt_emails)} alt email(s).",
                )
            except Exception as exc:
                await _log(log_cb, f"[pgp-keyservers] Ubuntu HKP error: {type(exc).__name__}: {exc}")

        async def _query_proton() -> None:
            url = f"https://api.protonmail.ch/pks/lookup?op=index&search={quote_plus(email)}"
            try:
                resp = await client.get(url)
                if resp.status_code != 200 or "pub:" not in resp.text:
                    await _log(log_cb, f"[pgp-keyservers] Proton HKP: no key (HTTP {resp.status_code})")
                    return
                blocks = _parse_hkp_mr_blocks(resp.text)
                if not blocks:
                    await _log(log_cb, "[pgp-keyservers] Proton HKP: no parseable key blocks.")
                    return

                b = blocks[0]
                created = b["created"]
                short_id = b["keyid"][-16:] if b["keyid"] else "unknown"
                if created:
                    result["timeline"].append({
                        "date": created,
                        "event": f"ProtonMail PGP key created for {email}",
                    })
                result["names"].extend(b["names"])
                result["emails"].extend(b["emails"] or [email_low])

                meta_parts = [f"Proton-hosted PGP key 0x{short_id}"]
                if created:
                    meta_parts.append(f"Created: {created}")
                if b["bits"]:
                    meta_parts.append(f"{b['bits']}-bit")
                result["findings"].append({
                    "platform": "ProtonMail HKP",
                    "handle": email,
                    "url": url,
                    "metadata": " | ".join(meta_parts),
                    "confidence": "Confirmed",
                    "source": "pgp-keyservers",
                    "category": "Identity/Crypto",
                })
                await _log(log_cb, f"[pgp-keyservers] Proton HKP: confirmed Proton key 0x{short_id}.")
            except Exception as exc:
                await _log(log_cb, f"[pgp-keyservers] Proton HKP error: {type(exc).__name__}: {exc}")

        async def _query_openpgp_vks() -> None:
            url = f"https://keys.openpgp.org/vks/v1/by-email/{quote(email, safe='')}"
            try:
                resp = await client.get(url)
                if resp.status_code == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in resp.text:
                    result["emails"].append(email_low)
                    result["findings"].append({
                        "platform": "keys.openpgp.org (VKS)",
                        "handle": email,
                        "url": url,
                        "metadata": f"Verified OpenPGP VKS public key published ({len(resp.text)} bytes)",
                        "confidence": "Confirmed",
                        "source": "pgp-keyservers",
                        "category": "Identity/Crypto",
                    })
                    await _log(log_cb, "[pgp-keyservers] OpenPGP VKS: verified key found.")
                else:
                    await _log(log_cb, f"[pgp-keyservers] OpenPGP VKS: no key (HTTP {resp.status_code})")
            except Exception as exc:
                await _log(log_cb, f"[pgp-keyservers] OpenPGP VKS error: {type(exc).__name__}: {exc}")

        await asyncio.gather(
            _query_ubuntu(),
            _query_proton(),
            _query_openpgp_vks(),
            return_exceptions=True,
        )

    result["names"] = _dedup_preserve(result["names"])
    result["emails"] = _dedup_preserve(result["emails"])
    result["timeline"] = _dedup_timeline(result["timeline"])
    await _log(
        log_cb,
        f"[pgp-keyservers] Done: {len(result['findings'])} finding(s), "
        f"{len(result['names'])} name(s), {len(result['emails'])} email(s).",
    )
    return result


# ---------------------------------------------------------------------------
# 2. Rich Profiles Connector
# ---------------------------------------------------------------------------

async def run_rich_profiles(
    username: str,
    email: str = "",
    log_cb: LogCallback = None,
) -> dict:
    """Query structured zero-key public profile APIs for a username and/or email."""
    username = (username or "").strip()
    email = (email or "").strip()
    result: Dict[str, Any] = {
        "findings": [],
        "names": [],
        "locations": [],
        "bios": [],
        "avatars": [],
        "emails": [],
        "timeline": [],
    }
    if not username and not email:
        await _log(log_cb, "[rich-profiles] Skipped: no username or email provided.")
        return result

    await _log(
        log_cb,
        f"[rich-profiles] Querying rich public APIs (username={username or '-'}, email={email or '-'})...",
    )
    email_low = email.lower()
    uname_low = username.lower()

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(10.0, connect=6.0),
        follow_redirects=True,
        headers={"User-Agent": DEFAULT_UA},
    ) as client:

        async def _query_keybase() -> None:
            if not username:
                return
            url = f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={quote_plus(username)}"
            try:
                resp = await client.get(url)
                if resp.status_code != 200:
                    return
                data = resp.json()
                them = data.get("them") or []
                if not them or not isinstance(them[0], dict):
                    await _log(log_cb, "[rich-profiles] Keybase: not found.")
                    return
                user = them[0]
                profile = user.get("profile") or {}
                basics = user.get("basics") or {}
                pictures = user.get("pictures") or {}
                primary_pic = (pictures.get("primary") or {}).get("url") or ""
                full_name = (profile.get("full_name") or "").strip()
                loc = (profile.get("location") or "").strip()
                bio = (profile.get("bio") or "").strip()
                ctime = _epoch_to_date(basics.get("ctime"))

                if full_name:
                    result["names"].append(full_name)
                if loc:
                    result["locations"].append(loc)
                if bio:
                    result["bios"].append(bio)
                if primary_pic:
                    result["avatars"].append(primary_pic)
                if ctime:
                    result["timeline"].append({"date": ctime, "event": f"Keybase account @{username} created"})

                proofs = ((user.get("proofs_summary") or {}).get("all") or [])
                verified_proofs = [p for p in proofs if isinstance(p, dict) and p.get("state") == 1]

                meta_parts = []
                if full_name:
                    meta_parts.append(f"Name: {full_name}")
                if loc:
                    meta_parts.append(f"Location: {loc}")
                if bio:
                    meta_parts.append(f"Bio: {bio[:120]}")
                if verified_proofs:
                    meta_parts.append(f"{len(verified_proofs)} verified crypto proof(s)")

                result["findings"].append({
                    "platform": "Keybase",
                    "handle": basics.get("username") or username,
                    "url": f"https://keybase.io/{basics.get('username') or username}",
                    "metadata": " | ".join(meta_parts) or "Keybase profile found",
                    "confidence": "Corroborated" if (verified_proofs or full_name) else "Unverified",
                    "source": "rich-profiles",
                    "category": "Identity/Crypto",
                    "avatar_url": primary_pic,
                })

                for p in verified_proofs[:10]:
                    ptype = str(p.get("proof_type") or "proof").strip()
                    nametag = str(p.get("nametag") or "").strip()
                    service_url = str(p.get("service_url") or p.get("human_url") or "").strip()
                    if not nametag:
                        continue
                    result["findings"].append({
                        "platform": f"Keybase Proof ({ptype})",
                        "handle": nametag,
                        "url": service_url,
                        "metadata": f"Cryptographically verified Keybase proof linking @{username} -> {ptype}:{nametag}",
                        "confidence": "Corroborated",
                        "source": "rich-profiles",
                        "category": "Identity/Crypto",
                    })
                await _log(log_cb, f"[rich-profiles] Keybase: found @{username} ({len(verified_proofs)} verified proofs).")
            except Exception as exc:
                await _log(log_cb, f"[rich-profiles] Keybase error: {type(exc).__name__}: {exc}")

        async def _query_bluesky() -> None:
            if not username:
                return
            actor = username if "." in username else f"{username}.bsky.social"
            matched_profile: Optional[Dict[str, Any]] = None
            try:
                resp = await client.get(
                    "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile",
                    params={"actor": actor},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict) and data.get("did"):
                        matched_profile = data
            except Exception:
                pass

            if matched_profile is None:
                try:
                    resp = await client.get(
                        "https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors",
                        params={"q": username, "limit": 5},
                    )
                    if resp.status_code == 200:
                        actors = (resp.json() or {}).get("actors") or []
                        for a in actors:
                            if not isinstance(a, dict):
                                continue
                            h = str(a.get("handle") or "").lower()
                            if h == uname_low or h.startswith(f"{uname_low}."):
                                matched_profile = a
                                break
                except Exception as exc:
                    await _log(log_cb, f"[rich-profiles] Bluesky search error: {type(exc).__name__}: {exc}")

            if not matched_profile:
                await _log(log_cb, "[rich-profiles] Bluesky: not found.")
                return

            handle = str(matched_profile.get("handle") or actor)
            dname = (matched_profile.get("displayName") or "").strip()
            desc = (matched_profile.get("description") or "").strip()
            avatar = (matched_profile.get("avatar") or "").strip()
            created = _iso_to_date(matched_profile.get("createdAt"))

            if dname:
                result["names"].append(dname)
            if desc:
                result["bios"].append(desc)
                result["emails"].extend(EMAIL_RE.findall(desc))
            if avatar:
                result["avatars"].append(avatar)
            if created:
                result["timeline"].append({"date": created, "event": f"Bluesky account @{handle} created"})

            meta_parts = []
            if dname:
                meta_parts.append(f"Name: {dname}")
            if desc:
                meta_parts.append(f"Bio: {desc[:120]}")
            if matched_profile.get("followersCount") is not None:
                meta_parts.append(f"Followers: {matched_profile['followersCount']}")
            if not handle.endswith(".bsky.social"):
                meta_parts.append(f"Custom domain handle: {handle}")

            result["findings"].append({
                "platform": "Bluesky",
                "handle": handle,
                "url": f"https://bsky.app/profile/{handle}",
                "metadata": " | ".join(meta_parts) or "Bluesky profile found",
                "confidence": "Corroborated" if (dname or desc) else "Unverified",
                "source": "rich-profiles",
                "category": "Social",
                "avatar_url": avatar,
            })
            await _log(log_cb, f"[rich-profiles] Bluesky: found @{handle}.")

        async def _query_github() -> None:
            if not username:
                return
            gh_headers = {"Accept": "application/vnd.github+json", "User-Agent": DEFAULT_UA}
            try:
                resp = await client.get(f"https://api.github.com/users/{quote(username, safe='')}", headers=gh_headers)
                if resp.status_code != 200:
                    await _log(log_cb, f"[rich-profiles] GitHub: not found / HTTP {resp.status_code}")
                    return
                u = resp.json()
                if not isinstance(u, dict) or not u.get("login"):
                    return

                login = u["login"]
                name = (u.get("name") or "").strip()
                loc = (u.get("location") or "").strip()
                bio = (u.get("bio") or "").strip()
                avatar = (u.get("avatar_url") or "").strip()
                gh_email = (u.get("email") or "").strip()
                company = (u.get("company") or "").strip()
                blog = (u.get("blog") or "").strip()
                twitter = (u.get("twitter_username") or "").strip()
                created = _iso_to_date(u.get("created_at"))

                if name:
                    result["names"].append(name)
                if loc:
                    result["locations"].append(loc)
                if bio:
                    result["bios"].append(bio)
                if avatar:
                    result["avatars"].append(avatar)
                if created:
                    result["timeline"].append({"date": created, "event": f"GitHub account @{login} created"})

                discovered_emails: List[str] = []
                if gh_email and "noreply.github.com" not in gh_email.lower():
                    discovered_emails.append(gh_email.lower())

                # Fetch public events & GPG keys concurrently
                ev_task = client.get(
                    f"https://api.github.com/users/{quote(login, safe='')}/events/public?per_page=30",
                    headers=gh_headers,
                )
                gpg_task = client.get(
                    f"https://api.github.com/users/{quote(login, safe='')}/gpg_keys",
                    headers=gh_headers,
                )
                ev_res, gpg_res = await asyncio.gather(ev_task, gpg_task, return_exceptions=True)

                if isinstance(ev_res, httpx.Response) and ev_res.status_code == 200:
                    events = ev_res.json()
                    if isinstance(events, list):
                        for ev in events:
                            if not isinstance(ev, dict) or ev.get("type") != "PushEvent":
                                continue
                            commits = (ev.get("payload") or {}).get("commits") or []
                            for c in commits:
                                author = (c or {}).get("author") or {}
                                c_email = str(author.get("email") or "").strip().lower()
                                c_name = str(author.get("name") or "").strip()
                                if c_email and "@" in c_email and "noreply.github.com" not in c_email:
                                    discovered_emails.append(c_email)
                                if c_name and c_name.lower() != login.lower():
                                    result["names"].append(c_name)

                gpg_count = 0
                if isinstance(gpg_res, httpx.Response) and gpg_res.status_code == 200:
                    keys = gpg_res.json()
                    if isinstance(keys, list):
                        gpg_count = len(keys)
                        for k in keys:
                            for em_obj in (k or {}).get("emails") or []:
                                em = str((em_obj or {}).get("email") or "").strip().lower()
                                if em and "@" in em and "noreply.github.com" not in em:
                                    discovered_emails.append(em)

                discovered_emails = _dedup_preserve(discovered_emails)
                result["emails"].extend(discovered_emails)
                email_match = bool(email_low and any(e.lower() == email_low for e in discovered_emails))

                meta_parts = []
                if name:
                    meta_parts.append(f"Name: {name}")
                if company:
                    meta_parts.append(f"Company: {company}")
                if loc:
                    meta_parts.append(f"Location: {loc}")
                if bio:
                    meta_parts.append(f"Bio: {bio[:100]}")
                if blog:
                    meta_parts.append(f"Blog: {blog}")
                if twitter:
                    meta_parts.append(f"Twitter: @{twitter}")
                if discovered_emails:
                    meta_parts.append(f"Public/Commit Email(s): {', '.join(discovered_emails[:3])}")
                if gpg_count:
                    meta_parts.append(f"{gpg_count} GPG key(s)")
                meta_parts.append(f"Repos: {u.get('public_repos', 0)}, Followers: {u.get('followers', 0)}")

                result["findings"].append({
                    "platform": "GitHub",
                    "handle": login,
                    "url": u.get("html_url") or f"https://github.com/{login}",
                    "metadata": " | ".join(meta_parts),
                    "confidence": "Confirmed" if email_match else ("Corroborated" if (name or bio or discovered_emails) else "Unverified"),
                    "source": "rich-profiles",
                    "category": "Developer",
                    "avatar_url": avatar,
                })
                await _log(
                    log_cb,
                    f"[rich-profiles] GitHub: found @{login} ({len(discovered_emails)} email(s), {gpg_count} GPG key(s)).",
                )
            except Exception as exc:
                await _log(log_cb, f"[rich-profiles] GitHub error: {type(exc).__name__}: {exc}")

        async def _query_hackernews() -> None:
            if not username:
                return
            try:
                resp = await client.get(f"https://hacker-news.firebaseio.com/v0/user/{quote(username, safe='')}.json")
                if resp.status_code != 200:
                    return
                data = resp.json()
                if not isinstance(data, dict) or not data.get("id"):
                    await _log(log_cb, "[rich-profiles] HackerNews: not found.")
                    return
                uid = data["id"]
                karma = data.get("karma", 0)
                created = _epoch_to_date(data.get("created"))
                about = _clean_html_text(str(data.get("about") or ""))

                if about:
                    result["bios"].append(about)
                    result["emails"].extend(EMAIL_RE.findall(about))
                if created:
                    result["timeline"].append({"date": created, "event": f"Hacker News account {uid} created"})

                meta_parts = [f"Karma: {karma}"]
                if created:
                    meta_parts.append(f"Created: {created}")
                if about:
                    meta_parts.append(f"About: {about[:140]}")

                result["findings"].append({
                    "platform": "Hacker News",
                    "handle": uid,
                    "url": f"https://news.ycombinator.com/user?id={quote_plus(uid)}",
                    "metadata": " | ".join(meta_parts),
                    "confidence": "Corroborated" if about else "Unverified",
                    "source": "rich-profiles",
                    "category": "Developer",
                })
                await _log(log_cb, f"[rich-profiles] HackerNews: found {uid} (karma={karma}).")
            except Exception as exc:
                await _log(log_cb, f"[rich-profiles] HackerNews error: {type(exc).__name__}: {exc}")

        async def _query_devto() -> None:
            if not username:
                return
            try:
                resp = await client.get(
                    "https://dev.to/api/users/by_username",
                    params={"url": username},
                )
                if resp.status_code != 200:
                    return
                u = resp.json()
                if not isinstance(u, dict) or not u.get("username"):
                    return
                uname = u["username"]
                name = (u.get("name") or "").strip()
                bio = (u.get("summary") or "").strip()
                loc = (u.get("location") or "").strip()
                avatar = (u.get("profile_image") or "").strip()
                joined = (u.get("joined_at") or "").strip()

                if name:
                    result["names"].append(name)
                if bio:
                    result["bios"].append(bio)
                if loc:
                    result["locations"].append(loc)
                if avatar:
                    result["avatars"].append(avatar)

                meta_parts = []
                if name:
                    meta_parts.append(f"Name: {name}")
                if loc:
                    meta_parts.append(f"Location: {loc}")
                if bio:
                    meta_parts.append(f"Bio: {bio[:120]}")
                if u.get("github_username"):
                    meta_parts.append(f"GitHub: @{u['github_username']}")
                if u.get("twitter_username"):
                    meta_parts.append(f"Twitter: @{u['twitter_username']}")
                if joined:
                    meta_parts.append(f"Joined: {joined}")

                result["findings"].append({
                    "platform": "Dev.to",
                    "handle": uname,
                    "url": f"https://dev.to/{uname}",
                    "metadata": " | ".join(meta_parts) or "Dev.to profile found",
                    "confidence": "Corroborated" if (name or bio) else "Unverified",
                    "source": "rich-profiles",
                    "category": "Developer",
                    "avatar_url": avatar,
                })
                await _log(log_cb, f"[rich-profiles] Dev.to: found @{uname}.")
            except Exception as exc:
                await _log(log_cb, f"[rich-profiles] Dev.to error: {type(exc).__name__}: {exc}")

        async def _query_lichess() -> None:
            if not username:
                return
            try:
                resp = await client.get(f"https://lichess.org/api/user/{quote(username, safe='')}")
                if resp.status_code != 200:
                    return
                u = resp.json()
                if not isinstance(u, dict) or not u.get("username"):
                    return
                uname = u["username"]
                prof = u.get("profile") or {}
                first = (prof.get("firstName") or "").strip()
                last = (prof.get("lastName") or "").strip()
                full = f"{first} {last}".strip()
                loc = (prof.get("location") or "").strip()
                bio = (prof.get("bio") or "").strip()
                created = _epoch_to_date(u.get("createdAt"), is_ms=True)

                if full:
                    result["names"].append(full)
                if loc:
                    result["locations"].append(loc)
                if bio:
                    result["bios"].append(bio)
                if created:
                    result["timeline"].append({"date": created, "event": f"Lichess account {uname} created"})

                meta_parts = []
                if full:
                    meta_parts.append(f"Name: {full}")
                if loc:
                    meta_parts.append(f"Location: {loc}")
                if prof.get("country"):
                    meta_parts.append(f"Country: {prof['country']}")
                if bio:
                    meta_parts.append(f"Bio: {bio[:100]}")
                games = (u.get("count") or {}).get("all")
                if games is not None:
                    meta_parts.append(f"Games: {games}")

                result["findings"].append({
                    "platform": "Lichess",
                    "handle": uname,
                    "url": u.get("url") or f"https://lichess.org/@/{uname}",
                    "metadata": " | ".join(meta_parts) or "Lichess account found",
                    "confidence": "Corroborated" if (full or bio) else "Unverified",
                    "source": "rich-profiles",
                    "category": "Gaming",
                })
                await _log(log_cb, f"[rich-profiles] Lichess: found {uname}.")
            except Exception as exc:
                await _log(log_cb, f"[rich-profiles] Lichess error: {type(exc).__name__}: {exc}")

        async def _query_chesscom() -> None:
            if not username:
                return
            try:
                resp = await client.get(
                    f"https://api.chess.com/pub/player/{quote(uname_low, safe='')}",
                    headers={"User-Agent": CHESS_UA},
                )
                if resp.status_code != 200:
                    return
                u = resp.json()
                if not isinstance(u, dict) or not u.get("username"):
                    return
                uname = u["username"]
                name = (u.get("name") or "").strip()
                loc = (u.get("location") or "").strip()
                avatar = (u.get("avatar") or "").strip()
                joined = _epoch_to_date(u.get("joined"))

                if name:
                    result["names"].append(name)
                if loc:
                    result["locations"].append(loc)
                if avatar:
                    result["avatars"].append(avatar)
                if joined:
                    result["timeline"].append({"date": joined, "event": f"Chess.com account {uname} joined"})

                meta_parts = []
                if name:
                    meta_parts.append(f"Name: {name}")
                if loc:
                    meta_parts.append(f"Location: {loc}")
                if u.get("followers") is not None:
                    meta_parts.append(f"Followers: {u['followers']}")
                if joined:
                    meta_parts.append(f"Joined: {joined}")

                result["findings"].append({
                    "platform": "Chess.com",
                    "handle": uname,
                    "url": u.get("url") or f"https://www.chess.com/member/{uname}",
                    "metadata": " | ".join(meta_parts) or "Chess.com account found",
                    "confidence": "Corroborated" if name else "Unverified",
                    "source": "rich-profiles",
                    "category": "Gaming",
                    "avatar_url": avatar,
                })
                await _log(log_cb, f"[rich-profiles] Chess.com: found {uname}.")
            except Exception as exc:
                await _log(log_cb, f"[rich-profiles] Chess.com error: {type(exc).__name__}: {exc}")

        async def _query_hudsonrock() -> None:
            queries: List[Tuple[str, str, str]] = []
            if email:
                queries.append((
                    "email",
                    email,
                    f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={quote_plus(email)}",
                ))
            if username:
                queries.append((
                    "username",
                    username,
                    f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username={quote_plus(username)}",
                ))

            for qtype, qval, qurl in queries:
                try:
                    resp = await client.get(qurl)
                    if resp.status_code != 200:
                        continue
                    data = resp.json()
                    stealers = data.get("stealers") or []
                    if not isinstance(stealers, list) or not stealers:
                        await _log(log_cb, f"[rich-profiles] Hudson Rock ({qtype}): no infostealer hits.")
                        continue

                    dates = []
                    families = []
                    for st in stealers[:5]:
                        if not isinstance(st, dict):
                            continue
                        d = _iso_to_date(st.get("date_compromised"))
                        if d:
                            dates.append(d)
                            result["timeline"].append({
                                "date": d,
                                "event": f"Infostealer exposure reported by Hudson Rock ({qtype}: {qval})",
                            })
                        fam = st.get("stealer_family") or st.get("malware_path")
                        if fam:
                            families.append(str(fam))

                    meta_parts = [f"{len(stealers)} infostealer record(s) matched by {qtype}"]
                    if families:
                        meta_parts.append(f"Family: {', '.join(_dedup_preserve(families)[:3])}")
                    if dates:
                        meta_parts.append(f"Compromised: {', '.join(_dedup_preserve(dates)[:3])}")

                    result["findings"].append({
                        "platform": "Hudson Rock Cavalier",
                        "handle": qval,
                        "url": "https://www.hudsonrock.com/threat-intelligence-cybercrime-tools",
                        "metadata": " | ".join(meta_parts),
                        "confidence": "Confirmed" if qtype == "email" else "Corroborated",
                        "source": "rich-profiles",
                        "category": "Breach/Paste",
                    })
                    await _log(log_cb, f"[rich-profiles] Hudson Rock ({qtype}): {len(stealers)} infostealer hit(s).")
                except Exception as exc:
                    await _log(log_cb, f"[rich-profiles] Hudson Rock ({qtype}) error: {type(exc).__name__}: {exc}")

        async def _query_mastodon() -> None:
            if not username:
                return
            acct_obj: Optional[Dict[str, Any]] = None
            try:
                resp = await client.get(
                    "https://mastodon.social/api/v1/accounts/lookup",
                    params={"acct": username},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict) and data.get("id"):
                        acct_obj = data
            except Exception:
                pass

            if acct_obj is None:
                try:
                    resp = await client.get(
                        "https://mastodon.social/api/v2/search",
                        params={"q": username, "type": "accounts", "limit": 3},
                    )
                    if resp.status_code == 200:
                        accounts = (resp.json() or {}).get("accounts") or []
                        for a in accounts:
                            if not isinstance(a, dict):
                                continue
                            au = str(a.get("username") or "").strip().lower()
                            aa = str(a.get("acct") or "").strip().lower()
                            if au == uname_low or aa == uname_low:
                                acct_obj = a
                                break
                except Exception as exc:
                    await _log(log_cb, f"[rich-profiles] Mastodon search error: {type(exc).__name__}: {exc}")

            if not acct_obj:
                await _log(log_cb, "[rich-profiles] Mastodon: not found.")
                return

            m_acct = str(acct_obj.get("acct") or acct_obj.get("username") or username).strip()
            dname = (acct_obj.get("display_name") or "").strip()
            note = _clean_html_text(str(acct_obj.get("note") or ""))
            avatar = (acct_obj.get("avatar_static") or acct_obj.get("avatar") or "").strip()
            if "missing.png" in avatar.lower():
                avatar = ""
            created = _iso_to_date(acct_obj.get("created_at"))
            profile_url = str(acct_obj.get("url") or f"https://mastodon.social/@{acct_obj.get('username') or username}").strip()

            verified_links: List[str] = []
            for fld in (acct_obj.get("fields") or []):
                if isinstance(fld, dict) and fld.get("verified_at"):
                    val_txt = _clean_html_text(str(fld.get("value") or ""))
                    if val_txt:
                        verified_links.append(val_txt)

            if dname:
                result["names"].append(dname)
            if note:
                result["bios"].append(note)
                result["emails"].extend(EMAIL_RE.findall(note))
            if avatar:
                result["avatars"].append(avatar)
            if created:
                result["timeline"].append({"date": created, "event": f"Mastodon account @{m_acct} created"})

            meta_parts = []
            if dname:
                meta_parts.append(f"Name: {dname}")
            if note:
                meta_parts.append(f"Bio: {note[:120]}")
            if verified_links:
                meta_parts.append(f"Verified rel=me: {', '.join(verified_links[:3])}")
            if acct_obj.get("followers_count") is not None:
                meta_parts.append(f"Followers: {acct_obj['followers_count']}")

            result["findings"].append({
                "platform": "Mastodon",
                "handle": m_acct,
                "url": profile_url,
                "metadata": " | ".join(meta_parts) or "Mastodon profile found",
                "confidence": "Corroborated" if (verified_links or dname or note) else "Unverified",
                "source": "rich-profiles",
                "category": "Social",
                "avatar_url": avatar,
            })
            await _log(log_cb, f"[rich-profiles] Mastodon: found @{m_acct} ({len(verified_links)} verified rel=me link(s)).")

        async def _query_gitlab() -> None:
            if not username:
                return
            try:
                resp = await client.get(
                    "https://gitlab.com/api/v4/users",
                    params={"username": username},
                )
                if resp.status_code != 200:
                    return
                users = resp.json()
                if not isinstance(users, list) or not users or not isinstance(users[0], dict):
                    await _log(log_cb, "[rich-profiles] GitLab: not found.")
                    return
                u = users[0]
                gl_user = str(u.get("username") or username).strip()
                name = (u.get("name") or "").strip()
                avatar = (u.get("avatar_url") or "").strip()
                web_url = str(u.get("web_url") or f"https://gitlab.com/{gl_user}").strip()
                if name:
                    result["names"].append(name)
                if avatar and "gravatar.com" not in avatar.lower():
                    result["avatars"].append(avatar)
                elif avatar:
                    result["avatars"].append(avatar)

                meta_parts = []
                if name:
                    meta_parts.append(f"Name: {name}")
                if u.get("state"):
                    meta_parts.append(f"State: {u['state']}")
                result["findings"].append({
                    "platform": "GitLab",
                    "handle": gl_user,
                    "url": web_url,
                    "metadata": " | ".join(meta_parts) or "GitLab profile found",
                    "confidence": "Corroborated" if name else "Unverified",
                    "source": "rich-profiles",
                    "category": "Developer",
                    "avatar_url": avatar,
                })
                await _log(log_cb, f"[rich-profiles] GitLab: found @{gl_user}.")
            except Exception as exc:
                await _log(log_cb, f"[rich-profiles] GitLab error: {type(exc).__name__}: {exc}")

        await asyncio.gather(
            _query_keybase(),
            _query_bluesky(),
            _query_github(),
            _query_hackernews(),
            _query_devto(),
            _query_lichess(),
            _query_chesscom(),
            _query_mastodon(),
            _query_gitlab(),
            _query_hudsonrock(),
            return_exceptions=True,
        )

    result["names"] = _dedup_preserve(result["names"])
    result["locations"] = _dedup_preserve(result["locations"])
    result["bios"] = _dedup_preserve(result["bios"])
    result["avatars"] = _dedup_preserve(result["avatars"])
    result["emails"] = _dedup_preserve(result["emails"])
    result["timeline"] = _dedup_timeline(result["timeline"])
    await _log(
        log_cb,
        f"[rich-profiles] Done: {len(result['findings'])} finding(s), "
        f"{len(result['names'])} name(s), {len(result['emails'])} email(s).",
    )
    return result


# ---------------------------------------------------------------------------
# 3. Public Records Connector (Full Name + optional Location)
# ---------------------------------------------------------------------------

async def run_public_records(
    full_name: str,
    location: str = "",
    log_cb: LogCallback = None,
) -> dict:
    """Query OpenFEC, CMS NPI, SEC EDGAR EFTS, ORCID, OpenAlex, PubMed, Crossref, Wikidata, and Wikipedia."""
    full_name = (full_name or "").strip()
    location = (location or "").strip()
    result: Dict[str, Any] = {
        "findings": [],
        "names": [],
        "locations": [],
        "bios": [],
        "avatars": [],
        "timeline": [],
    }
    if not full_name:
        await _log(log_cb, "[public-records] Skipped: no full_name provided.")
        return result

    first_name, last_name = _split_full_name(full_name)
    state_code = _parse_us_state(location)
    await _log(
        log_cb,
        f"[public-records] Querying public records for '{full_name}' "
        f"(location='{location or '-'}', parsed_state='{state_code or '-'}')...",
    )

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(12.0, connect=6.0),
        follow_redirects=True,
        headers={"User-Agent": DEFAULT_UA},
    ) as client:

        async def _query_openfec() -> None:
            params: Dict[str, Any] = {
                "contributor_name": full_name,
                "per_page": 10,
                "sort": "-contribution_receipt_date",
                "api_key": "DEMO_KEY",
            }
            if state_code:
                params["contributor_state"] = state_code
            try:
                resp = await client.get(
                    "https://api.open.fec.gov/v1/schedules/schedule_a/",
                    params=params,
                )
                if resp.status_code != 200:
                    await _log(log_cb, f"[public-records] OpenFEC: HTTP {resp.status_code}")
                    return
                rows = (resp.json() or {}).get("results") or []
                if not rows:
                    await _log(log_cb, "[public-records] OpenFEC: 0 records.")
                    return

                # Group by (contributor_name, city, state, employer, occupation)
                grouped: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
                for r in rows:
                    if not isinstance(r, dict):
                        continue
                    cname = str(r.get("contributor_name") or full_name).strip()
                    city = str(r.get("contributor_city") or "").strip()
                    st = str(r.get("contributor_state") or "").strip()
                    emp = str(r.get("contributor_employer") or "").strip()
                    occ = str(r.get("contributor_occupation") or "").strip()
                    cdate = _iso_to_date(r.get("contribution_receipt_date"))
                    amt = r.get("contribution_receipt_amount")
                    committee = ((r.get("committee") or {}).get("name") or "").strip()

                    key = (cname.upper(), city.upper(), st.upper(), emp.upper(), occ.upper())
                    if key not in grouped:
                        grouped[key] = {
                            "name": cname,
                            "city": city,
                            "state": st,
                            "zip": str(r.get("contributor_zip") or "").strip()[:5],
                            "employer": emp,
                            "occupation": occ,
                            "count": 0,
                            "dates": [],
                            "committees": [],
                            "total": 0.0,
                        }
                    g = grouped[key]
                    g["count"] += 1
                    if cdate:
                        g["dates"].append(cdate)
                    if committee:
                        g["committees"].append(committee)
                    try:
                        g["total"] += float(amt or 0)
                    except Exception:
                        pass

                for g in list(grouped.values())[:5]:
                    loc_str = ", ".join(p for p in [g["city"], g["state"]] if p)
                    if g["zip"]:
                        loc_str = f"{loc_str} {g['zip']}".strip()
                    if loc_str:
                        result["locations"].append(loc_str)
                    result["names"].append(g["name"])

                    latest_date = sorted(g["dates"])[-1] if g["dates"] else ""
                    if latest_date:
                        result["timeline"].append({
                            "date": latest_date,
                            "event": f"FEC political contribution ({g['name']}, {loc_str or 'US'})",
                        })

                    meta_parts = [f"{g['count']} contribution(s)"]
                    if loc_str:
                        meta_parts.append(f"Location: {loc_str}")
                    if g["employer"]:
                        meta_parts.append(f"Employer: {g['employer']}")
                    if g["occupation"]:
                        meta_parts.append(f"Occupation: {g['occupation']}")
                    if g["committees"]:
                        meta_parts.append(f"Committee: {_dedup_preserve(g['committees'])[0]}")

                    fec_url = (
                        "https://www.fec.gov/data/receipts/individual-contributions/"
                        f"?contributor_name={quote_plus(full_name)}"
                        + (f"&contributor_state={state_code}" if state_code else "")
                    )
                    result["findings"].append({
                        "platform": "OpenFEC Campaign Finance",
                        "handle": g["name"],
                        "url": fec_url,
                        "metadata": " | ".join(meta_parts),
                        "confidence": "Corroborated" if state_code else "Unverified",
                        "source": "public-records",
                        "category": "Public Records",
                    })
                await _log(log_cb, f"[public-records] OpenFEC: {len(grouped)} unique donor profile(s) from {len(rows)} rows.")
            except Exception as exc:
                await _log(log_cb, f"[public-records] OpenFEC error: {type(exc).__name__}: {exc}")

        async def _query_npi() -> None:
            if not first_name or not last_name:
                return
            params: Dict[str, Any] = {
                "version": "2.1",
                "first_name": first_name,
                "last_name": last_name,
                "limit": 10,
            }
            if state_code:
                params["state"] = state_code
            try:
                resp = await client.get("https://npiregistry.cms.hhs.gov/api/", params=params)
                if resp.status_code != 200:
                    await _log(log_cb, f"[public-records] CMS NPI: HTTP {resp.status_code}")
                    return
                results = (resp.json() or {}).get("results") or []
                if not results:
                    await _log(log_cb, "[public-records] CMS NPI: 0 providers.")
                    return

                for item in results[:5]:
                    if not isinstance(item, dict):
                        continue
                    npi = str(item.get("number") or "")
                    basic = item.get("basic") or {}
                    fname = (basic.get("first_name") or "").strip()
                    lname = (basic.get("last_name") or "").strip()
                    cred = (basic.get("credential") or "").strip()
                    pname = f"{fname} {lname}".strip() or full_name
                    if cred:
                        pname_disp = f"{pname}, {cred}"
                    else:
                        pname_disp = pname
                    result["names"].append(pname)

                    enum_date = _iso_to_date(basic.get("enumeration_date"))
                    if enum_date:
                        result["timeline"].append({
                            "date": enum_date,
                            "event": f"CMS NPI {npi} enumerated ({pname_disp})",
                        })

                    addrs = item.get("addresses") or []
                    loc_str = ""
                    phone = ""
                    for a in addrs:
                        if isinstance(a, dict):
                            city = (a.get("city") or "").strip()
                            st = (a.get("state") or "").strip()
                            if city or st:
                                loc_str = ", ".join(p for p in [city, st] if p)
                                phone = (a.get("telephone_number") or "").strip()
                                break
                    if loc_str:
                        result["locations"].append(loc_str)

                    taxonomies = item.get("taxonomies") or []
                    spec = ""
                    for t in taxonomies:
                        if isinstance(t, dict) and t.get("desc"):
                            spec = str(t["desc"]).strip()
                            if t.get("primary"):
                                break

                    meta_parts = [f"NPI: {npi}"]
                    if spec:
                        meta_parts.append(f"Specialty: {spec}")
                    if loc_str:
                        meta_parts.append(f"Practice: {loc_str}")
                    if phone:
                        meta_parts.append(f"Phone: {phone}")
                    if enum_date:
                        meta_parts.append(f"Enumerated: {enum_date}")

                    result["findings"].append({
                        "platform": "CMS NPI Registry",
                        "handle": pname_disp,
                        "url": f"https://npiregistry.cms.hhs.gov/provider-view/{npi}",
                        "metadata": " | ".join(meta_parts),
                        "confidence": "Corroborated" if state_code else "Unverified",
                        "source": "public-records",
                        "category": "Public Records",
                    })
                await _log(log_cb, f"[public-records] CMS NPI: {len(results)} provider record(s).")
            except Exception as exc:
                await _log(log_cb, f"[public-records] CMS NPI error: {type(exc).__name__}: {exc}")

        async def _query_sec_edgar() -> None:
            params = {
                "q": f'"{full_name}"',
                "forms": "4,DEF 14A,13D,13G",
            }
            try:
                resp = await client.get(
                    "https://efts.sec.gov/LATEST/search-index",
                    params=params,
                    headers={"User-Agent": SEC_UA, "Accept": "application/json"},
                )
                if resp.status_code != 200:
                    await _log(log_cb, f"[public-records] SEC EDGAR: HTTP {resp.status_code}")
                    return
                hits = ((resp.json() or {}).get("hits") or {}).get("hits") or []
                if not hits:
                    await _log(log_cb, "[public-records] SEC EDGAR: 0 filings.")
                    return

                seen_keys = set()
                added = 0
                for h in hits[:10]:
                    src = (h or {}).get("_source") or {}
                    form = str(src.get("form") or "").strip()
                    fdate = _iso_to_date(src.get("file_date"))
                    dnames = src.get("display_names") or []
                    ciks = src.get("ciks") or []
                    entity = str(dnames[0]) if dnames else full_name
                    cik = str(ciks[0]).lstrip("0") if ciks else ""
                    dedup_key = (entity.lower(), form)
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)

                    if fdate:
                        result["timeline"].append({
                            "date": fdate,
                            "event": f"SEC Form {form} filing mentioning {full_name} ({entity})",
                        })

                    sec_url = (
                        f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={cik}&owner=include&count=40"
                        if cik
                        else f"https://www.sec.gov/edgar/search/#/q={quote_plus(full_name)}"
                    )
                    meta_parts = [f"Form {form}" if form else "SEC Filing"]
                    if entity:
                        meta_parts.append(f"Entity: {entity}")
                    if fdate:
                        meta_parts.append(f"Filed: {fdate}")

                    result["findings"].append({
                        "platform": "SEC EDGAR",
                        "handle": full_name,
                        "url": sec_url,
                        "metadata": " | ".join(meta_parts),
                        "confidence": "Unverified",
                        "source": "public-records",
                        "category": "Public Records",
                    })
                    added += 1
                    if added >= 5:
                        break
                await _log(log_cb, f"[public-records] SEC EDGAR: {len(hits)} hit(s) ({added} unique entity filings).")
            except Exception as exc:
                await _log(log_cb, f"[public-records] SEC EDGAR error: {type(exc).__name__}: {exc}")

        async def _query_orcid() -> None:
            if first_name and last_name:
                q = f'given-names:"{first_name}" AND family-name:"{last_name}"'
            else:
                q = f'"{full_name}"'
            try:
                resp = await client.get(
                    "https://pub.orcid.org/v3.0/expanded-search/",
                    params={"q": q, "rows": 5},
                    headers={"Accept": "application/json", "User-Agent": DEFAULT_UA},
                )
                if resp.status_code != 200:
                    await _log(log_cb, f"[public-records] ORCID: HTTP {resp.status_code}")
                    return
                rows = (resp.json() or {}).get("expanded-result") or []
                if not rows:
                    await _log(log_cb, "[public-records] ORCID: 0 researchers.")
                    return

                for r in rows[:5]:
                    if not isinstance(r, dict):
                        continue
                    oid = str(r.get("orcid-id") or "").strip()
                    if not oid:
                        continue
                    gn = (r.get("given-names") or "").strip()
                    fn = (r.get("family-names") or "").strip()
                    rname = f"{gn} {fn}".strip() or full_name
                    insts = [str(i).strip() for i in (r.get("institution-name") or []) if i]
                    result["names"].append(rname)

                    meta_parts = [f"ORCID: {oid}"]
                    if insts:
                        meta_parts.append(f"Institutions: {', '.join(insts[:3])}")
                    if r.get("email"):
                        meta_parts.append(f"Email(s): {', '.join(r['email'][:2])}")

                    result["findings"].append({
                        "platform": "ORCID",
                        "handle": rname,
                        "url": f"https://orcid.org/{oid}",
                        "metadata": " | ".join(meta_parts),
                        "confidence": "Corroborated" if insts else "Unverified",
                        "source": "public-records",
                        "category": "Academic",
                    })
                await _log(log_cb, f"[public-records] ORCID: {len(rows)} researcher profile(s).")
            except Exception as exc:
                await _log(log_cb, f"[public-records] ORCID error: {type(exc).__name__}: {exc}")

        async def _query_openalex() -> None:
            try:
                resp = await client.get(
                    "https://api.openalex.org/authors",
                    params={
                        "search": full_name,
                        "per-page": 5,
                        "mailto": "osint-research@example.com",
                    },
                    headers={"User-Agent": POLITE_UA},
                )
                if resp.status_code != 200:
                    await _log(log_cb, f"[public-records] OpenAlex: HTTP {resp.status_code}")
                    return
                authors = (resp.json() or {}).get("results") or []
                added = 0
                for a in authors[:5]:
                    if not isinstance(a, dict):
                        continue
                    dname = (a.get("display_name") or "").strip()
                    if last_name and last_name.lower() not in dname.lower():
                        continue
                    aid = str(a.get("id") or "")
                    works = a.get("works_count", 0)
                    cited = a.get("cited_by_count", 0)
                    insts = a.get("last_known_institutions") or []
                    inst_names = []
                    for inst in insts:
                        if isinstance(inst, dict) and inst.get("display_name"):
                            cc = inst.get("country_code") or ""
                            inst_names.append(f"{inst['display_name']} ({cc})" if cc else inst["display_name"])
                    if dname:
                        result["names"].append(dname)

                    meta_parts = [f"Works: {works}, Citations: {cited}"]
                    if inst_names:
                        meta_parts.append(f"Affiliation: {', '.join(inst_names[:2])}")
                    if a.get("orcid"):
                        meta_parts.append(f"ORCID: {a['orcid']}")

                    result["findings"].append({
                        "platform": "OpenAlex",
                        "handle": dname or full_name,
                        "url": aid or f"https://openalex.org/authors?search={quote_plus(full_name)}",
                        "metadata": " | ".join(meta_parts),
                        "confidence": "Corroborated" if (inst_names and works > 0) else "Unverified",
                        "source": "public-records",
                        "category": "Academic",
                    })
                    added += 1
                await _log(log_cb, f"[public-records] OpenAlex: {added} matching author(s).")
            except Exception as exc:
                await _log(log_cb, f"[public-records] OpenAlex error: {type(exc).__name__}: {exc}")

        async def _query_wikidata() -> None:
            try:
                resp = await client.get(
                    "https://www.wikidata.org/w/api.php",
                    params={
                        "action": "wbsearchentities",
                        "search": full_name,
                        "language": "en",
                        "format": "json",
                        "limit": 5,
                    },
                    headers={"User-Agent": POLITE_UA},
                )
                if resp.status_code != 200:
                    await _log(log_cb, f"[public-records] Wikidata: HTTP {resp.status_code}")
                    return
                entries = (resp.json() or {}).get("search") or []
                if not entries:
                    await _log(log_cb, "[public-records] Wikidata: 0 entities.")
                    return

                # Check top 2 close label matches and verify human (P31 = Q5) when possible
                added = 0
                for ent in entries[:3]:
                    if not isinstance(ent, dict):
                        continue
                    qid = str(ent.get("id") or "")
                    label = (ent.get("label") or "").strip()
                    desc = (ent.get("description") or "").strip()
                    if not qid or not label:
                        continue
                    if last_name and last_name.lower() not in label.lower():
                        continue
                    if "disambiguation" in desc.lower():
                        continue

                    extra_pivots: List[str] = []
                    is_human = True
                    try:
                        ed_resp = await client.get(
                            f"https://www.wikidata.org/wiki/Special:EntityData/{qid}.json",
                            headers={"User-Agent": POLITE_UA},
                        )
                        if ed_resp.status_code == 200:
                            ent_data = ((ed_resp.json() or {}).get("entities") or {}).get(qid) or {}
                            claims = ent_data.get("claims") or {}
                            p31_ids = [
                                ((((c or {}).get("mainsnak") or {}).get("datavalue") or {}).get("value") or {}).get("id")
                                for c in (claims.get("P31") or [])
                            ]
                            if p31_ids and "Q5" not in p31_ids:
                                is_human = False
                            for prop, pname in [("P856", "Website"), ("P2002", "Twitter"), ("P2037", "GitHub"), ("P496", "ORCID")]:
                                for c in (claims.get(prop) or [])[:1]:
                                    val = (((c or {}).get("mainsnak") or {}).get("datavalue") or {}).get("value")
                                    if isinstance(val, str) and val:
                                        extra_pivots.append(f"{pname}: {val}")
                    except Exception:
                        pass

                    if not is_human:
                        continue

                    result["names"].append(label)
                    if desc:
                        result["bios"].append(desc)

                    meta_parts = [f"QID: {qid}"]
                    if desc:
                        meta_parts.append(desc)
                    meta_parts.extend(extra_pivots)

                    result["findings"].append({
                        "platform": "Wikidata",
                        "handle": label,
                        "url": f"https://www.wikidata.org/wiki/{qid}",
                        "metadata": " | ".join(meta_parts),
                        "confidence": "Corroborated" if (label.lower() == full_name.lower() and extra_pivots) else "Unverified",
                        "source": "public-records",
                        "category": "Public Records",
                    })
                    added += 1
                    if added >= 2:
                        break
                await _log(log_cb, f"[public-records] Wikidata: {added} human entity match(es).")
            except Exception as exc:
                await _log(log_cb, f"[public-records] Wikidata error: {type(exc).__name__}: {exc}")

        async def _query_pubmed() -> None:
            if not first_name or not last_name:
                return
            try:
                term = f"{full_name}[Author]"
                es_resp = await client.get(
                    "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi",
                    params={
                        "db": "pubmed",
                        "term": term,
                        "retmode": "json",
                        "retmax": 5,
                    },
                    headers={"User-Agent": POLITE_UA},
                )
                if es_resp.status_code != 200:
                    await _log(log_cb, f"[public-records] PubMed: HTTP {es_resp.status_code}")
                    return
                es_data = (es_resp.json() or {}).get("esearchresult") or {}
                total_count = int(es_data.get("count") or 0)
                id_list = [str(i) for i in (es_data.get("idlist") or []) if i]
                if total_count == 0 or not id_list:
                    await _log(log_cb, "[public-records] PubMed: 0 publications.")
                    return

                latest_title = ""
                latest_journal = ""
                latest_pubdate = ""
                try:
                    sum_resp = await client.get(
                        "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esummary.fcgi",
                        params={
                            "db": "pubmed",
                            "id": ",".join(id_list[:5]),
                            "retmode": "json",
                        },
                        headers={"User-Agent": POLITE_UA},
                    )
                    if sum_resp.status_code == 200:
                        sres = (sum_resp.json() or {}).get("result") or {}
                        first_rec = sres.get(id_list[0])
                        if isinstance(first_rec, dict):
                            latest_title = str(first_rec.get("title") or "").strip().rstrip(".")
                            latest_journal = str(first_rec.get("fulljournalname") or first_rec.get("source") or "").strip()
                            latest_pubdate = str(first_rec.get("pubdate") or "").strip()
                            ym = re.match(r"^(\d{4})", latest_pubdate)
                            if ym:
                                result["timeline"].append({
                                    "date": f"{ym.group(1)}-01-01",
                                    "event": f"PubMed publication ({full_name}): {latest_title[:80]}",
                                })
                except Exception:
                    pass

                meta_parts = [f"{total_count} PubMed-indexed publication(s)"]
                if latest_pubdate:
                    meta_parts.append(f"Latest: {latest_pubdate}")
                if latest_journal:
                    meta_parts.append(f"Journal: {latest_journal[:60]}")
                if latest_title:
                    meta_parts.append(f"Paper: {latest_title[:90]}")

                result["findings"].append({
                    "platform": "PubMed (NCBI)",
                    "handle": full_name,
                    "url": f"https://pubmed.ncbi.nlm.nih.gov/?term={quote_plus(term)}",
                    "metadata": " | ".join(meta_parts),
                    "confidence": "Corroborated" if total_count >= 2 else "Unverified",
                    "source": "public-records",
                    "category": "Academic",
                })
                await _log(log_cb, f"[public-records] PubMed: {total_count} publication(s) found.")
            except Exception as exc:
                await _log(log_cb, f"[public-records] PubMed error: {type(exc).__name__}: {exc}")

        async def _query_crossref() -> None:
            if not first_name or not last_name:
                return
            try:
                resp = await client.get(
                    "https://api.crossref.org/works",
                    params={
                        "query.author": full_name,
                        "rows": 5,
                        "mailto": "osint-research@example.com",
                    },
                    headers={"User-Agent": POLITE_UA},
                )
                if resp.status_code != 200:
                    await _log(log_cb, f"[public-records] Crossref: HTTP {resp.status_code}")
                    return
                items = ((resp.json() or {}).get("message") or {}).get("items") or []
                fn_low = first_name.lower()
                ln_low = last_name.lower()
                matched_works = []
                journals: List[str] = []
                orcids: List[str] = []
                years: List[int] = []

                for w in items:
                    if not isinstance(w, dict):
                        continue
                    authors = w.get("author") or []
                    exact_author = False
                    for a in authors:
                        if not isinstance(a, dict):
                            continue
                        g = str(a.get("given") or "").strip().lower()
                        fam = str(a.get("family") or "").strip().lower()
                        if fam == ln_low and (g == fn_low or g.startswith(fn_low + " ") or g.split(" ", 1)[0] == fn_low):
                            exact_author = True
                            if a.get("ORCID"):
                                orcids.append(str(a["ORCID"]).strip())
                            break
                    if not exact_author:
                        continue
                    matched_works.append(w)
                    ctitle = w.get("container-title") or []
                    if isinstance(ctitle, list) and ctitle and ctitle[0]:
                        journals.append(str(ctitle[0]).strip())
                    for dfld in ("published-print", "published-online", "issued", "created"):
                        parts = ((w.get(dfld) or {}).get("date-parts") or [[]])[0]
                        if parts and isinstance(parts[0], int):
                            years.append(parts[0])
                            break

                if not matched_works:
                    await _log(log_cb, "[public-records] Crossref: 0 exact author matches.")
                    return

                journals = _dedup_preserve(journals)
                orcids = _dedup_preserve(orcids)
                latest_yr = max(years) if years else None
                if latest_yr:
                    result["timeline"].append({
                        "date": f"{latest_yr}-01-01",
                        "event": f"Crossref scholarly work authored by {full_name}",
                    })

                meta_parts = [f"{len(matched_works)} exact-author work(s) in top results"]
                if latest_yr:
                    meta_parts.append(f"Latest Year: {latest_yr}")
                if journals:
                    meta_parts.append(f"Journals: {', '.join(journals[:2])}")
                if orcids:
                    meta_parts.append(f"ORCID: {orcids[0]}")

                result["findings"].append({
                    "platform": "Crossref Scholarly Works",
                    "handle": full_name,
                    "url": f"https://search.crossref.org/search/works?q={quote_plus(full_name)}&from_ui=yes",
                    "metadata": " | ".join(meta_parts),
                    "confidence": "Corroborated" if (orcids or len(matched_works) >= 2) else "Unverified",
                    "source": "public-records",
                    "category": "Academic",
                })
                await _log(log_cb, f"[public-records] Crossref: {len(matched_works)} exact-author work(s).")
            except Exception as exc:
                await _log(log_cb, f"[public-records] Crossref error: {type(exc).__name__}: {exc}")

        async def _query_wikipedia() -> None:
            try:
                resp = await client.get(
                    "https://en.wikipedia.org/w/api.php",
                    params={
                        "action": "query",
                        "list": "search",
                        "srsearch": f'"{full_name}"',
                        "format": "json",
                        "srlimit": 3,
                    },
                    headers={"User-Agent": POLITE_UA},
                )
                if resp.status_code != 200:
                    await _log(log_cb, f"[public-records] Wikipedia: HTTP {resp.status_code}")
                    return
                hits = ((resp.json() or {}).get("query") or {}).get("search") or []
                if not hits:
                    await _log(log_cb, "[public-records] Wikipedia: 0 pages.")
                    return

                chosen_title = ""
                fn_low = full_name.lower()
                for h in hits:
                    if not isinstance(h, dict):
                        continue
                    t = str(h.get("title") or "").strip()
                    t_low = t.lower()
                    if not t or "(disambiguation)" in t_low:
                        continue
                    if t_low == fn_low or (first_name and last_name and first_name.lower() in t_low and last_name.lower() in t_low):
                        chosen_title = t
                        break
                if not chosen_title:
                    await _log(log_cb, "[public-records] Wikipedia: no direct person title match.")
                    return

                sum_resp = await client.get(
                    f"https://en.wikipedia.org/api/rest_v1/page/summary/{quote(chosen_title.replace(' ', '_'), safe='')}",
                    headers={"User-Agent": POLITE_UA},
                )
                if sum_resp.status_code != 200:
                    return
                sdata = sum_resp.json()
                if not isinstance(sdata, dict) or sdata.get("type") == "disambiguation":
                    return

                title = str(sdata.get("title") or chosen_title).strip()
                desc = str(sdata.get("description") or "").strip()
                extract = str(sdata.get("extract") or "").strip()
                thumb = str(((sdata.get("thumbnail") or {}).get("source")) or "").strip()
                page_url = str((((sdata.get("content_urls") or {}).get("desktop") or {}).get("page")) or "").strip()
                if not page_url:
                    page_url = f"https://en.wikipedia.org/wiki/{quote(title.replace(' ', '_'), safe='')}"

                result["names"].append(title)
                if extract:
                    result["bios"].append(extract[:200])
                elif desc:
                    result["bios"].append(desc)
                if thumb:
                    result["avatars"].append(thumb)

                meta_parts = []
                if desc:
                    meta_parts.append(desc)
                if extract:
                    meta_parts.append(extract[:160])

                result["findings"].append({
                    "platform": "Wikipedia",
                    "handle": title,
                    "url": page_url,
                    "metadata": " | ".join(meta_parts) or "Wikipedia biography page",
                    "confidence": "Corroborated" if title.lower() == fn_low else "Unverified",
                    "source": "public-records",
                    "category": "Reference",
                    "avatar_url": thumb,
                })
                await _log(log_cb, f"[public-records] Wikipedia: matched '{title}'.")
            except Exception as exc:
                await _log(log_cb, f"[public-records] Wikipedia error: {type(exc).__name__}: {exc}")

        await asyncio.gather(
            _query_openfec(),
            _query_npi(),
            _query_sec_edgar(),
            _query_orcid(),
            _query_openalex(),
            _query_pubmed(),
            _query_crossref(),
            _query_wikidata(),
            _query_wikipedia(),
            return_exceptions=True,
        )

    result["names"] = _dedup_preserve(result["names"])
    result["locations"] = _dedup_preserve(result["locations"])
    result["bios"] = _dedup_preserve(result["bios"])
    result["avatars"] = _dedup_preserve(result["avatars"])
    result["timeline"] = _dedup_timeline(result["timeline"])
    await _log(
        log_cb,
        f"[public-records] Done: {len(result['findings'])} finding(s), "
        f"{len(result['locations'])} location(s).",
    )
    return result


# ---------------------------------------------------------------------------
# 4. Email -> Candidate Full Name Inference
# ---------------------------------------------------------------------------

def infer_name_from_email(email: str) -> str:
    """Infer a title-cased 'First Last' name from email local-parts like 'pam.dater@att.net' or 'john_smith99@gmail.com'."""
    raw = (email or "").strip()
    if not raw or "@" not in raw:
        return ""
    local = raw.split("@", 1)[0]
    if "+" in local:
        local = local.split("+", 1)[0]
    if not any(sep in local for sep in (".", "_", "-")):
        return ""
    parts = [p for p in re.split(r"[._\-]+", local) if p]
    if len(parts) != 2:
        return ""
    cleaned: List[str] = []
    for p in parts:
        token = re.sub(r"\d+$", "", p)
        if len(token) < 2 or not token.isalpha():
            return ""
        if token.lower() in GENERIC_EMAIL_NAME_TOKENS:
            return ""
        cleaned.append(token.title())
    return f"{cleaned[0]} {cleaned[1]}"


# ---------------------------------------------------------------------------
# 5. Breach, Infostealer & Public Code/Commit Exposure Engine
# ---------------------------------------------------------------------------

def _normalize_date_str(val: Any) -> str:
    s = str(val or "").strip()
    if not s:
        return ""
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    m = re.match(r"^(\d{4})-(\d{2})$", s)
    if m:
        return f"{m.group(1)}-{m.group(2)}-01"
    m = re.match(r"^(\d{4})$", s)
    if m:
        return f"{m.group(1)}-01-01"
    return ""


async def run_breach_darkweb(
    email: str = "",
    username: str = "",
    log_cb: LogCallback = None,
) -> dict:
    """Run all 5 live-verified free breach, infostealer, and public code leak sources."""
    email = (email or "").strip()
    username = (username or "").strip()
    result: Dict[str, Any] = {
        "findings": [],
        "timeline": [],
        "notes": [],
        "risk": {},
        "source_status": {},
    }
    has_email = bool(email and "@" in email)
    if not has_email and not username:
        await _log(log_cb, "[breach-exposure] Skipped: no email or username provided.")
        return result

    await _log(
        log_cb,
        f"[breach-exposure] Running 5-source breach/dark-web scan (email={email or '-'}, username={username or '-'})...",
    )
    email_low = email.lower()
    email_domain = email_low.split("@", 1)[1] if has_email else ""

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(12.0, connect=6.0),
        follow_redirects=True,
        headers={"User-Agent": DEFAULT_UA},
    ) as client:

        async def _query_xposedornot() -> None:
            if not has_email:
                result["source_status"]["xposedornot"] = {"status": 0, "hits": 0, "skipped": True}
                return
            url = f"https://api.xposedornot.com/v1/breach-analytics?email={quote_plus(email)}"
            try:
                resp = await client.get(url)
                if resp.status_code == 429:
                    retry_after = 1.5
                    try:
                        ra = float(resp.headers.get("Retry-After", "1.5"))
                        if 0.5 <= ra <= 5.0:
                            retry_after = ra
                    except Exception:
                        pass
                    await _log(log_cb, f"[breach-exposure] XposedOrNot HTTP 429; retrying in {retry_after:.1f}s...")
                    await asyncio.sleep(retry_after)
                    resp = await client.get(url)

                if resp.status_code != 200:
                    msg = f"XposedOrNot returned HTTP {resp.status_code}"
                    await _log(log_cb, f"[breach-exposure] {msg}")
                    result["notes"].append(msg)
                    result["source_status"]["xposedornot"] = {
                        "status": resp.status_code,
                        "hits": 0,
                        "error": f"HTTP {resp.status_code}",
                    }
                    return

                data = resp.json() if resp.text else {}
                if not isinstance(data, dict):
                    data = {}

                # Risk metrics
                metrics = data.get("BreachMetrics")
                if isinstance(metrics, dict):
                    risk_raw = metrics.get("risk")
                    if isinstance(risk_raw, list) and risk_raw and isinstance(risk_raw[0], dict):
                        r0 = risk_raw[0]
                        result["risk"] = {
                            "risk_label": r0.get("risk_label") or "",
                            "risk_score": r0.get("risk_score"),
                        }
                    elif isinstance(risk_raw, dict):
                        result["risk"] = {
                            "risk_label": risk_raw.get("risk_label") or "",
                            "risk_score": risk_raw.get("risk_score"),
                        }

                # Exposed breaches
                exposed = data.get("ExposedBreaches")
                breaches_details: List[Dict[str, Any]] = []
                if isinstance(exposed, dict) and isinstance(exposed.get("breaches_details"), list):
                    breaches_details = [b for b in exposed["breaches_details"] if isinstance(b, dict)]

                hit_count = 0
                for b in breaches_details[:30]:
                    bname = str(b.get("breach") or "Unknown Breach").strip()
                    bdomain = str(b.get("domain") or "").strip()
                    bdate_raw = str(b.get("xposed_date") or "").strip()
                    bdate = _normalize_date_str(bdate_raw)
                    bdata = str(b.get("xposed_data") or "").strip()
                    bindustry = str(b.get("industry") or "").strip()

                    meta_parts = []
                    if bdomain:
                        meta_parts.append(f"Domain: {bdomain}")
                    if bdate_raw:
                        meta_parts.append(f"Date: {bdate_raw}")
                    if bindustry:
                        meta_parts.append(f"Industry: {bindustry}")
                    if bdata:
                        meta_parts.append(f"Exposed: {bdata[:140]}")

                    result["findings"].append({
                        "platform": f"Breach: {bname}",
                        "handle": email,
                        "url": "",
                        "metadata": " | ".join(meta_parts) or "Confirmed breach exposure (XposedOrNot)",
                        "confidence": "Confirmed",
                        "source": "breach-exposure",
                        "category": "Breach",
                    })
                    if bdate:
                        result["timeline"].append({
                            "date": bdate,
                            "event": f"Email {email} exposed in {bname} breach (XposedOrNot)",
                        })
                    hit_count += 1

                if len(breaches_details) > 30:
                    result["notes"].append(
                        f"XposedOrNot reported {len(breaches_details)} total breaches (showing top 30)."
                    )

                # Exposed pastes
                pastes_obj = data.get("ExposedPastes")
                paste_count = 0
                if isinstance(pastes_obj, dict) and isinstance(pastes_obj.get("pastes_details"), list):
                    paste_list = [p for p in pastes_obj["pastes_details"] if isinstance(p, dict)]
                    paste_count = len(paste_list)
                    if paste_count:
                        paste_ids = [str(p.get("pasteId") or p.get("source") or "paste") for p in paste_list[:5]]
                        result["findings"].append({
                            "platform": "Exposed Pastes (XposedOrNot)",
                            "handle": email,
                            "url": "",
                            "metadata": f"{paste_count} exposed paste(s): {', '.join(paste_ids)}",
                            "confidence": "Confirmed",
                            "source": "breach-exposure",
                            "category": "Breach",
                        })

                risk_str = ""
                if result["risk"].get("risk_label"):
                    risk_str = f" | Risk: {result['risk']['risk_label']} ({result['risk'].get('risk_score')})"
                await _log(
                    log_cb,
                    f"[breach-exposure] XposedOrNot (HTTP 200): {len(breaches_details)} breach(es), "
                    f"{paste_count} paste(s){risk_str}.",
                )
                result["source_status"]["xposedornot"] = {
                    "status": 200,
                    "hits": len(breaches_details) + paste_count,
                    "error": "",
                }
            except Exception as exc:
                err = f"{type(exc).__name__}: {exc}"
                await _log(log_cb, f"[breach-exposure] XposedOrNot error: {err}")
                result["notes"].append(f"XposedOrNot error: {err}")
                result["source_status"]["xposedornot"] = {"status": 0, "hits": 0, "error": err}

        async def _query_leakcheck() -> None:
            if not has_email:
                result["source_status"]["leakcheck"] = {"status": 0, "hits": 0, "skipped": True}
                return
            url = f"https://leakcheck.io/api/public?check={quote_plus(email)}"
            try:
                resp = await client.get(url)
                if resp.status_code != 200:
                    msg = f"LeakCheck returned HTTP {resp.status_code}"
                    await _log(log_cb, f"[breach-exposure] {msg}")
                    result["notes"].append(msg)
                    result["source_status"]["leakcheck"] = {
                        "status": resp.status_code,
                        "hits": 0,
                        "error": f"HTTP {resp.status_code}",
                    }
                    return

                data = resp.json() if resp.text else {}
                if not isinstance(data, dict):
                    data = {}

                if not data.get("success"):
                    err = str(data.get("error") or "Unknown error").strip()
                    if err.lower() != "not found":
                        await _log(log_cb, f"[breach-exposure] LeakCheck (HTTP 200) error: {err}")
                        result["notes"].append(f"LeakCheck error: {err}")
                        result["source_status"]["leakcheck"] = {"status": 200, "hits": 0, "error": err}
                    else:
                        await _log(log_cb, "[breach-exposure] LeakCheck (HTTP 200): Not found (0 breaches).")
                        result["source_status"]["leakcheck"] = {"status": 200, "hits": 0, "error": ""}
                    return

                found = int(data.get("found") or 0)
                sources = [s for s in (data.get("sources") or []) if isinstance(s, dict)]
                fields = [str(f).strip() for f in (data.get("fields") or []) if str(f).strip()]
                fields_str = ", ".join(fields[:8])

                if sources:
                    for s in sources[:20]:
                        sname = str(s.get("name") or "Unknown Source").strip()
                        sdate_raw = str(s.get("date") or "").strip()
                        sdate = _normalize_date_str(sdate_raw)
                        meta_parts = ["Source: LeakCheck Public"]
                        if sdate_raw:
                            meta_parts.append(f"Date: {sdate_raw}")
                        if fields_str:
                            meta_parts.append(f"Exposed fields: {fields_str}")
                        result["findings"].append({
                            "platform": f"LeakCheck: {sname}",
                            "handle": email,
                            "url": "",
                            "metadata": " | ".join(meta_parts),
                            "confidence": "Confirmed",
                            "source": "breach-exposure",
                            "category": "Breach",
                        })
                        if sdate:
                            result["timeline"].append({
                                "date": sdate,
                                "event": f"Email {email} listed in {sname} (LeakCheck)",
                            })
                elif found > 0:
                    meta = f"LeakCheck Public: {found} breach record(s)"
                    if fields_str:
                        meta += f" | Exposed fields: {fields_str}"
                    result["findings"].append({
                        "platform": "LeakCheck Public",
                        "handle": email,
                        "url": "",
                        "metadata": meta,
                        "confidence": "Confirmed",
                        "source": "breach-exposure",
                        "category": "Breach",
                    })

                if fields_str:
                    result["notes"].append(f"LeakCheck exposed field types: {fields_str}")

                await _log(
                    log_cb,
                    f"[breach-exposure] LeakCheck (HTTP 200): {found} hit(s), {len(sources)} source(s)"
                    + (f", fields=[{fields_str}]" if fields_str else "")
                    + ".",
                )
                result["source_status"]["leakcheck"] = {
                    "status": 200,
                    "hits": max(found, len(sources)),
                    "error": "",
                }
            except Exception as exc:
                err = f"{type(exc).__name__}: {exc}"
                await _log(log_cb, f"[breach-exposure] LeakCheck error: {err}")
                result["notes"].append(f"LeakCheck error: {err}")
                result["source_status"]["leakcheck"] = {"status": 0, "hits": 0, "error": err}

        async def _query_hudsonrock() -> None:
            queries: List[Tuple[str, str, str]] = []
            if has_email:
                if email_domain in RESERVED_EMAIL_DOMAINS:
                    await _log(
                        log_cb,
                        f"[breach-exposure] Hudson Rock (email): skipped reserved domain '{email_domain}'.",
                    )
                else:
                    queries.append((
                        "email",
                        email,
                        f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={quote_plus(email)}",
                    ))
            if username:
                queries.append((
                    "username",
                    username,
                    f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username={quote_plus(username)}",
                ))

            if not queries:
                result["source_status"]["hudsonrock"] = {"status": 0, "hits": 0, "skipped": True}
                return

            total_hits = 0
            last_status = 0
            last_error = ""
            for qtype, qval, qurl in queries:
                try:
                    resp = await client.get(qurl)
                    last_status = resp.status_code
                    if resp.status_code == 400:
                        await _log(
                            log_cb,
                            f"[breach-exposure] Hudson Rock ({qtype}) HTTP 400 (reserved/invalid query).",
                        )
                        continue
                    if resp.status_code != 200:
                        last_error = f"HTTP {resp.status_code}"
                        await _log(log_cb, f"[breach-exposure] Hudson Rock ({qtype}) HTTP {resp.status_code}.")
                        continue

                    data = resp.json() if resp.text else {}
                    stealers = data.get("stealers") or []
                    if not isinstance(stealers, list) or not stealers:
                        await _log(log_cb, f"[breach-exposure] Hudson Rock ({qtype}, HTTP 200): 0 infostealer hits.")
                        continue

                    for st in stealers[:10]:
                        if not isinstance(st, dict):
                            continue
                        family = str(st.get("stealer_family") or "Unknown Stealer").strip()
                        comp_raw = str(st.get("date_compromised") or "").strip()
                        comp_date = _normalize_date_str(comp_raw)
                        os_name = str(st.get("operating_system") or "").strip()
                        user_svcs = st.get("total_user_services")
                        corp_svcs = st.get("total_corporate_services")

                        meta_parts = [f"Query: {qtype}", f"Stealer: {family}"]
                        if comp_date:
                            meta_parts.append(f"Compromised: {comp_date}")
                        if os_name:
                            meta_parts.append(f"OS: {os_name}")
                        if user_svcs is not None:
                            meta_parts.append(f"User Services: {user_svcs}")
                        if corp_svcs:
                            meta_parts.append(f"Corp Services: {corp_svcs}")

                        result["findings"].append({
                            "platform": f"Hudson Rock Infostealer ({family})",
                            "handle": qval,
                            "url": "",
                            "metadata": " | ".join(meta_parts),
                            "confidence": "Confirmed" if qtype == "email" else "Corroborated",
                            "source": "breach-exposure",
                            "category": "Breach",
                        })
                        if comp_date:
                            result["timeline"].append({
                                "date": comp_date,
                                "event": f"Infostealer ({family}) compromise via Hudson Rock ({qtype}: {qval})",
                            })
                        total_hits += 1

                    await _log(
                        log_cb,
                        f"[breach-exposure] Hudson Rock ({qtype}, HTTP 200): {len(stealers)} infostealer hit(s).",
                    )
                except Exception as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    await _log(log_cb, f"[breach-exposure] Hudson Rock ({qtype}) error: {last_error}")

            result["source_status"]["hudsonrock"] = {
                "status": last_status,
                "hits": total_hits,
                "error": last_error,
            }

        async def _query_proxynova_comb() -> None:
            if not has_email:
                result["source_status"]["proxynova_comb"] = {"status": 0, "hits": 0, "skipped": True}
                return
            url = f"https://api.proxynova.com/comb?query={quote_plus(email)}&start=0&limit=50"
            try:
                resp = await client.get(url)
                if resp.status_code != 200:
                    msg = f"ProxyNova COMB returned HTTP {resp.status_code}"
                    await _log(log_cb, f"[breach-exposure] {msg}")
                    result["notes"].append(msg)
                    result["source_status"]["proxynova_comb"] = {
                        "status": resp.status_code,
                        "hits": 0,
                        "error": f"HTTP {resp.status_code}",
                    }
                    return

                data = resp.json() if resp.text else {}
                lines = data.get("lines") or []
                prefix = f"{email_low}:"
                # Strictly exact-match email prefix; NEVER store or log plaintext passwords.
                exact_count = 0
                if isinstance(lines, list):
                    for line in lines:
                        if isinstance(line, str) and line.lower().startswith(prefix):
                            exact_count += 1

                if exact_count > 0:
                    result["findings"].append({
                        "platform": "COMB-2021 (ProxyNova)",
                        "handle": email,
                        "url": "",
                        "metadata": (
                            f"COMB-2021 credential compilation: {exact_count} exact exposure(s) confirmed "
                            "(passwords redacted)"
                        ),
                        "confidence": "Confirmed",
                        "source": "breach-exposure",
                        "category": "Breach",
                    })
                    result["timeline"].append({
                        "date": "2021-02-02",
                        "event": f"Email {email} confirmed in COMB-2021 compilation ({exact_count} hit(s), redacted)",
                    })
                    result["notes"].append(
                        f"COMB-2021 confirmed {exact_count} exact credential exposure(s) for {email} (passwords redacted)."
                    )

                await _log(
                    log_cb,
                    f"[breach-exposure] ProxyNova COMB (HTTP 200): {exact_count} exact match(es) "
                    f"(from {len(lines) if isinstance(lines, list) else 0} returned line(s); passwords redacted).",
                )
                result["source_status"]["proxynova_comb"] = {
                    "status": 200,
                    "hits": exact_count,
                    "error": "",
                }
            except Exception as exc:
                err = f"{type(exc).__name__}: {exc}"
                await _log(log_cb, f"[breach-exposure] ProxyNova COMB error: {err}")
                result["notes"].append(f"ProxyNova COMB error: {err}")
                result["source_status"]["proxynova_comb"] = {"status": 0, "hits": 0, "error": err}

        async def _query_grep_app() -> None:
            q = email if has_email else (username if len(username) >= 5 else "")
            if not q:
                result["source_status"]["grep_app"] = {"status": 0, "hits": 0, "skipped": True}
                return
            url = f"https://grep.app/api/search?q={quote_plus(q)}"
            try:
                resp = await client.get(url)
                if resp.status_code != 200:
                    msg = f"Grep.app returned HTTP {resp.status_code}"
                    await _log(log_cb, f"[breach-exposure] {msg}")
                    result["source_status"]["grep_app"] = {
                        "status": resp.status_code,
                        "hits": 0,
                        "error": f"HTTP {resp.status_code}",
                    }
                    return

                data = resp.json() if resp.text else {}
                hits_obj = data.get("hits") if isinstance(data, dict) else {}
                raw_hits = hits_obj.get("hits") if isinstance(hits_obj, dict) else []
                total = hits_obj.get("total") if isinstance(hits_obj, dict) else 0
                if isinstance(total, dict):
                    total = total.get("value", 0)

                added = 0
                seen_urls = set()
                if isinstance(raw_hits, list):
                    for h in raw_hits:
                        if not isinstance(h, dict):
                            continue
                        repo = h.get("repo")
                        if isinstance(repo, dict):
                            repo = repo.get("raw") or ""
                        branch = h.get("branch")
                        if isinstance(branch, dict):
                            branch = branch.get("raw") or "HEAD"
                        path = h.get("path")
                        if isinstance(path, dict):
                            path = path.get("raw") or ""
                        repo = str(repo or "").strip()
                        branch = str(branch or "HEAD").strip()
                        path = str(path or "").strip().lstrip("/")
                        if not repo or not path or "/" not in repo:
                            continue

                        blob_url = f"https://github.com/{repo}/blob/{quote(branch, safe='/')}/{quote(path, safe='/')}"
                        if blob_url in seen_urls:
                            continue
                        seen_urls.add(blob_url)

                        result["findings"].append({
                            "platform": "GitHub Code Leak (Grep.app)",
                            "handle": repo,
                            "url": blob_url,
                            "metadata": f"Public repository {repo} ({path}) references {q}",
                            "confidence": "Confirmed" if has_email else "Corroborated",
                            "source": "breach-exposure",
                            "category": "Developer",
                        })
                        added += 1
                        if added >= 5:
                            break

                await _log(
                    log_cb,
                    f"[breach-exposure] Grep.app (HTTP 200): {total} total hit(s), emitted {added} GitHub file link(s).",
                )
                result["source_status"]["grep_app"] = {
                    "status": 200,
                    "hits": added,
                    "total": total,
                    "error": "",
                }
            except Exception as exc:
                err = f"{type(exc).__name__}: {exc}"
                await _log(log_cb, f"[breach-exposure] Grep.app error: {err}")
                result["source_status"]["grep_app"] = {"status": 0, "hits": 0, "error": err}

        async def _query_github_commits() -> None:
            if not has_email:
                result["source_status"]["github_commits"] = {"status": 0, "hits": 0, "skipped": True}
                return
            url = f"https://api.github.com/search/commits?q=author-email:{quote_plus(email)}&per_page=5"
            gh_headers = {"Accept": "application/vnd.github+json", "User-Agent": DEFAULT_UA}
            try:
                resp = await client.get(url, headers=gh_headers)
                if resp.status_code != 200:
                    msg = f"GitHub Commits returned HTTP {resp.status_code}"
                    await _log(log_cb, f"[breach-exposure] {msg}")
                    result["source_status"]["github_commits"] = {
                        "status": resp.status_code,
                        "hits": 0,
                        "error": f"HTTP {resp.status_code}",
                    }
                    return

                data = resp.json() if resp.text else {}
                items = data.get("items") or []
                added = 0
                if isinstance(items, list):
                    for item in items[:5]:
                        if not isinstance(item, dict):
                            continue
                        html_url = str(item.get("html_url") or "").strip()
                        if not html_url.startswith("https://github.com/"):
                            continue
                        repo_name = str(((item.get("repository") or {}).get("full_name")) or "").strip()
                        commit_obj = item.get("commit") or {}
                        author_obj = commit_obj.get("author") or {}
                        author_name = str(author_obj.get("name") or "").strip()
                        cdate = _iso_to_date(author_obj.get("date"))
                        msg_line = str(commit_obj.get("message") or "").splitlines()[0][:80] if commit_obj.get("message") else ""

                        meta_parts = []
                        if repo_name:
                            meta_parts.append(f"Repo: {repo_name}")
                        if author_name:
                            meta_parts.append(f"Author: {author_name}")
                        if cdate:
                            meta_parts.append(f"Date: {cdate}")
                        if msg_line:
                            meta_parts.append(f"Commit: {msg_line}")

                        result["findings"].append({
                            "platform": "GitHub Commit",
                            "handle": author_name or email,
                            "url": html_url,
                            "metadata": " | ".join(meta_parts) or f"Public commit authored by {email}",
                            "confidence": "Confirmed",
                            "source": "breach-exposure",
                            "category": "Developer",
                        })
                        if cdate:
                            result["timeline"].append({
                                "date": cdate,
                                "event": f"Public GitHub commit in {repo_name or 'repo'} authored by {email}",
                            })
                        added += 1

                await _log(
                    log_cb,
                    f"[breach-exposure] GitHub Commits (HTTP 200): {data.get('total_count', added)} total, emitted {added} commit link(s).",
                )
                result["source_status"]["github_commits"] = {
                    "status": 200,
                    "hits": added,
                    "error": "",
                }
            except Exception as exc:
                err = f"{type(exc).__name__}: {exc}"
                await _log(log_cb, f"[breach-exposure] GitHub Commits error: {err}")
                result["source_status"]["github_commits"] = {"status": 0, "hits": 0, "error": err}

        await asyncio.gather(
            _query_xposedornot(),
            _query_leakcheck(),
            _query_hudsonrock(),
            _query_proxynova_comb(),
            _query_grep_app(),
            _query_github_commits(),
            return_exceptions=True,
        )

    result["timeline"] = _dedup_timeline(result["timeline"])
    result["notes"] = _dedup_preserve(result["notes"])
    await _log(
        log_cb,
        f"[breach-exposure] Done: {len(result['findings'])} finding(s), {len(result['timeline'])} timeline event(s).",
    )
    return result


# ---------------------------------------------------------------------------
# 6. Zero-Key Passive Web People Search (DuckDuckGo HTML + Yahoo Fallback)
# ---------------------------------------------------------------------------

_DDG_LINK_RE = re.compile(
    r'<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)
_DDG_SNIPPET_RE = re.compile(
    r'class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</(?:a|div|span)>',
    re.IGNORECASE | re.DOTALL,
)
_YAHOO_ANCHOR_RE = re.compile(
    r'<a[^>]+href="([^"]*?/RU=(https?%3A%2F%2F[^/"]+)/RK=[^"]*)"[^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)


def _is_search_engine_internal_url(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return True
    if not host:
        return True
    for dom in SEARCH_ENGINE_INTERNAL_DOMAINS:
        if host == dom or host.endswith("." + dom):
            return True
    return False


def _decode_ddg_href(href: str) -> str:
    href = html.unescape((href or "").strip())
    if not href:
        return ""
    if href.startswith("//"):
        href = "https:" + href
    parsed = urlparse(href)
    if "duckduckgo.com" in (parsed.hostname or "").lower():
        qs = parse_qs(parsed.query)
        uddg = qs.get("uddg")
        if uddg and uddg[0]:
            return unquote(uddg[0])
        return ""
    if href.startswith(("http://", "https://")):
        return href
    return ""


def _parse_ddg_html(body: str) -> List[Dict[str, str]]:
    results: List[Dict[str, str]] = []
    # Split roughly by result blocks to pair each title/link with its snippet
    blocks = re.split(r'<div[^>]+class="[^"]*result\s+results_links', body, flags=re.IGNORECASE)
    for block in blocks[1:]:
        lm = _DDG_LINK_RE.search(block)
        if not lm:
            continue
        url = _decode_ddg_href(lm.group(1))
        if not url or _is_search_engine_internal_url(url):
            continue
        title = _clean_html_text(lm.group(2))
        sm = _DDG_SNIPPET_RE.search(block)
        snippet = _clean_html_text(sm.group(1)) if sm else ""
        if title or snippet:
            results.append({"url": url, "title": title, "snippet": snippet, "engine": "DuckDuckGo"})
    return results


def _parse_yahoo_html(body: str) -> List[Dict[str, str]]:
    results: List[Dict[str, str]] = []
    seen = set()
    for m in _YAHOO_ANCHOR_RE.finditer(body):
        raw_ru = m.group(2)
        url = unquote(raw_ru)
        if not url.startswith(("http://", "https://")):
            continue
        if _is_search_engine_internal_url(url):
            continue
        norm = url.rstrip("/").lower()
        if norm in seen:
            continue
        title = _clean_html_text(m.group(3))
        if not title or len(title) < 3:
            continue
        # Extract a small window after the anchor for snippet context
        tail = body[m.end(): m.end() + 900]
        p_match = re.search(r"<p[^>]*>(.*?)</p>", tail, re.IGNORECASE | re.DOTALL)
        snippet = _clean_html_text(p_match.group(1)) if p_match else ""
        seen.add(norm)
        results.append({"url": url, "title": title, "snippet": snippet[:280], "engine": "Yahoo"})
    return results


def _location_tokens(location: str) -> List[str]:
    if not location:
        return []
    tokens: List[str] = []
    state_code = _parse_us_state(location)
    if state_code:
        tokens.append(state_code.lower())
        full_state = US_STATE_CODE_TO_NAME.get(state_code, "")
        if full_state:
            tokens.append(full_state.lower())
    for part in re.split(r"[,;/|]+", location):
        cleaned = re.sub(r"\d+", "", part).strip().lower()
        if len(cleaned) >= 3 and cleaned not in tokens:
            tokens.append(cleaned)
    return tokens


def _platform_label_from_url(url: str) -> str:
    host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    known = {
        "linkedin.com": "LinkedIn (Web)",
        "en.wikipedia.org": "Wikipedia (Web)",
        "wikipedia.org": "Wikipedia (Web)",
        "facebook.com": "Facebook (Web)",
        "instagram.com": "Instagram (Web)",
        "github.com": "GitHub (Web)",
        "x.com": "X (Web)",
        "twitter.com": "Twitter (Web)",
        "healthgrades.com": "Healthgrades (Web)",
        "doctor.webmd.com": "WebMD (Web)",
        "reddit.com": "Reddit (Web)",
    }
    for dom, label in known.items():
        if host == dom or host.endswith("." + dom):
            return label
    return f"Web ({host})" if host else "Web Search"


async def run_web_people_search(
    full_name: str = "",
    location: str = "",
    email: str = "",
    log_cb: LogCallback = None,
) -> dict:
    """Run 2-3 targeted passive web searches via DDG HTML with automatic Yahoo Search HTML fallback."""
    full_name = (full_name or "").strip()
    location = (location or "").strip()
    email = (email or "").strip()
    if not full_name and email:
        inferred = infer_name_from_email(email)
        if inferred:
            full_name = inferred

    result: Dict[str, Any] = {
        "findings": [],
        "locations": [],
        "bios": [],
        "notes": [],
    }
    if not full_name and not email:
        await _log(log_cb, "[web-people-search] Skipped: no full name or email provided.")
        return result

    first_name, last_name = _split_full_name(full_name)
    has_full_name = bool(first_name and last_name and len(first_name) >= 2 and len(last_name) >= 2)
    has_email = bool(email and "@" in email)
    if not has_full_name and not has_email:
        await _log(log_cb, "[web-people-search] Skipped: need a two-part full name or valid email.")
        return result

    queries: List[str] = []
    if has_full_name and location:
        queries.append(f'"{full_name}" {location}')
        queries.append(f'"{full_name}" (linkedin OR wikipedia OR profile OR bio)')
    elif has_full_name:
        queries.append(f'"{full_name}"')
        queries.append(f'"{full_name}" (linkedin OR wikipedia OR profile OR bio)')
    if has_email:
        queries.append(f'"{email}"')
    queries = queries[:3]

    await _log(
        log_cb,
        f"[web-people-search] Running {len(queries)} passive query(ies) for "
        f"name={full_name or '-'}, location={location or '-'}, email={email or '-'}...",
    )

    loc_toks = _location_tokens(location)
    first_low = first_name.lower()
    last_low = last_name.lower()
    email_low = email.lower()

    raw_candidates: List[Dict[str, str]] = []
    ddg_throttled = False

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(12.0, connect=6.0),
        follow_redirects=True,
        headers={
            "User-Agent": DEFAULT_UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        },
    ) as client:

        async def _query_yahoo(q: str) -> List[Dict[str, str]]:
            try:
                yresp = await client.get("https://search.yahoo.com/search", params={"p": q})
                if yresp.status_code != 200:
                    await _log(log_cb, f"[web-people-search] Yahoo Search HTTP {yresp.status_code} for {q}")
                    return []
                parsed = _parse_yahoo_html(yresp.text)
                await _log(log_cb, f"[web-people-search] Yahoo Search (HTTP 200): {len(parsed)} link(s) for {q}")
                return parsed
            except Exception as exc:
                await _log(log_cb, f"[web-people-search] Yahoo Search error: {type(exc).__name__}: {exc}")
                return []

        async def _query_ddg(q: str) -> List[Dict[str, str]]:
            nonlocal ddg_throttled
            if ddg_throttled:
                return []
            try:
                resp = await client.post("https://html.duckduckgo.com/html/", data={"q": q})
                if resp.status_code == 200:
                    parsed = _parse_ddg_html(resp.text)
                    await _log(log_cb, f"[web-people-search] DDG fallback (HTTP 200): {len(parsed)} link(s) for {q}")
                    return parsed
                if resp.status_code == 202:
                    ddg_throttled = True
                    await _log(log_cb, "[web-people-search] DDG fallback throttled (HTTP 202); skipped.")
            except Exception as exc:
                await _log(log_cb, f"[web-people-search] DDG fallback error: {type(exc).__name__}")
            return []

        for idx, q in enumerate(queries):
            if idx > 0:
                await asyncio.sleep(0.8)

            hits = await _query_yahoo(q)
            if not hits:
                hits = await _query_ddg(q)

            raw_candidates.extend(hits)

    seen_urls = set()
    scored_findings: List[Tuple[int, Dict[str, Any]]] = []
    for item in raw_candidates:
        url = item["url"].strip()
        title = item["title"].strip()
        snippet = item["snippet"].strip()
        engine = item["engine"]
        norm = url.rstrip("/").lower()
        if norm in seen_urls:
            continue
        seen_urls.add(norm)

        text_low = f"{title} {snippet}".lower()
        email_match = bool(has_email and email_low in text_low)
        name_match = bool(
            has_full_name
            and re.search(rf"\b{re.escape(first_low)}\b", text_low)
            and re.search(rf"\b{re.escape(last_low)}\b", text_low)
        )
        if not email_match and not name_match:
            continue

        loc_match = False
        if loc_toks:
            for tok in loc_toks:
                if len(tok) == 2:
                    if re.search(rf"\b{re.escape(tok)}\b", text_low):
                        loc_match = True
                        break
                elif tok in text_low:
                    loc_match = True
                    break

        if email_match:
            conf = "Confirmed"
            rank = 3
        elif name_match and loc_match:
            conf = "Corroborated"
            rank = 2
            if location:
                result["locations"].append(location)
        else:
            conf = "Unverified"
            rank = 1

        meta_parts = []
        if title:
            meta_parts.append(title[:120])
        if snippet:
            meta_parts.append(snippet[:180])
            if len(result["bios"]) < 5:
                result["bios"].append(snippet[:200])
        meta_parts.append(f"via {engine}")

        scored_findings.append((
            rank,
            {
                "platform": _platform_label_from_url(url),
                "handle": full_name or email,
                "url": url,
                "metadata": " | ".join(meta_parts),
                "confidence": conf,
                "source": "web-people-search",
                "category": "Web Search",
            },
        ))

    scored_findings.sort(key=lambda pair: pair[0], reverse=True)
    result["findings"] = [f for _, f in scored_findings[:15]]
    result["locations"] = _dedup_preserve(result["locations"])
    result["bios"] = _dedup_preserve(result["bios"])
    result["notes"] = _dedup_preserve(result["notes"])
    await _log(
        log_cb,
        f"[web-people-search] Done: {len(result['findings'])} matched web finding(s).",
    )
    return result


# ---------------------------------------------------------------------------
# 7. Domain & Email Infrastructure Intelligence (DoH + RDAP + WebFinger)
# ---------------------------------------------------------------------------

def _classify_mail_provider(mx_hosts: List[str]) -> str:
    joined = " ".join(h.lower() for h in mx_hosts)
    if not joined:
        return "None/Unknown"
    if "google.com" in joined or "googlemail.com" in joined:
        return "Google Workspace / Gmail"
    if "outlook.com" in joined or "protection.outlook.com" in joined:
        return "Microsoft 365 / Outlook"
    if "protonmail.ch" in joined or "proton.me" in joined:
        return "Proton Mail"
    if "messagingengine.com" in joined or "fastmail" in joined:
        return "Fastmail"
    if "zoho.com" in joined or "zohomail" in joined:
        return "Zoho Mail"
    if "mx.cloudflare.net" in joined:
        return "Cloudflare Email Routing"
    if "yahoodns.net" in joined or "att-mail" in joined:
        return "Yahoo / AT&T Mail"
    if "icloud.com" in joined or "me.com" in joined:
        return "Apple iCloud Mail"
    if "mimecast" in joined:
        return "Mimecast"
    if "pphosted.com" in joined:
        return "Proofpoint"
    if "migadu.com" in joined:
        return "Migadu"
    if "improvmx.com" in joined:
        return "ImprovMX"
    return f"Custom/Self-hosted ({mx_hosts[0]})"


def _extract_domain_from_inputs(email: str = "", url: str = "") -> str:
    em = (email or "").strip().lower()
    if "@" in em:
        dom = em.split("@", 1)[1].strip().strip(".")
        if "." in dom:
            return dom
    u = (url or "").strip()
    if u:
        if not u.startswith(("http://", "https://")):
            u = "https://" + u
        host = (urlparse(u).hostname or "").lower().strip(".")
        for prefix in ("www.", "m.", "mobile."):
            if host.startswith(prefix):
                host = host[len(prefix):]
        if "." in host:
            return host
    return ""


async def run_domain_intel(
    email: str = "",
    url: str = "",
    log_cb: LogCallback = None,
) -> dict:
    """Zero-key DoH (MX/SPF/DMARC/BIMI/Bluesky DID), WebFinger & custom-domain RDAP lookup."""
    email = (email or "").strip()
    url = (url or "").strip()
    domain = _extract_domain_from_inputs(email=email, url=url)
    result: Dict[str, Any] = {
        "domain": domain,
        "is_free_provider": False,
        "findings": [],
        "domains": [],
        "timeline": [],
        "notes": [],
    }
    if not domain or domain in RESERVED_EMAIL_DOMAINS:
        await _log(log_cb, "[domain-intel] Skipped: no valid non-reserved email domain or URL provided.")
        return result

    is_free = domain in FREE_EMAIL_PROVIDERS
    result["is_free_provider"] = is_free
    if not is_free:
        result["domains"].append(domain)

    await _log(
        log_cb,
        f"[domain-intel] Probing '{domain}' ({'free email provider — RDAP skipped' if is_free else 'custom domain — full DoH + WebFinger + RDAP'})...",
    )

    mx_hosts: List[str] = []
    spf_record = ""
    saas_verifications: List[str] = []
    dmarc_policy = ""
    dmarc_rua = ""
    bimi_logo = ""
    atproto_did = ""

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(10.0, connect=6.0),
        follow_redirects=True,
        headers={"User-Agent": DEFAULT_UA},
    ) as client:

        async def _doh_query(name: str, qtype: str) -> List[str]:
            try:
                resp = await client.get(
                    "https://dns.google/resolve",
                    params={"name": name, "type": qtype},
                )
                if resp.status_code != 200:
                    return []
                data = resp.json() if resp.text else {}
                answers = data.get("Answer") or []
                return [str(a.get("data") or "").strip().strip('"') for a in answers if isinstance(a, dict) and a.get("data")]
            except Exception:
                return []

        async def _query_mx() -> None:
            nonlocal mx_hosts
            rows = await _doh_query(domain, "MX")
            parsed_mx = []
            for r in rows:
                parts = r.split()
                host = (parts[-1] if parts else r).rstrip(".").lower()
                if host and "." in host:
                    parsed_mx.append(host)
            mx_hosts = _dedup_preserve(parsed_mx)
            await _log(log_cb, f"[domain-intel] DoH MX ({domain}): {len(mx_hosts)} record(s) -> {_classify_mail_provider(mx_hosts)}")

        async def _query_txt() -> None:
            nonlocal spf_record, saas_verifications
            rows = await _doh_query(domain, "TXT")
            verif_prefixes = (
                ("google-site-verification=", "Google"),
                ("keybase-site-verification=", "Keybase"),
                ("stripe-verification=", "Stripe"),
                ("apple-domain-verification=", "Apple"),
                ("facebook-domain-verification=", "Meta/Facebook"),
                ("atlassian-domain-verification=", "Atlassian"),
                ("ms=", "Microsoft 365"),
                ("protonmail-verification=", "Proton"),
                ("fastmail-verification=", "Fastmail"),
                ("docusign=", "DocuSign"),
            )
            found_saas: List[str] = []
            for r in rows:
                r_low = r.lower()
                if r_low.startswith("v=spf1") and not spf_record:
                    spf_record = r[:140]
                for pref, label in verif_prefixes:
                    if pref in r_low:
                        found_saas.append(label)
            saas_verifications = _dedup_preserve(found_saas)
            await _log(log_cb, f"[domain-intel] DoH TXT ({domain}): SPF={'yes' if spf_record else 'no'}, SaaS tokens={len(saas_verifications)}")

        async def _query_dmarc() -> None:
            nonlocal dmarc_policy, dmarc_rua
            rows = await _doh_query(f"_dmarc.{domain}", "TXT")
            for r in rows:
                if "v=dmarc1" in r.lower():
                    pm = re.search(r"\bp=([a-zA-Z]+)", r)
                    if pm:
                        dmarc_policy = pm.group(1).lower()
                    rm = re.search(r"\brua=([^;\s]+)", r)
                    if rm:
                        dmarc_rua = rm.group(1).strip()
                    break
            await _log(log_cb, f"[domain-intel] DoH DMARC ({domain}): p={dmarc_policy or 'none'}")

        async def _query_bimi() -> None:
            nonlocal bimi_logo
            rows = await _doh_query(f"default._bimi.{domain}", "TXT")
            for r in rows:
                if "v=bimi1" in r.lower():
                    lm = re.search(r"\bl=(https?://[^;\s]+)", r)
                    if lm:
                        bimi_logo = lm.group(1).strip()
                        await _log(log_cb, f"[domain-intel] DoH BIMI ({domain}): brand logo found ({bimi_logo})")
                    break

        async def _query_atproto() -> None:
            nonlocal atproto_did
            if is_free:
                return
            rows = await _doh_query(f"_atproto.{domain}", "TXT")
            for r in rows:
                dm = re.search(r"did=(did:[a-z0-9:._\-]+)", r, re.I)
                if dm:
                    atproto_did = dm.group(1).strip()
                    bsky_avatar = ""
                    bsky_dname = ""
                    try:
                        bresp = await client.get(
                            "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile",
                            params={"actor": domain},
                            timeout=httpx.Timeout(5.0, connect=3.0),
                        )
                        if bresp.status_code == 200:
                            bdata = bresp.json()
                            if isinstance(bdata, dict):
                                bsky_avatar = str(bdata.get("avatar") or "").strip()
                                bsky_dname = str(bdata.get("displayName") or "").strip()
                    except Exception:
                        pass
                    meta_parts = [f"DNS _atproto.{domain} confirms Bluesky ownership ({atproto_did})"]
                    if bsky_dname:
                        meta_parts.insert(0, f"Name: {bsky_dname}")
                    result["findings"].append({
                        "platform": "Bluesky (Custom Domain DID)",
                        "handle": domain,
                        "url": f"https://bsky.app/profile/{domain}",
                        "metadata": " | ".join(meta_parts),
                        "confidence": "Confirmed",
                        "source": "domain-intel",
                        "category": "Social",
                        "avatar_url": bsky_avatar,
                    })
                    await _log(log_cb, f"[domain-intel] DoH _atproto ({domain}): Confirmed Bluesky DID {atproto_did}")
                    break

        async def _query_webfinger() -> None:
            if not email or "@" not in email:
                return
            wf_url = f"https://{domain}/.well-known/webfinger?resource=acct:{quote(email, safe='@')}"
            try:
                resp = await client.get(
                    wf_url,
                    headers={"Accept": "application/jrd+json, application/json", "User-Agent": DEFAULT_UA},
                    timeout=httpx.Timeout(6.0, connect=4.0),
                )
                if resp.status_code != 200:
                    await _log(log_cb, f"[domain-intel] WebFinger ({domain}): HTTP {resp.status_code}")
                    return
                ctype = (resp.headers.get("content-type") or "").lower()
                if "json" not in ctype and not resp.text.lstrip().startswith("{"):
                    return
                data = resp.json()
                if not isinstance(data, dict) or not (data.get("subject") or data.get("links")):
                    return

                subject = str(data.get("subject") or f"acct:{email}").strip()
                aliases = [str(a).strip() for a in (data.get("aliases") or []) if a]
                profile_page = ""
                for lnk in (data.get("links") or []):
                    if isinstance(lnk, dict) and lnk.get("rel") == "http://webfinger.net/rel/profile-page" and lnk.get("href"):
                        profile_page = str(lnk["href"]).strip()
                        break

                # Verify clickable profile-page URL returns HTTP 200 HTML; otherwise omit URL to avoid broken links
                clickable_url = ""
                if profile_page.startswith(("http://", "https://")):
                    try:
                        p_resp = await client.get(profile_page, timeout=httpx.Timeout(5.0, connect=3.0))
                        if p_resp.status_code == 200 and "text/html" in (p_resp.headers.get("content-type") or "").lower():
                            clickable_url = profile_page
                    except Exception:
                        clickable_url = ""

                meta_parts = [f"Subject: {subject}"]
                if profile_page:
                    meta_parts.append(f"Profile: {profile_page}")
                if aliases:
                    meta_parts.append(f"Aliases: {', '.join(aliases[:3])}")

                result["findings"].append({
                    "platform": "WebFinger / Fediverse",
                    "handle": email,
                    "url": clickable_url,
                    "metadata": " | ".join(meta_parts),
                    "confidence": "Confirmed",
                    "source": "domain-intel",
                    "category": "Social",
                })
                await _log(log_cb, f"[domain-intel] WebFinger ({domain}): Confirmed Fediverse/identity record ({subject})")
            except Exception as exc:
                await _log(log_cb, f"[domain-intel] WebFinger ({domain}): skipped ({type(exc).__name__})")

        async def _query_rdap() -> None:
            if is_free:
                return
            try:
                resp = await client.get(
                    f"https://rdap.org/domain/{quote(domain, safe='')}",
                    headers={"Accept": "application/rdap+json, application/json", "User-Agent": POLITE_UA},
                )
                if resp.status_code != 200:
                    await _log(log_cb, f"[domain-intel] RDAP ({domain}): HTTP {resp.status_code}")
                    return
                data = resp.json() if resp.text else {}
                if not isinstance(data, dict):
                    return

                reg_date = ""
                exp_date = ""
                for ev in (data.get("events") or []):
                    if not isinstance(ev, dict):
                        continue
                    act = str(ev.get("eventAction") or "").lower()
                    dt = _iso_to_date(ev.get("eventDate"))
                    if act == "registration" and dt:
                        reg_date = dt
                    elif act == "expiration" and dt:
                        exp_date = dt

                registrar = ""
                for ent in (data.get("entities") or []):
                    if not isinstance(ent, dict):
                        continue
                    roles = [str(r).lower() for r in (ent.get("roles") or [])]
                    if "registrar" in roles:
                        vcard = ent.get("vcardArray")
                        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                            for prop in vcard[1]:
                                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                                    registrar = str(prop[3]).strip()
                                    break
                        if not registrar and ent.get("handle"):
                            registrar = str(ent["handle"]).strip()
                        if registrar:
                            break

                ns_list = [
                    str(ns.get("ldhName") or "").lower().rstrip(".")
                    for ns in (data.get("nameservers") or [])
                    if isinstance(ns, dict) and ns.get("ldhName")
                ][:4]
                statuses = [str(s) for s in (data.get("status") or []) if s][:3]

                if reg_date:
                    result["timeline"].append({
                        "date": reg_date,
                        "event": f"Custom domain '{domain}' registered (RDAP" + (f", {registrar}" if registrar else "") + ")",
                    })

                meta_parts = []
                if registrar:
                    meta_parts.append(f"Registrar: {registrar}")
                if reg_date:
                    meta_parts.append(f"Registered: {reg_date}")
                if exp_date:
                    meta_parts.append(f"Expires: {exp_date}")
                if ns_list:
                    meta_parts.append(f"NS: {', '.join(ns_list[:2])}")
                if statuses:
                    meta_parts.append(f"Status: {', '.join(statuses[:2])}")

                result["findings"].append({
                    "platform": "Domain RDAP / WHOIS",
                    "handle": domain,
                    "url": f"https://www.whois.com/whois/{quote(domain, safe='')}",
                    "metadata": " | ".join(meta_parts) or f"RDAP record confirmed for {domain}",
                    "confidence": "Confirmed",
                    "source": "domain-intel",
                    "category": "Domain/DNS",
                })
                await _log(log_cb, f"[domain-intel] RDAP ({domain}): registrar={registrar or 'unknown'}, registered={reg_date or 'unknown'}")
            except Exception as exc:
                await _log(log_cb, f"[domain-intel] RDAP ({domain}) error: {type(exc).__name__}: {exc}")

        await asyncio.gather(
            _query_mx(),
            _query_txt(),
            _query_dmarc(),
            _query_bimi(),
            _query_atproto(),
            _query_webfinger(),
            _query_rdap(),
            return_exceptions=True,
        )

    # Emit consolidated DNS / Mail Posture finding (url="" so no broken link)
    if mx_hosts or spf_record or dmarc_policy or bimi_logo or saas_verifications:
        provider = _classify_mail_provider(mx_hosts)
        meta_parts = [f"Mail Host: {provider}"]
        if mx_hosts:
            meta_parts.append(f"MX: {', '.join(mx_hosts[:2])}")
        meta_parts.append(f"SPF: {'present' if spf_record else 'none'}")
        meta_parts.append(f"DMARC: {dmarc_policy or 'none'}" + (f" ({dmarc_rua[:45]})" if dmarc_rua else ""))
        if bimi_logo:
            meta_parts.append(f"BIMI Logo: {bimi_logo}")
        if saas_verifications:
            meta_parts.append(f"Verified SaaS: {', '.join(saas_verifications[:5])}")

        result["findings"].insert(0, {
            "platform": "DNS Mail & Auth Posture",
            "handle": domain,
            "url": "",
            "metadata": " | ".join(meta_parts),
            "confidence": "Confirmed",
            "source": "domain-intel",
            "category": "Domain/DNS",
        })

    result["timeline"] = _dedup_timeline(result["timeline"])
    result["notes"] = _dedup_preserve(result["notes"])
    await _log(log_cb, f"[domain-intel] Done: {len(result['findings'])} finding(s) for '{domain}'.")
    return result


# ---------------------------------------------------------------------------
# 8. Avatar Perceptual Hash (64-bit dHash) Cross-Platform Matcher
# ---------------------------------------------------------------------------

_DHASH_DEFAULT_AVATAR_PATTERNS = (
    "logo-og",
    "default_open_graph",
    "default_group",
    "favicon",
    "default_avatar",
    "default-avatar",
    "og-image",
    "og_image",
    "placeholder",
    "no-image",
    "no_image",
    "static/images/logo",
    "apple-touch-icon",
    "blank_avatar",
    "mystery-man",
    "default_profile",
    "missing.png",
)


def _rewrite_gravatar_404(url: str) -> str:
    """Force d=404 on Gravatar avatar URLs so generic identicons are never hashed."""
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if "gravatar.com" in host and "/avatar/" in (parsed.path or "").lower():
            qs = parse_qs(parsed.query, keep_blank_values=True)
            qs["d"] = ["404"]
            new_query = urlencode(qs, doseq=True)
            return urlunparse(parsed._replace(query=new_query))
    except Exception:
        pass
    return url


def compute_image_dhash(img_bytes: bytes) -> Optional[int]:
    """Compute a 64-bit horizontal difference hash (dHash) using Pillow (graceful fallback if missing)."""
    if not img_bytes or len(img_bytes) > 2 * 1024 * 1024:
        return None
    try:
        from PIL import Image
    except ImportError:
        return None
    try:
        with Image.open(io.BytesIO(img_bytes)) as im:
            gray = im.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
            px = gray.tobytes()
        if len(px) != 72:
            return None
        bits = 0
        for r in range(8):
            row_off = r * 9
            for c in range(8):
                bits = (bits << 1) | (1 if px[row_off + c] > px[row_off + c + 1] else 0)
        # Discard flat / blank / low-entropy images
        pop = bits.bit_count()
        if pop <= 4 or pop >= 60:
            return None
        return bits
    except Exception:
        return None


def dhash_hamming_distance(h1: int, h2: int) -> int:
    return (h1 ^ h2).bit_count()


async def fetch_avatar_dhashes(
    avatar_urls: List[str],
    timeout: float = 5.0,
    max_avatars: int = 8,
) -> Dict[str, int]:
    """Fetch up to max_avatars unique image URLs concurrently and return {orig_url: dhash_int}."""
    try:
        import PIL.Image  # noqa: F401
    except ImportError:
        return {}

    unique_urls: List[str] = []
    seen = set()
    for raw in avatar_urls:
        u = (raw or "").strip()
        if not u.startswith(("http://", "https://")):
            continue
        low = u.lower()
        if any(pat in low for pat in _DHASH_DEFAULT_AVATAR_PATTERNS):
            continue
        if low.endswith(".svg"):
            continue
        if low not in seen:
            seen.add(low)
            unique_urls.append(u)
            if len(unique_urls) >= max_avatars:
                break

    if not unique_urls:
        return {}

    results: Dict[str, int] = {}
    sem = asyncio.Semaphore(4)

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(timeout, connect=min(4.0, timeout)),
        follow_redirects=True,
        headers={"User-Agent": DEFAULT_UA},
    ) as client:

        async def _fetch_one(orig_url: str) -> None:
            req_url = _rewrite_gravatar_404(orig_url)
            async with sem:
                try:
                    resp = await client.get(req_url)
                    if resp.status_code != 200:
                        return
                    ctype = (resp.headers.get("content-type") or "").lower()
                    if not ctype.startswith("image/") or "svg" in ctype:
                        return
                    content = resp.content
                    if not content or len(content) > 2 * 1024 * 1024:
                        return
                    h = compute_image_dhash(content)
                    if h is not None:
                        results[orig_url] = h
                except Exception:
                    return

        await asyncio.gather(*(_fetch_one(u) for u in unique_urls), return_exceptions=True)

    return results


# ---------------------------------------------------------------------------
# 9. Strict URL & Profile Validator (No 20-URL cap)
# ---------------------------------------------------------------------------

def _is_direct_api_backed_url(url: str, source: str = "", confidence: str = "") -> bool:
    """Return True only for direct confirmed API-backed links that do not require HTML scraping."""
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()
    except Exception:
        return False

    if host in ("wa.me", "t.me") or host.endswith(".gravatar.com") or host == "gravatar.com":
        return True
    if host == "web.archive.org":
        return True
    if host == "npiregistry.cms.hhs.gov" and "/provider-view/" in path:
        return True
    if host in ("fec.gov", "www.fec.gov", "wikidata.org", "www.wikidata.org", "orcid.org", "www.orcid.org", "openalex.org", "www.openalex.org", "sec.gov", "www.sec.gov"):
        return True
    if host == "en.wikipedia.org" and "/wiki/" in path and "public-records" in source:
        return True
    if host == "github.com" and ("/commit/" in path or "/blob/" in path):
        return True
    if source == "pgp-keyservers" and confidence == "Confirmed" and host in (
        "keyserver.ubuntu.com",
        "api.protonmail.ch",
        "keys.openpgp.org",
    ):
        return True
    return False


def _is_api_or_non_html_url(url: str) -> bool:
    low = (url or "").lower()
    parsed = urlparse(low)
    path = parsed.path or ""
    if path.endswith(".json"):
        return True
    for seg in API_OR_NON_HTML_URL_SEGMENTS:
        if seg in low:
            return True
    return False


def _is_login_or_error_redirect(orig_url: str, final_url: str) -> bool:
    orig_path = urlparse(orig_url).path.strip("/").lower()
    final_path = urlparse(final_url).path.lower()
    final_stripped = final_path.strip("/")

    if orig_path and not final_stripped:
        return True
    for seg in LOGIN_REDIRECT_SEGMENTS:
        if final_path == seg or final_path.startswith(seg + "/") or seg in final_path:
            if seg in ("/404", "/.stile/challenge") or seg not in urlparse(orig_url).path.lower():
                return True
    return False


def _extract_title(body: str) -> str:
    m = TITLE_RE.search((body or "")[:65536])
    if not m:
        return ""
    return re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()


_SCRIPT_STYLE_RE = re.compile(r"<(script|style|noscript)[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)


def _visible_text_lower(body: str) -> str:
    cleaned = _SCRIPT_STYLE_RE.sub(" ", body or "")
    cleaned = HTML_TAG_RE.sub(" ", cleaned)
    return re.sub(r"\s+", " ", html.unescape(cleaned)).strip().lower()


def _detect_soft404_or_challenge(body: str) -> bool:
    snippet = (body or "")[:65536]
    title = _extract_title(snippet)
    if not title:
        return True
    title_low = title.lower()
    if title_low in SOFT404_EXACT_TITLES:
        return True
    if any(phrase in title_low for phrase in SOFT404_TITLE_PHRASES):
        return True
    low_body = snippet.lower()
    if any(phrase in low_body for phrase in SOFT404_BODY_PHRASES):
        return True
    return False


async def validate_finding_urls(
    findings: list[dict],
    seeds_map: Optional[Dict[str, Any]] = None,
) -> Tuple[list[dict], int]:
    """Strictly validate ALL clickable URLs concurrently (no cap), dropping dead/WAF/SPA/truncated links."""
    if not findings:
        return [], 0

    seeds = seeds_map or {}
    seed_username = str(seeds.get("username") or "").strip()
    seed_email = str(seeds.get("email") or "").strip()
    seed_full_name = str(seeds.get("full_name") or "").strip()
    if not seed_full_name and seed_email:
        seed_full_name = infer_name_from_email(seed_email)
    first_name, last_name = _split_full_name(seed_full_name)

    candidate_indices: List[int] = []
    drop_indices = set()

    for idx, f in enumerate(findings):
        if not isinstance(f, dict):
            continue
        url = str(f.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            continue
        src = str(f.get("source") or "").lower()
        conf = str(f.get("confidence") or "")
        if _is_direct_api_backed_url(url, source=src, confidence=conf):
            f["verified_http"] = True
            continue
        if _is_api_or_non_html_url(url):
            f["verified_http"] = False
            drop_indices.add(idx)
            continue
        candidate_indices.append(idx)

    if candidate_indices:
        sem = asyncio.Semaphore(12)

        async with httpx.AsyncClient(
            timeout=httpx.Timeout(8.0, connect=5.0),
            follow_redirects=True,
            headers={
                "User-Agent": DEFAULT_UA,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
            },
        ) as client:

            async def _check_one(idx: int) -> None:
                f = findings[idx]
                url = str(f.get("url") or "").strip()
                src = str(f.get("source") or "").lower()
                handle = str(f.get("handle") or seed_username or "").strip()

                async with sem:
                    try:
                        resp = await client.get(url)
                        final_url = str(resp.url)
                        status = resp.status_code

                        # Rule 1: Hard-drop any status != 200 (202 WAF, 403 CF, 404, 429, 5xx)
                        if status != 200:
                            f["verified_http"] = False
                            drop_indices.add(idx)
                            return

                        # Rule 2: Hard-drop API/non-HTML URLs or non-text/html responses
                        if _is_api_or_non_html_url(final_url):
                            f["verified_http"] = False
                            drop_indices.add(idx)
                            return
                        ctype = (resp.headers.get("content-type") or "").lower()
                        if "text/html" not in ctype and "application/xhtml+xml" not in ctype:
                            f["verified_http"] = False
                            drop_indices.add(idx)
                            return

                        # Rule 3: Hard-drop redirects to /, /404, /login, /signin, /signup, /.stile/challenge
                        if _is_login_or_error_redirect(url, final_url):
                            f["verified_http"] = False
                            drop_indices.add(idx)
                            return

                        body = resp.text[:65536]

                        # Rule 4: Hard-drop empty titles, bot-challenge titles, soft-404s, bare brand SPA shells
                        if _detect_soft404_or_challenge(body):
                            f["verified_http"] = False
                            drop_indices.add(idx)
                            return

                        # Rule 5: Anchor / handle verification for username-derived findings
                        if src in USERNAME_SCANNER_SOURCES and handle and "@" not in handle:
                            h_low = handle.lower()
                            parsed_final = urlparse(final_url)
                            final_path_and_host = unquote(
                                f"{parsed_final.hostname or ''}{parsed_final.path or ''}"
                            ).lower()
                            if h_low not in final_path_and_host:
                                f["verified_http"] = False
                                drop_indices.add(idx)
                                return

                            title_low = _extract_title(body).lower()
                            visible_low = _visible_text_lower(body)
                            if h_low not in title_low and h_low not in visible_low:
                                f["verified_http"] = False
                                drop_indices.add(idx)
                                return

                        f["verified_http"] = True
                    except Exception:
                        # Rule 1: Hard-drop TLS/network errors and timeouts
                        f["verified_http"] = False
                        drop_indices.add(idx)

            await asyncio.gather(*(_check_one(i) for i in candidate_indices), return_exceptions=True)

    valid_findings = [f for idx, f in enumerate(findings) if idx not in drop_indices]
    return valid_findings, len(drop_indices)


async def verify_soft404_candidates(findings: list[dict], username: str) -> list[dict]:
    """Backward-compatible alias delegating to validate_finding_urls."""
    valid_findings, _ = await validate_finding_urls(findings, {"username": username})
    return valid_findings
