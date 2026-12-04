import csv
import difflib
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


CATEGORY_MAP = {
    "github": "Developer",
    "gitlab": "Developer",
    "bitbucket": "Developer",
    "stackoverflow": "Developer",
    "npm": "Developer",
    "pypi": "Developer",
    "replit": "Developer",
    "dev.to": "Developer",
    "hackernews": "Developer",
    "hacker news": "Developer",
    "keybase": "Crypto/PGP",
    "pgp": "Crypto/PGP",
    "openpgp": "Crypto/PGP",
    "ubuntu hkp": "Crypto/PGP",
    "proton": "Crypto/PGP",
    "twitter": "Social",
    "x.com": "Social",
    "instagram": "Social",
    "facebook": "Social",
    "tiktok": "Social",
    "reddit": "Social",
    "linkedin": "Social",
    "mastodon": "Social",
    "bluesky": "Social",
    "bsky": "Social",
    "pinterest": "Social",
    "snapchat": "Social",
    "gravatar": "Social",
    "youtube": "Media",
    "twitch": "Media",
    "spotify": "Media",
    "soundcloud": "Media",
    "vimeo": "Media",
    "flickr": "Media",
    "steam": "Gaming",
    "discord": "Gaming",
    "roblox": "Gaming",
    "xbox": "Gaming",
    "lichess": "Gaming",
    "chess.com": "Gaming",
    "google": "Google/Cloud",
    "gmail": "Google/Cloud",
    "wayback": "Archive",
    "exiftool": "Metadata",
    "h8mail": "Breach/Paste",
    "breach": "Breach/Paste",
    "hudson rock": "Breach/Paste",
    "cavalier": "Breach/Paste",
    "xposedornot": "Breach/Paste",
    "leakcheck": "Breach/Paste",
    "proxynova": "Breach/Paste",
    "comb": "Breach/Paste",
    "stealer": "Breach/Paste",
    "grep.app": "Developer",
    "openfec": "Public Records",
    "fec": "Public Records",
    "npi": "Public Records",
    "sec edgar": "Public Records",
    "edgar": "Public Records",
    "orcid": "Academic",
    "openalex": "Academic",
    "pubmed": "Academic",
    "crossref": "Academic",
    "wikidata": "Reference",
    "wikipedia": "Reference",
    "domain rdap": "Domain/DNS",
    "dns mail": "Domain/DNS",
    "whois": "Domain/DNS",
    "rdap": "Domain/DNS",
    "webfinger": "Social",
    "bimi": "Domain/DNS",
}

USER_SCANNER_FP_SITES = {
    "secretbenefits",
    "womanlog",
    "chaturbate",
}

BOILERPLATE_NAMES = {
    "closed user",
    "members",
    "unknown",
    "deleted user",
    "deleted",
    "anonymous",
    "user",
    "guest",
    "none",
    "n/a",
    "null",
    "filtered",
    "not found",
    "error",
    "profile",
    "account",
    "home",
    "login",
    "log in",
    "sign in",
    "sign up",
    "undefined",
    "default",
    "untitled",
    "page not found",
    "404",
}

DEFAULT_AVATAR_PATTERNS = (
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
    "mmcdn.com/images/logo",
    "chaturbate",
    "blank_avatar",
    "mystery-man",
    "default_profile",
)

GENERIC_BIO_PATTERNS = (
    "just another wordpress",
    "has discovered on pinterest",
    "is an artist on deviantart",
    "no registration required",
    "create an account or log in",
    "sign up for",
    "join facebook",
    "watch, upload and share videos",
    "the world's largest",
    "see photos and videos from",
    "log in to",
    "connect with friends",
    "sign in to",
    "make a free website",
    "page not found",
    "404 not found",
    "parece que esta página não existe",
)

SOFT404_DOMAINS = {
    "chaturbate.com",
}

SOFT404_TITLES = {
    "filtered",
    "dailymotion",
    "facebook",
    "facebook - log in or sign up",
    "log in or sign up",
    "sign in",
    "login",
    "sign up",
    "page not found",
    "404",
    "not found",
    "error",
    "account suspended",
    "user not found",
    "profile not found",
}

SOFT404_TITLE_SUBSTRINGS = (
    "parece que esta página não existe",
    "parece que esta pagina nao existe",
    "this page isn't available",
    "page isn't available",
    "sorry, this page",
    "doesn't exist",
    "does not exist",
    "couldn't find",
    "could not be found",
    "404 error",
    "404 not found",
    "page not found",
)

US_STATES = {
    "AL", "AK", "AZ", "AR", "CA", "CO", "CT", "DE", "FL", "GA",
    "HI", "ID", "IL", "IN", "IA", "KS", "KY", "LA", "ME", "MD",
    "MA", "MI", "MN", "MS", "MO", "MT", "NE", "NV", "NH", "NJ",
    "NM", "NY", "NC", "ND", "OH", "OK", "OR", "PA", "RI", "SC",
    "SD", "TN", "TX", "UT", "VT", "VA", "WA", "WV", "WI", "WY", "DC",
}


def _categorize(platform: str, raw_cat: str = "") -> str:
    low = f"{platform} {raw_cat}".lower()
    for key, cat in CATEGORY_MAP.items():
        if key in low:
            return cat
    return "Other"


def _safe_json_load(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None


def _extract_json_from_logs(logs: List[str]) -> Any:
    joined = "\n".join(logs)
    for start_char, end_char in [("{", "}"), ("[", "]")]:
        idx = joined.find(start_char)
        ridx = joined.rfind(end_char)
        if idx != -1 and ridx > idx:
            snippet = joined[idx : ridx + 1]
            try:
                return json.loads(snippet)
            except Exception:
                pass
    return None


def _as_bool(val: Any) -> Optional[bool]:
    if isinstance(val, bool):
        return val
    s = str(val or "").strip().lower()
    if s == "true":
        return True
    if s == "false":
        return False
    return None


def _domain_platform(url: str, fallback: str = "Social") -> str:
    if url and url.startswith(("http://", "https://")):
        host = (urlparse(url).netloc or "").lower().strip()
        for prefix in ("www.", "m.", "mobile."):
            if host.startswith(prefix):
                host = host[len(prefix):]
        if host:
            return host
    return fallback


def _is_valid_name(val: str) -> bool:
    v = (val or "").strip()
    if len(v) < 2 or len(v) > 80:
        return False
    low = v.lower()
    if low in BOILERPLATE_NAMES:
        return False
    if v.startswith(("http://", "https://")) or "@" in v:
        return False
    if re.fullmatch(r"[\d\W_]+", v):
        return False
    return True


def _is_valid_avatar(url: str) -> bool:
    u = (url or "").strip()
    if not u.startswith(("http://", "https://")):
        return False
    low = u.lower()
    return not any(pat in low for pat in DEFAULT_AVATAR_PATTERNS)


def _is_valid_bio(text: str) -> bool:
    t = re.sub(r"\s+", " ", (text or "")).strip()
    if len(t) < 12:
        return False
    if re.match(r"^https?://\S+$", t):
        return False
    low = t.lower()
    if any(pat in low for pat in GENERIC_BIO_PATTERNS):
        return False
    return True


def _clean_bio_snippet(text: str) -> str:
    t = re.sub(r"\s+", " ", (text or "")).strip()
    t = re.sub(r",?\s*image:\s*https?://\S+", "", t, flags=re.I).strip(" ,|")
    return t[:180]


def _extract_us_state(loc: str) -> str:
    if not loc:
        return ""
    tokens = re.findall(r"\b([A-Za-z]{2})\b", loc.upper())
    for tok in reversed(tokens):
        if tok in US_STATES:
            return tok
    return ""


def _norm_tokens(text: str) -> set:
    return {t for t in re.findall(r"[a-z0-9]+", (text or "").lower()) if len(t) >= 2}


def _name_similarity(a: str, b: str) -> float:
    na = " ".join(re.findall(r"[a-z0-9]+", (a or "").lower()))
    nb = " ".join(re.findall(r"[a-z0-9]+", (b or "").lower()))
    if not na or not nb:
        return 0.0
    if na == nb:
        return 1.0
    ta = set(na.split())
    tb = set(nb.split())
    overlap = len(ta & tb) / max(len(ta | tb), 1)
    seq = difflib.SequenceMatcher(None, na, nb).ratio()
    return max(overlap, seq)


def _location_match_signal(cand_loc: str, anchor_locs: List[str]) -> int:
    """Return +1 if candidate location matches an anchor location, -1 if clear conflict, 0 otherwise."""
    c = (cand_loc or "").strip()
    if not c or not anchor_locs:
        return 0
    c_tokens = _norm_tokens(c)
    c_state = _extract_us_state(c)
    any_anchor_state = False
    for aloc in anchor_locs:
        a_tokens = _norm_tokens(aloc)
        a_state = _extract_us_state(aloc)
        if a_state:
            any_anchor_state = True
        if c_state and a_state and c_state == a_state:
            return 1
        shared = {t for t in (c_tokens & a_tokens) if len(t) >= 3}
        if shared:
            return 1
    if c_state and any_anchor_state:
        return -1
    return 0


def _maigret_handle_matches(target_user: str, ids: Dict[str, Any], url: str) -> bool:
    """Reject Maigret hits that redirected to a different or truncated username (e.g. Codepen stripping .last)."""
    if not target_user:
        return True
    tu = target_user.strip().lstrip("@").lower()
    tu_compact = re.sub(r"[._\-]", "", tu)

    ids_user = str(ids.get("username") or "").strip().lstrip("@").lower()
    if ids_user:
        iu_compact = re.sub(r"[._\-]", "", ids_user)
        if ids_user != tu and iu_compact != tu_compact:
            return False

    # Check if dotted/underscored handle was silently truncated in URL path (e.g. first.last -> /first)
    if "." in tu and url:
        first_part = tu.split(".", 1)[0]
        path_lower = (urlparse(url).path or "").rstrip("/").lower()
        last_seg = path_lower.rsplit("/", 1)[-1].lstrip("@") if path_lower else ""
        if last_seg and last_seg == first_part and tu not in path_lower and tu_compact not in path_lower:
            return False
    return True


def _generate_handle_permutations(full_name: str, email: str, existing_username: str = "") -> List[str]:
    """Generate ranked handle pivot candidates from full_name and email local-part."""
    candidates: List[str] = []
    seen = {existing_username.strip().lstrip("@").lower()} if existing_username else set()

    def _add(h: str) -> None:
        h_clean = re.sub(r"[^a-z0-9._-]", "", (h or "").strip().lower())
        if len(h_clean) >= 3 and h_clean not in seen:
            seen.add(h_clean)
            candidates.append(h_clean)

    if email and "@" in email:
        local = email.split("@", 1)[0].strip().lower()
        _add(local)
        stripped = re.sub(r"\d+$", "", local).rstrip("._-")
        if stripped and stripped != local:
            _add(stripped)
        if "." in local:
            _add(local.replace(".", ""))
            _add(local.replace(".", "_"))

    parts = [re.sub(r"[^a-z0-9]", "", p.lower()) for p in (full_name or "").split() if p.strip()]
    parts = [p for p in parts if p]
    if len(parts) >= 2:
        first, last = parts[0], parts[-1]
        _add(f"{first}{last}")
        _add(f"{first}.{last}")
        _add(f"{first}_{last}")
        _add(f"{first[0]}{last}")
        _add(f"{first}{last[0]}")
        _add(f"{last}{first}")

    if existing_username:
        base = re.sub(r"\d+$", "", existing_username.strip().lstrip("@").lower()).rstrip("._-")
        if base and base != existing_username.strip().lstrip("@").lower():
            _add(base)

    return candidates[:6]


def _score_and_grade_findings(
    findings: List[Dict[str, Any]],
    seeds_map: Dict[str, str],
    anchor: Dict[str, Any],
) -> None:
    """Compute Identity Match Score (0-100) and match_reason on every finding and grade confidence."""
    username_seed = (seeds_map.get("username") or "").strip().lstrip("@").lower()
    email_seed = (seeds_map.get("email") or "").strip().lower()
    email_local = email_seed.split("@", 1)[0] if "@" in email_seed else ""

    anchor_names: List[str] = [n for n in anchor.get("names", []) if _is_valid_name(n)]
    anchor_locs: List[str] = [l for l in anchor.get("locations", []) if l]
    anchor_bios: List[str] = [b for b in anchor.get("bios", []) if b]
    anchor_avatars: set = {a.lower() for a in anchor.get("avatars", []) if _is_valid_avatar(a)}
    anchor_emails: set = {e.lower() for e in anchor.get("emails", []) if e}
    anchor_domains: set = {d.lower() for d in anchor.get("domains", []) if d}
    if email_seed:
        anchor_emails.add(email_seed)
        if "@" in email_seed:
            em_dom = email_seed.split("@", 1)[1].strip().lower()
            if em_dom and em_dom not in _CLUSTER_IGNORED_DOMAINS:
                anchor_domains.add(em_dom)

    # Derive fallback name tokens from dotted/underscored email local-part (e.g. jane.doe -> "jane doe")
    email_derived_name = ""
    if email_local and any(sep in email_local for sep in (".", "_", "-")):
        parts = [p for p in re.split(r"[._\-]+", re.sub(r"\d+$", "", email_local)) if len(p) >= 2]
        if len(parts) >= 2:
            email_derived_name = " ".join(parts[:2])

    # Count non-direct username hits to detect high-volume collision risk
    username_hit_count = sum(
        1 for f in findings if not f.get("_direct_proof") and not f.get("_is_public_record")
    )

    for f in findings:
        src = (f.get("source") or "").lower()
        meta = f.get("metadata") or ""
        extra = f.get("_extra") or {}
        reasons: List[str] = []

        # 1. Direct cryptographic / email / phone / archive / breach proof
        if f.get("_direct_proof"):
            if any(k in src for k in ("pgp", "keybase")):
                score = 98
                reason = "Cryptographic PGP/Keybase proof"
            elif any(k in src for k in ("gravatar", "ghunt", "github-patch")):
                score = 95
                reason = "Direct email-linked profile proof"
            elif any(k in src for k in ("holehe", "user-scanner", "socialscan")):
                score = 92
                reason = "Direct email account registration"
            elif any(k in src for k in ("breach-exposure", "h8mail", "rich-profiles")):
                score = 90
                reason = "Direct email/exposure proof"
            elif any(k in src for k in ("phone-recon", "phoneinfoga", "ignorant")):
                score = 92
                reason = "Direct phone carrier/account proof"
            elif "domain-intel" in src:
                score = 94
                reason = "Direct DNS/RDAP/WebFinger domain proof"
            else:
                score = 88
                reason = "Direct URL/artifact extraction"
            f["match_score"] = score
            f["match_reason"] = reason
            f["confidence"] = "Confirmed"
            continue

        # 2. Public Records (FEC / NPI / SEC / ORCID / OpenAlex / Wikidata)
        if f.get("_is_public_record"):
            score = 32
            cand_name = extra.get("display_name") or f.get("handle") or ""
            cand_loc = extra.get("location") or ""
            best_name_sim = max((_name_similarity(cand_name, an) for an in anchor_names), default=0.0)
            if best_name_sim >= 0.85:
                score += 25
                reasons.append("exact name match")
            elif best_name_sim >= 0.60:
                score += 12
                reasons.append("partial name match")

            loc_sig = _location_match_signal(cand_loc or meta, anchor_locs)
            if loc_sig == 1:
                score += 25
                reasons.append("location match")
            elif loc_sig == -1:
                score -= 20
                reasons.append("conflicting state/location")

            if any(em in meta.lower() for em in anchor_emails):
                score += 40
                reasons.append("email match")

            score = max(5, min(100, score))
            f["match_score"] = score
            f["match_reason"] = ", ".join(reasons) if reasons else "Name-only public record"
            f["confidence"] = "Confirmed" if score >= 75 else ("Corroborated" if score >= 40 else "Unverified")
            continue

        # 2b. Web People Search (DuckDuckGo / Yahoo HTML)
        if f.get("_is_web_search"):
            score = 35
            cand_name = extra.get("display_name") or f.get("handle") or ""
            cand_text = f"{f.get('platform', '')} {cand_name} {meta} {f.get('url', '')}".lower()

            if anchor_emails and any(em in cand_text for em in anchor_emails):
                score += 45
                reasons.append("email match in web result")

            compare_names = list(anchor_names)
            if email_derived_name and email_derived_name not in [n.lower() for n in compare_names]:
                compare_names.append(email_derived_name)

            best_name_sim = max((_name_similarity(cand_name, an) for an in compare_names), default=0.0)
            if best_name_sim >= 0.85 or any(an.lower() in cand_text for an in compare_names if " " in an):
                score += 22
                reasons.append("full name match")
            elif best_name_sim >= 0.55:
                score += 10
                reasons.append("partial name match")

            loc_sig = _location_match_signal(extra.get("location") or meta, anchor_locs)
            if loc_sig == 1:
                score += 20
                reasons.append("location match")
            elif loc_sig == -1:
                score -= 10
                reasons.append("conflicting state/location")

            if f.get("confidence") == "Corroborated" and score < 45:
                score = 48
                if "location match" not in reasons:
                    reasons.append("web search corroboration")

            score = max(5, min(100, score))
            f["match_score"] = score
            f["match_reason"] = ", ".join(reasons) if reasons else "Web people search result"
            f["confidence"] = "Confirmed" if score >= 75 else ("Corroborated" if score >= 40 else "Unverified")
            continue

        # 3. Username / profile hits
        score = 20
        has_anchor_corroboration = False

        cand_name = (extra.get("display_name") or "").strip()
        cand_bio = (extra.get("bio") or "").strip()
        cand_loc = (extra.get("location") or "").strip()
        cand_avatar = (extra.get("avatar") or "").strip()
        cand_url = (extra.get("external_url") or "").strip()
        cand_text = f"{cand_name} {cand_bio} {cand_url} {meta}".lower()

        # Email match inside profile/bio/metadata
        if anchor_emails and any(em in cand_text for em in anchor_emails):
            score += 70
            has_anchor_corroboration = True
            reasons.append("email match in profile")

        # Custom domain match inside profile/bio/blog/metadata
        if anchor_domains and any(dom in cand_text for dom in anchor_domains):
            score += 35
            has_anchor_corroboration = True
            reasons.append("custom domain match")

        # Display name match against anchor names (or email-derived name)
        compare_names = list(anchor_names)
        if email_derived_name and email_derived_name not in [n.lower() for n in compare_names]:
            compare_names.append(email_derived_name)

        if cand_name and _is_valid_name(cand_name) and compare_names:
            best_sim = max((_name_similarity(cand_name, an) for an in compare_names), default=0.0)
            if best_sim >= 0.82:
                score += 35
                has_anchor_corroboration = True
                reasons.append("name matches anchor")
            elif best_sim >= 0.55:
                score += 18
                has_anchor_corroboration = True
                reasons.append("partial name match")
            elif anchor_names and " " in cand_name and best_sim < 0.25:
                score -= 30
                reasons.append("conflicting real name")

        # Location match against anchor locations (never site HQ country)
        if cand_loc and anchor_locs:
            loc_sig = _location_match_signal(cand_loc, anchor_locs)
            if loc_sig == 1:
                score += 20
                has_anchor_corroboration = True
                reasons.append("location match")
            elif loc_sig == -1:
                score -= 15
                reasons.append("conflicting location")

        # Avatar match against known anchor avatars
        if cand_avatar and _is_valid_avatar(cand_avatar) and cand_avatar.lower() in anchor_avatars:
            score += 35
            has_anchor_corroboration = True
            reasons.append("matching avatar")

        # Bio / URL cross-reference against anchor bios or personal domain
        if cand_bio and anchor_bios:
            c_toks = _norm_tokens(cand_bio)
            best_bio_ov = 0.0
            for ab in anchor_bios:
                a_toks = _norm_tokens(ab)
                if c_toks and a_toks:
                    ov = len(c_toks & a_toks) / max(min(len(c_toks), len(a_toks)), 1)
                    best_bio_ov = max(best_bio_ov, ov)
            if best_bio_ov >= 0.35:
                score += 25
                has_anchor_corroboration = True
                reasons.append("bio overlap with anchor")

        # Rich non-boilerplate profile metadata bonus (doesn't alone promote to Corroborated)
        if not has_anchor_corroboration and ((cand_name and _is_valid_name(cand_name)) or (cand_bio and _is_valid_bio(cand_bio))):
            score += 10
            reasons.append("profile metadata present")

        # Handle-rarity / high-volume collision penalty
        if not has_anchor_corroboration:
            if (username_seed and len(username_seed) <= 5) or username_hit_count > 25:
                score -= 15
                reasons.append("handle collision risk")

        score = max(5, min(100, score))
        f["match_score"] = score
        f["match_reason"] = ", ".join(reasons) if reasons else "Username-only URL match"
        f["confidence"] = "Confirmed" if score >= 75 else ("Corroborated" if score >= 40 else "Unverified")


def parse_session_findings(session: Dict[str, Any], keep_private: bool = False) -> Dict[str, Any]:
    session_dir = Path(session["dir"])
    seed_type = session["seed_type"]
    seed_value = session["seed_value"]
    tools = session["tools"]

    seeds_map = session.get("seeds") or {seed_type: seed_value}
    username_seed = (seeds_map.get("username") or (seed_value if seed_type == "username" else "")).strip().lstrip("@")
    email_seed = (seeds_map.get("email") or (seed_value if seed_type == "email" else "")).strip()
    phone_seed = (seeds_map.get("phone") or (seed_value if seed_type == "phone" else "")).strip()
    full_name_seed = (seeds_map.get("full_name") or (seed_value if seed_type == "full_name" else "")).strip()
    location_seed = (seeds_map.get("location") or "").strip()

    findings: List[Dict[str, Any]] = []
    timeline: List[Dict[str, str]] = []
    notes: List[str] = []
    discovered_urls: List[str] = []

    # Confirmed anchor accumulators (seeded by user + high-trust connectors)
    anchor_names: List[str] = []
    anchor_locations: List[str] = []
    anchor_bios: List[str] = []
    anchor_avatars: List[str] = []
    anchor_emails: List[str] = []

    def _add_unique(lst: List[str], val: str, limit: int = 12) -> None:
        v = (val or "").strip()
        if v and v not in lst and len(lst) < limit:
            lst.append(v)

    if full_name_seed:
        _add_unique(anchor_names, full_name_seed)
    if location_seed:
        _add_unique(anchor_locations, location_seed)
    if email_seed:
        _add_unique(anchor_emails, email_seed)

    filtered_fp_count = 0

    # 1. user-scanner (fixed list schema + FP module filter)
    us_state = tools.get("user-scanner", {})
    if us_state.get("status") == "completed":
        us_file = session_dir / "user-scanner.json"
        data = _safe_json_load(us_file) if us_file.exists() else _extract_json_from_logs(us_state.get("logs", []))
        us_is_email = bool(email_seed)
        us_handle = email_seed if us_is_email else (username_seed or seed_value)
        us_items: List[Dict[str, Any]] = []
        if isinstance(data, list):
            us_items = [x for x in data if isinstance(x, dict)]
        elif isinstance(data, dict):
            raw_res = data.get("results") or data.get("found") or []
            if isinstance(raw_res, list):
                us_items = [x for x in raw_res if isinstance(x, dict)]

        for item in us_items:
            status_low = str(item.get("status", "")).strip().lower()
            is_hit = status_low in ("registered", "found", "taken", "exists", "true", "200") or item.get("found") is True
            if not is_hit:
                continue
            plat = str(item.get("site_name") or item.get("platform") or item.get("site") or item.get("module") or "Unknown").strip()
            if plat.lower() in USER_SCANNER_FP_SITES:
                filtered_fp_count += 1
                continue
            url = str(item.get("url") or "").strip()
            cat_raw = str(item.get("category") or "").strip()
            findings.append({
                "platform": plat,
                "handle": us_handle,
                "url": url,
                "metadata": f"Category: {cat_raw}" if cat_raw else "Account registered",
                "confidence": "Confirmed" if us_is_email else "Unverified",
                "source": "user-scanner",
                "category": _categorize(plat, cat_raw),
                "_direct_proof": us_is_email,
            })

    # 2. holehe (fixed parsed_csv flag + legend-line skip)
    ho_state = tools.get("holehe", {})
    if ho_state.get("status") == "completed":
        csv_files = list(session_dir.glob("holehe_*.csv"))
        parsed_csv = False
        ho_handle = email_seed or seed_value
        for cf in csv_files:
            try:
                with cf.open("r", encoding="utf-8", errors="replace") as f:
                    reader = csv.DictReader(f)
                    rows = list(reader)
                    parsed_csv = True
                    for row in rows:
                        if str(row.get("exists", "")).strip().lower() == "true":
                            plat = (row.get("name") or row.get("domain") or "Unknown").strip()
                            meta_parts = []
                            if row.get("emailrecovery"):
                                meta_parts.append(f"Recovery: {row['emailrecovery']}")
                            if row.get("phoneNumber"):
                                meta_parts.append(f"Phone: {row['phoneNumber']}")
                            findings.append({
                                "platform": plat,
                                "handle": ho_handle,
                                "url": f"https://{row.get('domain', '')}" if row.get("domain") else "",
                                "metadata": ", ".join(meta_parts) or "Email registered",
                                "confidence": "Confirmed",
                                "source": "holehe",
                                "category": _categorize(plat),
                                "_direct_proof": True,
                            })
            except Exception:
                pass
        if not parsed_csv:
            for line in ho_state.get("logs", []):
                sline = line.strip()
                low_line = sline.lower()
                if "email used" in low_line or "email not used" in low_line or "rate limit" in low_line:
                    continue
                m = re.match(r"^\[\+\]\s+([^\s]+)(.*)", sline)
                if m:
                    plat = m.group(1).strip()
                    if plat.lower() in ("email", "used", "[-]"):
                        continue
                    findings.append({
                        "platform": plat,
                        "handle": ho_handle,
                        "url": f"https://{plat}",
                        "metadata": m.group(2).strip(" /") or "Email registered",
                        "confidence": "Confirmed",
                        "source": "holehe",
                        "category": _categorize(plat),
                        "_direct_proof": True,
                    })

    # 3. maigret (ONLY load report_{username}_simple.json; verify handle match; drop boilerplate ids)
    mg_state = tools.get("maigret", {})
    if mg_state.get("status") == "completed":
        mg_dir = session_dir / "maigret"
        mg_target = username_seed or (seed_value if seed_type == "username" else "")
        mg_files: List[Path] = []
        if mg_dir.exists() and mg_target:
            exact = mg_dir / f"report_{mg_target}_simple.json"
            if exact.exists():
                mg_files = [exact]
            else:
                expected_low = f"report_{mg_target.lower()}_simple.json"
                for cand in mg_dir.glob("report_*_simple.json"):
                    if cand.name.lower() == expected_low:
                        mg_files = [cand]
                        break
        for jf in mg_files:
            data = _safe_json_load(jf)
            if isinstance(data, dict):
                for site_name, info in data.items():
                    if not isinstance(info, dict):
                        continue
                    status_obj = info.get("status", {})
                    if not (isinstance(status_obj, dict) and str(status_obj.get("status", "")).lower() == "claimed"):
                        continue
                    url = str(info.get("url_user") or info.get("url_main") or "").strip()
                    raw_ids = status_obj.get("ids") or {}
                    if not isinstance(raw_ids, dict):
                        raw_ids = {}
                    if not _maigret_handle_matches(mg_target, raw_ids, url):
                        filtered_fp_count += 1
                        continue

                    # Clean boilerplate values from ids
                    clean_ids: Dict[str, str] = {}
                    for k, v in raw_ids.items():
                        sv = str(v or "").strip()
                        if not sv:
                            continue
                        if sv.lower() in BOILERPLATE_NAMES:
                            continue
                        clean_ids[k] = sv

                    extra: Dict[str, str] = {}
                    if clean_ids.get("fullname") and _is_valid_name(clean_ids["fullname"]):
                        extra["display_name"] = clean_ids["fullname"]
                    if clean_ids.get("bio"):
                        bclean = _clean_bio_snippet(clean_ids["bio"])
                        if _is_valid_bio(bclean):
                            extra["bio"] = bclean
                    if clean_ids.get("location") and clean_ids["location"].lower() not in BOILERPLATE_NAMES:
                        extra["location"] = clean_ids["location"]
                    if clean_ids.get("image") and _is_valid_avatar(clean_ids["image"]):
                        extra["avatar"] = clean_ids["image"]

                    meta_bits = [
                        f"{k}: {v}"
                        for k, v in list(clean_ids.items())[:4]
                        if k.lower() not in ("image", "avatar", "avatar_url")
                    ]
                    findings.append({
                        "platform": site_name,
                        "handle": mg_target or seed_value,
                        "url": url,
                        "metadata": ", ".join(meta_bits) if meta_bits else "Profile claimed",
                        "confidence": "Unverified",
                        "source": "maigret",
                        "category": _categorize(site_name),
                        "_extra": extra,
                    })
                    if url:
                        discovered_urls.append(url)

    # 4. social-analyzer (domain platform, float rate, soft-404 & boilerplate filters, NO site country)
    sa_state = tools.get("social-analyzer", {})
    if sa_state.get("status") == "completed":
        sa_data = _extract_json_from_logs(sa_state.get("logs", []))
        sa_handle = username_seed or seed_value
        if isinstance(sa_data, dict):
            detected = sa_data.get("detected") or []
            if isinstance(detected, list):
                for item in detected:
                    if not isinstance(item, dict):
                        continue
                    link = str(item.get("link") or "").strip()
                    plat = _domain_platform(link, fallback="Social")
                    title = str(item.get("title") or "").strip()
                    title_low = title.lower()

                    if plat in SOFT404_DOMAINS:
                        filtered_fp_count += 1
                        continue
                    if title_low in SOFT404_TITLES or any(sub in title_low for sub in SOFT404_TITLE_SUBSTRINGS):
                        filtered_fp_count += 1
                        continue

                    rate_raw = item.get("rate") or ""
                    try:
                        rate_val = float(str(rate_raw).replace("%", "").strip())
                    except (ValueError, TypeError):
                        rate_val = 0.0
                    if rate_val > 0 and rate_val < 50.0:
                        filtered_fp_count += 1
                        continue

                    extra: Dict[str, str] = {}
                    for m in item.get("metadata") or []:
                        if not isinstance(m, dict):
                            continue
                        prop = (m.get("property") or m.get("name") or "").lower()
                        content = str(m.get("content") or "").strip()
                        if prop in ("og:description", "description"):
                            bclean = _clean_bio_snippet(content)
                            if _is_valid_bio(bclean) and "bio" not in extra:
                                extra["bio"] = bclean
                        elif prop in ("og:image", "twitter:image"):
                            if _is_valid_avatar(content) and "avatar" not in extra:
                                extra["avatar"] = content
                        elif prop in ("og:title", "twitter:title"):
                            cand_t = content.split("(", 1)[0].split("|", 1)[0].split("-", 1)[0].strip()
                            if _is_valid_name(cand_t) and cand_t.lower() not in SOFT404_TITLES and "display_name" not in extra:
                                extra["display_name"] = cand_t

                    rate_disp = f"{rate_val:.0f}%" if rate_val > 0 else str(rate_raw)
                    findings.append({
                        "platform": plat,
                        "handle": sa_handle,
                        "url": link,
                        "metadata": f"Rate: {rate_disp} | {title}".strip(" |"),
                        "confidence": "Unverified",
                        "source": "social-analyzer",
                        "category": _categorize(link or plat),
                        "_extra": extra,
                    })
                    if link:
                        discovered_urls.append(link)

    # 5. ghunt
    gh_state = tools.get("ghunt", {})
    if gh_state.get("status") in ("completed", "failed"):
        gh_logs = "\n".join(gh_state.get("logs", []))
        if "login" in gh_logs.lower() and ("cookies" in gh_logs.lower() or "authenticate" in gh_logs.lower() or "creds" in gh_logs.lower()):
            notes.append("GHunt requires one-time authentication (`ghunt login`) in a terminal before Gmail/Gaia enrichment can run.")
        gh_file = session_dir / "ghunt.json"
        if gh_file.exists():
            gdata = _safe_json_load(gh_file)
            if isinstance(gdata, dict):
                gaia_id = gdata.get("gaia_id") or gdata.get("id") or ""
                findings.append({
                    "platform": "Google Account",
                    "handle": email_seed or seed_value,
                    "url": f"https://www.google.com/maps/contrib/{gaia_id}" if gaia_id else "",
                    "metadata": f"Gaia ID: {gaia_id}" if gaia_id else "Google profile data",
                    "confidence": "Confirmed",
                    "source": "ghunt",
                    "category": "Google/Cloud",
                    "_direct_proof": True,
                })

    # 6. h8mail
    h8_state = tools.get("h8mail", {})
    if h8_state.get("status") == "completed":
        h8_file = session_dir / "h8mail.json"
        h8_data = _safe_json_load(h8_file) if h8_file.exists() else None
        if isinstance(h8_data, dict):
            targets = h8_data.get("targets") or []
            for t in targets:
                if isinstance(t, dict):
                    for d in t.get("data", []):
                        findings.append({
                            "platform": "Breach/Paste",
                            "handle": email_seed or seed_value,
                            "url": "",
                            "metadata": str(d)[:160],
                            "confidence": "Confirmed",
                            "source": "h8mail",
                            "category": "Breach/Paste",
                            "_direct_proof": True,
                        })

    # 7. waybackpy
    wb_state = tools.get("waybackpy", {})
    if wb_state.get("status") == "completed":
        for line in wb_state.get("logs", []):
            if "web.archive.org/web/" in line:
                url = line.strip()
                m = re.search(r"/web/(\d{4})(\d{2})(\d{2})", url)
                date_str = f"{m.group(1)}-{m.group(2)}-{m.group(3)}" if m else "Snapshot"
                timeline.append({"date": date_str, "event": f"Earliest Wayback Machine snapshot: {url}"})
                findings.append({
                    "platform": "Wayback Machine",
                    "handle": seeds_map.get("url") or seed_value,
                    "url": url,
                    "metadata": f"Archived snapshot ({date_str})",
                    "confidence": "Confirmed",
                    "source": "waybackpy",
                    "category": "Archive",
                    "_direct_proof": True,
                })

    # 8. exiftool
    ex_state = tools.get("exiftool", {})
    if ex_state.get("status") == "completed":
        ex_data = _extract_json_from_logs(ex_state.get("logs", []))
        if isinstance(ex_data, list) and ex_data and isinstance(ex_data[0], dict):
            meta = ex_data[0]
            interesting = {
                k: meta[k]
                for k in ["Make", "Model", "Software", "Author", "Creator", "CreateDate", "DateTimeOriginal", "GPSPosition", "ImageSize"]
                if k in meta
            }
            if interesting.get("CreateDate") or interesting.get("DateTimeOriginal"):
                timeline.append({
                    "date": str(interesting.get("DateTimeOriginal") or interesting.get("CreateDate")),
                    "event": f"EXIF creation timestamp ({interesting.get('Model', 'Unknown device')})",
                })
            findings.append({
                "platform": "ExifTool Metadata",
                "handle": Path(seeds_map.get("image") or seed_value).name,
                "url": "",
                "metadata": ", ".join(f"{k}: {v}" for k, v in interesting.items()) or "Metadata extracted",
                "confidence": "Confirmed",
                "source": "exiftool",
                "category": "Metadata",
                "_direct_proof": True,
            })

    # 9. phoneinfoga
    pi_state = tools.get("phoneinfoga", {})
    if pi_state.get("status") == "completed":
        pi_logs = pi_state.get("logs", [])
        meta_bits = []
        for line in pi_logs:
            low = line.lower()
            if any(k in low for k in ("country:", "carrier:", "line type:", "international:", "valid:")):
                meta_bits.append(line.strip())
            elif "http" in line and "google.com/search" in line:
                discovered_urls.append(line.strip())
        findings.append({
            "platform": "PhoneInfoga Carrier Recon",
            "handle": phone_seed or seed_value,
            "url": "",
            "metadata": " | ".join(meta_bits[:5]) or "Phone scan completed",
            "confidence": "Confirmed",
            "source": "phoneinfoga",
            "category": "Other",
            "_direct_proof": True,
        })

    # 10. sherlock
    sh_state = tools.get("sherlock", {})
    if sh_state.get("status") == "completed":
        sh_handle = username_seed or seed_value
        for line in sh_state.get("logs", []):
            m = re.match(r"^\[\+\]\s+([^:]+):\s+(https?://\S+)", line.strip())
            if m:
                plat, url = m.group(1).strip(), m.group(2).strip()
                findings.append({
                    "platform": plat,
                    "handle": sh_handle,
                    "url": url,
                    "metadata": "Profile found",
                    "confidence": "Unverified",
                    "source": "sherlock",
                    "category": _categorize(plat),
                })
                discovered_urls.append(url)

    # 11. yt-dlp
    yt_state = tools.get("yt-dlp", {})
    if yt_state.get("status") == "completed":
        ydata = _extract_json_from_logs(yt_state.get("logs", []))
        if isinstance(ydata, dict):
            uploader = ydata.get("uploader") or ydata.get("channel") or "Unknown"
            ch_url = ydata.get("channel_url") or ydata.get("uploader_url") or seeds_map.get("url") or seed_value
            up_date = ydata.get("upload_date") or ""
            if len(up_date) == 8:
                fmt_date = f"{up_date[:4]}-{up_date[4:6]}-{up_date[6:]}"
                timeline.append({"date": fmt_date, "event": f"Public upload by {uploader}: {ydata.get('title', '')[:60]}"})
            findings.append({
                "platform": ydata.get("extractor_key") or "YouTube/Media",
                "handle": str(uploader),
                "url": str(ch_url),
                "metadata": f"Channel ID: {ydata.get('channel_id', 'n/a')} | Title: {str(ydata.get('title', ''))[:60]}",
                "confidence": "Confirmed",
                "source": "yt-dlp",
                "category": "Media",
                "_direct_proof": True,
            })

    # 12. instaloader (username-only -> Unverified, NOT Confirmed!)
    in_state = tools.get("instaloader", {})
    if in_state.get("status") == "completed":
        in_dir = session_dir / "instaloader"
        in_handle = username_seed or seed_value
        found_json = False
        if in_dir.exists():
            for jf in in_dir.glob("*.json"):
                idata = _safe_json_load(jf)
                node = idata.get("node", {}) if isinstance(idata, dict) else {}
                if isinstance(node, dict) and (node.get("username") or node.get("biography") is not None):
                    ig_name = str(node.get("full_name") or "").strip()
                    bio = _clean_bio_snippet(str(node.get("biography") or ""))
                    ext_url = str(node.get("external_url") or "").strip()
                    pic = str(node.get("profile_pic_url_hd") or node.get("profile_pic_url") or "").strip()
                    extra: Dict[str, str] = {}
                    if _is_valid_name(ig_name):
                        extra["display_name"] = ig_name
                    if _is_valid_bio(bio):
                        extra["bio"] = bio
                    if _is_valid_avatar(pic):
                        extra["avatar"] = pic
                    if ext_url:
                        extra["external_url"] = ext_url
                    ig_user = node.get("username") or in_handle
                    findings.append({
                        "platform": "Instagram",
                        "handle": ig_user,
                        "url": f"https://www.instagram.com/{ig_user}/",
                        "metadata": f"Name: {ig_name} | Bio: {bio}" + (f" | Link: {ext_url}" if ext_url else ""),
                        "confidence": "Unverified",
                        "source": "instaloader",
                        "category": "Social",
                        "_extra": extra,
                    })
                    if ext_url:
                        discovered_urls.append(ext_url)
                    found_json = True
                    break
        if not found_json:
            for line in in_state.get("logs", []):
                m = re.search(r"Stored ID\s+(\d+)\s+for profile\s+(\S+)", line)
                if m:
                    ig_uid, ig_user = m.group(1), m.group(2).rstrip(".")
                    findings.append({
                        "platform": "Instagram",
                        "handle": ig_user,
                        "url": f"https://www.instagram.com/{ig_user}/",
                        "metadata": f"Instagram UID: {ig_uid} (full profile requires login)",
                        "confidence": "Unverified",
                        "source": "instaloader",
                        "category": "Social",
                    })
                    break

    # 13. ignorant
    ig_state = tools.get("ignorant", {})
    if ig_state.get("status") == "completed":
        for line in ig_state.get("logs", []):
            m = re.match(r"^\[\+\]\s+([^\s]+)(.*)", line.strip())
            if m:
                plat = m.group(1)
                findings.append({
                    "platform": plat,
                    "handle": phone_seed or seed_value,
                    "url": "",
                    "metadata": m.group(2).strip(" /") or "Phone number registered",
                    "confidence": "Confirmed",
                    "source": "ignorant",
                    "category": _categorize(plat),
                    "_direct_proof": True,
                })

    # 14. socialscan (fixed list + string-boolean schema: valid=="true" AND available=="false" AND success=="true")
    ss_state = tools.get("socialscan", {})
    if ss_state.get("status") == "completed":
        ss_file = session_dir / "socialscan.json"
        ss_data = _safe_json_load(ss_file) if ss_file.exists() else None
        if isinstance(ss_data, dict):
            for query_key, platforms in ss_data.items():
                is_email_q = "@" in str(query_key)
                entries: List[Tuple[str, Dict[str, Any]]] = []
                if isinstance(platforms, list):
                    for entry in platforms:
                        if isinstance(entry, dict):
                            entries.append((str(entry.get("platform") or "Unknown"), entry))
                elif isinstance(platforms, dict):
                    for plat_name, entry in platforms.items():
                        if isinstance(entry, dict):
                            entries.append((str(plat_name), entry))
                for plat, info in entries:
                    if (
                        _as_bool(info.get("valid")) is True
                        and _as_bool(info.get("available")) is False
                        and _as_bool(info.get("success")) is True
                    ):
                        findings.append({
                            "platform": plat,
                            "handle": str(query_key),
                            "url": str(info.get("url") or ""),
                            "metadata": str(info.get("message") or "Account registered"),
                            "confidence": "Confirmed" if is_email_q else "Unverified",
                            "source": "socialscan",
                            "category": _categorize(plat),
                            "_direct_proof": is_email_q,
                        })

    # 15. phone-recon (libphonenumber)
    pr_state = tools.get("phone-recon", {})
    pr_file = session_dir / "phone-recon.json"
    if pr_state.get("status") == "completed" and pr_file.exists():
        pr_data = _safe_json_load(pr_file)
        if isinstance(pr_data, dict):
            if pr_data.get("location") and pr_data["location"] != "Unknown":
                _add_unique(anchor_locations, pr_data["location"])
            meta = f"Location: {pr_data.get('location')} | Carrier: {pr_data.get('carrier')} | Type: {pr_data.get('line_type')} | TZ: {', '.join(pr_data.get('timezones') or [])}"
            findings.append({
                "platform": "Phone Recon (libphonenumber)",
                "handle": pr_data.get("international") or phone_seed or seed_value,
                "url": pr_data.get("whatsapp_url") or "",
                "metadata": meta,
                "confidence": "Confirmed",
                "source": "phone-recon",
                "category": "Other",
                "_direct_proof": True,
            })

    # 16. breach-exposure (5-source engine + backward-compatible legacy format)
    be_state = tools.get("breach-exposure", {})
    be_file = session_dir / "breach-exposure.json"
    if be_state.get("status") == "completed" or be_file.exists():
        be_data = _safe_json_load(be_file) if be_file.exists() else None
        if isinstance(be_data, dict):
            # New 5-source schema: findings[], timeline[], notes[], risk
            for n_note in be_data.get("notes") or []:
                sn = str(n_note).strip()
                if sn and sn not in notes:
                    notes.append(sn)
            risk_obj = be_data.get("risk")
            if isinstance(risk_obj, dict) and risk_obj:
                r_label = risk_obj.get("risk_label") or risk_obj.get("label") or ""
                r_score = risk_obj.get("risk_score") if risk_obj.get("risk_score") is not None else risk_obj.get("score")
                if r_label or r_score is not None:
                    r_note = f"XposedOrNot Breach Risk: {r_label}" + (f" (score: {r_score})" if r_score is not None else "")
                    if r_note not in notes:
                        notes.append(r_note)
            elif isinstance(risk_obj, str) and risk_obj.strip():
                r_note = f"Breach Risk: {risk_obj.strip()}"
                if r_note not in notes:
                    notes.append(r_note)
            for tl in be_data.get("timeline") or []:
                if isinstance(tl, dict) and tl.get("date") and tl.get("event"):
                    timeline.append({"date": str(tl["date"]), "event": str(tl["event"])})
            new_be_findings = be_data.get("findings") or []
            for item in new_be_findings:
                if not isinstance(item, dict):
                    continue
                plat = str(item.get("platform") or "Breach/Exposure")
                conf = str(item.get("confidence") or "Confirmed")
                f_url = str(item.get("url") or "")
                findings.append({
                    "platform": plat,
                    "handle": str(item.get("handle") or be_data.get("email") or email_seed or username_seed or seed_value),
                    "url": f_url,
                    "metadata": str(item.get("metadata") or "Breach/exposure record"),
                    "confidence": conf,
                    "source": str(item.get("source") or "breach-exposure"),
                    "category": str(item.get("category") or _categorize(plat, "breach")),
                    "_direct_proof": conf == "Confirmed",
                })
                if f_url:
                    discovered_urls.append(f_url)

            # Backward-compatible legacy breach-exposure.json fields
            if not new_be_findings:
                fields = be_data.get("leakcheck_fields") or []
                if fields:
                    notes.append(f"Breach exposure fields reported by LeakCheck: {', '.join(fields[:12])}")
                for src in (be_data.get("leakcheck_sources") or [])[:25]:
                    if isinstance(src, dict):
                        bname = src.get("name") or "Breach"
                        bdate = src.get("date") or "undated"
                        if bdate and bdate != "undated":
                            timeline.append({"date": bdate, "event": f"Breach exposure listed: {bname}"})
                        findings.append({
                            "platform": f"Breach: {bname}",
                            "handle": be_data.get("email") or email_seed or seed_value,
                            "url": "",
                            "metadata": f"Date: {bdate}",
                            "confidence": "Confirmed",
                            "source": "breach-exposure",
                            "category": "Breach/Paste",
                            "_direct_proof": True,
                        })
                for bname in (be_data.get("xposedornot") or [])[:25]:
                    findings.append({
                        "platform": f"Breach: {bname}",
                        "handle": be_data.get("email") or email_seed or seed_value,
                        "url": "",
                        "metadata": "Listed in XposedOrNot public breach index",
                        "confidence": "Confirmed",
                        "source": "breach-exposure",
                        "category": "Breach/Paste",
                        "_direct_proof": True,
                    })

    # 17. pgp-keyservers (Ubuntu HKP + Proton HKP + OpenPGP VKS)
    pgp_file = session_dir / "pgp-keyservers.json"
    if pgp_file.exists():
        pgp_data = _safe_json_load(pgp_file)
        if isinstance(pgp_data, dict):
            for n in pgp_data.get("names") or []:
                if _is_valid_name(n):
                    _add_unique(anchor_names, n)
            for em in pgp_data.get("emails") or []:
                _add_unique(anchor_emails, em)
            for tl in pgp_data.get("timeline") or []:
                if isinstance(tl, dict) and tl.get("date") and tl.get("event"):
                    timeline.append({"date": str(tl["date"]), "event": str(tl["event"])})
            for item in pgp_data.get("findings") or []:
                if not isinstance(item, dict):
                    continue
                plat = str(item.get("platform") or "OpenPGP Keyserver")
                findings.append({
                    "platform": plat,
                    "handle": str(item.get("handle") or email_seed or seed_value),
                    "url": str(item.get("url") or ""),
                    "metadata": str(item.get("metadata") or "PGP key record"),
                    "confidence": "Confirmed",
                    "source": str(item.get("source") or "pgp-keyservers"),
                    "category": str(item.get("category") or _categorize(plat)),
                    "_direct_proof": True,
                })

    # 18. rich-profiles (Keybase, Bluesky, GitHub, HN, Dev.to, Lichess, Chess.com, Hudson Rock Cavalier)
    rp_file = session_dir / "rich-profiles.json"
    rp_names: List[str] = []
    rp_locs: List[str] = []
    rp_bios: List[str] = []
    rp_avatars: List[str] = []
    if rp_file.exists():
        rp_data = _safe_json_load(rp_file)
        if isinstance(rp_data, dict):
            for em in rp_data.get("emails") or []:
                _add_unique(anchor_emails, em)
            for tl in rp_data.get("timeline") or []:
                if isinstance(tl, dict) and tl.get("date") and tl.get("event"):
                    timeline.append({"date": str(tl["date"]), "event": str(tl["event"])})
            for n in rp_data.get("names") or []:
                if _is_valid_name(n):
                    _add_unique(rp_names, n)
            for loc in rp_data.get("locations") or []:
                _add_unique(rp_locs, str(loc))
            for b in rp_data.get("bios") or []:
                bc = _clean_bio_snippet(str(b))
                if _is_valid_bio(bc):
                    _add_unique(rp_bios, bc, limit=6)
            for av in rp_data.get("avatars") or []:
                if _is_valid_avatar(str(av)):
                    _add_unique(rp_avatars, str(av), limit=5)

            for item in rp_data.get("findings") or []:
                if not isinstance(item, dict):
                    continue
                plat = str(item.get("platform") or "Rich Profile")
                conf = str(item.get("confidence") or "Unverified")
                meta_str = str(item.get("metadata") or "")
                is_direct = conf == "Confirmed"
                extra: Dict[str, str] = {}
                m_name = re.search(r"Name:\s*([^|]+)", meta_str)
                if m_name and _is_valid_name(m_name.group(1)):
                    extra["display_name"] = m_name.group(1).strip()
                    if is_direct:
                        _add_unique(anchor_names, extra["display_name"])
                m_loc = re.search(r"Location:\s*([^|]+)", meta_str)
                if m_loc and m_loc.group(1).strip():
                    extra["location"] = m_loc.group(1).strip()
                    if is_direct:
                        _add_unique(anchor_locations, extra["location"])
                m_bio = re.search(r"Bio:\s*([^|]+)", meta_str)
                if m_bio:
                    bc = _clean_bio_snippet(m_bio.group(1))
                    if _is_valid_bio(bc):
                        extra["bio"] = bc
                        if is_direct:
                            _add_unique(anchor_bios, bc, limit=5)
                item_avatar = str(item.get("avatar_url") or "").strip()
                if item_avatar and _is_valid_avatar(item_avatar):
                    extra["avatar"] = item_avatar
                    if is_direct:
                        _add_unique(anchor_avatars, item_avatar, limit=5)

                findings.append({
                    "platform": plat,
                    "handle": str(item.get("handle") or username_seed or email_seed or seed_value),
                    "url": str(item.get("url") or ""),
                    "metadata": meta_str or "Rich profile found",
                    "confidence": conf,
                    "source": str(item.get("source") or "rich-profiles"),
                    "category": str(item.get("category") or _categorize(plat)),
                    "_direct_proof": is_direct,
                    "_extra": extra,
                    "_avatar_url": item_avatar,
                })
                if item.get("url"):
                    discovered_urls.append(str(item["url"]))

    # 19. public-records (FEC, NPI, SEC EDGAR, ORCID, OpenAlex, PubMed, Crossref, Wikidata, Wikipedia)
    pub_file = session_dir / "public-records.json"
    pub_names: List[str] = []
    pub_locs: List[str] = []
    pub_bios: List[str] = []
    pub_avatars: List[str] = []
    if pub_file.exists():
        pub_data = _safe_json_load(pub_file)
        if isinstance(pub_data, dict):
            for n in pub_data.get("names") or []:
                if _is_valid_name(n):
                    _add_unique(pub_names, n)
            for loc in pub_data.get("locations") or []:
                _add_unique(pub_locs, str(loc))
            for b in pub_data.get("bios") or []:
                bc = _clean_bio_snippet(str(b))
                if _is_valid_bio(bc):
                    _add_unique(pub_bios, bc, limit=5)
            for av in pub_data.get("avatars") or []:
                if _is_valid_avatar(str(av)):
                    _add_unique(pub_avatars, str(av), limit=4)
            for tl in pub_data.get("timeline") or []:
                if isinstance(tl, dict) and tl.get("date") and tl.get("event"):
                    timeline.append({"date": str(tl["date"]), "event": str(tl["event"])})
            for item in pub_data.get("findings") or []:
                if not isinstance(item, dict):
                    continue
                plat = str(item.get("platform") or "Public Record")
                meta_str = str(item.get("metadata") or "")
                extra: Dict[str, str] = {"display_name": str(item.get("handle") or full_name_seed)}
                m_loc = re.search(r"(?:Location|Address|City/State|Practice):\s*([^|]+)", meta_str, re.I)
                if m_loc:
                    extra["location"] = m_loc.group(1).strip()
                item_avatar = str(item.get("avatar_url") or "").strip()
                if item_avatar and _is_valid_avatar(item_avatar):
                    extra["avatar"] = item_avatar
                findings.append({
                    "platform": plat,
                    "handle": str(item.get("handle") or full_name_seed or seed_value),
                    "url": str(item.get("url") or ""),
                    "metadata": meta_str or "Public record match",
                    "confidence": str(item.get("confidence") or "Unverified"),
                    "source": str(item.get("source") or "public-records"),
                    "category": str(item.get("category") or _categorize(plat)),
                    "_is_public_record": True,
                    "_extra": extra,
                    "_avatar_url": item_avatar,
                })

    # 20. web-people-search (DuckDuckGo + Yahoo passive people search)
    wps_file = session_dir / "web-people-search.json"
    wps_locs: List[str] = []
    wps_bios: List[str] = []
    if wps_file.exists():
        wps_data = _safe_json_load(wps_file)
        if isinstance(wps_data, dict):
            for loc in wps_data.get("locations") or []:
                _add_unique(wps_locs, str(loc))
            for b in wps_data.get("bios") or []:
                bc = _clean_bio_snippet(str(b))
                if _is_valid_bio(bc):
                    _add_unique(wps_bios, bc, limit=5)
            for n_note in wps_data.get("notes") or []:
                sn = str(n_note).strip()
                if sn and sn not in notes:
                    notes.append(sn)
            for item in wps_data.get("findings") or []:
                if not isinstance(item, dict):
                    continue
                f_url = str(item.get("url") or "")
                plat = str(item.get("platform") or _domain_platform(f_url, "Web Search"))
                meta_str = str(item.get("metadata") or "")
                conf = str(item.get("confidence") or "Unverified")
                extra: Dict[str, str] = {}
                if full_name_seed:
                    extra["display_name"] = full_name_seed
                elif item.get("handle") and _is_valid_name(str(item.get("handle"))):
                    extra["display_name"] = str(item.get("handle"))
                b_clean = _clean_bio_snippet(meta_str)
                if _is_valid_bio(b_clean):
                    extra["bio"] = b_clean
                findings.append({
                    "platform": plat,
                    "handle": str(item.get("handle") or full_name_seed or email_seed or seed_value),
                    "url": f_url,
                    "metadata": meta_str or "Web search match",
                    "confidence": conf,
                    "source": str(item.get("source") or "web-people-search"),
                    "category": str(item.get("category") or _categorize(plat)),
                    "_is_web_search": True,
                    "_direct_proof": conf == "Confirmed",
                    "_extra": extra,
                })
                if f_url:
                    discovered_urls.append(f_url)

    # 21. domain-intel (DoH MX/SPF/DMARC/BIMI, Bluesky DID, WebFinger, custom-domain RDAP)
    di_file = session_dir / "domain-intel.json"
    di_domains: List[str] = []
    if di_file.exists():
        di_data = _safe_json_load(di_file)
        if isinstance(di_data, dict):
            for dom in di_data.get("domains") or []:
                _add_unique(di_domains, str(dom).lower())
            for tl in di_data.get("timeline") or []:
                if isinstance(tl, dict) and tl.get("date") and tl.get("event"):
                    timeline.append({"date": str(tl["date"]), "event": str(tl["event"])})
            for n_note in di_data.get("notes") or []:
                sn = str(n_note).strip()
                if sn and sn not in notes:
                    notes.append(sn)
            is_free_dom = bool(di_data.get("is_free_provider"))
            dom_name = str(di_data.get("domain") or "").strip().lower()
            for item in di_data.get("findings") or []:
                if not isinstance(item, dict):
                    continue
                plat = str(item.get("platform") or "Domain Intel")
                conf = str(item.get("confidence") or "Confirmed")
                f_url = str(item.get("url") or "")
                meta_str = str(item.get("metadata") or "Domain intelligence record")
                extra_di: Dict[str, str] = {}
                if dom_name and not is_free_dom:
                    extra_di["domain"] = dom_name
                m_di_name = re.search(r"Name:\s*([^|]+)", meta_str)
                if m_di_name and _is_valid_name(m_di_name.group(1)):
                    extra_di["display_name"] = m_di_name.group(1).strip()
                    if conf == "Confirmed":
                        _add_unique(anchor_names, extra_di["display_name"])
                item_avatar = str(item.get("avatar_url") or "").strip()
                if item_avatar and _is_valid_avatar(item_avatar):
                    extra_di["avatar"] = item_avatar
                findings.append({
                    "platform": plat,
                    "handle": str(item.get("handle") or dom_name or email_seed or seed_value),
                    "url": f_url,
                    "metadata": meta_str,
                    "confidence": conf,
                    "source": str(item.get("source") or "domain-intel"),
                    "category": str(item.get("category") or _categorize(plat)),
                    "_direct_proof": conf == "Confirmed",
                    "_extra": extra_di,
                    "_avatar_url": item_avatar,
                })
                if f_url:
                    discovered_urls.append(f_url)

    # Deduplicate by normalized platform WITHOUT fake Unverified -> Corroborated promotion!
    def _norm_platform_key(raw_plat: str) -> str:
        low = raw_plat.lower().strip()
        if low.startswith("breach:"):
            b = low[7:].strip()
            b = re.sub(r"\.(com|net|org|io|ru|me|fr|de|co|app|info|biz|uk)$", "", b)
            b = re.sub(r"[^a-z0-9]", "", b)
            return f"breach:{b}"
        # Normalize common domain suffixes so "github.com" and "GitHub" merge cleanly
        base = re.sub(r"\.(com|org|net|io|tv|co|app)$", "", low)
        return base

    seen_platforms: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        key = _norm_platform_key(f["platform"])
        # Keep distinct public record hits (e.g. multiple FEC/NPI entries) separate by handle+url
        if f.get("_is_public_record"):
            key = f"pub:{key}:{f.get('handle', '').lower()}:{f.get('url', '').lower()}"
        elif f.get("_is_web_search"):
            key = f"wps:{key}:{f.get('url', '').lower()}"
        elif "domain-intel" in str(f.get("source", "")).lower():
            key = f"di:{key}:{f.get('handle', '').lower()}:{f.get('url', '').lower()}"
        elif "breach-exposure" in str(f.get("source", "")).lower() and f.get("url"):
            key = f"be:{key}:{f.get('url', '').lower()}"
        seen_platforms.setdefault(key, []).append(f)

    deduped: List[Dict[str, Any]] = []
    for key, group in seen_platforms.items():
        # Prefer direct proof, then richer _extra, then first item
        group.sort(key=lambda x: (
            0 if x.get("_direct_proof") else 1,
            -len(x.get("_extra") or {}),
            -len(x.get("metadata") or ""),
        ))
        primary = group[0]
        deduped.append(primary)
        for extra in group[1:]:
            if extra["source"] not in primary["source"]:
                primary["source"] = f"{primary['source']}, {extra['source']}"
            if extra.get("url") and not primary.get("url"):
                primary["url"] = extra["url"]
            if "Date:" in extra.get("metadata", "") and "Date:" not in primary.get("metadata", ""):
                primary["metadata"] = extra["metadata"]
            if extra.get("_direct_proof"):
                primary["_direct_proof"] = True
            if extra.get("_avatar_url") and not primary.get("_avatar_url"):
                primary["_avatar_url"] = extra["_avatar_url"]
            if extra.get("_extra"):
                p_ex = primary.setdefault("_extra", {})
                for ek, ev in extra["_extra"].items():
                    if ev and not p_ex.get(ek):
                        p_ex[ek] = ev

    # Run Identity Match Scoring Engine (0-100)
    anchor = {
        "names": anchor_names,
        "locations": anchor_locations,
        "bios": anchor_bios,
        "avatars": anchor_avatars,
        "emails": anchor_emails,
        "domains": di_domains,
    }
    _score_and_grade_findings(deduped, seeds_map, anchor)

    # Sort Confirmed -> Corroborated -> Unverified, then by match_score desc
    rank = {"Confirmed": 0, "Corroborated": 1, "Unverified": 2}
    deduped.sort(key=lambda x: (rank.get(x["confidence"], 3), -x.get("match_score", 0), x["platform"].lower()))

    # Build sanitized Target Profile (only from seeds + Confirmed/Corroborated or clean structured connectors)
    names_set: List[str] = list(anchor_names)
    locations_set: List[str] = list(anchor_locations)
    bios_set: List[str] = list(anchor_bios)
    avatars_set: List[str] = list(anchor_avatars)
    tags_set: List[str] = []
    emails_set: List[str] = list(anchor_emails)
    phones_set: List[str] = []
    handles_set: List[str] = []

    if username_seed:
        _add_unique(handles_set, username_seed)
    if phone_seed:
        _add_unique(phones_set, phone_seed)

    # Pull profile attributes from Confirmed/Corroborated findings only (never unverified collisions!)
    for f in deduped:
        if f["confidence"] in ("Confirmed", "Corroborated"):
            ex = f.get("_extra") or {}
            if ex.get("display_name") and _is_valid_name(ex["display_name"]):
                _add_unique(names_set, ex["display_name"])
            if ex.get("location"):
                _add_unique(locations_set, ex["location"])
            if ex.get("bio") and _is_valid_bio(ex["bio"]):
                _add_unique(bios_set, ex["bio"], limit=5)
            if ex.get("avatar") and _is_valid_avatar(ex["avatar"]):
                _add_unique(avatars_set, ex["avatar"], limit=4)

    # Supplement from rich-profiles / public-records only if we have few profile items and they passed validation
    for n in rp_names + pub_names:
        if _is_valid_name(n):
            _add_unique(names_set, n, limit=8)
    for loc in rp_locs + pub_locs + wps_locs:
        _add_unique(locations_set, loc, limit=8)
    for b in rp_bios + pub_bios + wps_bios:
        _add_unique(bios_set, b, limit=5)
    for av in rp_avatars + pub_avatars:
        _add_unique(avatars_set, av, limit=5)

    # Metrics for graphics
    confidence_counts = {"Confirmed": 0, "Corroborated": 0, "Unverified": 0}
    category_counts: Dict[str, int] = {}
    for item in deduped:
        c = item["confidence"]
        confidence_counts[c] = confidence_counts.get(c, 0) + 1
        cat = item["category"]
        category_counts[cat] = category_counts.get(cat, 0) + 1
        if not item.get("_avatar_url"):
            ex_av = (item.get("_extra") or {}).get("avatar")
            if ex_av and _is_valid_avatar(ex_av):
                item["_avatar_url"] = ex_av

    if not keep_private:
        # Strip private helper keys from findings before serializing
        for item in deduped:
            for priv in ("_direct_proof", "_extra", "_is_public_record", "_is_web_search", "_avatar_url", "_dhash"):
                item.pop(priv, None)

    if filtered_fp_count > 0:
        notes.append(
            f"Filtered {filtered_fp_count} known false-positive, soft-404, or truncated-handle redirect hit(s) automatically."
        )

    # Smart handle-permutation & next pivot suggestions
    next_pivots: List[Dict[str, Any]] = []
    primary_full_name = full_name_seed or next((n for n in names_set if " " in n and len(n) >= 5), "")
    handle_perms = _generate_handle_permutations(primary_full_name, email_seed, username_seed)
    for perm in handle_perms[:3]:
        next_pivots.append({
            "title": f"Pivot to handle scan for '{perm}'",
            "reason": "Derived from email local-part / full name permutation; test on structured APIs & scanners.",
            "action_type": "rescan",
            "seed_type": "username",
            "seed_value": perm,
        })

    if email_seed:
        next_pivots.append({
            "title": "Run exact-match & paste web dork",
            "reason": "Search public documents, Pastebin, and GitHub gists for leaked references.",
            "action_type": "dork",
            "dork_query": f'"{email_seed}" OR (site:pastebin.com OR site:gist.github.com "{email_seed}")',
        })
    if username_seed:
        if discovered_urls:
            next_pivots.append({
                "title": f"Archive lookup on {discovered_urls[0]}",
                "reason": "Recover removed bios, old handles, or linked domains via Wayback Machine.",
                "action_type": "rescan",
                "seed_type": "url",
                "seed_value": discovered_urls[0],
            })
        next_pivots.append({
            "title": "Bio & link-aggregator web dork",
            "reason": "Check Linktree, About.me, and Carrd for cross-linked email addresses.",
            "action_type": "dork",
            "dork_query": f'site:linktr.ee OR site:about.me OR site:carrd.co "{username_seed}"',
        })
    if seed_type == "url":
        next_pivots.append({
            "title": "Inspect domain/bio for personal handles",
            "reason": "Extract any @handles or contact emails from the archived snapshot and re-seed.",
            "action_type": "dork",
            "dork_query": f'"{seed_value}" AND ("@gmail.com" OR "github.com" OR "linkedin.com")',
        })
    if seed_type == "image":
        next_pivots.append({
            "title": "Search filename & camera metadata",
            "reason": "Correlate Author/Creator EXIF tags as a username seed if present.",
            "action_type": "dork",
            "dork_query": f'"{Path(seed_value).name}"',
        })
    if phone_seed:
        digits = re.sub(r"\D", "", phone_seed)
        last10 = digits[-10:] if len(digits) >= 10 else digits
        fmt_dash = f"{last10[:3]}-{last10[3:6]}-{last10[6:]}" if len(last10) == 10 else phone_seed
        fmt_paren = f"({last10[:3]}) {last10[3:6]}-{last10[6:]}" if len(last10) == 10 else phone_seed
        next_pivots.append({
            "title": "Run multi-format phone web dork",
            "reason": "Sweep classifieds, directories, and social recovery mentions across standard formats.",
            "action_type": "dork",
            "dork_query": f'"{fmt_dash}" OR "{fmt_paren}" OR "{last10}"',
        })

    if primary_full_name:
        if not full_name_seed:
            next_pivots.append({
                "title": f"Run Public Records scan for '{primary_full_name}'",
                "reason": "Query OpenFEC, CMS NPI, SEC EDGAR, ORCID, OpenAlex, and Wikidata for this resolved name.",
                "action_type": "rescan",
                "seed_type": "full_name",
                "seed_value": primary_full_name,
            })
        loc_part = f' AND "{locations_set[0]}"' if locations_set else ""
        next_pivots.append({
            "title": f"Name + Location dork for '{primary_full_name}'",
            "reason": "Cross-reference resolved full name against public records, LinkedIn, and resumes.",
            "action_type": "dork",
            "dork_query": f'"{primary_full_name}"{loc_part} AND ("@gmail.com" OR "LinkedIn" OR "GitHub")',
        })

    # Entity correlation graph (seed -> top findings -> pivots)
    nodes: List[Dict[str, Any]] = [
        {"id": "seed", "label": seed_value, "type": "seed", "group": seed_type}
    ]
    edges: List[Dict[str, str]] = []
    for item in deduped[:18]:
        nid = f"f_{len(nodes)}"
        nodes.append({
            "id": nid,
            "label": item["platform"],
            "type": "finding",
            "confidence": item["confidence"],
            "category": item["category"],
            "url": item["url"],
        })
        edges.append({"from": "seed", "to": nid, "label": item["source"]})

    for idx, piv in enumerate(next_pivots[:3]):
        pid = f"p_{idx}"
        nodes.append({"id": pid, "label": piv["title"][:34], "type": "pivot"})
        edges.append({"from": "seed", "to": pid, "label": "next pivot"})

    target_profile = {
        "display_names": names_set,
        "handles": handles_set,
        "emails": emails_set,
        "phones": phones_set,
        "locations": locations_set,
        "bios": bios_set,
        "avatars": avatars_set,
        "interests": tags_set,
        "top_platforms": [f["platform"] for f in deduped if f["confidence"] in ("Confirmed", "Corroborated")][:12],
    }

    if confidence_counts.get("Unverified", 0) >= 25 or (username_seed and len(username_seed) <= 5 and confidence_counts.get("Unverified", 0) >= 10):
        notes.append(
            f"Handle collision risk: {confidence_counts['Unverified']} unverified hit(s) detected. Prioritize Confirmed/Corroborated accounts with high Match Scores (40–100) before attributing username-only links."
        )

    return {
        "seed_type": seed_type,
        "seed_value": seed_value,
        "target_profile": target_profile,
        "findings": deduped,
        "total_findings": len(deduped),
        "confidence_counts": confidence_counts,
        "category_counts": category_counts,
        "timeline": timeline,
        "notes": notes,
        "next_pivots": next_pivots,
        "graph": {"nodes": nodes, "edges": edges},
    }


def _recompute_metrics(analysis: Dict[str, Any]) -> None:
    findings = analysis.get("findings") or []
    rank = {"Confirmed": 0, "Corroborated": 1, "Unverified": 2}
    findings.sort(key=lambda x: (rank.get(x.get("confidence", "Unverified"), 3), -x.get("match_score", 0), str(x.get("platform", "")).lower()))
    conf_counts = {"Confirmed": 0, "Corroborated": 0, "Unverified": 0}
    cat_counts: Dict[str, int] = {}
    for item in findings:
        c = item.get("confidence", "Unverified")
        conf_counts[c] = conf_counts.get(c, 0) + 1
        cat = item.get("category", "Other")
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
    analysis["confidence_counts"] = conf_counts
    analysis["category_counts"] = cat_counts
    analysis["total_findings"] = len(findings)
    tp = analysis.setdefault("target_profile", {})
    tp["top_platforms"] = [f["platform"] for f in findings if f.get("confidence") in ("Confirmed", "Corroborated")][:12]

    # Rebuild entity correlation graph from current (post-validation) findings
    nodes: List[Dict[str, Any]] = [
        {"id": "seed", "label": analysis.get("seed_value", ""), "type": "seed", "group": analysis.get("seed_type", "")}
    ]
    edges: List[Dict[str, str]] = []
    for item in findings[:18]:
        nid = f"f_{len(nodes)}"
        nodes.append({
            "id": nid,
            "label": item.get("platform", ""),
            "type": "finding",
            "confidence": item.get("confidence", "Unverified"),
            "category": item.get("category", "Other"),
            "url": item.get("url", ""),
        })
        edges.append({"from": "seed", "to": nid, "label": item.get("source", "")})

    for idx, piv in enumerate((analysis.get("next_pivots") or [])[:3]):
        pid = f"p_{idx}"
        nodes.append({"id": pid, "label": str(piv.get("title", ""))[:34], "type": "pivot"})
        edges.append({"from": "seed", "to": pid, "label": "next pivot"})

    analysis["graph"] = {"nodes": nodes, "edges": edges}


def _build_markdown_dossier(analysis: Dict[str, Any], ai_summary: Optional[str]) -> str:
    tp = analysis.get("target_profile") or {}
    dc = analysis.get("dossier_confidence") or {}
    clusters = analysis.get("attribute_clusters") or []
    findings = analysis.get("findings") or []
    verified_findings = [f for f in findings if f.get("confidence") in ("Confirmed", "Corroborated")]
    unverified_findings = [f for f in findings if f.get("confidence") not in ("Confirmed", "Corroborated")]

    conf_line = (
        f"- **Dossier Confidence:** **{dc.get('score', 0)}/100 ({dc.get('grade', 'Speculative')})** "
        f"— {dc.get('verified_count', len(verified_findings))} verified vs. {dc.get('unverified_count', len(unverified_findings))} unverified"
    )
    lines = [
        f"# People OSINT Dossier: `{analysis['seed_value']}`",
        "",
        "## Target Profile (Unified Subject View)",
        f"- **Known Name(s):** {', '.join(tp.get('display_names') or []) or 'Not yet resolved'}",
        f"- **Handle(s):** {', '.join(tp.get('handles') or []) or 'None'}",
        f"- **Email(s):** {', '.join(tp.get('emails') or []) or 'None'}",
        f"- **Phone(s):** {', '.join(tp.get('phones') or []) or 'None'}",
        f"- **Location(s):** {', '.join(tp.get('locations') or []) or 'Unknown'}",
        f"- **Interests / Tags:** {', '.join(tp.get('interests') or []) or 'None extracted'}",
        f"- **Bio Snippets:** {' | '.join(tp.get('bios') or []) or 'None extracted'}",
        "",
        "## Subject Summary",
        f"- **Primary Seed:** `{analysis['seed_value']}` ({analysis['seed_type']})",
        conf_line,
        f"- **Total Findings:** {analysis['total_findings']} "
        f"(Confirmed: {analysis['confidence_counts']['Confirmed']}, "
        f"Corroborated: {analysis['confidence_counts']['Corroborated']}, "
        f"Unverified: {analysis['confidence_counts']['Unverified']})",
    ]
    if ai_summary:
        lines += ["", "## Agent Analysis", ai_summary]

    if clusters:
        lines += ["", "## Cross-Account Attribute Clusters"]
        for cl in clusters:
            plats = ", ".join(cl.get("platforms") or [])
            lines.append(
                f"- **[{cl.get('strength', 'Moderate')}] {cl.get('type', 'attribute')}** (`{cl.get('value', '')}`): {plats}"
            )

    def _append_findings_table(title: str, rows: List[Dict[str, Any]]) -> None:
        lines.extend([
            "",
            f"## {title} ({len(rows)})",
            "",
        ])
        if not rows:
            lines.append("_None in this category._")
            return
        lines.extend([
            "| Platform | Handle / URL | Extracted Metadata | Confidence | Match Score | Source Tool |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for f in rows:
            handle_col = f"[{f['handle']}]({f['url']})" if f["url"] else f"`{f['handle']}`"
            meta = f["metadata"].replace("|", "\\|")
            score_str = f"{f.get('match_score', '—')}/100 ({f.get('match_reason', '')})" if "match_score" in f else "—"
            lines.append(f"| {f['platform']} | {handle_col} | {meta} | **{f['confidence']}** | {score_str} | `{f['source']}` |")

    _append_findings_table("Verified Identity Accounts (Confirmed & Corroborated)", verified_findings)
    if unverified_findings:
        _append_findings_table("Unverified / Possible Handle Collisions", unverified_findings)

    lines += ["", "## Timeline & Archival Notes"]
    if analysis["timeline"]:
        for t in analysis["timeline"]:
            lines.append(f"- **{t['date']}:** {t['event']}")
    else:
        lines.append("- No explicit timestamps extracted in this run.")

    if analysis["notes"]:
        lines += ["", "## Operational Notes"]
        for n in analysis["notes"]:
            lines.append(f"- {n}")

    lines += ["", "## Recommended Next Pivots"]
    for p in analysis["next_pivots"]:
        lines.append(f"- **{p['title']}** — {p['reason']}")

    return "\n".join(lines)


async def _enrich_gravatar(analysis: Dict[str, Any], seeds_map: Dict[str, str]) -> None:
    """Zero-key Gravatar public profile & avatar lookup for email seeds."""
    email = (seeds_map.get("email") or "").strip().lower()
    if not email or "@" not in email:
        return
    import hashlib
    import httpx

    h = hashlib.md5(email.encode("utf-8")).hexdigest()
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
            resp = await client.get(f"https://en.gravatar.com/{h}.json", headers={"User-Agent": "people-osint-console"})
            if resp.status_code != 200:
                return
            entries = (resp.json().get("entry") or [])
            if not entries:
                return
            entry = entries[0]
            tp = analysis.setdefault("target_profile", {})
            dname = (entry.get("displayName") or entry.get("preferredUsername") or "").strip()
            thumb = (entry.get("thumbnailUrl") or "").strip()
            about = _clean_bio_snippet(entry.get("aboutMe") or "")
            loc = (entry.get("currentLocation") or "").strip()
            if _is_valid_name(dname) and dname not in tp.setdefault("display_names", []):
                tp["display_names"].insert(0, dname)
            if _is_valid_avatar(thumb) and thumb not in tp.setdefault("avatars", []):
                tp["avatars"].insert(0, thumb)
            if _is_valid_bio(about) and about not in tp.setdefault("bios", []):
                tp["bios"].insert(0, about[:160])
            if loc and loc not in tp.setdefault("locations", []):
                tp["locations"].append(loc)
            analysis["findings"].insert(0, {
                "platform": "Gravatar",
                "handle": dname or email,
                "url": entry.get("profileUrl") or f"https://gravatar.com/{h}",
                "metadata": f"Name: {dname}" + (f" | Location: {loc}" if loc else ""),
                "confidence": "Confirmed",
                "match_score": 95,
                "match_reason": "Direct email MD5 hash match on Gravatar",
                "source": "gravatar",
                "category": "Social",
                "_avatar_url": thumb if _is_valid_avatar(thumb) else "",
                "_extra": {
                    **({"display_name": dname} if _is_valid_name(dname) else {}),
                    **({"location": loc} if loc else {}),
                    **({"avatar": thumb} if _is_valid_avatar(thumb) else {}),
                },
            })
            _recompute_metrics(analysis)
    except Exception:
        pass


_CLUSTER_IGNORED_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "att.net", "outlook.com", "hotmail.com",
    "live.com", "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com",
    "comcast.net", "sbcglobal.net", "verizon.net",
    "github.com", "gitlab.com", "bsky.app", "bsky.social", "mastodon.social",
    "keybase.io", "dev.to", "news.ycombinator.com", "ycombinator.com", "lichess.org",
    "chess.com", "gravatar.com", "en.gravatar.com", "linkedin.com", "twitter.com", "x.com",
    "facebook.com", "instagram.com", "reddit.com", "youtube.com", "tiktok.com",
    "wikipedia.org", "en.wikipedia.org", "wikidata.org", "whois.com", "orcid.org",
    "openalex.org", "crossref.org", "search.crossref.org", "nih.gov", "pubmed.ncbi.nlm.nih.gov",
    "fec.gov", "sec.gov", "hhs.gov", "npiregistry.cms.hhs.gov", "archive.org", "web.archive.org",
    "hudsonrock.com", "ubuntu.com", "keyserver.ubuntu.com", "protonmail.ch", "openpgp.org",
    "keys.openpgp.org", "example.com", "example.org", "example.net", "wa.me", "t.me",
}


async def _enrich_avatar_dhash(analysis: Dict[str, Any]) -> None:
    """Download up to 8 unique finding avatars and boost cross-platform perceptual dHash matches (dist <= 10)."""
    findings = analysis.get("findings") or []
    avatar_findings: List[Tuple[int, str, str]] = []
    avatar_urls: List[str] = []
    for idx, f in enumerate(findings):
        av = (f.get("_avatar_url") or (f.get("_extra") or {}).get("avatar") or "").strip()
        if av and _is_valid_avatar(av):
            avatar_findings.append((idx, str(f.get("platform") or ""), av))
            avatar_urls.append(av)

    analysis["avatar_matches"] = []
    if len(set(u.lower() for u in avatar_urls)) < 2:
        return

    try:
        from osint_connectors import dhash_hamming_distance, fetch_avatar_dhashes

        url_hashes = await fetch_avatar_dhashes(avatar_urls, timeout=5.0, max_avatars=8)
    except Exception:
        return

    if len(url_hashes) < 2:
        return

    hashed_items: List[Tuple[int, str, str, int]] = []
    for idx, plat, av in avatar_findings:
        h = url_hashes.get(av)
        if h is not None:
            findings[idx]["_dhash"] = h
            hashed_items.append((idx, plat, av, h))

    matches: List[Dict[str, Any]] = []
    seen_pairs = set()
    for a_pos in range(len(hashed_items)):
        idx_a, plat_a, url_a, h_a = hashed_items[a_pos]
        norm_a = plat_a.lower().strip()
        for b_pos in range(a_pos + 1, len(hashed_items)):
            idx_b, plat_b, url_b, h_b = hashed_items[b_pos]
            norm_b = plat_b.lower().strip()
            if norm_a == norm_b:
                continue
            pair_key = tuple(sorted([norm_a, norm_b]))
            if pair_key in seen_pairs:
                continue
            dist = dhash_hamming_distance(h_a, h_b)
            if dist <= 10:
                seen_pairs.add(pair_key)
                matches.append({
                    "platform_a": plat_a,
                    "platform_b": plat_b,
                    "distance": dist,
                    "url_a": url_a,
                    "url_b": url_b,
                })
                for target_idx, other_plat in ((idx_a, plat_b), (idx_b, plat_a)):
                    f_obj = findings[target_idx]
                    reason = str(f_obj.get("match_reason") or "").strip()
                    reason_low = reason.lower()
                    if "matching avatar" not in reason_low and "same avatar photo" not in reason_low:
                        cur_score = int(f_obj.get("match_score", 20))
                        new_score = min(100, cur_score + 35)
                        f_obj["match_score"] = new_score
                        tag = f"matching avatar (dHash, dist={dist} with {other_plat})"
                        f_obj["match_reason"] = f"{reason}, {tag}" if reason else tag
                        if f_obj.get("confidence") != "Confirmed":
                            f_obj["confidence"] = "Confirmed" if new_score >= 75 else ("Corroborated" if new_score >= 40 else "Unverified")

    analysis["avatar_matches"] = matches
    if matches:
        pair_strs = [f"{m['platform_a']} <-> {m['platform_b']} (dist={m['distance']})" for m in matches[:4]]
        note = f"Perceptual Avatar Match (dHash): confirmed matching profile photo across {', '.join(pair_strs)}."
        if note not in analysis["notes"]:
            analysis["notes"].append(note)
        _recompute_metrics(analysis)


def _compute_attribute_clusters(analysis: Dict[str, Any], seeds_map: Dict[str, str]) -> List[Dict[str, Any]]:
    """Cluster >=2 distinct platforms sharing matching avatars, display names, locations, emails, or custom domains."""
    findings = analysis.get("findings") or []
    clusters: List[Dict[str, Any]] = []

    # 1. Avatar dHash clusters
    avatar_matches = analysis.get("avatar_matches") or []
    if avatar_matches:
        av_plats: List[str] = []
        min_dist = 64
        for m in avatar_matches:
            for pk in ("platform_a", "platform_b"):
                pv = str(m.get(pk) or "").strip()
                if pv and pv not in av_plats:
                    av_plats.append(pv)
            min_dist = min(min_dist, int(m.get("distance", 0)))
        if len(av_plats) >= 2:
            clusters.append({
                "type": "Matching Avatar (dHash)",
                "value": f"perceptual hash dist={min_dist}",
                "platforms": av_plats,
                "strength": "Strong",
            })

    # Collect per-platform attributes
    name_map: Dict[str, Tuple[str, List[str]]] = {}
    loc_map: Dict[str, Tuple[str, List[str]]] = {}
    email_map: Dict[str, Tuple[str, List[str]]] = {}
    domain_map: Dict[str, Tuple[str, List[str]]] = {}

    email_re = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
    dom_re = re.compile(r"\b([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.(?:com|org|net|io|dev|me|co|edu|gov|ai|app|info|uk|de|fr|ca|au))\b", re.I)

    def _add_attr(bucket: Dict[str, Tuple[str, List[str]]], key: str, display: str, plat: str) -> None:
        if not key or not plat:
            return
        if key not in bucket:
            bucket[key] = (display, [plat])
        elif plat not in bucket[key][1]:
            bucket[key][1].append(plat)

    for f in findings:
        plat = str(f.get("platform") or "").strip()
        if not plat:
            continue
        meta = str(f.get("metadata") or "")
        handle = str(f.get("handle") or "")
        url = str(f.get("url") or "")
        ex = f.get("_extra") or {}

        # Display name
        dname = str(ex.get("display_name") or "").strip()
        if not dname:
            m_n = re.search(r"Name:\s*([^|]+)", meta)
            if m_n:
                dname = m_n.group(1).strip()
        if dname and _is_valid_name(dname) and len(dname) >= 4:
            norm_n = " ".join(re.findall(r"[a-z0-9]+", dname.lower()))
            if norm_n:
                _add_attr(name_map, norm_n, dname, plat)

        # Location
        loc = str(ex.get("location") or "").strip()
        if not loc:
            m_l = re.search(r"(?:Location|Practice|City/State):\s*([^|]+)", meta, re.I)
            if m_l:
                loc = m_l.group(1).strip()
        if loc and len(loc) >= 3 and loc.lower() not in BOILERPLATE_NAMES:
            norm_l = " ".join(re.findall(r"[a-z0-9]+", loc.lower()))
            if norm_l:
                _add_attr(loc_map, norm_l, loc, plat)

        # Emails
        for em in set(email_re.findall(f"{handle} {meta}")):
            em_low = em.lower()
            _add_attr(email_map, em_low, em_low, plat)
            em_dom = em_low.split("@", 1)[1]
            if em_dom not in _CLUSTER_IGNORED_DOMAINS:
                _add_attr(domain_map, em_dom, em_dom, plat)

        # Custom domains (from _extra, handle, url, metadata)
        cand_doms: List[str] = []
        if ex.get("domain"):
            cand_doms.append(str(ex["domain"]).lower())
        if "." in handle and "@" not in handle and " " not in handle:
            cand_doms.append(handle.lower().strip("."))
        for dm in dom_re.findall(f"{meta} {url}"):
            cand_doms.append(dm.lower().removeprefix("www."))
        for d in cand_doms:
            d_clean = d.strip(".").removeprefix("www.")
            if "." in d_clean and d_clean not in _CLUSTER_IGNORED_DOMAINS:
                # Also skip subdomains of ignored domains
                if not any(d_clean.endswith("." + ign) for ign in _CLUSTER_IGNORED_DOMAINS):
                    _add_attr(domain_map, d_clean, d_clean, plat)

    for _, (disp, plats) in email_map.items():
        if len(plats) >= 2:
            clusters.append({
                "type": "Shared Email",
                "value": disp,
                "platforms": plats[:10],
                "strength": "Strong",
            })

    for _, (disp, plats) in domain_map.items():
        if len(plats) >= 2:
            clusters.append({
                "type": "Shared Custom Domain",
                "value": disp,
                "platforms": plats[:10],
                "strength": "Strong",
            })

    for _, (disp, plats) in name_map.items():
        if len(plats) >= 2:
            clusters.append({
                "type": "Matching Display Name",
                "value": disp,
                "platforms": plats[:10],
                "strength": "Strong" if (" " in disp or len(plats) >= 3) else "Moderate",
            })

    for _, (disp, plats) in loc_map.items():
        if len(plats) >= 2:
            clusters.append({
                "type": "Matching Location",
                "value": disp,
                "platforms": plats[:10],
                "strength": "Moderate",
            })

    clusters.sort(key=lambda c: (0 if c["strength"] == "Strong" else 1, -len(c["platforms"]), c["type"]))
    return clusters[:12]


def _compute_dossier_confidence(analysis: Dict[str, Any], seeds_map: Dict[str, str]) -> Dict[str, Any]:
    """Deterministic Executive Dossier Identity Confidence Score (0-100)."""
    findings = analysis.get("findings") or []
    c = analysis.get("confidence_counts") or {}
    confirmed = int(c.get("Confirmed", 0))
    corroborated = int(c.get("Corroborated", 0))
    unverified = int(c.get("Unverified", 0))
    verified = confirmed + corroborated

    if not findings:
        return {
            "score": 0,
            "grade": "Speculative",
            "verified_count": 0,
            "unverified_count": 0,
            "signals": ["No findings collected"],
        }

    score = 0
    signals: List[str] = []

    if confirmed > 0:
        pts = min(55, confirmed * 22)
        score += pts
        signals.append(f"+{pts} ({confirmed} Confirmed)")

    if corroborated > 0:
        pts = min(25, corroborated * 10)
        score += pts
        signals.append(f"+{pts} ({corroborated} Corroborated)")

    verified_sources = set()
    for f in findings:
        if f.get("confidence") in ("Confirmed", "Corroborated"):
            for s in str(f.get("source") or "").split(","):
                st = s.strip()
                if st:
                    verified_sources.add(st)
    if len(verified_sources) >= 2:
        score += 10
        signals.append(f"+10 ({len(verified_sources)} distinct verified sources)")

    avatar_matches = analysis.get("avatar_matches") or []
    if avatar_matches:
        score += 10
        signals.append(f"+10 ({len(avatar_matches)} dHash avatar match)")

    tp = analysis.get("target_profile") or {}
    has_name = bool(tp.get("display_names"))
    has_loc_or_dom = bool(tp.get("locations")) or any(
        cl.get("type") == "Shared Custom Domain" for cl in (analysis.get("attribute_clusters") or [])
    ) or any(f.get("source") == "domain-intel" and f.get("platform") == "Domain RDAP / WHOIS" for f in findings)
    if has_name and has_loc_or_dom:
        score += 5
        signals.append("+5 (name + location/domain corroborated)")

    if unverified >= 20 and verified == 0:
        score -= 10
        signals.append("-10 (high unverified collision risk)")

    score = max(0, min(100, score))
    if score >= 80:
        grade = "High"
    elif score >= 50:
        grade = "Moderate"
    elif score >= 25:
        grade = "Low"
    else:
        grade = "Speculative"

    return {
        "score": score,
        "grade": grade,
        "verified_count": verified,
        "unverified_count": unverified,
        "signals": signals,
    }


async def _enrich_github_patch_email(analysis: Dict[str, Any]) -> None:
    """If a GitHub profile was found, inspect public push events' .patch for commit author email."""
    gh_urls = [
        f.get("url", "")
        for f in analysis["findings"]
        if "github.com/" in str(f.get("url", "")).lower()
    ]
    if not gh_urls:
        return
    m = re.search(r"github\.com/([A-Za-z0-9\-]+)", gh_urls[0], re.I)
    if not m:
        return
    gh_user = m.group(1)
    try:
        import httpx

        async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
            ev_resp = await client.get(
                f"https://api.github.com/users/{gh_user}/events/public?per_page=10",
                headers={"Accept": "application/vnd.github+json", "User-Agent": "people-osint-console"},
            )
            if ev_resp.status_code != 200:
                return
            for ev in ev_resp.json():
                if ev.get("type") == "PushEvent":
                    repo = ev.get("repo", {}).get("name")
                    commits = ev.get("payload", {}).get("commits") or []
                    if repo and commits:
                        sha = commits[0].get("sha")
                        if sha:
                            patch_url = f"https://github.com/{repo}/commit/{sha}.patch"
                            p_resp = await client.get(patch_url)
                            if p_resp.status_code == 200:
                                fm = re.search(r"^From:\s*(.+?)\s*<([^>]+)>", p_resp.text, re.M)
                                if fm:
                                    name, email = fm.group(1).strip(), fm.group(2).strip()
                                    if "noreply.github.com" not in email.lower():
                                        analysis["findings"].insert(0, {
                                            "platform": "GitHub Commit (.patch)",
                                            "handle": email,
                                            "url": patch_url,
                                            "metadata": f"Commit Author: {name}",
                                            "confidence": "Confirmed",
                                            "match_score": 95,
                                            "match_reason": "Direct email extracted from public GitHub commit .patch",
                                            "source": "github-patch",
                                            "category": "Developer",
                                        })
                                        tp = analysis.setdefault("target_profile", {})
                                        if email not in tp.setdefault("emails", []):
                                            tp["emails"].append(email)
                                        if _is_valid_name(name) and name not in tp.setdefault("display_names", []):
                                            tp["display_names"].append(name)
                                        _recompute_metrics(analysis)
                                        analysis["next_pivots"].insert(0, {
                                            "title": f"Pivot to email scan for '{email}'",
                                            "reason": "Extracted from public GitHub commit .patch header.",
                                            "action_type": "rescan",
                                            "seed_type": "email",
                                            "seed_value": email,
                                        })
                                        return
    except Exception:
        pass


async def _call_llm_provider(
    provider: str,
    model: str,
    api_key: str,
    base_url: str,
    prompt: str,
) -> Optional[str]:
    import httpx

    system_msg = (
        "You are an authorized passive OSINT & digital-footprint analyst. "
        "All inputs come from public, non-intrusive CLI metadata tools. "
        "Provide an objective, factual intelligence summary and defensive pivot recommendations "
        "grounded strictly in the provided JSON."
    )

    async with httpx.AsyncClient(timeout=90.0) as client:
        if provider == "ollama":
            root = (base_url or "http://127.0.0.1:11434").rstrip("/")
            chosen_model = model
            if not chosen_model:
                try:
                    tags = await client.get(f"{root}/api/tags")
                    if tags.status_code == 200:
                        models_list = tags.json().get("models") or []
                        if models_list:
                            chosen_model = models_list[0].get("name", "")
                except Exception:
                    pass
            chosen_model = chosen_model or "huihui_ai/qwen3.5-abliterated:9b"
            resp = await client.post(
                f"{root}/api/chat",
                json={
                    "model": chosen_model,
                    "stream": False,
                    "messages": [
                        {"role": "system", "content": system_msg},
                        {"role": "user", "content": prompt},
                    ],
                },
            )
            if resp.status_code == 404:
                raise RuntimeError(f"Ollama model '{chosen_model}' not found (404). Pick an installed model in Agent Settings.")
            resp.raise_for_status()
            return (resp.json().get("message", {}).get("content") or "").strip()

        if provider in ("openrouter", "openai"):
            default_url = (
                "https://openrouter.ai/api/v1/chat/completions"
                if provider == "openrouter"
                else "https://api.openai.com/v1/chat/completions"
            )
            url = (base_url.rstrip("/") + "/chat/completions") if base_url else default_url
            headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
            resp = await client.post(
                url,
                headers=headers,
                json={
                    "model": model or ("deepseek/deepseek-chat" if provider == "openrouter" else "gpt-4o-mini"),
                    "messages": [
                        {"role": "system", "content": system_msg},
                        {"role": "user", "content": prompt},
                    ],
                },
            )
            resp.raise_for_status()
            choices = resp.json().get("choices") or []
            if choices:
                return (choices[0].get("message", {}).get("content") or "").strip()
            return None

        if provider == "anthropic":
            url = (base_url.rstrip("/") + "/v1/messages") if base_url else "https://api.anthropic.com/v1/messages"
            resp = await client.post(
                url,
                headers={
                    "x-api-key": api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": model or "claude-3-5-haiku-latest",
                    "max_tokens": 1024,
                    "system": system_msg,
                    "messages": [{"role": "user", "content": prompt}],
                },
            )
            resp.raise_for_status()
            blocks = resp.json().get("content") or []
            texts = [b.get("text", "") for b in blocks if b.get("type") == "text"]
            return "\n".join(texts).strip() or None

        if provider == "gemini":
            from google import genai

            gclient = genai.Client(api_key=api_key)
            resp = gclient.models.generate_content(
                model=model or "gemini-2.5-flash",
                contents=f"{system_msg}\n\n{prompt}",
            )
            return resp.text.strip() if resp and resp.text else None

    return None


def _build_builtin_summary(analysis: Dict[str, Any], seeds_map: Dict[str, str]) -> str:
    tp = analysis.get("target_profile") or {}
    c = analysis["confidence_counts"]
    dc = analysis.get("dossier_confidence") or _compute_dossier_confidence(analysis, seeds_map)
    clusters = analysis.get("attribute_clusters") or []
    findings = analysis.get("findings") or []
    seed_desc = ", ".join(f"{k}: {v}" for k, v in seeds_map.items())

    confirmed_n = c.get("Confirmed", 0)
    corrob_n = c.get("Corroborated", 0)
    unver_n = c.get("Unverified", 0)
    verified_n = confirmed_n + corrob_n

    # Paragraph 1: Executive Dossier Confidence & Verified Identity vs Possible Collisions
    names = tp.get("display_names") or []
    locs = tp.get("locations") or []
    verified_hits = [f for f in findings if f.get("confidence") in ("Confirmed", "Corroborated")]
    top_scored = [f"{f['platform']} ({f.get('match_score', '—')})" for f in verified_hits[:7]]

    p1_parts = [
        f"Dossier Confidence: {dc.get('score', 0)}/100 ({dc.get('grade', 'Speculative')}). "
        f"Passive reconnaissance across ({seed_desc}) surfaced {verified_n} Verified Identity hit(s) "
        f"({confirmed_n} Confirmed, {corrob_n} Corroborated) separated from {unver_n} Unverified / possible handle collision(s)."
    ]
    if names:
        p1_parts.append(f"Resolved display name(s): {', '.join(names[:4])}.")
    if locs:
        p1_parts.append(f"Associated location(s): {', '.join(locs[:4])}.")
    if top_scored:
        p1_parts.append(f"Highest-scoring verified accounts: {', '.join(top_scored)}.")

    # Paragraph 2: Cross-Account Clusters, Domain Intel, PGP, Public Records & Breaches
    pgp_hits = [f for f in findings if "pgp" in str(f.get("source", "")).lower() or f.get("category") == "Crypto/PGP"]
    dom_hits = [f for f in findings if "domain-intel" in str(f.get("source", "")).lower() or f.get("category") == "Domain/DNS"]
    pub_hits = [f for f in findings if "public-records" in str(f.get("source", "")).lower() or f.get("category") in ("Public Records", "Academic")]
    breaches = [f for f in findings if f.get("category") == "Breach/Paste"]
    phone_hits = [f for f in findings if f.get("source") in ("phone-recon", "phoneinfoga")]
    meta_hits = [f for f in findings if f.get("category") == "Metadata"]
    p2_parts = []
    if clusters:
        cl_desc = "; ".join(f"{cl['type']} '{cl['value']}' ({len(cl['platforms'])} platforms)" for cl in clusters[:3])
        p2_parts.append(f"Cross-Account Attribute Clusters: {cl_desc}.")
    if dom_hits:
        p2_parts.append(f"Domain & Email Infrastructure: {len(dom_hits)} verified DNS/RDAP/WebFinger record(s) ({', '.join(dict.fromkeys(f['platform'] for f in dom_hits[:4]))}).")
    if pgp_hits:
        p2_parts.append(f"Cryptographic / PGP Records: {len(pgp_hits)} hit(s) ({', '.join(f['platform'] for f in pgp_hits[:4])}).")
    if pub_hits:
        p2_parts.append(f"Public & Academic Records: {len(pub_hits)} hit(s) across {', '.join(dict.fromkeys(f['platform'] for f in pub_hits[:5]))}.")
    if breaches:
        sample_b = ", ".join(f["platform"].replace("Breach: ", "") for f in breaches[:6])
        p2_parts.append(f"Breach Exposure: {len(breaches)} public breach/infostealer listing(s) detected (including {sample_b}).")
    if phone_hits:
        p2_parts.append(f"Phone Intelligence: {phone_hits[0].get('metadata', '')}.")
    if meta_hits:
        p2_parts.append(f"Document/Image Metadata: {meta_hits[0].get('metadata', '')}.")
    if not p2_parts:
        p2_parts.append("Exposure & Public Records: No public breach-index listings, PGP keys, custom domain records, or public registry records were surfaced in this pass.")

    # Paragraph 3: False-Positive / Collision Warnings & Next Pivots
    top_piv = analysis["next_pivots"][0]["title"] if analysis.get("next_pivots") else "Review confirmed accounts"
    u_seed = (seeds_map.get("username") or "").lstrip("@")
    warn_bits = []
    if unver_n >= 25:
        warn_bits.append(f"High unverified volume ({unver_n}) indicates handle-collision risk across unrelated users")
    elif u_seed and len(u_seed) <= 5 and unver_n >= 8:
        warn_bits.append(f"Short handle ('{u_seed}') carries elevated collision risk")
    elif unver_n > 0 and verified_n > 0:
        warn_bits.append(f"{unver_n} unverified hit(s) remain separated—use 'Verified Only' filter to focus on corroborated identity")
    warn_str = f" Caution: {'; '.join(warn_bits)}." if warn_bits else ""
    p3 = f"Verification & Next Steps:{warn_str} Recommended immediate pivot: {top_piv}."

    return "\n\n".join([" ".join(p1_parts), " ".join(p2_parts), p3])


async def generate_report(
    session: Dict[str, Any],
    gemini_api_key: Optional[str] = None,
    provider: str = "builtin",
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
) -> Dict[str, Any]:
    analysis = parse_session_findings(session, keep_private=True)
    seeds_map = session.get("seeds") or {analysis["seed_type"]: analysis["seed_value"]}
    await _enrich_gravatar(analysis, seeds_map)
    await _enrich_github_patch_email(analysis)
    await _enrich_avatar_dhash(analysis)

    # Strict HTTP verification pass on ALL clickable URLs (zero broken/WAF/SPA/dot-truncated links)
    filtered_count = 0
    if analysis.get("findings"):
        try:
            from osint_connectors import validate_finding_urls

            valid_findings, filtered_count = await validate_finding_urls(analysis["findings"], seeds_map)
            if isinstance(valid_findings, list):
                analysis["findings"] = valid_findings
                if filtered_count > 0:
                    analysis["notes"].append(
                        f"Filtered {filtered_count} dead, bot-walled, or soft-404 links via strict HTTP verification."
                    )
        except Exception as exc:
            analysis["notes"].append(f"HTTP URL verification skipped ({exc}).")
    analysis["filtered_links_count"] = filtered_count
    _recompute_metrics(analysis)

    # Cross-Account Attribute Clustering & Executive Dossier Confidence Score (0-100)
    analysis["attribute_clusters"] = _compute_attribute_clusters(analysis, seeds_map)
    analysis["dossier_confidence"] = _compute_dossier_confidence(analysis, seeds_map)

    # Strip private helper keys from findings before serializing / passing to LLM
    for item in analysis.get("findings") or []:
        for priv in ("_direct_proof", "_extra", "_is_public_record", "_is_web_search", "_avatar_url", "_dhash"):
            item.pop(priv, None)

    # Source Coverage Matrix (transparent tool run summary)
    tools_map = session.get("tools") or {}
    cov_completed = [k for k, v in tools_map.items() if isinstance(v, dict) and v.get("status") == "completed"]
    cov_failed = [k for k, v in tools_map.items() if isinstance(v, dict) and v.get("status") == "failed"]
    cov_idle = [k for k, v in tools_map.items() if isinstance(v, dict) and v.get("status") not in ("completed", "failed")]
    analysis["source_coverage"] = {
        "completed": cov_completed,
        "failed": cov_failed,
        "idle_count": len(cov_idle),
        "total_tools": len(tools_map),
    }

    prov = (provider or "builtin").lower().strip()
    if prov == "builtin" and gemini_api_key:
        prov = "gemini"

    env_keys = {
        "gemini": os.environ.get("GEMINI_API_KEY", ""),
        "openrouter": os.environ.get("OPENROUTER_API_KEY", ""),
        "openai": os.environ.get("OPENAI_API_KEY", ""),
        "anthropic": os.environ.get("ANTHROPIC_API_KEY", ""),
    }
    resolved_key = (api_key or gemini_api_key or env_keys.get(prov, "")).strip()
    ai_summary: Optional[str] = None
    engine = "Built-in OSINT Correlation Engine (Zero-API-Key)"

    if prov != "builtin" and (prov == "ollama" or resolved_key):
        try:
            compact = {
                "seeds": session.get("seeds") or {analysis["seed_type"]: analysis["seed_value"]},
                "target_profile": analysis.get("target_profile"),
                "counts": analysis["confidence_counts"],
                "categories": analysis["category_counts"],
                "top_findings": analysis["findings"][:35],
                "timeline": analysis["timeline"],
                "notes": analysis["notes"],
            }
            prompt = (
                "Synthesize a cohesive single-person Target Profile from the passive OSINT findings below in 2-3 concise paragraphs: "
                "who this person appears to be (names, handles, emails, locations, interests/roles), "
                "key high-confidence account correlations, any exposure/metadata risks, and the top 2 concrete next pivots. "
                "Do not invent any URLs or facts not present in the JSON.\n\n"
                f"{json.dumps(compact, indent=2)}"
            )
            ai_summary = await _call_llm_provider(
                prov, (model or "").strip(), resolved_key, (base_url or "").strip(), prompt
            )
            if ai_summary:
                engine = f"{prov.capitalize()} ({model or 'default'}) + OSINT Correlation Engine"
        except Exception as exc:
            analysis["notes"].append(f"{prov} synthesis skipped ({exc}); using built-in correlation engine.")

    if not ai_summary:
        ai_summary = _build_builtin_summary(analysis, seeds_map)

    analysis["engine"] = engine
    analysis["ai_summary"] = ai_summary
    analysis["markdown"] = _build_markdown_dossier(analysis, ai_summary)
    session["report"] = analysis
    return analysis
