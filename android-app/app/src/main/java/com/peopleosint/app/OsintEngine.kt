package com.peopleosint.app

import android.content.Context
import androidx.exifinterface.media.ExifInterface
import com.google.i18n.phonenumbers.PhoneNumberToCarrierMapper
import com.google.i18n.phonenumbers.PhoneNumberUtil
import com.google.i18n.phonenumbers.geocoding.PhoneNumberOfflineGeocoder
import okhttp3.FormBody
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

data class AndroidToolDef(
    val id: String,
    val name: String,
    val purpose: String,
    val seeds: List<String>
)

data class HttpResponseData(
    val code: Int,
    val finalUrl: String,
    val contentType: String,
    val body: String,
    val retryAfter: String = ""
)

fun JSONObject.optStr(key: String, fallback: String = ""): String {
    if (isNull(key)) return fallback
    val v = optString(key, fallback).trim()
    return if (v.equals("null", ignoreCase = true)) fallback else v
}

object OsintHelpers {
    const val DEFAULT_UA =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    const val SEC_UA = "PeopleOSINTConsole/1.0 (osint-research@example.com)"
    const val CHESS_UA = "PeopleOSINTConsole/1.0 (contact: osint-research@example.com)"
    const val POLITE_UA = "PeopleOSINTConsole/1.0 (https://github.com/osint; osint-research@example.com)"

    val EMAIL_REGEX = Regex("[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}")
    private val HTML_TAG_REGEX = Regex("<[^>]+>")
    private val TITLE_REGEX = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
    private val SCRIPT_STYLE_REGEX = Regex("<(script|style|noscript)[^>]*>.*?</\\1>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
    private val NUMERIC_ENTITY_DEC = Regex("&#(\\d+);")
    private val NUMERIC_ENTITY_HEX = Regex("&#x([0-9a-fA-F]+);", RegexOption.IGNORE_CASE)

    val US_STATES: Map<String, String> = mapOf(
        "AL" to "AL", "ALABAMA" to "AL",
        "AK" to "AK", "ALASKA" to "AK",
        "AZ" to "AZ", "ARIZONA" to "AZ",
        "AR" to "AR", "ARKANSAS" to "AR",
        "CA" to "CA", "CALIFORNIA" to "CA",
        "CO" to "CO", "COLORADO" to "CO",
        "CT" to "CT", "CONNECTICUT" to "CT",
        "DE" to "DE", "DELAWARE" to "DE",
        "DC" to "DC", "DISTRICT OF COLUMBIA" to "DC",
        "FL" to "FL", "FLORIDA" to "FL",
        "GA" to "GA", "GEORGIA" to "GA",
        "HI" to "HI", "HAWAII" to "HI",
        "ID" to "ID", "IDAHO" to "ID",
        "IL" to "IL", "ILLINOIS" to "IL",
        "IN" to "IN", "INDIANA" to "IN",
        "IA" to "IA", "IOWA" to "IA",
        "KS" to "KS", "KANSAS" to "KS",
        "KY" to "KY", "KENTUCKY" to "KY",
        "LA" to "LA", "LOUISIANA" to "LA",
        "ME" to "ME", "MAINE" to "ME",
        "MD" to "MD", "MARYLAND" to "MD",
        "MA" to "MA", "MASSACHUSETTS" to "MA",
        "MI" to "MI", "MICHIGAN" to "MI",
        "MN" to "MN", "MINNESOTA" to "MN",
        "MS" to "MS", "MISSISSIPPI" to "MS",
        "MO" to "MO", "MISSOURI" to "MO",
        "MT" to "MT", "MONTANA" to "MT",
        "NE" to "NE", "NEBRASKA" to "NE",
        "NV" to "NV", "NEVADA" to "NV",
        "NH" to "NH", "NEW HAMPSHIRE" to "NH",
        "NJ" to "NJ", "NEW JERSEY" to "NJ",
        "NM" to "NM", "NEW MEXICO" to "NM",
        "NY" to "NY", "NEW YORK" to "NY",
        "NC" to "NC", "NORTH CAROLINA" to "NC",
        "ND" to "ND", "NORTH DAKOTA" to "ND",
        "OH" to "OH", "OHIO" to "OH",
        "OK" to "OK", "OKLAHOMA" to "OK",
        "OR" to "OR", "OREGON" to "OR",
        "PA" to "PA", "PENNSYLVANIA" to "PA",
        "RI" to "RI", "RHODE ISLAND" to "RI",
        "SC" to "SC", "SOUTH CAROLINA" to "SC",
        "SD" to "SD", "SOUTH DAKOTA" to "SD",
        "TN" to "TN", "TENNESSEE" to "TN",
        "TX" to "TX", "TEXAS" to "TX",
        "UT" to "UT", "UTAH" to "UT",
        "VT" to "VT", "VERMONT" to "VT",
        "VA" to "VA", "VIRGINIA" to "VA",
        "WA" to "WA", "WASHINGTON" to "WA",
        "WV" to "WV", "WEST VIRGINIA" to "WV",
        "WI" to "WI", "WISCONSIN" to "WI",
        "WY" to "WY", "WYOMING" to "WY"
    )

    val US_STATE_CODES: Set<String> = US_STATES.values.toSet()

    val US_STATE_CODE_TO_NAME: Map<String, String> = US_STATES
        .filter { it.key.length > 2 }
        .entries
        .associate { (name, code) ->
            code to name.lowercase().split(" ").joinToString(" ") { w ->
                w.replaceFirstChar { it.uppercase() }
            }
        }

    val RESERVED_EMAIL_DOMAINS = setOf(
        "example.com", "example.org", "example.net", "test.com", "localhost", "invalid"
    )

    val GENERIC_EMAIL_NAME_TOKENS = setOf(
        "noreply", "donotreply", "admin", "administrator", "support", "info", "contact",
        "sales", "billing", "help", "helpdesk", "service", "services", "team", "office",
        "webmaster", "postmaster", "mailer", "daemon", "security", "privacy", "abuse",
        "notifications", "notification", "newsletter", "no", "reply", "do", "not",
        "mail", "email", "user", "guest", "root"
    )

    val SOFT404_TITLE_PHRASES = listOf(
        "page not found", "404 not found", "404 error", "error 404", "not found",
        "user not found", "profile not found", "account not found", "member not found",
        "page doesn't exist", "page does not exist", "this page isn't available",
        "parece que esta pÃ¡gina nÃ£o existe", "pÃ¡gina nÃ£o encontrada", "pagina no encontrada",
        "seite nicht gefunden", "page introuvable", "closed user",
        "client challenge", "just a moment", "checking your browser",
        "making sure you're not a bot", "making sure you\u2019re not a bot",
        "attention required", "access denied", "undefined |", "wikimedia error",
        "verify you are human", "are you a robot", "bot detection", "security check", "ddos-guard"
    )

    val SOFT404_EXACT_TITLES = setOf(
        "404", "not found", "filtered", "log in", "login", "sign in", "signin", "sign up",
        "facebook", "facebook - log in or sign up", "dailymotion", "instagram", "error",
        "reddit", "reddit - dive into anything", "reddit - the heart of the internet",
        "twitch", "spotify", "spotify \u2013 web player", "spotify - web player",
        "spotify \u2013 web player: music for everyone",
        "x", "twitter", "x / twitter", "tiktok", "pinterest",
        "linkedin", "linkedin: log in or sign up", "get a shelf",
        "odysee", "instapaper", "tryhackme", "hubski", "authorstream"
    )

    val SOFT404_BODY_PHRASES = listOf(
        "sorry, this page isn't available",
        "sorry, that page doesn't exist",
        "this account doesn't exist",
        "this account has been suspended",
        "nobody on reddit goes by that name",
        "the page you requested was not found",
        "parece que esta pÃ¡gina nÃ£o existe",
        "the user you are looking for does not exist",
        "we couldn't find the page you were looking for",
        "we could not find the page you were looking for",
        "hmm...this page doesn\u2019t exist",
        "hmm...this page doesn't exist",
        "no such user"
    )

    val LOGIN_REDIRECT_SEGMENTS = listOf(
        "/login", "/signin", "/sign-in", "/sign_in", "/signup", "/sign-up",
        "/register", "/accounts/login", "/auth", "/.stile/challenge",
        "/404", "/not-found", "/notfound", "/error", "/suspended"
    )

    val API_OR_NON_HTML_URL_SEGMENTS = listOf(
        "/api/", "/v1/", "/v2/", "/v3/", "/v4/", "special:centralauth"
    )

    val SEARCH_ENGINE_INTERNAL_DOMAINS = listOf(
        "duckduckgo.com", "yahoo.com", "bing.com", "google.com", "microsoft.com",
        "yimg.com", "w3.org", "doubleclick.net", "googlesyndication.com", "bingj.com", "msn.com"
    )

    fun urlEncode(s: String): String = URLEncoder.encode(s, "UTF-8")

    fun urlEncodePathSeg(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    fun urlDecode(s: String): String = try {
        URLDecoder.decode(s, "UTF-8")
    } catch (_: Exception) {
        s
    }

    fun unescapeHtml(raw: String): String {
        if (raw.isEmpty()) return ""
        var s = raw
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&apos;", "'")
            .replace("&nbsp;", " ")
            .replace("&ndash;", "\u2013")
            .replace("&mdash;", "\u2014")
            .replace("&rsquo;", "\u2019")
            .replace("&lsquo;", "\u2018")
            .replace("&rdquo;", "\u201D")
            .replace("&ldquo;", "\u201C")
        s = NUMERIC_ENTITY_DEC.replace(s) { m ->
            val cp = m.groupValues[1].toIntOrNull()
            if (cp != null && cp in 32..0x10FFFF) String(Character.toChars(cp)) else m.value
        }
        s = NUMERIC_ENTITY_HEX.replace(s) { m ->
            val cp = m.groupValues[1].toIntOrNull(16)
            if (cp != null && cp in 32..0x10FFFF) String(Character.toChars(cp)) else m.value
        }
        return s
    }

    fun cleanHtmlText(raw: String): String {
        if (raw.isEmpty()) return ""
        val decoded = unescapeHtml(raw)
        return HTML_TAG_REGEX.replace(decoded, " ").replace(Regex("\\s+"), " ").trim()
    }

    fun extractTitle(body: String): String {
        val snippet = if (body.length > 65536) body.substring(0, 65536) else body
        val m = TITLE_REGEX.find(snippet) ?: return ""
        return unescapeHtml(m.groupValues[1]).replace(Regex("\\s+"), " ").trim()
    }

    fun visibleTextLower(body: String): String {
        val snippet = if (body.length > 65536) body.substring(0, 65536) else body
        val stripped = SCRIPT_STYLE_REGEX.replace(snippet, " ")
        val noTags = HTML_TAG_REGEX.replace(stripped, " ")
        return unescapeHtml(noTags).replace(Regex("\\s+"), " ").trim().lowercase()
    }

    fun detectSoft404OrChallenge(body: String): Boolean {
        val snippet = if (body.length > 65536) body.substring(0, 65536) else body
        val title = extractTitle(snippet)
        if (title.isBlank()) return true
        val titleLow = title.lowercase()
        if (titleLow in SOFT404_EXACT_TITLES) return true
        if (SOFT404_TITLE_PHRASES.any { it in titleLow }) return true
        val bodyLow = snippet.lowercase()
        if (SOFT404_BODY_PHRASES.any { it in bodyLow }) return true
        return false
    }

    fun isApiOrNonHtmlUrl(url: String): Boolean {
        val low = url.lowercase()
        val path = try {
            URI(low).path ?: ""
        } catch (_: Exception) {
            ""
        }
        if (path.endsWith(".json")) return true
        return API_OR_NON_HTML_URL_SEGMENTS.any { it in low }
    }

    fun isLoginOrErrorRedirect(origUrl: String, finalUrl: String): Boolean {
        val origPathRaw = try { URI(origUrl).path ?: "" } catch (_: Exception) { "" }
        val finalPathRaw = try { URI(finalUrl).path ?: "" } catch (_: Exception) { "" }
        val origPath = origPathRaw.trim('/').lowercase()
        val finalPath = finalPathRaw.lowercase()
        val finalStripped = finalPath.trim('/')

        if (origPath.isNotEmpty() && finalStripped.isEmpty()) return true
        val origLow = origPathRaw.lowercase()
        for (seg in LOGIN_REDIRECT_SEGMENTS) {
            if (finalPath == seg || finalPath.startsWith("$seg/") || seg in finalPath) {
                if (seg == "/404" || seg == "/.stile/challenge" || seg !in origLow) {
                    return true
                }
            }
        }
        return false
    }

    fun isDirectApiBackedUrl(url: String, source: String = "", confidence: String = ""): Boolean {
        val parsed = try { URI(url) } catch (_: Exception) { return false }
        val host = (parsed.host ?: "").lowercase()
        val path = (parsed.path ?: "").lowercase()

        if (host == "wa.me" || host == "t.me" || host == "gravatar.com" || host.endsWith(".gravatar.com")) return true
        if (host == "web.archive.org") return true
        if (host == "npiregistry.cms.hhs.gov" && "/provider-view/" in path) return true
        if (host in setOf(
                "fec.gov", "www.fec.gov", "wikidata.org", "www.wikidata.org",
                "orcid.org", "www.orcid.org", "openalex.org", "www.openalex.org",
                "sec.gov", "www.sec.gov", "rdap.org", "maps.google.com"
            )
        ) return true
        if (host == "github.com" && ("/commit/" in path || "/blob/" in path)) return true
        if (source == "pgp-keyservers" && confidence == "Confirmed" && host in setOf(
                "keyserver.ubuntu.com", "api.protonmail.ch", "keys.openpgp.org"
            )
        ) return true
        if (source in setOf("dork-builder", "phone-dorks") && host == "duckduckgo.com") return true
        if (source == "email-recon" && host == "login.microsoftonline.com") return true
        return false
    }

    fun isSearchEngineInternalUrl(url: String): Boolean {
        val host = try { (URI(url).host ?: "").lowercase() } catch (_: Exception) { return true }
        if (host.isBlank()) return true
        return SEARCH_ENGINE_INTERNAL_DOMAINS.any { dom -> host == dom || host.endsWith(".$dom") }
    }

    fun inferNameFromEmail(email: String): String {
        val raw = email.trim()
        if (raw.isEmpty() || '@' !in raw) return ""
        var local = raw.substringBefore('@')
        if ('+' in local) local = local.substringBefore('+')
        if ('.' !in local && '_' !in local && '-' !in local) return ""
        val parts = local.split(Regex("[._\\-]+")).filter { it.isNotEmpty() }
        if (parts.size != 2) return ""
        val cleaned = mutableListOf<String>()
        for (p in parts) {
            val token = p.replace(Regex("\\d+$"), "")
            if (token.length < 2 || !token.all { it.isLetter() }) return ""
            if (token.lowercase() in GENERIC_EMAIL_NAME_TOKENS) return ""
            cleaned.add(token.lowercase().replaceFirstChar { it.uppercase() })
        }
        return "${cleaned[0]} ${cleaned[1]}"
    }

    fun splitFullName(fullName: String): Pair<String, String> {
        val tokens = fullName.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
        return when {
            tokens.isEmpty() -> "" to ""
            tokens.size == 1 -> tokens[0] to ""
            else -> tokens.first() to tokens.last()
        }
    }

    fun parseUsState(location: String): String {
        val cleaned = location.trim()
        if (cleaned.isEmpty()) return ""
        val upper = cleaned.uppercase()
        if (upper in US_STATE_CODES) return upper
        US_STATES[upper]?.let { return it }

        val parts = cleaned.split(Regex("[,;/|]+")).map { it.trim() }.filter { it.isNotEmpty() }
        for (part in parts.asReversed()) {
            val pUp = part.uppercase()
            US_STATES[pUp]?.let { return it }
            val tokens = Regex("[A-Za-z]+").findAll(pUp).map { it.value }.toList()
            if (tokens.isEmpty()) continue
            if (tokens.size >= 2) {
                val twoWord = "${tokens[0]} ${tokens[1]}"
                US_STATES[twoWord]?.let { return it }
            }
            for (tok in tokens) {
                if (tok in US_STATE_CODES) return tok
            }
            for (tok in tokens) {
                US_STATES[tok]?.let { return it }
            }
        }
        return ""
    }

    fun locationTokens(location: String): List<String> {
        if (location.isBlank()) return emptyList()
        val tokens = mutableListOf<String>()
        val stateCode = parseUsState(location)
        if (stateCode.isNotEmpty()) {
            tokens.add(stateCode.lowercase())
            US_STATE_CODE_TO_NAME[stateCode]?.let { tokens.add(it.lowercase()) }
        }
        for (part in location.split(Regex("[,;/|]+"))) {
            val cleaned = part.replace(Regex("\\d+"), "").trim().lowercase()
            if (cleaned.length >= 3 && cleaned !in tokens) {
                tokens.add(cleaned)
            }
        }
        return tokens
    }

    fun isoToDate(raw: String?): String {
        val s = (raw ?: "").trim()
        val m = Regex("^(\\d{4}-\\d{2}-\\d{2})").find(s)
        return m?.groupValues?.get(1) ?: ""
    }

    fun normalizeDateStr(raw: String?): String {
        val s = (raw ?: "").trim()
        if (s.isEmpty()) return ""
        Regex("^(\\d{4})-(\\d{2})-(\\d{2})").find(s)?.let {
            return "${it.groupValues[1]}-${it.groupValues[2]}-${it.groupValues[3]}"
        }
        Regex("^(\\d{4})-(\\d{2})$").find(s)?.let {
            return "${it.groupValues[1]}-${it.groupValues[2]}-01"
        }
        Regex("^(\\d{4})$").find(s)?.let {
            return "${it.groupValues[1]}-01-01"
        }
        return ""
    }

    fun epochToDate(epochVal: Double, isMs: Boolean = false): String {
        if (epochVal <= 0.0 || epochVal.isNaN()) return ""
        val ms = if (isMs || epochVal > 1e11) epochVal.toLong() else (epochVal * 1000.0).toLong()
        return try {
            val sdf = SimpleDateFormat("yyyy-MM-dd", Locale.US)
            sdf.timeZone = TimeZone.getTimeZone("UTC")
            sdf.format(Date(ms))
        } catch (_: Exception) {
            ""
        }
    }

    fun platformLabelFromUrl(url: String): String {
        val host = try {
            (URI(url).host ?: "").lowercase().removePrefix("www.")
        } catch (_: Exception) {
            ""
        }
        val known = mapOf(
            "linkedin.com" to "LinkedIn (Web)",
            "en.wikipedia.org" to "Wikipedia (Web)",
            "wikipedia.org" to "Wikipedia (Web)",
            "facebook.com" to "Facebook (Web)",
            "instagram.com" to "Instagram (Web)",
            "github.com" to "GitHub (Web)",
            "x.com" to "X (Web)",
            "twitter.com" to "Twitter (Web)",
            "healthgrades.com" to "Healthgrades (Web)",
            "doctor.webmd.com" to "WebMD (Web)",
            "reddit.com" to "Reddit (Web)"
        )
        for ((dom, label) in known) {
            if (host == dom || host.endsWith(".$dom")) return label
        }
        return if (host.isNotEmpty()) "Web ($host)" else "Web Search"
    }

    fun dedupPreserve(items: List<String>): List<String> {
        val seen = HashSet<String>()
        val out = mutableListOf<String>()
        for (item in items) {
            val v = item.trim()
            if (v.isEmpty()) continue
            val k = v.lowercase()
            if (seen.add(k)) out.add(v)
        }
        return out
    }
}

class OsintEngine(private val context: Context) {

    val runsDir = File(context.filesDir, "runs").apply { mkdirs() }
    val uploadsDir = File(context.filesDir, "uploads").apply { mkdirs() }

    val http: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .followRedirects(true)
        .followSslRedirects(true)
        .build()

    private val batchExecutor = Executors.newCachedThreadPool()
    private val toolExecutor = Executors.newFixedThreadPool(6)
    private val subExecutor = Executors.newFixedThreadPool(12)
    private val sessions = ConcurrentHashMap<String, JSONObject>()
    private val cancelFlags = ConcurrentHashMap<String, AtomicBoolean>()
    private val activeFutures = ConcurrentHashMap<String, Future<*>>()
    private val listeners = CopyOnWriteArrayList<(String, JSONObject) -> Unit>()

    val toolDefs: List<AndroidToolDef> = listOf(
        AndroidToolDef(
            "username-sweep",
            "username-sweep (45+ platforms, strict HTTP 200)",
            "Concurrent public handle sweep with strict 200/HTML/WAF/SPA/handle verification",
            listOf("username")
        ),
        AndroidToolDef(
            "rich-profiles",
            "rich-profiles (Keybase/Bluesky/GitHub/HN/Dev.to/Chess)",
            "High-precision JSON profile, cryptographic proof, GPG & .patch email lookup",
            listOf("username", "email")
        ),
        AndroidToolDef(
            "breach-exposure",
            "breach-exposure (XposedOrNot/LeakCheck/Cavalier/COMB/GitHub)",
            "5-source zero-key breach, infostealer, COMB (redacted) & public code-leak scanner",
            listOf("email", "username")
        ),
        AndroidToolDef(
            "pgp-keyservers",
            "pgp-keyservers (Ubuntu HKP + Proton + VKS)",
            "Zero-key OpenPGP keyserver lookup for real names, alt emails & key dates",
            listOf("email")
        ),
        AndroidToolDef(
            "web-people-search",
            "web-people-search (Yahoo + DDG People Search)",
            "Passive web people search via Yahoo HTML primary & DDG fallback",
            listOf("full_name", "email")
        ),
        AndroidToolDef(
            "public-records",
            "public-records (FEC/NPI/SEC/ORCID/OpenAlex/Wikidata)",
            "US public records, academic ORCID/OpenAlex & Wikidata identity lookup",
            listOf("full_name", "email")
        ),
        AndroidToolDef(
            "email-recon",
            "email-recon (DNS + O365 + GitHub)",
            "MX/SPF/DMARC DoH, Microsoft federation & GitHub commit email lookup",
            listOf("email")
        ),
        AndroidToolDef(
            "gravatar",
            "gravatar (MD5 profile)",
            "Gravatar public profile, bio, location & avatar lookup",
            listOf("email")
        ),
        AndroidToolDef(
            "github-osint",
            "github-osint (.patch extractor)",
            "GitHub profile, repos & public commit .patch email extractor",
            listOf("username")
        ),
        AndroidToolDef(
            "phone-recon",
            "phone-recon (libphonenumber)",
            "Offline geo, carrier, line-type & WhatsApp/Telegram links",
            listOf("phone")
        ),
        AndroidToolDef(
            "phone-dorks",
            "phone-dorks (Format Sweep)",
            "Multi-format phone dork & directory query builder",
            listOf("phone")
        ),
        AndroidToolDef(
            "wayback-archive",
            "wayback-archive (Archive.org)",
            "Wayback Machine Availability & CDX snapshot recovery",
            listOf("url")
        ),
        AndroidToolDef(
            "media-metadata",
            "media-metadata (oEmbed)",
            "Public YouTube/Vimeo/SoundCloud author & title metadata",
            listOf("url")
        ),
        AndroidToolDef(
            "domain-rdap",
            "domain-rdap (RDAP + DoH)",
            "RDAP registration & DNS-over-HTTPS record lookup",
            listOf("url", "email")
        ),
        AndroidToolDef(
            "exif-inspector",
            "exif-inspector (ExifInterface + GPS)",
            "On-device EXIF camera, timestamp & GPS coordinates decoder",
            listOf("image")
        ),
        AndroidToolDef(
            "dork-builder",
            "dork-builder (Search Dorks)",
            "Generates targeted web dorks for all active seeds",
            listOf("email", "username", "full_name", "phone", "url")
        )
    )

    init {
        loadExistingSessions()
    }

    fun subscribe(fn: (String, JSONObject) -> Unit): () -> Unit {
        listeners.add(fn)
        return { listeners.remove(fn) }
    }

    fun emit(event: String, data: JSONObject) {
        for (l in listeners) {
            try {
                l(event, data)
            } catch (_: Exception) {
            }
        }
    }

    private fun newToolState(toolId: String): JSONObject = JSONObject().apply {
        put("tool_id", toolId)
        put("status", "idle")
        put("started_at", JSONObject.NULL)
        put("finished_at", JSONObject.NULL)
        put("exit_code", JSONObject.NULL)
        put("elapsed_sec", 0.0)
        put("logs", JSONArray())
        put("findings", JSONArray())
        put("notes", JSONArray())
        put("error", JSONObject.NULL)
    }

    private fun ensureAllToolStates(session: JSONObject) {
        val toolsObj = session.optJSONObject("tools") ?: JSONObject().also { session.put("tools", it) }
        for (t in toolDefs) {
            if (!toolsObj.has(t.id)) {
                toolsObj.put(t.id, newToolState(t.id))
            }
        }
    }

    private fun loadExistingSessions() {
        runsDir.listFiles()?.forEach { dir ->
            val sf = File(dir, "session.json")
            if (sf.isFile) {
                try {
                    val obj = JSONObject(sf.readText())
                    val sid = obj.optStr("session_id")
                    if (sid.isNotEmpty()) {
                        ensureAllToolStates(obj)
                        sessions[sid] = obj
                    }
                } catch (_: Exception) {
                }
            }
        }
    }

    @Synchronized
    fun saveSession(sessionId: String) {
        val s = sessions[sessionId] ?: return
        try {
            val dir = File(runsDir, sessionId).apply { mkdirs() }
            File(dir, "session.json").writeText(s.toString(2))
        } catch (_: Exception) {
        }
    }

    fun wipeAllSessions(): Int {
        val count = sessions.size
        cancelFlags.values.forEach { it.set(true) }
        sessions.clear()
        runsDir.listFiles()?.forEach { it.deleteRecursively() }
        uploadsDir.listFiles()?.forEach { it.delete() }
        return count
    }

    fun getToolsStatus(): JSONObject {
        val toolsObj = JSONObject()
        for (t in toolDefs) {
            toolsObj.put(t.id, JSONObject().apply {
                put("id", t.id)
                put("name", t.name)
                put("purpose", t.purpose)
                put("seeds", JSONArray(t.seeds))
                put("path", "on-device (Android native)")
                put("installed", true)
            })
        }
        return JSONObject().apply {
            put("tools", toolsObj)
            put("installed_count", toolDefs.size)
            put("total_count", toolDefs.size)
        }
    }

    fun listSessions(): JSONArray {
        val list = sessions.values.sortedByDescending { it.optDouble("created_at", 0.0) }
        val arr = JSONArray()
        for (s in list.take(30)) {
            arr.put(JSONObject().apply {
                put("session_id", s.optStr("session_id"))
                put("seed_type", s.optStr("seed_type"))
                put("seed_value", s.optStr("seed_value"))
                put("created_at", s.optDouble("created_at", 0.0))
                put("has_report", !s.isNull("report"))
            })
        }
        return arr
    }

    fun getSession(sessionId: String): JSONObject? = sessions[sessionId]

    fun createSession(rawSeeds: Map<String, String>): JSONObject {
        val clean = linkedMapOf<String, String>()
        for ((k, v) in rawSeeds) {
            val trimmed = v.trim()
            if (trimmed.isNotEmpty()) {
                clean[k] = if (k == "username") trimmed.trimStart('@') else trimmed
            }
        }
        val primaryOrder = listOf("email", "username", "full_name", "phone", "url", "image", "location")
        val primaryType = primaryOrder.firstOrNull { clean.containsKey(it) } ?: clean.keys.firstOrNull() ?: "username"
        val primaryVal = clean[primaryType] ?: ""
        val sid = UUID.randomUUID().toString().replace("-", "").take(10)
        val dir = File(runsDir, sid).apply { mkdirs() }

        val toolsState = JSONObject()
        for (t in toolDefs) {
            toolsState.put(t.id, newToolState(t.id))
        }

        val seedsJson = JSONObject()
        clean.forEach { (k, v) -> seedsJson.put(k, v) }

        val session = JSONObject().apply {
            put("session_id", sid)
            put("seed_type", primaryType)
            put("seed_value", primaryVal)
            put("seeds", seedsJson)
            put("created_at", System.currentTimeMillis() / 1000.0)
            put("dir", dir.absolutePath)
            put("tools", toolsState)
            put("report", JSONObject.NULL)
        }
        sessions[sid] = session
        saveSession(sid)
        return session
    }

    fun runApplicable(sessionId: String) {
        val session = sessions[sessionId] ?: return
        ensureAllToolStates(session)
        val seeds = session.optJSONObject("seeds") ?: JSONObject()
        val effectiveSeeds = mutableSetOf<String>()
        seeds.keys().forEach { k ->
            if (seeds.optStr(k).isNotEmpty()) effectiveSeeds.add(k)
        }
        if ("full_name" !in effectiveSeeds && "email" in effectiveSeeds) {
            val inferred = OsintHelpers.inferNameFromEmail(seeds.optStr("email"))
            if (inferred.isNotEmpty()) {
                effectiveSeeds.add("full_name")
            }
        }

        val applicable = toolDefs.filter { t -> t.seeds.any { it in effectiveSeeds } }.map { it.id }

        for (tid in applicable) {
            val st = session.getJSONObject("tools").getJSONObject(tid)
            synchronized(st) { st.put("status", "queued") }
            emit("tool_update", JSONObject().put("session_id", sessionId).put("tool", JSONObject(st.toString())))
        }

        batchExecutor.submit {
            val futures = applicable.map { tid ->
                toolExecutor.submit { executeToolSync(sessionId, tid) }
            }
            futures.forEach {
                try { it.get() } catch (_: Exception) {}
            }
            emit("batch_complete", JSONObject().put("session_id", sessionId).put("tools", JSONArray(applicable)))
        }
    }

    fun runToolAsync(sessionId: String, toolId: String) {
        val key = "$sessionId:$toolId"
        val f = toolExecutor.submit { executeToolSync(sessionId, toolId) }
        activeFutures[key] = f
    }

    fun stopTool(sessionId: String, toolId: String): Boolean {
        val key = "$sessionId:$toolId"
        cancelFlags.getOrPut(key) { AtomicBoolean(false) }.set(true)
        activeFutures[key]?.cancel(true)
        val session = sessions[sessionId] ?: return false
        val st = session.optJSONObject("tools")?.optJSONObject(toolId) ?: return false
        val status = st.optStr("status")
        if (status == "running" || status == "queued") {
            synchronized(st) {
                st.put("status", "stopped")
                st.put("finished_at", System.currentTimeMillis() / 1000.0)
            }
            appendLog(sessionId, toolId, "[STOPPED] Cancelled by operator")
            saveSession(sessionId)
            emit("tool_update", JSONObject().put("session_id", sessionId).put("tool", JSONObject(st.toString())))
            return true
        }
        return false
    }

    private fun appendLog(sessionId: String, toolId: String, line: String) {
        val session = sessions[sessionId] ?: return
        val st = session.getJSONObject("tools").optJSONObject(toolId) ?: return
        synchronized(st) {
            st.getJSONArray("logs").put(line)
        }
        emit("tool_log", JSONObject().put("session_id", sessionId).put("tool_id", toolId).put("line", line))
    }

    private fun addToolNote(sessionId: String, toolId: String, note: String) {
        if (note.isBlank()) return
        val session = sessions[sessionId] ?: return
        val st = session.getJSONObject("tools").optJSONObject(toolId) ?: return
        synchronized(st) {
            val arr = st.optJSONArray("notes") ?: JSONArray().also { st.put("notes", it) }
            arr.put(note)
        }
    }

    private fun addToolFinding(
        sessionId: String,
        toolId: String,
        platform: String,
        handle: String,
        url: String,
        metadata: String,
        confidence: String,
        category: String,
        extra: Map<String, String> = emptyMap()
    ) {
        val session = sessions[sessionId] ?: return
        val st = session.getJSONObject("tools").optJSONObject(toolId) ?: return
        val f = JSONObject().apply {
            put("platform", platform)
            put("handle", handle)
            put("url", url)
            put("metadata", metadata)
            put("confidence", confidence)
            put("source", toolId)
            put("category", category)
            extra.forEach { (k, v) -> if (v.isNotEmpty()) put(k, v) }
        }
        synchronized(st) {
            st.getJSONArray("findings").put(f)
        }
    }

    private fun executeToolSync(sessionId: String, toolId: String) {
        val session = sessions[sessionId] ?: return
        ensureAllToolStates(session)
        val tdef = toolDefs.find { it.id == toolId } ?: return
        val st = session.getJSONObject("tools").getJSONObject(toolId)
        val key = "$sessionId:$toolId"
        val cancelFlag = cancelFlags.getOrPut(key) { AtomicBoolean(false) }
        cancelFlag.set(false)

        val seeds = session.optJSONObject("seeds") ?: JSONObject()
        val matchedType = tdef.seeds.firstOrNull { seeds.optStr(it).isNotEmpty() } ?: session.optStr("seed_type")
        val rawVal = seeds.optStr(matchedType, session.optStr("seed_value"))
        val seedVal = if (matchedType == "username") rawVal.trimStart('@') else rawVal.trim()

        val startSec = System.currentTimeMillis() / 1000.0
        synchronized(st) {
            st.put("status", "running")
            st.put("started_at", startSec)
            st.put("finished_at", JSONObject.NULL)
            st.put("error", JSONObject.NULL)
            st.put("logs", JSONArray())
            st.put("findings", JSONArray())
            st.put("notes", JSONArray())
        }
        appendLog(sessionId, toolId, "[START] $toolId ($matchedType: $seedVal)")
        emit("tool_update", JSONObject().put("session_id", sessionId).put("tool", JSONObject(st.toString())))

        try {
            when (toolId) {
                "username-sweep" -> runUsernameSweep(sessionId, toolId, seeds.optStr("username", seedVal).trimStart('@'), cancelFlag)
                "rich-profiles" -> runRichProfiles(sessionId, toolId, seeds)
                "breach-exposure" -> runBreachExposure(sessionId, toolId, seeds)
                "pgp-keyservers" -> runPgpKeyservers(sessionId, toolId, seeds.optStr("email", seedVal))
                "web-people-search" -> runWebPeopleSearch(sessionId, toolId, seeds)
                "public-records" -> runPublicRecords(sessionId, toolId, seeds)
                "email-recon" -> runEmailRecon(sessionId, toolId, seeds.optStr("email", seedVal))
                "gravatar" -> runGravatar(sessionId, toolId, seeds.optStr("email", seedVal))
                "github-osint" -> runGithubOsint(sessionId, toolId, seeds.optStr("username", seedVal).trimStart('@'))
                "phone-recon" -> runPhoneRecon(sessionId, toolId, seeds.optStr("phone", seedVal))
                "phone-dorks" -> runPhoneDorks(sessionId, toolId, seeds.optStr("phone", seedVal))
                "wayback-archive" -> runWaybackArchive(sessionId, toolId, seeds.optStr("url", seedVal))
                "media-metadata" -> runMediaMetadata(sessionId, toolId, seeds.optStr("url", seedVal))
                "domain-rdap" -> runDomainRdap(sessionId, toolId, matchedType, seedVal)
                "exif-inspector" -> runExifInspector(sessionId, toolId, seeds.optStr("image", seedVal))
                "dork-builder" -> runDorkBuilder(sessionId, toolId, seeds)
            }
            synchronized(st) {
                if (cancelFlag.get()) {
                    st.put("status", "stopped")
                } else {
                    st.put("status", "completed")
                    st.put("exit_code", 0)
                }
            }
        } catch (e: Exception) {
            synchronized(st) {
                st.put("status", if (cancelFlag.get()) "stopped" else "failed")
                st.put("error", e.message ?: e.javaClass.simpleName)
            }
            appendLog(sessionId, toolId, "[ERROR] ${e.message ?: e.javaClass.simpleName}")
        } finally {
            val endSec = System.currentTimeMillis() / 1000.0
            synchronized(st) {
                st.put("finished_at", endSec)
                st.put("elapsed_sec", ((endSec - startSec) * 100.0).toInt() / 100.0)
            }
            activeFutures.remove(key)
            saveSession(sessionId)
            emit("tool_update", JSONObject().put("session_id", sessionId).put("tool", JSONObject(st.toString())))
        }
    }

    private fun httpGetFull(
        url: String,
        headers: Map<String, String> = emptyMap(),
        maxChars: Int = 200_000
    ): HttpResponseData {
        val b = Request.Builder()
            .url(url)
            .header("User-Agent", OsintHelpers.DEFAULT_UA)
            .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
            .header("Accept-Language", "en-US,en;q=0.9")
        headers.forEach { (k, v) -> b.header(k, v) }
        http.newCall(b.build()).execute().use { resp ->
            val rawBody = try {
                val src = resp.body?.charStream()
                if (src == null) "" else {
                    val buf = CharArray(8192)
                    val sb = StringBuilder()
                    var n = 0
                    while (sb.length < maxChars && src.read(buf).also { n = it } != -1) {
                        val take = minOf(n, maxChars - sb.length)
                        sb.append(buf, 0, take)
                    }
                    sb.toString()
                }
            } catch (_: Exception) {
                ""
            }
            return HttpResponseData(
                code = resp.code,
                finalUrl = resp.request.url.toString(),
                contentType = resp.header("Content-Type") ?: "",
                body = rawBody,
                retryAfter = resp.header("Retry-After") ?: ""
            )
        }
    }

    private fun httpGet(url: String, headers: Map<String, String> = emptyMap()): Pair<Int, String> {
        val r = httpGetFull(url, headers)
        return r.code to r.body
    }

    private fun runParallelTasks(tasks: List<() -> Unit>) {
        val futures = tasks.map { task ->
            subExecutor.submit {
                try {
                    task()
                } catch (_: Exception) {
                }
            }
        }
        futures.forEach {
            try { it.get() } catch (_: Exception) {}
        }
    }

    // -----------------------------------------------------------------------
    // 1. Strict Username Sweep (HTTP 200 + text/html + redirect/WAF/SPA/handle)
    // -----------------------------------------------------------------------

    private fun runUsernameSweep(sid: String, tid: String, user: String, cancel: AtomicBoolean) {
        if (user.isBlank()) {
            appendLog(sid, tid, "[username-sweep] Skipped: no username provided.")
            return
        }
        data class Site(
            val name: String,
            val url: String,
            val cat: String,
            val notFoundMarkers: List<String> = emptyList()
        )
        val u = OsintHelpers.urlEncodePathSeg(user)
        val uQuery = OsintHelpers.urlEncode(user)
        val uHost = user.lowercase().replace(Regex("[^a-z0-9\\-]"), "")
        val sites = mutableListOf(
            Site("GitHub", "https://github.com/$u", "Developer"),
            Site("GitLab", "https://gitlab.com/$u", "Developer"),
            Site("Bitbucket", "https://bitbucket.org/$u/", "Developer"),
            Site("PyPI", "https://pypi.org/user/$u/", "Developer"),
            Site("npm", "https://www.npmjs.com/~$u", "Developer"),
            Site("DockerHub", "https://hub.docker.com/u/$u", "Developer"),
            Site("Dev.to", "https://dev.to/$u", "Developer"),
            Site("Replit", "https://replit.com/@$u", "Developer"),
            Site("CodePen", "https://codepen.io/$u", "Developer"),
            Site("HuggingFace", "https://huggingface.co/$u", "Developer"),
            Site("Kaggle", "https://www.kaggle.com/$u", "Developer"),
            Site("HackerNews", "https://news.ycombinator.com/user?id=$uQuery", "Developer", listOf("No such user.")),
            Site("Reddit", "https://www.reddit.com/user/$u/", "Social"),
            Site("Instagram", "https://www.instagram.com/$u/", "Social"),
            Site("TikTok", "https://www.tiktok.com/@$u", "Social"),
            Site("Pinterest", "https://www.pinterest.com/$u/", "Social"),
            Site("Mastodon.social", "https://mastodon.social/@$u", "Social"),
            Site("Bluesky", "https://bsky.app/profile/$u.bsky.social", "Social"),
            Site("Telegram", "https://t.me/$u", "Social", listOf("If you have Telegram", "tgme_page_title\">Telegram: Contact")),
            Site("Linktree", "https://linktr.ee/$u", "Social"),
            Site("About.me", "https://about.me/$u", "Social"),
            Site("Keybase", "https://keybase.io/$u", "Crypto/PGP"),
            Site("Medium", "https://medium.com/@$u", "Social"),
            Site("Patreon", "https://www.patreon.com/$u", "Social"),
            Site("BuyMeACoffee", "https://www.buymeacoffee.com/$u", "Social"),
            Site("Gravatar", "https://gravatar.com/$u", "Social"),
            Site("YouTube", "https://www.youtube.com/@$u", "Media"),
            Site("Twitch", "https://www.twitch.tv/$u", "Media"),
            Site("SoundCloud", "https://soundcloud.com/$u", "Media"),
            Site("Vimeo", "https://vimeo.com/$u", "Media"),
            Site("Flickr", "https://www.flickr.com/people/$u/", "Media"),
            Site("Spotify", "https://open.spotify.com/user/$u", "Media"),
            Site("Last.fm", "https://www.last.fm/user/$u", "Media"),
            Site("Imgur", "https://imgur.com/user/$u", "Media"),
            Site("Behance", "https://www.behance.net/$u", "Media"),
            Site("Dribbble", "https://dribbble.com/$u", "Media"),
            Site("Steam", "https://steamcommunity.com/id/$u", "Gaming", listOf("The specified profile could not be found")),
            Site("Chess.com", "https://www.chess.com/member/$u", "Gaming"),
            Site("Lichess", "https://lichess.org/@/$u", "Gaming"),
            Site("Scratch", "https://scratch.mit.edu/users/$u/", "Gaming"),
            Site("Venmo", "https://account.venmo.com/u/$u", "Other"),
            Site("CashApp", "https://cash.app/\$$u", "Other")
        )
        if (uHost.isNotEmpty() && uHost == user.lowercase()) {
            sites.add(Site("Tumblr", "https://$uHost.tumblr.com/", "Social"))
            sites.add(Site("Substack", "https://$uHost.substack.com", "Social"))
            sites.add(Site("itch.io", "https://$uHost.itch.io", "Gaming"))
            sites.add(Site("WordPress", "https://$uHost.wordpress.com", "Other"))
        }

        val hLow = user.trim().trimStart('@').lowercase()
        val hCompact = hLow.replace(Regex("[._\\-]"), "")

        appendLog(sid, tid, "Sweeping ${sites.size} platforms for '$user' (strict HTTP 200 + HTML + handle check)...")
        val ogDescRe = Regex("property=[\"']og:description[\"'][^>]*content=[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE)
        val ogImgRe = Regex("property=[\"']og:image[\"'][^>]*content=[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE)
        val ogTitleRe = Regex("property=[\"']og:title[\"'][^>]*content=[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE)

        var keptCount = 0
        var droppedCount = 0
        val lock = Any()

        runParallelTasks(sites.map { site ->
            {
                if (!cancel.get()) {
                    try {
                        val resp = httpGetFull(site.url, maxChars = 65536)
                        // Rule 1: Strict HTTP 200
                        if (resp.code != 200) {
                            synchronized(lock) { droppedCount++ }
                        } else {
                            val ct = resp.contentType.lowercase()
                            val isHtml = "text/html" in ct || "application/xhtml+xml" in ct
                            val finalUrl = resp.finalUrl
                            val body = resp.body

                            // Rule 2: Content-Type text/html & non-API URL
                            val badUrl = OsintHelpers.isApiOrNonHtmlUrl(finalUrl) ||
                                OsintHelpers.isLoginOrErrorRedirect(site.url, finalUrl)

                            // Rule 3: Soft-404 / bot-challenge / bare SPA shell / site marker check
                            val soft404 = OsintHelpers.detectSoft404OrChallenge(body) ||
                                site.notFoundMarkers.any { body.contains(it, ignoreCase = true) }

                            if (!isHtml || badUrl || soft404) {
                                synchronized(lock) { droppedCount++ }
                            } else {
                                // Rule 4: Full normalized handle must appear in final URL (host+path+query)
                                val parsedFinal = try { URI(finalUrl) } catch (_: Exception) { null }
                                val finalScope = OsintHelpers.urlDecode(
                                    "${parsedFinal?.host ?: ""}${parsedFinal?.rawPath ?: ""}${parsedFinal?.rawQuery?.let { "?$it" } ?: ""}"
                                ).lowercase()

                                val urlHasHandle = hLow in finalScope
                                // Guard against dot-truncated redirects (e.g. first.last -> /first)
                                val truncatedDot = if ('.' in hLow) {
                                    val firstPart = hLow.substringBefore('.')
                                    val lastSeg = (parsedFinal?.rawPath ?: "").trimEnd('/').substringAfterLast('/').trimStart('@').lowercase()
                                    lastSeg == firstPart && hLow !in finalScope && hCompact !in finalScope
                                } else false

                                // Rule 5: Handle must appear in rendered <title> or visible body text
                                val title = OsintHelpers.extractTitle(body).take(100)
                                val titleLow = title.lowercase()
                                val visibleLow = OsintHelpers.visibleTextLower(body)
                                val textHasHandle = (hLow in titleLow) || (hLow in visibleLow)

                                if (!urlHasHandle || truncatedDot || !textHasHandle) {
                                    synchronized(lock) { droppedCount++ }
                                } else {
                                    val ogDesc = OsintHelpers.unescapeHtml(ogDescRe.find(body)?.groupValues?.get(1)?.trim() ?: "").take(160)
                                    val ogImg = ogImgRe.find(body)?.groupValues?.get(1)?.trim() ?: ""
                                    val ogTitle = OsintHelpers.unescapeHtml(ogTitleRe.find(body)?.groupValues?.get(1)?.trim() ?: "")
                                    val candName = ogTitle.substringBefore("(").substringBefore("|").substringBefore("-").trim()

                                    val meta = listOfNotNull(
                                        title.takeIf { it.isNotBlank() }?.let { "Title: $it" },
                                        ogDesc.takeIf { it.isNotBlank() }?.let { "Bio: $it" }
                                    ).joinToString(" | ").ifBlank { "Verified HTTP 200 profile" }

                                    val extra = mutableMapOf<String, String>()
                                    if (candName.isNotBlank() && !candName.equals(site.name, ignoreCase = true)) {
                                        extra["display_name"] = candName
                                    }
                                    if (ogDesc.isNotBlank()) extra["bio"] = ogDesc
                                    if (ogImg.startsWith("http")) extra["avatar"] = ogImg

                                    synchronized(lock) { keptCount++ }
                                    appendLog(sid, tid, "[+] ${site.name}: $finalUrl")
                                    addToolFinding(
                                        sid, tid, site.name, user, finalUrl, meta,
                                        "Unverified", site.cat, extra
                                    )
                                }
                            }
                        }
                    } catch (_: Exception) {
                        synchronized(lock) { droppedCount++ }
                    }
                }
            }
        })
        appendLog(sid, tid, "[username-sweep] Done: $keptCount verified HTML hit(s), $droppedCount filtered/missed.")
    }

    // -----------------------------------------------------------------------
    // 2. 5-Source Breach, Infostealer & Public Code/Commit Exposure
    // -----------------------------------------------------------------------

    private fun runBreachExposure(sid: String, tid: String, seeds: JSONObject) {
        val email = seeds.optStr("email")
        val username = seeds.optStr("username").trimStart('@')
        val hasEmail = email.isNotEmpty() && '@' in email
        if (!hasEmail && username.isEmpty()) {
            appendLog(sid, tid, "[breach-exposure] Skipped: no email or username provided.")
            return
        }
        val emailLow = email.lowercase()
        val emailDomain = if (hasEmail) emailLow.substringAfter('@') else ""
        appendLog(sid, tid, "[breach-exposure] Running 5-source scan (email=${email.ifBlank { "-" }}, username=${username.ifBlank { "-" }})...")

        val tasks = mutableListOf<() -> Unit>()

        // Source 1: XposedOrNot breach-analytics (with 429 retry)
        tasks.add {
            if (hasEmail) {
                val url = "https://api.xposedornot.com/v1/breach-analytics?email=${OsintHelpers.urlEncode(email)}"
                try {
                    var resp = httpGetFull(url, mapOf("Accept" to "application/json"))
                    if (resp.code == 429) {
                        val ra = resp.retryAfter.toDoubleOrNull()?.coerceIn(0.5, 5.0) ?: 1.5
                        appendLog(sid, tid, "[breach-exposure] XposedOrNot HTTP 429; retrying in ${"%.1f".format(Locale.US, ra)}s...")
                        Thread.sleep((ra * 1000).toLong())
                        resp = httpGetFull(url, mapOf("Accept" to "application/json"))
                    }
                    if (resp.code != 200) {
                        val msg = "XposedOrNot returned HTTP ${resp.code}"
                        appendLog(sid, tid, "[breach-exposure] $msg")
                        addToolNote(sid, tid, msg)
                    } else {
                        val data = if (resp.body.isNotBlank()) JSONObject(resp.body) else JSONObject()
                        val metrics = data.optJSONObject("BreachMetrics")
                        if (metrics != null) {
                            val riskArr = metrics.optJSONArray("risk")
                            val riskObj = riskArr?.optJSONObject(0) ?: metrics.optJSONObject("risk")
                            if (riskObj != null) {
                                val rLabel = riskObj.optStr("risk_label")
                                val rScore = if (!riskObj.isNull("risk_score")) riskObj.opt("risk_score")?.toString() ?: "" else ""
                                if (rLabel.isNotEmpty() || rScore.isNotEmpty()) {
                                    addToolNote(sid, tid, "XposedOrNot Breach Risk: $rLabel" + if (rScore.isNotEmpty()) " (score: $rScore)" else "")
                                }
                            }
                        }

                        val exposed = data.optJSONObject("ExposedBreaches")
                        val details = exposed?.optJSONArray("breaches_details") ?: JSONArray()
                        var hitCount = 0
                        for (i in 0 until minOf(details.length(), 30)) {
                            val b = details.optJSONObject(i) ?: continue
                            val bname = b.optStr("breach", "Unknown Breach")
                            val bdomain = b.optStr("domain")
                            val bdateRaw = b.optStr("xposed_date")
                            val bdate = OsintHelpers.normalizeDateStr(bdateRaw)
                            val bdata = b.optStr("xposed_data")
                            val bindustry = b.optStr("industry")

                            val metaParts = mutableListOf<String>()
                            if (bdomain.isNotEmpty()) metaParts.add("Domain: $bdomain")
                            if (bdateRaw.isNotEmpty()) metaParts.add("Date: $bdateRaw")
                            if (bindustry.isNotEmpty()) metaParts.add("Industry: $bindustry")
                            if (bdata.isNotEmpty()) metaParts.add("Exposed: ${bdata.take(140)}")

                            addToolFinding(
                                sid, tid, "Breach: $bname", email, "",
                                metaParts.joinToString(" | ").ifBlank { "Confirmed breach exposure (XposedOrNot)" },
                                "Confirmed", "Breach/Paste",
                                mapOf("_direct_proof" to "true", "date" to bdate)
                            )
                            hitCount++
                        }
                        if (details.length() > 30) {
                            addToolNote(sid, tid, "XposedOrNot reported ${details.length()} total breaches (showing top 30).")
                        }

                        val pastesObj = data.optJSONObject("ExposedPastes")
                        val pastesArr = pastesObj?.optJSONArray("pastes_details") ?: JSONArray()
                        if (pastesArr.length() > 0) {
                            val ids = (0 until minOf(pastesArr.length(), 5)).mapNotNull { i ->
                                val p = pastesArr.optJSONObject(i)
                                p?.optStr("pasteId")?.ifBlank { p.optStr("source", "paste") }
                            }
                            addToolFinding(
                                sid, tid, "Exposed Pastes (XposedOrNot)", email, "",
                                "${pastesArr.length()} exposed paste(s): ${ids.joinToString(", ")}",
                                "Confirmed", "Breach/Paste",
                                mapOf("_direct_proof" to "true")
                            )
                        }
                        appendLog(sid, tid, "[breach-exposure] XposedOrNot (HTTP 200): $hitCount breach(es), ${pastesArr.length()} paste(s).")
                    }
                } catch (e: Exception) {
                    val err = "${e.javaClass.simpleName}: ${e.message}"
                    appendLog(sid, tid, "[breach-exposure] XposedOrNot error: $err")
                    addToolNote(sid, tid, "XposedOrNot error: $err")
                }
            }
        }

        // Source 2: LeakCheck Public (explicit error logging)
        tasks.add {
            if (hasEmail) {
                val url = "https://leakcheck.io/api/public?check=${OsintHelpers.urlEncode(email)}"
                try {
                    val resp = httpGetFull(url, mapOf("Accept" to "application/json"))
                    if (resp.code != 200) {
                        val msg = "LeakCheck returned HTTP ${resp.code}"
                        appendLog(sid, tid, "[breach-exposure] $msg")
                        addToolNote(sid, tid, msg)
                    } else {
                        val data = if (resp.body.isNotBlank()) JSONObject(resp.body) else JSONObject()
                        if (!data.optBoolean("success", false)) {
                            val err = data.optStr("error", "Unknown error")
                            if (!err.equals("not found", ignoreCase = true)) {
                                appendLog(sid, tid, "[breach-exposure] LeakCheck (HTTP 200) error: $err")
                                addToolNote(sid, tid, "LeakCheck error: $err")
                            } else {
                                appendLog(sid, tid, "[breach-exposure] LeakCheck (HTTP 200): Not found (0 breaches).")
                            }
                        } else {
                            val found = data.optInt("found", 0)
                            val srcs = data.optJSONArray("sources") ?: JSONArray()
                            val fieldsArr = data.optJSONArray("fields") ?: JSONArray()
                            val fields = (0 until fieldsArr.length()).mapNotNull { fieldsArr.optString(it).trim().takeIf { s -> s.isNotEmpty() } }
                            val fieldsStr = fields.take(8).joinToString(", ")

                            if (srcs.length() > 0) {
                                for (i in 0 until minOf(srcs.length(), 20)) {
                                    val s = srcs.optJSONObject(i) ?: continue
                                    val sname = s.optStr("name", "Unknown Source")
                                    val sdateRaw = s.optStr("date")
                                    val sdate = OsintHelpers.normalizeDateStr(sdateRaw)
                                    val metaParts = mutableListOf("Source: LeakCheck Public")
                                    if (sdateRaw.isNotEmpty()) metaParts.add("Date: $sdateRaw")
                                    if (fieldsStr.isNotEmpty()) metaParts.add("Exposed fields: $fieldsStr")
                                    addToolFinding(
                                        sid, tid, "LeakCheck: $sname", email, "",
                                        metaParts.joinToString(" | "),
                                        "Confirmed", "Breach/Paste",
                                        mapOf("_direct_proof" to "true", "date" to sdate)
                                    )
                                }
                            } else if (found > 0) {
                                val meta = "LeakCheck Public: $found breach record(s)" +
                                    if (fieldsStr.isNotEmpty()) " | Exposed fields: $fieldsStr" else ""
                                addToolFinding(
                                    sid, tid, "LeakCheck Public", email, "", meta,
                                    "Confirmed", "Breach/Paste",
                                    mapOf("_direct_proof" to "true")
                                )
                            }
                            if (fieldsStr.isNotEmpty()) {
                                addToolNote(sid, tid, "LeakCheck exposed field types: $fieldsStr")
                            }
                            appendLog(sid, tid, "[breach-exposure] LeakCheck (HTTP 200): $found hit(s), ${srcs.length()} source(s).")
                        }
                    }
                } catch (e: Exception) {
                    val err = "${e.javaClass.simpleName}: ${e.message}"
                    appendLog(sid, tid, "[breach-exposure] LeakCheck error: $err")
                    addToolNote(sid, tid, "LeakCheck error: $err")
                }
            }
        }

        // Source 3: Hudson Rock Cavalier (email + username)
        tasks.add {
            val queries = mutableListOf<Triple<String, String, String>>()
            if (hasEmail) {
                if (emailDomain in OsintHelpers.RESERVED_EMAIL_DOMAINS) {
                    appendLog(sid, tid, "[breach-exposure] Hudson Rock (email): skipped reserved domain '$emailDomain'.")
                } else {
                    queries.add(
                        Triple(
                            "email",
                            email,
                            "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=${OsintHelpers.urlEncode(email)}"
                        )
                    )
                }
            }
            if (username.isNotEmpty()) {
                queries.add(
                    Triple(
                        "username",
                        username,
                        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username=${OsintHelpers.urlEncode(username)}"
                    )
                )
            }
            for ((qtype, qval, qurl) in queries) {
                try {
                    val resp = httpGetFull(qurl, mapOf("Accept" to "application/json"))
                    if (resp.code == 400) {
                        appendLog(sid, tid, "[breach-exposure] Hudson Rock ($qtype) HTTP 400 (reserved/invalid query).")
                        continue
                    }
                    if (resp.code != 200) {
                        appendLog(sid, tid, "[breach-exposure] Hudson Rock ($qtype) HTTP ${resp.code}.")
                        continue
                    }
                    val data = if (resp.body.isNotBlank()) JSONObject(resp.body) else JSONObject()
                    val stealers = data.optJSONArray("stealers") ?: JSONArray()
                    if (stealers.length() == 0) {
                        appendLog(sid, tid, "[breach-exposure] Hudson Rock ($qtype, HTTP 200): 0 infostealer hits.")
                        continue
                    }
                    for (i in 0 until minOf(stealers.length(), 10)) {
                        val st = stealers.optJSONObject(i) ?: continue
                        val family = st.optStr("stealer_family", "Unknown Stealer")
                        val compDate = OsintHelpers.normalizeDateStr(st.optStr("date_compromised"))
                        val osName = st.optStr("operating_system")
                        val metaParts = mutableListOf("Query: $qtype", "Stealer: $family")
                        if (compDate.isNotEmpty()) metaParts.add("Compromised: $compDate")
                        if (osName.isNotEmpty()) metaParts.add("OS: $osName")
                        if (!st.isNull("total_user_services")) metaParts.add("User Services: ${st.optInt("total_user_services")}")
                        if (!st.isNull("total_corporate_services") && st.optInt("total_corporate_services") > 0) {
                            metaParts.add("Corp Services: ${st.optInt("total_corporate_services")}")
                        }
                        val isDirect = qtype == "email"
                        addToolFinding(
                            sid, tid, "Hudson Rock Infostealer ($family)", qval, "",
                            metaParts.joinToString(" | "),
                            if (isDirect) "Confirmed" else "Corroborated",
                            "Breach/Paste",
                            mapOf("_direct_proof" to isDirect.toString(), "date" to compDate)
                        )
                    }
                    appendLog(sid, tid, "[breach-exposure] Hudson Rock ($qtype, HTTP 200): ${stealers.length()} infostealer hit(s).")
                } catch (e: Exception) {
                    appendLog(sid, tid, "[breach-exposure] Hudson Rock ($qtype) error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }
        }

        // Source 4: ProxyNova COMB (strict exact email prefix, passwords strictly redacted)
        tasks.add {
            if (hasEmail) {
                val url = "https://api.proxynova.com/comb?query=${OsintHelpers.urlEncode(email)}&start=0&limit=50"
                try {
                    val resp = httpGetFull(url, mapOf("Accept" to "application/json"))
                    if (resp.code != 200) {
                        val msg = "ProxyNova COMB returned HTTP ${resp.code}"
                        appendLog(sid, tid, "[breach-exposure] $msg")
                        addToolNote(sid, tid, msg)
                    } else {
                        val data = if (resp.body.isNotBlank()) JSONObject(resp.body) else JSONObject()
                        val lines = data.optJSONArray("lines") ?: JSONArray()
                        val prefix = "$emailLow:"
                        var exactCount = 0
                        for (i in 0 until lines.length()) {
                            val line = lines.optString(i, "")
                            if (line.lowercase().startsWith(prefix)) {
                                exactCount++
                            }
                        }
                        if (exactCount > 0) {
                            addToolFinding(
                                sid, tid, "COMB-2021 (ProxyNova)", email, "",
                                "COMB-2021 credential compilation: $exactCount exact exposure(s) confirmed (passwords redacted)",
                                "Confirmed", "Breach/Paste",
                                mapOf("_direct_proof" to "true", "date" to "2021-02-02")
                            )
                            addToolNote(sid, tid, "COMB-2021 confirmed $exactCount exact credential exposure(s) for $email (passwords redacted).")
                        }
                        appendLog(sid, tid, "[breach-exposure] ProxyNova COMB (HTTP 200): $exactCount exact match(es) (from ${lines.length()} line(s); passwords redacted).")
                    }
                } catch (e: Exception) {
                    val err = "${e.javaClass.simpleName}: ${e.message}"
                    appendLog(sid, tid, "[breach-exposure] ProxyNova COMB error: $err")
                    addToolNote(sid, tid, "ProxyNova COMB error: $err")
                }
            }
        }

        // Source 5a: Grep.app public code search
        tasks.add {
            val q = if (hasEmail) email else if (username.length >= 5) username else ""
            if (q.isNotEmpty()) {
                val url = "https://grep.app/api/search?q=${OsintHelpers.urlEncode(q)}"
                try {
                    val resp = httpGetFull(url, mapOf("Accept" to "application/json"))
                    if (resp.code != 200) {
                        appendLog(sid, tid, "[breach-exposure] Grep.app returned HTTP ${resp.code}")
                    } else {
                        val data = if (resp.body.isNotBlank()) JSONObject(resp.body) else JSONObject()
                        val hitsObj = data.optJSONObject("hits")
                        val rawHits = hitsObj?.optJSONArray("hits") ?: JSONArray()
                        val seenUrls = HashSet<String>()
                        var added = 0
                        for (i in 0 until rawHits.length()) {
                            val h = rawHits.optJSONObject(i) ?: continue
                            val repo = h.optJSONObject("repo")?.optStr("raw") ?: h.optStr("repo")
                            val branch = (h.optJSONObject("branch")?.optStr("raw") ?: h.optStr("branch")).ifBlank { "HEAD" }
                            val path = (h.optJSONObject("path")?.optStr("raw") ?: h.optStr("path")).trimStart('/')
                            if (repo.isEmpty() || path.isEmpty() || '/' !in repo) continue

                            val encBranch = branch.split('/').joinToString("/") { OsintHelpers.urlEncodePathSeg(it) }
                            val encPath = path.split('/').joinToString("/") { OsintHelpers.urlEncodePathSeg(it) }
                            val blobUrl = "https://github.com/$repo/blob/$encBranch/$encPath"
                            if (!seenUrls.add(blobUrl)) continue

                            addToolFinding(
                                sid, tid, "GitHub Code Leak (Grep.app)", repo, blobUrl,
                                "Public repository $repo ($path) references $q",
                                if (hasEmail) "Confirmed" else "Corroborated",
                                "Developer",
                                mapOf("_direct_proof" to hasEmail.toString())
                            )
                            added++
                            if (added >= 5) break
                        }
                        appendLog(sid, tid, "[breach-exposure] Grep.app (HTTP 200): emitted $added GitHub file link(s).")
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[breach-exposure] Grep.app error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }
        }

        // Source 5b: GitHub Commits by author-email
        tasks.add {
            if (hasEmail) {
                val url = "https://api.github.com/search/commits?q=${OsintHelpers.urlEncode("author-email:$email")}&per_page=5"
                try {
                    val resp = httpGetFull(url, mapOf("Accept" to "application/vnd.github+json"))
                    if (resp.code != 200) {
                        appendLog(sid, tid, "[breach-exposure] GitHub Commits returned HTTP ${resp.code}")
                    } else {
                        val data = if (resp.body.isNotBlank()) JSONObject(resp.body) else JSONObject()
                        val items = data.optJSONArray("items") ?: JSONArray()
                        var added = 0
                        for (i in 0 until minOf(items.length(), 5)) {
                            val item = items.optJSONObject(i) ?: continue
                            val htmlUrl = item.optStr("html_url")
                            if (!htmlUrl.startsWith("https://github.com/")) continue
                            val repoName = item.optJSONObject("repository")?.optStr("full_name") ?: ""
                            val commitObj = item.optJSONObject("commit")
                            val authorObj = commitObj?.optJSONObject("author")
                            val authorName = authorObj?.optStr("name") ?: ""
                            val cdate = OsintHelpers.isoToDate(authorObj?.optStr("date"))
                            val msgLine = (commitObj?.optStr("message") ?: "").lineSequence().firstOrNull()?.take(80) ?: ""

                            val metaParts = mutableListOf<String>()
                            if (repoName.isNotEmpty()) metaParts.add("Repo: $repoName")
                            if (authorName.isNotEmpty()) metaParts.add("Author: $authorName")
                            if (cdate.isNotEmpty()) metaParts.add("Date: $cdate")
                            if (msgLine.isNotEmpty()) metaParts.add("Commit: $msgLine")

                            addToolFinding(
                                sid, tid, "GitHub Commit", authorName.ifBlank { email }, htmlUrl,
                                metaParts.joinToString(" | ").ifBlank { "Public commit authored by $email" },
                                "Confirmed", "Developer",
                                mapOf("_direct_proof" to "true", "date" to cdate, "display_name" to authorName)
                            )
                            added++
                        }
                        appendLog(sid, tid, "[breach-exposure] GitHub Commits (HTTP 200): emitted $added commit link(s).")
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[breach-exposure] GitHub Commits error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }
        }

        runParallelTasks(tasks)
        appendLog(sid, tid, "[breach-exposure] Done.")
    }

    // -----------------------------------------------------------------------
    // 3. Web People Search (Yahoo Search HTML primary + DDG HTML fallback)
    // -----------------------------------------------------------------------

    private data class WebCandidate(val url: String, val title: String, val snippet: String, val engine: String)

    private fun parseYahooHtml(body: String): List<WebCandidate> {
        val anchorRe = Regex(
            "<a[^>]+href=\"([^\"]*?/RU=(https?%3A%2F%2F[^/\"]+)/RK=[^\"]*)\"[^>]*>(.*?)</a>",
            setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
        )
        val pRe = Regex("<p[^>]*>(.*?)</p>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
        val results = mutableListOf<WebCandidate>()
        val seen = HashSet<String>()
        for (m in anchorRe.findAll(body)) {
            val url = OsintHelpers.urlDecode(m.groupValues[2])
            if (!url.startsWith("http://") && !url.startsWith("https://")) continue
            if (OsintHelpers.isSearchEngineInternalUrl(url)) continue
            val norm = url.trimEnd('/').lowercase()
            if (!seen.add(norm)) continue
            val title = OsintHelpers.cleanHtmlText(m.groupValues[3])
            if (title.length < 3) continue
            val endIdx = m.range.last + 1
            val tail = body.substring(endIdx, minOf(body.length, endIdx + 900))
            val snippet = pRe.find(tail)?.let { OsintHelpers.cleanHtmlText(it.groupValues[1]) } ?: ""
            results.add(WebCandidate(url, title, snippet.take(280), "Yahoo"))
        }
        return results
    }

    private fun decodeDdgHref(rawHref: String): String {
        var href = OsintHelpers.unescapeHtml(rawHref.trim())
        if (href.isEmpty()) return ""
        if (href.startsWith("//")) href = "https:$href"
        val parsed = try { URI(href) } catch (_: Exception) { return "" }
        if ((parsed.host ?: "").lowercase().contains("duckduckgo.com")) {
            val q = parsed.rawQuery ?: return ""
            for (pair in q.split("&")) {
                if (pair.startsWith("uddg=")) {
                    return OsintHelpers.urlDecode(pair.substringAfter("uddg="))
                }
            }
            return ""
        }
        return if (href.startsWith("http://") || href.startsWith("https://")) href else ""
    }

    private fun parseDdgHtml(body: String): List<WebCandidate> {
        val linkRe = Regex(
            "<a[^>]+class=\"[^\"]*result__a[^\"]*\"[^>]+href=\"([^\"]+)\"[^>]*>(.*?)</a>",
            setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
        )
        val snippetRe = Regex(
            "class=\"[^\"]*result__snippet[^\"]*\"[^>]*>(.*?)</(?:a|div|span)>",
            setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
        )
        val blocks = body.split(Regex("<div[^>]+class=\"[^\"]*result\\s+results_links", RegexOption.IGNORE_CASE))
        val results = mutableListOf<WebCandidate>()
        for (block in blocks.drop(1)) {
            val lm = linkRe.find(block) ?: continue
            val url = decodeDdgHref(lm.groupValues[1])
            if (url.isEmpty() || OsintHelpers.isSearchEngineInternalUrl(url)) continue
            val title = OsintHelpers.cleanHtmlText(lm.groupValues[2])
            val snippet = snippetRe.find(block)?.let { OsintHelpers.cleanHtmlText(it.groupValues[1]) } ?: ""
            if (title.isNotEmpty() || snippet.isNotEmpty()) {
                results.add(WebCandidate(url, title, snippet.take(280), "DuckDuckGo"))
            }
        }
        return results
    }

    private fun runWebPeopleSearch(sid: String, tid: String, seeds: JSONObject) {
        var fullName = seeds.optStr("full_name")
        val location = seeds.optStr("location")
        val email = seeds.optStr("email")
        if (fullName.isEmpty() && email.isNotEmpty()) {
            val inferred = OsintHelpers.inferNameFromEmail(email)
            if (inferred.isNotEmpty()) {
                fullName = inferred
                appendLog(sid, tid, "[web-people-search] Inferred full name '$fullName' from email '$email'.")
            }
        }
        if (fullName.isEmpty() && email.isEmpty()) {
            appendLog(sid, tid, "[web-people-search] Skipped: no full_name or email provided.")
            return
        }
        val (firstName, lastName) = OsintHelpers.splitFullName(fullName)
        val hasFullName = firstName.length >= 2 && lastName.length >= 2
        val hasEmail = email.isNotEmpty() && '@' in email
        if (!hasFullName && !hasEmail) {
            appendLog(sid, tid, "[web-people-search] Skipped: need a two-part full name or valid email.")
            return
        }

        val queries = mutableListOf<String>()
        if (hasFullName && location.isNotEmpty()) {
            queries.add("\"$fullName\" $location")
            queries.add("\"$fullName\" (linkedin OR wikipedia OR profile OR bio)")
        } else if (hasFullName) {
            queries.add("\"$fullName\"")
            queries.add("\"$fullName\" (linkedin OR wikipedia OR profile OR bio)")
        }
        if (hasEmail) {
            queries.add("\"$email\"")
        }
        val runQueries = queries.take(3)
        appendLog(sid, tid, "[web-people-search] Running ${runQueries.size} passive query(ies) (Yahoo primary, DDG fallback)...")

        val rawCandidates = mutableListOf<WebCandidate>()
        var ddgThrottled = false

        runQueries.forEachIndexed { idx, q ->
            if (idx > 0) Thread.sleep(800)

            var hits: List<WebCandidate> = emptyList()
            // Yahoo Search HTML primary
            try {
                val yUrl = "https://search.yahoo.com/search?p=${OsintHelpers.urlEncode(q)}"
                val yResp = httpGetFull(yUrl, maxChars = 350_000)
                if (yResp.code == 200) {
                    hits = parseYahooHtml(yResp.body)
                    appendLog(sid, tid, "[web-people-search] Yahoo Search (HTTP 200): ${hits.size} link(s) for $q")
                } else {
                    appendLog(sid, tid, "[web-people-search] Yahoo Search HTTP ${yResp.code} for $q")
                }
            } catch (e: Exception) {
                appendLog(sid, tid, "[web-people-search] Yahoo Search error: ${e.javaClass.simpleName}: ${e.message}")
            }

            // DDG HTML fallback
            if (hits.isEmpty() && !ddgThrottled) {
                try {
                    val formBody = FormBody.Builder().add("q", q).build()
                    val req = Request.Builder()
                        .url("https://html.duckduckgo.com/html/")
                        .post(formBody)
                        .header("User-Agent", OsintHelpers.DEFAULT_UA)
                        .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
                        .header("Accept-Language", "en-US,en;q=0.9")
                        .build()
                    http.newCall(req).execute().use { resp ->
                        if (resp.code == 200) {
                            val body = resp.body?.string() ?: ""
                            hits = parseDdgHtml(body)
                            appendLog(sid, tid, "[web-people-search] DDG fallback (HTTP 200): ${hits.size} link(s) for $q")
                        } else if (resp.code == 202) {
                            ddgThrottled = true
                            appendLog(sid, tid, "[web-people-search] DDG fallback throttled (HTTP 202); skipped.")
                        }
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[web-people-search] DDG fallback error: ${e.javaClass.simpleName}")
                }
            }
            rawCandidates.addAll(hits)
        }

        val locToks = OsintHelpers.locationTokens(location)
        val firstRe = if (hasFullName) Regex("\\b${Regex.escape(firstName.lowercase())}\\b") else null
        val lastRe = if (hasFullName) Regex("\\b${Regex.escape(lastName.lowercase())}\\b") else null
        val emailLow = email.lowercase()

        val seenUrls = HashSet<String>()
        val scored = mutableListOf<Pair<Int, Map<String, String>>>()

        for (item in rawCandidates) {
            val norm = item.url.trimEnd('/').lowercase()
            if (!seenUrls.add(norm)) continue
            val textLow = "${item.title} ${item.snippet}".lowercase()
            val emailMatch = hasEmail && emailLow in textLow
            val nameMatch = hasFullName && firstRe!!.containsMatchIn(textLow) && lastRe!!.containsMatchIn(textLow)
            if (!emailMatch && !nameMatch) continue

            val locMatch = locToks.any { tok ->
                if (tok.length == 2) Regex("\\b${Regex.escape(tok)}\\b").containsMatchIn(textLow)
                else tok in textLow
            }
            val (conf, rank) = when {
                emailMatch -> "Confirmed" to 3
                nameMatch && locMatch -> "Corroborated" to 2
                else -> "Unverified" to 1
            }

            val metaParts = mutableListOf<String>()
            if (item.title.isNotEmpty()) metaParts.add(item.title.take(120))
            if (item.snippet.isNotEmpty()) metaParts.add(item.snippet.take(180))
            metaParts.add("via ${item.engine}")

            scored.add(
                rank to mapOf(
                    "platform" to OsintHelpers.platformLabelFromUrl(item.url),
                    "handle" to fullName.ifBlank { email },
                    "url" to item.url,
                    "metadata" to metaParts.joinToString(" | "),
                    "confidence" to conf,
                    "display_name" to fullName,
                    "location" to if (locMatch) location else "",
                    "bio" to item.snippet.take(180)
                )
            )
        }

        scored.sortByDescending { it.first }
        val top = scored.take(15)
        for ((_, f) in top) {
            val conf = f["confidence"] ?: "Unverified"
            addToolFinding(
                sid, tid,
                f["platform"] ?: "Web Search",
                f["handle"] ?: "",
                f["url"] ?: "",
                f["metadata"] ?: "",
                conf, "Web Search",
                mapOf(
                    "_is_web_search" to "true",
                    "_direct_proof" to (conf == "Confirmed").toString(),
                    "display_name" to (f["display_name"] ?: ""),
                    "location" to (f["location"] ?: ""),
                    "bio" to (f["bio"] ?: "")
                )
            )
        }
        appendLog(sid, tid, "[web-people-search] Done: ${top.size} matched web finding(s).")
    }

    // -----------------------------------------------------------------------
    // 4. Public Records (OpenFEC, CMS NPI, SEC EDGAR, ORCID, OpenAlex, Wikidata)
    // -----------------------------------------------------------------------

    private fun runPublicRecords(sid: String, tid: String, seeds: JSONObject) {
        var fullName = seeds.optStr("full_name")
        val location = seeds.optStr("location")
        val email = seeds.optStr("email")
        if (fullName.isEmpty() && email.isNotEmpty()) {
            val inferred = OsintHelpers.inferNameFromEmail(email)
            if (inferred.isNotEmpty()) {
                fullName = inferred
                appendLog(sid, tid, "[public-records] Inferred full name '$fullName' from email '$email'.")
            }
        }
        if (fullName.isEmpty()) {
            appendLog(sid, tid, "[public-records] Skipped: no full_name provided or inferable from email.")
            return
        }
        val (firstName, lastName) = OsintHelpers.splitFullName(fullName)
        val stateCode = OsintHelpers.parseUsState(location)
        appendLog(
            sid, tid,
            "[public-records] Querying 6 registries for '$fullName' (location='${location.ifBlank { "-" }}', state='${stateCode.ifBlank { "-" }}')..."
        )

        val tasks = mutableListOf<() -> Unit>()

        // 1. OpenFEC
        tasks.add {
            try {
                val url = buildString {
                    append("https://api.open.fec.gov/v1/schedules/schedule_a/?contributor_name=")
                    append(OsintHelpers.urlEncode(fullName))
                    append("&per_page=10&sort=-contribution_receipt_date&api_key=DEMO_KEY")
                    if (stateCode.isNotEmpty()) append("&contributor_state=$stateCode")
                }
                val resp = httpGetFull(url, mapOf("Accept" to "application/json"))
                if (resp.code != 200) {
                    appendLog(sid, tid, "[public-records] OpenFEC: HTTP ${resp.code}")
                } else {
                    val rows = JSONObject(resp.body).optJSONArray("results") ?: JSONArray()
                    if (rows.length() == 0) {
                        appendLog(sid, tid, "[public-records] OpenFEC: 0 records.")
                    } else {
                        data class FecGroup(
                            val name: String,
                            val city: String,
                            val state: String,
                            val zip: String,
                            val employer: String,
                            val occupation: String,
                            var count: Int = 0,
                            val dates: MutableList<String> = mutableListOf(),
                            val committees: MutableList<String> = mutableListOf()
                        )
                        val grouped = linkedMapOf<String, FecGroup>()
                        for (i in 0 until rows.length()) {
                            val r = rows.optJSONObject(i) ?: continue
                            val cname = r.optStr("contributor_name", fullName)
                            val city = r.optStr("contributor_city")
                            val st = r.optStr("contributor_state")
                            val emp = r.optStr("contributor_employer")
                            val occ = r.optStr("contributor_occupation")
                            val zip = r.optStr("contributor_zip").take(5)
                            val cdate = OsintHelpers.isoToDate(r.optStr("contribution_receipt_date"))
                            val comm = r.optJSONObject("committee")?.optStr("name") ?: ""
                            val k = "${cname.uppercase()}|${city.uppercase()}|${st.uppercase()}|${emp.uppercase()}|${occ.uppercase()}"
                            val g = grouped.getOrPut(k) { FecGroup(cname, city, st, zip, emp, occ) }
                            g.count++
                            if (cdate.isNotEmpty()) g.dates.add(cdate)
                            if (comm.isNotEmpty()) g.committees.add(comm)
                        }
                        val fecUrl = "https://www.fec.gov/data/receipts/individual-contributions/?contributor_name=${OsintHelpers.urlEncode(fullName)}" +
                            if (stateCode.isNotEmpty()) "&contributor_state=$stateCode" else ""
                        for (g in grouped.values.take(5)) {
                            var locStr = listOf(g.city, g.state).filter { it.isNotEmpty() }.joinToString(", ")
                            if (g.zip.isNotEmpty()) locStr = "$locStr ${g.zip}".trim()
                            val latestDate = g.dates.sorted().lastOrNull() ?: ""
                            val metaParts = mutableListOf("${g.count} contribution(s)")
                            if (locStr.isNotEmpty()) metaParts.add("Location: $locStr")
                            if (g.employer.isNotEmpty()) metaParts.add("Employer: ${g.employer}")
                            if (g.occupation.isNotEmpty()) metaParts.add("Occupation: ${g.occupation}")
                            if (g.committees.isNotEmpty()) metaParts.add("Committee: ${g.committees.first()}")
                            addToolFinding(
                                sid, tid, "OpenFEC Campaign Finance", g.name, fecUrl,
                                metaParts.joinToString(" | "),
                                if (stateCode.isNotEmpty()) "Corroborated" else "Unverified",
                                "Public Records",
                                mapOf("_is_public_record" to "true", "display_name" to g.name, "location" to locStr, "date" to latestDate)
                            )
                        }
                        appendLog(sid, tid, "[public-records] OpenFEC: ${grouped.size} unique donor profile(s) from ${rows.length()} rows.")
                    }
                }
            } catch (e: Exception) {
                appendLog(sid, tid, "[public-records] OpenFEC error: ${e.javaClass.simpleName}: ${e.message}")
            }
        }

        // 2. CMS NPI Registry v2.1
        tasks.add {
            if (firstName.isNotEmpty() && lastName.isNotEmpty()) {
                try {
                    val url = buildString {
                        append("https://npiregistry.cms.hhs.gov/api/?version=2.1&first_name=")
                        append(OsintHelpers.urlEncode(firstName))
                        append("&last_name=")
                        append(OsintHelpers.urlEncode(lastName))
                        append("&limit=10")
                        if (stateCode.isNotEmpty()) append("&state=$stateCode")
                    }
                    val resp = httpGetFull(url, mapOf("Accept" to "application/json"))
                    if (resp.code != 200) {
                        appendLog(sid, tid, "[public-records] CMS NPI: HTTP ${resp.code}")
                    } else {
                        val results = JSONObject(resp.body).optJSONArray("results") ?: JSONArray()
                        if (results.length() == 0) {
                            appendLog(sid, tid, "[public-records] CMS NPI: 0 providers.")
                        } else {
                            for (i in 0 until minOf(results.length(), 5)) {
                                val item = results.optJSONObject(i) ?: continue
                                val npi = item.optStr("number")
                                val basic = item.optJSONObject("basic") ?: JSONObject()
                                val fn = basic.optStr("first_name")
                                val ln = basic.optStr("last_name")
                                val cred = basic.optStr("credential")
                                val pname = "$fn $ln".trim().ifBlank { fullName }
                                val pnameDisp = if (cred.isNotEmpty()) "$pname, $cred" else pname
                                val enumDate = OsintHelpers.isoToDate(basic.optStr("enumeration_date"))

                                var locStr = ""
                                var phone = ""
                                val addrs = item.optJSONArray("addresses") ?: JSONArray()
                                for (j in 0 until addrs.length()) {
                                    val a = addrs.optJSONObject(j) ?: continue
                                    val city = a.optStr("city")
                                    val st = a.optStr("state")
                                    if (city.isNotEmpty() || st.isNotEmpty()) {
                                        locStr = listOf(city, st).filter { it.isNotEmpty() }.joinToString(", ")
                                        phone = a.optStr("telephone_number")
                                        break
                                    }
                                }
                                var spec = ""
                                val taxs = item.optJSONArray("taxonomies") ?: JSONArray()
                                for (j in 0 until taxs.length()) {
                                    val t = taxs.optJSONObject(j) ?: continue
                                    val desc = t.optStr("desc")
                                    if (desc.isNotEmpty()) {
                                        spec = desc
                                        if (t.optBoolean("primary", false)) break
                                    }
                                }
                                val metaParts = mutableListOf("NPI: $npi")
                                if (spec.isNotEmpty()) metaParts.add("Specialty: $spec")
                                if (locStr.isNotEmpty()) metaParts.add("Practice: $locStr")
                                if (phone.isNotEmpty()) metaParts.add("Phone: $phone")
                                if (enumDate.isNotEmpty()) metaParts.add("Enumerated: $enumDate")
                                addToolFinding(
                                    sid, tid, "CMS NPI Registry", pnameDisp,
                                    "https://npiregistry.cms.hhs.gov/provider-view/$npi",
                                    metaParts.joinToString(" | "),
                                    if (stateCode.isNotEmpty()) "Corroborated" else "Unverified",
                                    "Public Records",
                                    mapOf("_is_public_record" to "true", "display_name" to pname, "location" to locStr, "date" to enumDate)
                                )
                            }
                            appendLog(sid, tid, "[public-records] CMS NPI: ${results.length()} provider record(s).")
                        }
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[public-records] CMS NPI error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }
        }

        // 3. SEC EDGAR EFTS
        tasks.add {
            try {
                val url = "https://efts.sec.gov/LATEST/search-index?q=${OsintHelpers.urlEncode("\"$fullName\"")}&forms=${OsintHelpers.urlEncode("4,DEF 14A,13D,13G")}"
                val resp = httpGetFull(url, mapOf("User-Agent" to OsintHelpers.SEC_UA, "Accept" to "application/json"))
                if (resp.code != 200) {
                    appendLog(sid, tid, "[public-records] SEC EDGAR: HTTP ${resp.code}")
                } else {
                    val hits = JSONObject(resp.body).optJSONObject("hits")?.optJSONArray("hits") ?: JSONArray()
                    val seen = HashSet<String>()
                    var added = 0
                    for (i in 0 until minOf(hits.length(), 10)) {
                        val src = hits.optJSONObject(i)?.optJSONObject("_source") ?: continue
                        val form = src.optStr("form")
                        val fdate = OsintHelpers.isoToDate(src.optStr("file_date"))
                        val dnames = src.optJSONArray("display_names")
                        val ciks = src.optJSONArray("ciks")
                        val entity = dnames?.optString(0)?.trim()?.ifBlank { fullName } ?: fullName
                        val cik = ciks?.optString(0)?.trim()?.trimStart('0') ?: ""
                        val key = "${entity.lowercase()}|$form"
                        if (!seen.add(key)) continue
                        val secUrl = if (cik.isNotEmpty()) {
                            "https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK=$cik&owner=include&count=40"
                        } else {
                            "https://www.sec.gov/edgar/search/#/q=${OsintHelpers.urlEncode(fullName)}"
                        }
                        val metaParts = mutableListOf(if (form.isNotEmpty()) "Form $form" else "SEC Filing")
                        if (entity.isNotEmpty()) metaParts.add("Entity: $entity")
                        if (fdate.isNotEmpty()) metaParts.add("Filed: $fdate")
                        addToolFinding(
                            sid, tid, "SEC EDGAR", fullName, secUrl,
                            metaParts.joinToString(" | "),
                            "Unverified", "Public Records",
                            mapOf("_is_public_record" to "true", "display_name" to fullName, "date" to fdate)
                        )
                        added++
                        if (added >= 5) break
                    }
                    appendLog(sid, tid, "[public-records] SEC EDGAR: ${hits.length()} hit(s) ($added unique entity filings).")
                }
            } catch (e: Exception) {
                appendLog(sid, tid, "[public-records] SEC EDGAR error: ${e.javaClass.simpleName}: ${e.message}")
            }
        }

        // 4. ORCID
        tasks.add {
            try {
                val q = if (firstName.isNotEmpty() && lastName.isNotEmpty()) {
                    "given-names:\"$firstName\" AND family-name:\"$lastName\""
                } else {
                    "\"$fullName\""
                }
                val url = "https://pub.orcid.org/v3.0/expanded-search/?q=${OsintHelpers.urlEncode(q)}&rows=5"
                val resp = httpGetFull(url, mapOf("Accept" to "application/json"))
                if (resp.code != 200) {
                    appendLog(sid, tid, "[public-records] ORCID: HTTP ${resp.code}")
                } else {
                    val rows = JSONObject(resp.body).optJSONArray("expanded-result") ?: JSONArray()
                    for (i in 0 until minOf(rows.length(), 5)) {
                        val r = rows.optJSONObject(i) ?: continue
                        val oid = r.optStr("orcid-id")
                        if (oid.isEmpty()) continue
                        val gn = r.optStr("given-names")
                        val fn = r.optStr("family-names")
                        val rname = "$gn $fn".trim().ifBlank { fullName }
                        val instArr = r.optJSONArray("institution-name") ?: JSONArray()
                        val insts = (0 until instArr.length()).mapNotNull { instArr.optString(it).trim().takeIf { s -> s.isNotEmpty() && s != "null" } }
                        val emailArr = r.optJSONArray("email") ?: JSONArray()
                        val ems = (0 until emailArr.length()).mapNotNull { emailArr.optString(it).trim().takeIf { s -> s.isNotEmpty() && s != "null" } }
                        val metaParts = mutableListOf("ORCID: $oid")
                        if (insts.isNotEmpty()) metaParts.add("Institutions: ${insts.take(3).joinToString(", ")}")
                        if (ems.isNotEmpty()) metaParts.add("Email(s): ${ems.take(2).joinToString(", ")}")
                        addToolFinding(
                            sid, tid, "ORCID", rname, "https://orcid.org/$oid",
                            metaParts.joinToString(" | "),
                            if (insts.isNotEmpty()) "Corroborated" else "Unverified",
                            "Academic",
                            mapOf("_is_public_record" to "true", "display_name" to rname)
                        )
                    }
                    appendLog(sid, tid, "[public-records] ORCID: ${rows.length()} researcher profile(s).")
                }
            } catch (e: Exception) {
                appendLog(sid, tid, "[public-records] ORCID error: ${e.javaClass.simpleName}: ${e.message}")
            }
        }

        // 5. OpenAlex
        tasks.add {
            try {
                val url = "https://api.openalex.org/authors?search=${OsintHelpers.urlEncode(fullName)}&per-page=5&mailto=osint-research@example.com"
                val resp = httpGetFull(url, mapOf("User-Agent" to OsintHelpers.POLITE_UA, "Accept" to "application/json"))
                if (resp.code != 200) {
                    appendLog(sid, tid, "[public-records] OpenAlex: HTTP ${resp.code}")
                } else {
                    val authors = JSONObject(resp.body).optJSONArray("results") ?: JSONArray()
                    var added = 0
                    for (i in 0 until minOf(authors.length(), 5)) {
                        val a = authors.optJSONObject(i) ?: continue
                        val dname = a.optStr("display_name")
                        if (lastName.isNotEmpty() && !dname.contains(lastName, ignoreCase = true)) continue
                        val aid = a.optStr("id")
                        val works = a.optInt("works_count", 0)
                        val cited = a.optInt("cited_by_count", 0)
                        val instArr = a.optJSONArray("last_known_institutions") ?: JSONArray()
                        val instNames = mutableListOf<String>()
                        for (j in 0 until instArr.length()) {
                            val inst = instArr.optJSONObject(j) ?: continue
                            val iname = inst.optStr("display_name")
                            val cc = inst.optStr("country_code")
                            if (iname.isNotEmpty()) {
                                instNames.add(if (cc.isNotEmpty()) "$iname ($cc)" else iname)
                            }
                        }
                        val metaParts = mutableListOf("Works: $works, Citations: $cited")
                        if (instNames.isNotEmpty()) metaParts.add("Affiliation: ${instNames.take(2).joinToString(", ")}")
                        val orcid = a.optStr("orcid")
                        if (orcid.isNotEmpty()) metaParts.add("ORCID: $orcid")
                        addToolFinding(
                            sid, tid, "OpenAlex", dname.ifBlank { fullName },
                            aid.ifBlank { "https://openalex.org/authors?search=${OsintHelpers.urlEncode(fullName)}" },
                            metaParts.joinToString(" | "),
                            if (instNames.isNotEmpty() && works > 0) "Corroborated" else "Unverified",
                            "Academic",
                            mapOf("_is_public_record" to "true", "display_name" to dname.ifBlank { fullName })
                        )
                        added++
                    }
                    appendLog(sid, tid, "[public-records] OpenAlex: $added matching author(s).")
                }
            } catch (e: Exception) {
                appendLog(sid, tid, "[public-records] OpenAlex error: ${e.javaClass.simpleName}: ${e.message}")
            }
        }

        // 6. Wikidata (P31 = Q5 human check)
        tasks.add {
            try {
                val url = "https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${OsintHelpers.urlEncode(fullName)}&language=en&format=json&limit=5"
                val resp = httpGetFull(url, mapOf("User-Agent" to OsintHelpers.POLITE_UA, "Accept" to "application/json"))
                if (resp.code != 200) {
                    appendLog(sid, tid, "[public-records] Wikidata: HTTP ${resp.code}")
                } else {
                    val entries = JSONObject(resp.body).optJSONArray("search") ?: JSONArray()
                    var added = 0
                    for (i in 0 until minOf(entries.length(), 3)) {
                        val ent = entries.optJSONObject(i) ?: continue
                        val qid = ent.optStr("id")
                        val label = ent.optStr("label")
                        val desc = ent.optStr("description")
                        if (qid.isEmpty() || label.isEmpty()) continue
                        if (lastName.isNotEmpty() && !label.contains(lastName, ignoreCase = true)) continue
                        if ("disambiguation" in desc.lowercase()) continue

                        var isHuman = true
                        val pivots = mutableListOf<String>()
                        try {
                            val edResp = httpGetFull(
                                "https://www.wikidata.org/wiki/Special:EntityData/$qid.json",
                                mapOf("User-Agent" to OsintHelpers.POLITE_UA, "Accept" to "application/json")
                            )
                            if (edResp.code == 200) {
                                val entData = JSONObject(edResp.body).optJSONObject("entities")?.optJSONObject(qid)
                                val claims = entData?.optJSONObject("claims")
                                val p31Arr = claims?.optJSONArray("P31")
                                if (p31Arr != null && p31Arr.length() > 0) {
                                    val ids = (0 until p31Arr.length()).mapNotNull { idx ->
                                        p31Arr.optJSONObject(idx)
                                            ?.optJSONObject("mainsnak")
                                            ?.optJSONObject("datavalue")
                                            ?.optJSONObject("value")
                                            ?.optStr("id")
                                    }
                                    if (ids.isNotEmpty() && "Q5" !in ids) {
                                        isHuman = false
                                    }
                                }
                                listOf("P856" to "Website", "P2002" to "Twitter", "P2037" to "GitHub", "P496" to "ORCID").forEach { (prop, pname) ->
                                    val c0 = claims?.optJSONArray(prop)?.optJSONObject(0)
                                    val v = c0?.optJSONObject("mainsnak")?.optJSONObject("datavalue")?.optStr("value") ?: ""
                                    if (v.isNotEmpty() && !v.startsWith("{")) {
                                        pivots.add("$pname: $v")
                                    }
                                }
                            }
                        } catch (_: Exception) {
                        }
                        if (!isHuman) continue

                        val metaParts = mutableListOf("QID: $qid")
                        if (desc.isNotEmpty()) metaParts.add(desc)
                        metaParts.addAll(pivots)
                        addToolFinding(
                            sid, tid, "Wikidata", label, "https://www.wikidata.org/wiki/$qid",
                            metaParts.joinToString(" | "),
                            if (label.equals(fullName, ignoreCase = true) && pivots.isNotEmpty()) "Corroborated" else "Unverified",
                            "Reference",
                            mapOf("_is_public_record" to "true", "display_name" to label, "bio" to desc)
                        )
                        added++
                        if (added >= 2) break
                    }
                    appendLog(sid, tid, "[public-records] Wikidata: $added human entity match(es).")
                }
            } catch (e: Exception) {
                appendLog(sid, tid, "[public-records] Wikidata error: ${e.javaClass.simpleName}: ${e.message}")
            }
        }

        runParallelTasks(tasks)
        appendLog(sid, tid, "[public-records] Done.")
    }

    // -----------------------------------------------------------------------
    // 5. PGP Keyservers (Ubuntu HKP + Proton HKP + OpenPGP VKS)
    // -----------------------------------------------------------------------

    private data class HkpKeyBlock(
        val keyid: String,
        val bits: String,
        val created: String,
        val flags: String,
        val names: MutableList<String> = mutableListOf(),
        val emails: MutableList<String> = mutableListOf()
    )

    private fun parseHkpUid(rawUid: String): Pair<String, List<String>> {
        val decoded = OsintHelpers.urlDecode(rawUid).trim()
        val emails = OsintHelpers.EMAIL_REGEX.findAll(decoded).map { it.value.lowercase() }.toList()
        val namePart = decoded
            .replace(Regex("<[^>]*>"), "")
            .replace(Regex("\\([^)]*\\)"), "")
            .replace(Regex("\\s+"), " ")
            .trim(' ', '-', ':', ',', ';')
        val cleanName = if (namePart.length >= 2 && '@' !in namePart) namePart else ""
        return cleanName to OsintHelpers.dedupPreserve(emails)
    }

    private fun parseHkpMrBlocks(text: String): List<HkpKeyBlock> {
        val keys = mutableListOf<HkpKeyBlock>()
        var current: HkpKeyBlock? = null
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            if (line.startsWith("pub:")) {
                val p = line.split(":")
                val createdEpoch = p.getOrNull(4)?.toDoubleOrNull() ?: 0.0
                current = HkpKeyBlock(
                    keyid = p.getOrNull(1) ?: "",
                    bits = p.getOrNull(3) ?: "",
                    created = if (createdEpoch > 0) OsintHelpers.epochToDate(createdEpoch) else "",
                    flags = p.getOrNull(6) ?: ""
                )
                keys.add(current)
            } else if (line.startsWith("uid:") && current != null) {
                val rawUid = line.split(":").getOrNull(1) ?: ""
                val (name, emails) = parseHkpUid(rawUid)
                if (name.isNotEmpty()) current.names.add(name)
                current.emails.addAll(emails)
            }
        }
        return keys
    }

    private fun runPgpKeyservers(sid: String, tid: String, email: String) {
        if (email.isBlank() || '@' !in email) {
            appendLog(sid, tid, "[pgp-keyservers] Skipped: no valid email provided.")
            return
        }
        val emailLow = email.lowercase()
        appendLog(sid, tid, "[pgp-keyservers] Querying Ubuntu HKP, Proton HKP & OpenPGP VKS for $email...")

        val tasks = listOf<() -> Unit>(
            // Ubuntu HKP
            {
                val url = "https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&exact=on&search=${OsintHelpers.urlEncode(email)}"
                try {
                    val resp = httpGetFull(url)
                    if (resp.code != 200 || "pub:" !in resp.body) {
                        appendLog(sid, tid, "[pgp-keyservers] Ubuntu HKP: no keys (HTTP ${resp.code})")
                    } else {
                        val blocks = parseHkpMrBlocks(resp.body)
                        val matched = blocks.filter { b -> b.emails.any { it.equals(emailLow, ignoreCase = true) } }
                        if (matched.isEmpty()) {
                            appendLog(sid, tid, "[pgp-keyservers] Ubuntu HKP: keys returned but none matched exact email.")
                        } else {
                            val names = OsintHelpers.dedupPreserve(matched.take(10).flatMap { it.names })
                            val emails = OsintHelpers.dedupPreserve(matched.take(10).flatMap { it.emails })
                            val altEmails = emails.filterNot { it.equals(emailLow, ignoreCase = true) }
                            val keySummaries = matched.take(3).map { b ->
                                val shortId = b.keyid.takeLast(16).ifBlank { "unknown" }
                                val rev = if ("r" in b.flags.lowercase()) " [revoked]" else ""
                                "0x$shortId$rev" + if (b.created.isNotEmpty()) " (${b.created})" else ""
                            }
                            val firstDate = matched.firstOrNull { it.created.isNotEmpty() }?.created ?: ""
                            val metaParts = mutableListOf("${matched.size} PGP key(s): ${keySummaries.joinToString(", ")}")
                            if (names.isNotEmpty()) metaParts.add("UID Name(s): ${names.take(3).joinToString(", ")}")
                            if (altEmails.isNotEmpty()) metaParts.add("Alt Email(s): ${altEmails.take(4).joinToString(", ")}")

                            addToolFinding(
                                sid, tid, "Ubuntu HKP (OpenPGP)", email,
                                "https://keyserver.ubuntu.com/pks/lookup?search=${OsintHelpers.urlEncode(email)}&fingerprint=on&op=index",
                                metaParts.joinToString(" | "),
                                "Confirmed", "Crypto/PGP",
                                mapOf(
                                    "_direct_proof" to "true",
                                    "display_name" to (names.firstOrNull() ?: ""),
                                    "names_csv" to names.joinToString("||"),
                                    "emails_csv" to emails.joinToString("||"),
                                    "date" to firstDate
                                )
                            )
                            appendLog(sid, tid, "[pgp-keyservers] Ubuntu HKP: ${matched.size} key(s), ${names.size} name(s), ${altEmails.size} alt email(s).")
                        }
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[pgp-keyservers] Ubuntu HKP error: ${e.javaClass.simpleName}: ${e.message}")
                }
            },
            // Proton HKP
            {
                val url = "https://api.protonmail.ch/pks/lookup?op=index&search=${OsintHelpers.urlEncode(email)}"
                try {
                    val resp = httpGetFull(url)
                    if (resp.code != 200 || "pub:" !in resp.body) {
                        appendLog(sid, tid, "[pgp-keyservers] Proton HKP: no key (HTTP ${resp.code})")
                    } else {
                        val blocks = parseHkpMrBlocks(resp.body)
                        val b = blocks.firstOrNull()
                        if (b != null) {
                            val shortId = b.keyid.takeLast(16).ifBlank { "unknown" }
                            val metaParts = mutableListOf("Proton-hosted PGP key 0x$shortId")
                            if (b.created.isNotEmpty()) metaParts.add("Created: ${b.created}")
                            if (b.bits.isNotEmpty()) metaParts.add("${b.bits}-bit")
                            addToolFinding(
                                sid, tid, "ProtonMail HKP", email, url,
                                metaParts.joinToString(" | "),
                                "Confirmed", "Crypto/PGP",
                                mapOf(
                                    "_direct_proof" to "true",
                                    "display_name" to (b.names.firstOrNull() ?: ""),
                                    "emails_csv" to b.emails.ifEmpty { listOf(emailLow) }.joinToString("||"),
                                    "date" to b.created
                                )
                            )
                            appendLog(sid, tid, "[pgp-keyservers] Proton HKP: confirmed Proton key 0x$shortId.")
                        }
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[pgp-keyservers] Proton HKP error: ${e.javaClass.simpleName}: ${e.message}")
                }
            },
            // OpenPGP VKS
            {
                val url = "https://keys.openpgp.org/vks/v1/by-email/${OsintHelpers.urlEncodePathSeg(email)}"
                try {
                    val resp = httpGetFull(url)
                    if (resp.code == 200 && "BEGIN PGP PUBLIC KEY BLOCK" in resp.body) {
                        addToolFinding(
                            sid, tid, "keys.openpgp.org (VKS)", email, url,
                            "Verified OpenPGP VKS public key published (${resp.body.length} bytes)",
                            "Confirmed", "Crypto/PGP",
                            mapOf("_direct_proof" to "true", "emails_csv" to emailLow)
                        )
                        appendLog(sid, tid, "[pgp-keyservers] OpenPGP VKS: verified key found.")
                    } else {
                        appendLog(sid, tid, "[pgp-keyservers] OpenPGP VKS: no key (HTTP ${resp.code})")
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[pgp-keyservers] OpenPGP VKS error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }
        )

        runParallelTasks(tasks)
        appendLog(sid, tid, "[pgp-keyservers] Done.")
    }

    // -----------------------------------------------------------------------
    // 6. Rich Profiles (Keybase, Bluesky, GitHub + events/.patch, HN, Dev.to, Lichess, Chess.com)
    // -----------------------------------------------------------------------

    private fun runRichProfiles(sid: String, tid: String, seeds: JSONObject) {
        val username = seeds.optStr("username").trimStart('@')
        val email = seeds.optStr("email")
        if (username.isEmpty() && email.isEmpty()) {
            appendLog(sid, tid, "[rich-profiles] Skipped: no username or email provided.")
            return
        }
        val emailLow = email.lowercase()
        val unameLow = username.lowercase()
        appendLog(sid, tid, "[rich-profiles] Querying rich public APIs (username=${username.ifBlank { "-" }}, email=${email.ifBlank { "-" }})...")

        val tasks = mutableListOf<() -> Unit>()

        if (username.isNotEmpty()) {
            // Keybase
            tasks.add {
                try {
                    val resp = httpGetFull("https://keybase.io/_/api/1.0/user/lookup.json?usernames=${OsintHelpers.urlEncode(username)}", mapOf("Accept" to "application/json"))
                    if (resp.code == 200) {
                        val user = JSONObject(resp.body).optJSONArray("them")?.optJSONObject(0)
                        if (user == null) {
                            appendLog(sid, tid, "[rich-profiles] Keybase: not found.")
                        } else {
                            val prof = user.optJSONObject("profile") ?: JSONObject()
                            val basics = user.optJSONObject("basics") ?: JSONObject()
                            val pic = user.optJSONObject("pictures")?.optJSONObject("primary")?.optStr("url") ?: ""
                            val fullName = prof.optStr("full_name")
                            val loc = prof.optStr("location")
                            val bio = prof.optStr("bio")
                            val ctime = OsintHelpers.epochToDate(basics.optDouble("ctime", 0.0))
                            val kbUser = basics.optStr("username", username)

                            val allProofs = user.optJSONObject("proofs_summary")?.optJSONArray("all") ?: JSONArray()
                            val verifiedProofs = (0 until allProofs.length()).mapNotNull { i ->
                                val p = allProofs.optJSONObject(i)
                                if (p != null && p.optInt("state", 0) == 1) p else null
                            }

                            val metaParts = mutableListOf<String>()
                            if (fullName.isNotEmpty()) metaParts.add("Name: $fullName")
                            if (loc.isNotEmpty()) metaParts.add("Location: $loc")
                            if (bio.isNotEmpty()) metaParts.add("Bio: ${bio.take(120)}")
                            if (verifiedProofs.isNotEmpty()) metaParts.add("${verifiedProofs.size} verified crypto proof(s)")

                            addToolFinding(
                                sid, tid, "Keybase", kbUser, "https://keybase.io/$kbUser",
                                metaParts.joinToString(" | ").ifBlank { "Keybase profile found" },
                                if (verifiedProofs.isNotEmpty() || fullName.isNotEmpty()) "Corroborated" else "Unverified",
                                "Crypto/PGP",
                                mapOf(
                                    "display_name" to fullName,
                                    "location" to loc,
                                    "bio" to bio.take(180),
                                    "avatar" to pic,
                                    "date" to ctime
                                )
                            )

                            for (p in verifiedProofs.take(10)) {
                                val ptype = p.optStr("proof_type", "proof")
                                val nametag = p.optStr("nametag")
                                val serviceUrl = p.optStr("service_url").ifBlank { p.optStr("human_url") }
                                if (nametag.isEmpty()) continue
                                addToolFinding(
                                    sid, tid, "Keybase Proof ($ptype)", nametag, serviceUrl,
                                    "Cryptographically verified Keybase proof linking @$kbUser -> $ptype:$nametag",
                                    "Corroborated", "Crypto/PGP"
                                )
                            }
                            appendLog(sid, tid, "[rich-profiles] Keybase: found @$kbUser (${verifiedProofs.size} verified proofs).")
                        }
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[rich-profiles] Keybase error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }

            // Bluesky
            tasks.add {
                try {
                    val actor = if ('.' in username) username else "$username.bsky.social"
                    var matched: JSONObject? = null
                    val r1 = httpGetFull("https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=${OsintHelpers.urlEncode(actor)}", mapOf("Accept" to "application/json"))
                    if (r1.code == 200) {
                        val j = JSONObject(r1.body)
                        if (j.optStr("did").isNotEmpty()) matched = j
                    }
                    if (matched == null) {
                        val r2 = httpGetFull("https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q=${OsintHelpers.urlEncode(username)}&limit=5", mapOf("Accept" to "application/json"))
                        if (r2.code == 200) {
                            val arr = JSONObject(r2.body).optJSONArray("actors") ?: JSONArray()
                            for (i in 0 until arr.length()) {
                                val a = arr.optJSONObject(i) ?: continue
                                val h = a.optStr("handle").lowercase()
                                if (h == unameLow || h.startsWith("$unameLow.")) {
                                    matched = a
                                    break
                                }
                            }
                        }
                    }
                    if (matched == null) {
                        appendLog(sid, tid, "[rich-profiles] Bluesky: not found.")
                    } else {
                        val handle = matched.optStr("handle", actor)
                        val dname = matched.optStr("displayName")
                        val desc = matched.optStr("description")
                        val avatar = matched.optStr("avatar")
                        val created = OsintHelpers.isoToDate(matched.optStr("createdAt"))
                        val emailsFound = OsintHelpers.EMAIL_REGEX.findAll(desc).map { it.value.lowercase() }.toList()
                        val metaParts = mutableListOf<String>()
                        if (dname.isNotEmpty()) metaParts.add("Name: $dname")
                        if (desc.isNotEmpty()) metaParts.add("Bio: ${desc.take(120)}")
                        if (!matched.isNull("followersCount")) metaParts.add("Followers: ${matched.optInt("followersCount")}")
                        if (!handle.endsWith(".bsky.social")) metaParts.add("Custom domain handle: $handle")

                        addToolFinding(
                            sid, tid, "Bluesky", handle, "https://bsky.app/profile/$handle",
                            metaParts.joinToString(" | ").ifBlank { "Bluesky profile found" },
                            if (dname.isNotEmpty() || desc.isNotEmpty()) "Corroborated" else "Unverified",
                            "Social",
                            mapOf(
                                "display_name" to dname,
                                "bio" to desc.take(180),
                                "avatar" to avatar,
                                "emails_csv" to emailsFound.joinToString("||"),
                                "date" to created
                            )
                        )
                        appendLog(sid, tid, "[rich-profiles] Bluesky: found @$handle.")
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[rich-profiles] Bluesky error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }

            // GitHub user + events + GPG keys + .patch
            tasks.add {
                val ghHeaders = mapOf("Accept" to "application/vnd.github+json")
                try {
                    val encU = OsintHelpers.urlEncodePathSeg(username)
                    val resp = httpGetFull("https://api.github.com/users/$encU", ghHeaders)
                    if (resp.code != 200) {
                        appendLog(sid, tid, "[rich-profiles] GitHub: not found / HTTP ${resp.code}")
                    } else {
                        val u = JSONObject(resp.body)
                        val login = u.optStr("login")
                        if (login.isNotEmpty()) {
                            val name = u.optStr("name")
                            val loc = u.optStr("location")
                            val bio = u.optStr("bio")
                            val avatar = u.optStr("avatar_url")
                            val ghEmail = u.optStr("email")
                            val company = u.optStr("company")
                            val blog = u.optStr("blog")
                            val twitter = u.optStr("twitter_username")
                            val created = OsintHelpers.isoToDate(u.optStr("created_at"))
                            val discoveredEmails = mutableListOf<String>()
                            if (ghEmail.isNotEmpty() && "noreply.github.com" !in ghEmail.lowercase()) {
                                discoveredEmails.add(ghEmail.lowercase())
                            }

                            val encLogin = OsintHelpers.urlEncodePathSeg(login)
                            var patchFound = false
                            try {
                                val evResp = httpGetFull("https://api.github.com/users/$encLogin/events/public?per_page=30", ghHeaders)
                                if (evResp.code == 200) {
                                    val events = JSONArray(evResp.body)
                                    for (i in 0 until events.length()) {
                                        val ev = events.optJSONObject(i) ?: continue
                                        if (ev.optStr("type") != "PushEvent") continue
                                        val repoName = ev.optJSONObject("repo")?.optStr("name") ?: ""
                                        val commits = ev.optJSONObject("payload")?.optJSONArray("commits") ?: JSONArray()
                                        for (j in 0 until commits.length()) {
                                            val c = commits.optJSONObject(j) ?: continue
                                            val author = c.optJSONObject("author")
                                            val cEmail = author?.optStr("email")?.lowercase() ?: ""
                                            if (cEmail.isNotEmpty() && '@' in cEmail && "noreply.github.com" !in cEmail) {
                                                discoveredEmails.add(cEmail)
                                            }
                                            if (!patchFound && repoName.isNotEmpty()) {
                                                val sha = c.optStr("sha")
                                                if (sha.isNotEmpty()) {
                                                    val patchUrl = "https://github.com/$repoName/commit/$sha.patch"
                                                    val pResp = httpGetFull(patchUrl, maxChars = 16_384)
                                                    if (pResp.code == 200) {
                                                        val fm = Regex("^From:\\s*(.+?)\\s*<([^>]+)>", RegexOption.MULTILINE).find(pResp.body)
                                                        if (fm != null) {
                                                            val pName = fm.groupValues[1].trim()
                                                            val pEmail = fm.groupValues[2].trim().lowercase()
                                                            if ('@' in pEmail && "noreply.github.com" !in pEmail) {
                                                                discoveredEmails.add(pEmail)
                                                                patchFound = true
                                                                addToolFinding(
                                                                    sid, tid, "GitHub Commit (.patch)", pEmail, patchUrl,
                                                                    "Commit Author: $pName", "Confirmed", "Developer",
                                                                    mapOf("_direct_proof" to "true", "display_name" to pName, "emails_csv" to pEmail)
                                                                )
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            } catch (_: Exception) {
                            }

                            var gpgCount = 0
                            try {
                                val gpgResp = httpGetFull("https://api.github.com/users/$encLogin/gpg_keys", ghHeaders)
                                if (gpgResp.code == 200) {
                                    val keys = JSONArray(gpgResp.body)
                                    gpgCount = keys.length()
                                    for (i in 0 until keys.length()) {
                                        val ems = keys.optJSONObject(i)?.optJSONArray("emails") ?: JSONArray()
                                        for (j in 0 until ems.length()) {
                                            val em = ems.optJSONObject(j)?.optStr("email")?.lowercase() ?: ""
                                            if (em.isNotEmpty() && '@' in em && "noreply.github.com" !in em) {
                                                discoveredEmails.add(em)
                                            }
                                        }
                                    }
                                }
                            } catch (_: Exception) {
                            }

                            val dedupEmails = OsintHelpers.dedupPreserve(discoveredEmails)
                            val emailMatch = emailLow.isNotEmpty() && dedupEmails.any { it.equals(emailLow, ignoreCase = true) }

                            val metaParts = mutableListOf<String>()
                            if (name.isNotEmpty()) metaParts.add("Name: $name")
                            if (company.isNotEmpty()) metaParts.add("Company: $company")
                            if (loc.isNotEmpty()) metaParts.add("Location: $loc")
                            if (bio.isNotEmpty()) metaParts.add("Bio: ${bio.take(100)}")
                            if (blog.isNotEmpty()) metaParts.add("Blog: $blog")
                            if (twitter.isNotEmpty()) metaParts.add("Twitter: @$twitter")
                            if (dedupEmails.isNotEmpty()) metaParts.add("Public/Commit Email(s): ${dedupEmails.take(3).joinToString(", ")}")
                            if (gpgCount > 0) metaParts.add("$gpgCount GPG key(s)")
                            metaParts.add("Repos: ${u.optInt("public_repos", 0)}, Followers: ${u.optInt("followers", 0)}")

                            addToolFinding(
                                sid, tid, "GitHub", login, u.optStr("html_url", "https://github.com/$login"),
                                metaParts.joinToString(" | "),
                                if (emailMatch) "Confirmed" else if (name.isNotEmpty() || bio.isNotEmpty() || dedupEmails.isNotEmpty()) "Corroborated" else "Unverified",
                                "Developer",
                                mapOf(
                                    "_direct_proof" to emailMatch.toString(),
                                    "display_name" to name,
                                    "location" to loc,
                                    "bio" to bio.take(180),
                                    "avatar" to avatar,
                                    "external_url" to blog,
                                    "emails_csv" to dedupEmails.joinToString("||"),
                                    "date" to created
                                )
                            )
                            appendLog(sid, tid, "[rich-profiles] GitHub: found @$login (${dedupEmails.size} email(s), $gpgCount GPG key(s)).")
                        }
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[rich-profiles] GitHub error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }

            // HackerNews
            tasks.add {
                try {
                    val resp = httpGetFull("https://hacker-news.firebaseio.com/v0/user/${OsintHelpers.urlEncodePathSeg(username)}.json", mapOf("Accept" to "application/json"))
                    if (resp.code == 200 && resp.body.trim() != "null" && resp.body.trim().startsWith("{")) {
                        val data = JSONObject(resp.body)
                        val uid = data.optStr("id")
                        if (uid.isNotEmpty()) {
                            val karma = data.optInt("karma", 0)
                            val created = OsintHelpers.epochToDate(data.optDouble("created", 0.0))
                            val about = OsintHelpers.cleanHtmlText(data.optStr("about"))
                            val ems = OsintHelpers.EMAIL_REGEX.findAll(about).map { it.value.lowercase() }.toList()
                            val metaParts = mutableListOf("Karma: $karma")
                            if (created.isNotEmpty()) metaParts.add("Created: $created")
                            if (about.isNotEmpty()) metaParts.add("About: ${about.take(140)}")
                            addToolFinding(
                                sid, tid, "Hacker News", uid, "https://news.ycombinator.com/user?id=${OsintHelpers.urlEncode(uid)}",
                                metaParts.joinToString(" | "),
                                if (about.isNotEmpty()) "Corroborated" else "Unverified",
                                "Developer",
                                mapOf("bio" to about.take(180), "emails_csv" to ems.joinToString("||"), "date" to created)
                            )
                            appendLog(sid, tid, "[rich-profiles] HackerNews: found $uid (karma=$karma).")
                        }
                    } else {
                        appendLog(sid, tid, "[rich-profiles] HackerNews: not found.")
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[rich-profiles] HackerNews error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }

            // Dev.to
            tasks.add {
                try {
                    val resp = httpGetFull("https://dev.to/api/users/by_username?url=${OsintHelpers.urlEncode(username)}", mapOf("Accept" to "application/json"))
                    if (resp.code == 200 && resp.body.trim().startsWith("{")) {
                        val u = JSONObject(resp.body)
                        val uname = u.optStr("username")
                        if (uname.isNotEmpty()) {
                            val name = u.optStr("name")
                            val bio = u.optStr("summary")
                            val loc = u.optStr("location")
                            val avatar = u.optStr("profile_image")
                            val joined = u.optStr("joined_at")
                            val metaParts = mutableListOf<String>()
                            if (name.isNotEmpty()) metaParts.add("Name: $name")
                            if (loc.isNotEmpty()) metaParts.add("Location: $loc")
                            if (bio.isNotEmpty()) metaParts.add("Bio: ${bio.take(120)}")
                            val gh = u.optStr("github_username")
                            if (gh.isNotEmpty()) metaParts.add("GitHub: @$gh")
                            val tw = u.optStr("twitter_username")
                            if (tw.isNotEmpty()) metaParts.add("Twitter: @$tw")
                            if (joined.isNotEmpty()) metaParts.add("Joined: $joined")
                            addToolFinding(
                                sid, tid, "Dev.to", uname, "https://dev.to/$uname",
                                metaParts.joinToString(" | ").ifBlank { "Dev.to profile found" },
                                if (name.isNotEmpty() || bio.isNotEmpty()) "Corroborated" else "Unverified",
                                "Developer",
                                mapOf("display_name" to name, "location" to loc, "bio" to bio.take(180), "avatar" to avatar)
                            )
                            appendLog(sid, tid, "[rich-profiles] Dev.to: found @$uname.")
                        }
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[rich-profiles] Dev.to error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }

            // Lichess
            tasks.add {
                try {
                    val resp = httpGetFull("https://lichess.org/api/user/${OsintHelpers.urlEncodePathSeg(username)}", mapOf("Accept" to "application/json"))
                    if (resp.code == 200 && resp.body.trim().startsWith("{")) {
                        val u = JSONObject(resp.body)
                        val uname = u.optStr("username")
                        if (uname.isNotEmpty()) {
                            val prof = u.optJSONObject("profile") ?: JSONObject()
                            val full = "${prof.optStr("firstName")} ${prof.optStr("lastName")}".trim()
                            val loc = prof.optStr("location")
                            val country = prof.optStr("country")
                            val bio = prof.optStr("bio")
                            val created = OsintHelpers.epochToDate(u.optDouble("createdAt", 0.0), isMs = true)
                            val games = u.optJSONObject("count")?.optInt("all", -1) ?: -1
                            val metaParts = mutableListOf<String>()
                            if (full.isNotEmpty()) metaParts.add("Name: $full")
                            if (loc.isNotEmpty()) metaParts.add("Location: $loc")
                            if (country.isNotEmpty()) metaParts.add("Country: $country")
                            if (bio.isNotEmpty()) metaParts.add("Bio: ${bio.take(100)}")
                            if (games >= 0) metaParts.add("Games: $games")
                            addToolFinding(
                                sid, tid, "Lichess", uname, u.optStr("url", "https://lichess.org/@/$uname"),
                                metaParts.joinToString(" | ").ifBlank { "Lichess account found" },
                                if (full.isNotEmpty() || bio.isNotEmpty()) "Corroborated" else "Unverified",
                                "Gaming",
                                mapOf("display_name" to full, "location" to loc, "bio" to bio.take(180), "date" to created)
                            )
                            appendLog(sid, tid, "[rich-profiles] Lichess: found $uname.")
                        }
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[rich-profiles] Lichess error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }

            // Chess.com
            tasks.add {
                try {
                    val resp = httpGetFull(
                        "https://api.chess.com/pub/player/${OsintHelpers.urlEncodePathSeg(unameLow)}",
                        mapOf("User-Agent" to OsintHelpers.CHESS_UA, "Accept" to "application/json")
                    )
                    if (resp.code == 200 && resp.body.trim().startsWith("{")) {
                        val u = JSONObject(resp.body)
                        val uname = u.optStr("username")
                        if (uname.isNotEmpty()) {
                            val name = u.optStr("name")
                            val loc = u.optStr("location")
                            val avatar = u.optStr("avatar")
                            val joined = OsintHelpers.epochToDate(u.optDouble("joined", 0.0))
                            val metaParts = mutableListOf<String>()
                            if (name.isNotEmpty()) metaParts.add("Name: $name")
                            if (loc.isNotEmpty()) metaParts.add("Location: $loc")
                            if (!u.isNull("followers")) metaParts.add("Followers: ${u.optInt("followers")}")
                            if (joined.isNotEmpty()) metaParts.add("Joined: $joined")
                            addToolFinding(
                                sid, tid, "Chess.com", uname, u.optStr("url", "https://www.chess.com/member/$uname"),
                                metaParts.joinToString(" | ").ifBlank { "Chess.com account found" },
                                if (name.isNotEmpty()) "Corroborated" else "Unverified",
                                "Gaming",
                                mapOf("display_name" to name, "location" to loc, "avatar" to avatar, "date" to joined)
                            )
                            appendLog(sid, tid, "[rich-profiles] Chess.com: found $uname.")
                        }
                    }
                } catch (e: Exception) {
                    appendLog(sid, tid, "[rich-profiles] Chess.com error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }
        } else {
            appendLog(sid, tid, "[rich-profiles] No username seed provided; skipping handle-only profile APIs.")
        }

        runParallelTasks(tasks)
        appendLog(sid, tid, "[rich-profiles] Done.")
    }

    // -----------------------------------------------------------------------
    // 7. Existing Core Native Android Tools (Upgraded)
    // -----------------------------------------------------------------------

    private fun runPhoneRecon(sid: String, tid: String, phone: String) {
        val util = PhoneNumberUtil.getInstance()
        val parsed = util.parse(phone, "US")
        val e164 = util.format(parsed, PhoneNumberUtil.PhoneNumberFormat.E164)
        val intl = util.format(parsed, PhoneNumberUtil.PhoneNumberFormat.INTERNATIONAL)
        val natl = util.format(parsed, PhoneNumberUtil.PhoneNumberFormat.NATIONAL)
        val region = util.getRegionCodeForNumber(parsed) ?: "Unknown"
        val loc = PhoneNumberOfflineGeocoder.getInstance().getDescriptionForNumber(parsed, Locale.ENGLISH).ifBlank { "Unknown" }
        val carrier = PhoneNumberToCarrierMapper.getInstance().getNameForNumber(parsed, Locale.ENGLISH).ifBlank { "Unknown" }
        val ntype = util.getNumberType(parsed).name
        val digits = e164.filter { it.isDigit() }
        val wa = "https://wa.me/$digits"
        val tg = "https://t.me/+$digits"

        listOf(
            "Valid: ${util.isValidNumber(parsed)}",
            "E164: $e164 | National: $natl",
            "Region: $region | Location: $loc",
            "Carrier: $carrier | Line Type: $ntype",
            "WhatsApp Pivot: $wa",
            "Telegram Pivot: $tg"
        ).forEach { appendLog(sid, tid, it) }

        addToolFinding(
            sid, tid, "Phone Recon (libphonenumber)", intl, wa,
            "Location: $loc | Carrier: $carrier | Type: $ntype | Region: $region",
            "Confirmed", "Other",
            mapOf("_direct_proof" to "true", "location" to loc, "phone" to intl)
        )
        addToolFinding(
            sid, tid, "Telegram Direct Link", "+$digits", tg,
            "Direct Telegram phone lookup link", "Unverified", "Social"
        )
    }

    private fun runPhoneDorks(sid: String, tid: String, phone: String) {
        val digits = phone.filter { it.isDigit() }
        val last10 = if (digits.length >= 10) digits.takeLast(10) else digits
        val dash = if (last10.length == 10) "${last10.substring(0, 3)}-${last10.substring(3, 6)}-${last10.substring(6)}" else phone
        val paren = if (last10.length == 10) "(${last10.substring(0, 3)}) ${last10.substring(3, 6)}-${last10.substring(6)}" else phone
        val q = "\"$dash\" OR \"$paren\" OR \"$last10\""
        val ddg = "https://duckduckgo.com/?q=${OsintHelpers.urlEncode(q)}"
        appendLog(sid, tid, "Generated multi-format query: $q")
        appendLog(sid, tid, "Search URL: $ddg")
        addToolFinding(
            sid, tid, "Phone Web Dork", phone, ddg,
            "Variants: $dash, $paren, $last10", "Unverified", "Other"
        )
    }

    private fun runGravatar(sid: String, tid: String, email: String) {
        if (email.isBlank() || '@' !in email) {
            appendLog(sid, tid, "[gravatar] Skipped: no valid email provided.")
            return
        }
        val md5 = MessageDigest.getInstance("MD5")
            .digest(email.trim().lowercase().toByteArray())
            .joinToString("") { "%02x".format(it) }
        val (code, body) = httpGet("https://en.gravatar.com/$md5.json", mapOf("Accept" to "application/json"))
        if (code != 200) {
            appendLog(sid, tid, "No public Gravatar profile for MD5 $md5 (HTTP $code)")
            return
        }
        val entry = JSONObject(body).optJSONArray("entry")?.optJSONObject(0) ?: return
        val name = entry.optStr("displayName").ifBlank { entry.optStr("preferredUsername") }
        val loc = entry.optStr("currentLocation")
        val about = entry.optStr("aboutMe")
        val thumb = entry.optStr("thumbnailUrl")
        val profUrl = entry.optStr("profileUrl", "https://gravatar.com/$md5")
        appendLog(sid, tid, "[+] Gravatar found: $name | $loc | $profUrl")
        addToolFinding(
            sid, tid, "Gravatar", name.ifBlank { email }, profUrl,
            listOfNotNull(
                name.takeIf { it.isNotBlank() }?.let { "Name: $it" },
                loc.takeIf { it.isNotBlank() }?.let { "Location: $it" },
                about.takeIf { it.isNotBlank() }?.let { "Bio: ${it.take(120)}" }
            ).joinToString(" | ").ifBlank { "Gravatar profile found" },
            "Confirmed", "Social",
            mapOf("_direct_proof" to "true", "display_name" to name, "location" to loc, "bio" to about.take(180), "avatar" to thumb)
        )
    }

    private fun runEmailRecon(sid: String, tid: String, email: String) {
        if (email.isBlank() || '@' !in email) {
            appendLog(sid, tid, "[email-recon] Skipped: no valid email provided.")
            return
        }
        val domain = email.substringAfter("@", "").lowercase()
        if (domain.isNotBlank()) {
            try {
                val (code, body) = httpGet("https://dns.google/resolve?name=${OsintHelpers.urlEncode(domain)}&type=MX")
                if (code == 200) {
                    val ans = JSONObject(body).optJSONArray("Answer") ?: JSONArray()
                    val mxs = (0 until ans.length()).mapNotNull { ans.optJSONObject(it)?.optStr("data")?.takeIf { s -> s.isNotEmpty() } }
                    appendLog(sid, tid, "Domain $domain MX records: ${mxs.joinToString(", ").ifBlank { "none" }}")
                }
            } catch (e: Exception) {
                appendLog(sid, tid, "DNS MX lookup error: ${e.message}")
            }
        }

        // Passive Microsoft/O365 GetCredentialType check
        try {
            val payload = JSONObject().put("username", email).toString().toRequestBody("application/json".toMediaType())
            val req = Request.Builder()
                .url("https://login.microsoftonline.com/common/GetCredentialType")
                .post(payload)
                .header("User-Agent", OsintHelpers.DEFAULT_UA)
                .build()
            http.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    val j = JSONObject(resp.body?.string() ?: "{}")
                    val exists = j.optInt("IfExistsResult", -1)
                    if (exists == 0 || exists == 5 || exists == 6) {
                        appendLog(sid, tid, "[+] Microsoft / Office365 account registered")
                        addToolFinding(
                            sid, tid, "Microsoft / Office365", email, "https://login.microsoftonline.com",
                            "Account registered (IfExistsResult=$exists)", "Confirmed", "Google/Cloud",
                            mapOf("_direct_proof" to "true")
                        )
                    } else {
                        appendLog(sid, tid, "[-] Microsoft / Office365: not registered ($exists)")
                    }
                }
            }
        } catch (e: Exception) {
            appendLog(sid, tid, "Microsoft check skipped: ${e.message}")
        }

        // GitHub public commit search by email
        try {
            val q = OsintHelpers.urlEncode("author-email:$email")
            val (code, body) = httpGet("https://api.github.com/search/commits?q=$q&per_page=3", mapOf("Accept" to "application/vnd.github+json"))
            if (code == 200) {
                val items = JSONObject(body).optJSONArray("items") ?: JSONArray()
                if (items.length() > 0) {
                    val c = items.getJSONObject(0)
                    val author = c.optJSONObject("author")?.optStr("login") ?: ""
                    val authorName = c.optJSONObject("commit")?.optJSONObject("author")?.optStr("name") ?: ""
                    val htmlUrl = c.optStr("html_url")
                    appendLog(sid, tid, "[+] GitHub commit match: @$author -> $htmlUrl")
                    addToolFinding(
                        sid, tid, "GitHub Commit Email", author.ifBlank { email }, htmlUrl,
                        "Public Git commit authored with $email", "Confirmed", "Developer",
                        mapOf("_direct_proof" to "true", "handle" to author, "display_name" to authorName)
                    )
                } else {
                    appendLog(sid, tid, "[-] GitHub commit search: 0 public commits for $email")
                }
            }
        } catch (e: Exception) {
            appendLog(sid, tid, "GitHub commit search skipped: ${e.message}")
        }
    }

    private fun runGithubOsint(sid: String, tid: String, user: String) {
        if (user.isBlank()) return
        val enc = OsintHelpers.urlEncodePathSeg(user)
        val (code, body) = httpGet("https://api.github.com/users/$enc", mapOf("Accept" to "application/vnd.github+json"))
        if (code != 200) {
            appendLog(sid, tid, "GitHub user '$user' not found (HTTP $code)")
            return
        }
        val u = JSONObject(body)
        val name = u.optStr("name")
        val bio = u.optStr("bio")
        val loc = u.optStr("location")
        val blog = u.optStr("blog")
        val avatar = u.optStr("avatar_url")
        val repos = u.optInt("public_repos", 0)
        val htmlUrl = u.optStr("html_url", "https://github.com/$user")
        val created = OsintHelpers.isoToDate(u.optStr("created_at"))

        appendLog(sid, tid, "[+] GitHub: $name (@$user) | Repos: $repos | Loc: $loc | Created: $created")
        addToolFinding(
            sid, tid, "GitHub", user, htmlUrl,
            "Name: ${name.ifBlank { user }} | Repos: $repos | Location: ${loc.ifBlank { "n/a" }} | Bio: ${bio.take(100)}",
            if (name.isNotEmpty() || bio.isNotEmpty()) "Corroborated" else "Unverified",
            "Developer",
            mapOf("display_name" to name, "location" to loc, "bio" to bio.take(180), "avatar" to avatar, "date" to created, "external_url" to blog)
        )

        // Check public PushEvents for .patch commit email
        val (evCode, evBody) = httpGet("https://api.github.com/users/$enc/events/public?per_page=10", mapOf("Accept" to "application/vnd.github+json"))
        if (evCode == 200) {
            val evs = JSONArray(evBody)
            for (i in 0 until evs.length()) {
                val ev = evs.optJSONObject(i) ?: continue
                if (ev.optStr("type") == "PushEvent") {
                    val repo = ev.optJSONObject("repo")?.optStr("name") ?: ""
                    val sha = ev.optJSONObject("payload")?.optJSONArray("commits")?.optJSONObject(0)?.optStr("sha") ?: ""
                    if (repo.isNotBlank() && sha.isNotBlank()) {
                        val patchUrl = "https://github.com/$repo/commit/$sha.patch"
                        val (pCode, pBody) = httpGet(patchUrl)
                        if (pCode == 200) {
                            val m = Regex("^From:\\s*(.+?)\\s*<([^>]+)>", RegexOption.MULTILINE).find(pBody)
                            if (m != null) {
                                val cName = m.groupValues[1].trim()
                                val cEmail = m.groupValues[2].trim()
                                if (!cEmail.lowercase().contains("noreply.github.com")) {
                                    appendLog(sid, tid, "[+] Commit .patch email uncovered: $cName <$cEmail>")
                                    addToolFinding(
                                        sid, tid, "GitHub Commit (.patch)", cEmail, patchUrl,
                                        "Commit Author: $cName", "Confirmed", "Developer",
                                        mapOf("_direct_proof" to "true", "display_name" to cName, "emails_csv" to cEmail)
                                    )
                                    break
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun runWaybackArchive(sid: String, tid: String, rawUrl: String) {
        val target = if (rawUrl.startsWith("http://") || rawUrl.startsWith("https://")) rawUrl else "https://$rawUrl"
        val enc = OsintHelpers.urlEncode(target)
        val (code, body) = httpGet("https://archive.org/wayback/available?url=$enc")
        if (code == 200) {
            val closest = JSONObject(body).optJSONObject("archived_snapshots")?.optJSONObject("closest")
            val snapUrl = closest?.optStr("url") ?: ""
            val ts = closest?.optStr("timestamp") ?: ""
            if (snapUrl.isNotBlank()) {
                val dateFmt = if (ts.length >= 8) "${ts.substring(0, 4)}-${ts.substring(4, 6)}-${ts.substring(6, 8)}" else ts
                appendLog(sid, tid, "[+] Snapshot ($dateFmt): $snapUrl")
                addToolFinding(
                    sid, tid, "Wayback Machine", target, snapUrl,
                    "Archived snapshot ($dateFmt)", "Confirmed", "Archive",
                    mapOf("_direct_proof" to "true", "date" to dateFmt)
                )
                return
            }
        }
        appendLog(sid, tid, "No archived snapshots found on Archive.org for $target")
    }

    private fun runMediaMetadata(sid: String, tid: String, rawUrl: String) {
        val target = if (rawUrl.startsWith("http://") || rawUrl.startsWith("https://")) rawUrl else "https://$rawUrl"
        val enc = OsintHelpers.urlEncode(target)
        val oembedUrl = when {
            "youtube.com" in target || "youtu.be" in target -> "https://www.youtube.com/oembed?url=$enc&format=json"
            "vimeo.com" in target -> "https://vimeo.com/api/oembed.json?url=$enc"
            "soundcloud.com" in target -> "https://soundcloud.com/oembed?format=json&url=$enc"
            else -> null
        }
        if (oembedUrl != null) {
            val (code, body) = httpGet(oembedUrl)
            if (code == 200) {
                val j = JSONObject(body)
                val author = j.optStr("author_name")
                val authorUrl = j.optStr("author_url", target)
                val title = j.optStr("title")
                val thumb = j.optStr("thumbnail_url")
                appendLog(sid, tid, "[+] Author: $author | Title: $title | URL: $authorUrl")
                addToolFinding(
                    sid, tid, "Media oEmbed", author.ifBlank { target }, authorUrl,
                    "Title: $title", "Confirmed", "Media",
                    mapOf("_direct_proof" to "true", "display_name" to author, "avatar" to thumb)
                )
                return
            }
        }
        val (code, body) = httpGet(target)
        if (code == 200) {
            val title = OsintHelpers.extractTitle(body).take(100)
            appendLog(sid, tid, "Fetched page title: $title")
            if (title.isNotBlank()) {
                addToolFinding(
                    sid, tid, "URL Page Metadata", target, target, "Title: $title",
                    "Confirmed", "Media", mapOf("_direct_proof" to "true")
                )
            }
        }
    }

    private fun runDomainRdap(sid: String, tid: String, seedType: String, seedVal: String) {
        val host = if (seedType == "email") seedVal.substringAfter("@") else {
            seedVal.removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
        }
        if (host.isBlank() || "." !in host) {
            appendLog(sid, tid, "No valid domain extracted from $seedVal")
            return
        }
        try {
            val (code, body) = httpGet("https://rdap.org/domain/${OsintHelpers.urlEncode(host)}")
            if (code == 200) {
                val j = JSONObject(body)
                val ldh = j.optStr("ldhName", host)
                val events = j.optJSONArray("events") ?: JSONArray()
                val regDate = (0 until events.length())
                    .mapNotNull { events.optJSONObject(it) }
                    .firstOrNull { it.optStr("eventAction") == "registration" }
                    ?.optStr("eventDate")?.take(10) ?: ""
                appendLog(sid, tid, "[+] RDAP $ldh | Registered: ${regDate.ifBlank { "n/a" }}")
                addToolFinding(
                    sid, tid, "Domain RDAP", ldh, "https://rdap.org/domain/$ldh",
                    "Registered: ${regDate.ifBlank { "n/a" }}", "Confirmed", "Other",
                    mapOf("_direct_proof" to "true", "date" to regDate)
                )
            } else {
                appendLog(sid, tid, "RDAP returned HTTP $code for $host")
            }
        } catch (e: Exception) {
            appendLog(sid, tid, "RDAP error: ${e.message}")
        }
    }

    private fun runExifInspector(sid: String, tid: String, filePath: String) {
        val f = File(filePath)
        if (!f.isFile) throw IllegalStateException("File not found: $filePath")
        val exif = ExifInterface(f)
        val tags = linkedMapOf<String, String>()
        listOf(
            ExifInterface.TAG_MAKE to "Make",
            ExifInterface.TAG_MODEL to "Model",
            ExifInterface.TAG_SOFTWARE to "Software",
            ExifInterface.TAG_ARTIST to "Artist",
            ExifInterface.TAG_DATETIME_ORIGINAL to "DateTimeOriginal",
            ExifInterface.TAG_DATETIME to "DateTime",
            ExifInterface.TAG_IMAGE_WIDTH to "Width",
            ExifInterface.TAG_IMAGE_LENGTH to "Height"
        ).forEach { (tag, label) ->
            exif.getAttribute(tag)?.takeIf { it.isNotBlank() }?.let { tags[label] = it }
        }
        val latLong = exif.latLong
        var mapUrl = ""
        if (latLong != null) {
            val coords = "%.6f, %.6f".format(Locale.US, latLong[0], latLong[1])
            tags["GPS"] = coords
            mapUrl = "https://maps.google.com/?q=${latLong[0]},${latLong[1]}"
        }
        tags.forEach { (k, v) -> appendLog(sid, tid, "$k: $v") }
        val summary = tags.entries.joinToString(" | ") { "${it.key}: ${it.value}" }.ifBlank { "No EXIF tags embedded" }
        addToolFinding(
            sid, tid, "ExifInterface Metadata", f.name, mapUrl,
            summary, "Confirmed", "Metadata",
            mapOf("_direct_proof" to "true", "date" to (tags["DateTimeOriginal"] ?: tags["DateTime"] ?: ""))
        )
    }

    private fun runDorkBuilder(sid: String, tid: String, seeds: JSONObject) {
        val queries = mutableListOf<Pair<String, String>>()
        seeds.optStr("email").takeIf { it.isNotEmpty() }?.let { em ->
            queries.add("Email Paste & Document Dork" to "\"$em\" OR (site:pastebin.com OR site:gist.github.com \"$em\")")
        }
        seeds.optStr("username").takeIf { it.isNotEmpty() }?.let { un ->
            val clean = un.trimStart('@')
            queries.add("Handle Bio-Link Dork" to "site:linktr.ee OR site:about.me OR site:carrd.co \"$clean\"")
        }
        val fn = seeds.optStr("full_name").ifBlank { OsintHelpers.inferNameFromEmail(seeds.optStr("email")) }
        if (fn.isNotEmpty()) {
            val loc = seeds.optStr("location")
            val locPart = if (loc.isNotEmpty()) " AND \"$loc\"" else ""
            queries.add("Name + Location Profile Dork" to "\"$fn\"$locPart AND (\"LinkedIn\" OR \"GitHub\" OR \"bio\")")
        }
        queries.forEach { (title, q) ->
            val url = "https://duckduckgo.com/?q=${OsintHelpers.urlEncode(q)}"
            appendLog(sid, tid, "$title -> $q")
            addToolFinding(sid, tid, title, q, url, "Zero-key search dork", "Unverified", "Other")
        }
    }
}
