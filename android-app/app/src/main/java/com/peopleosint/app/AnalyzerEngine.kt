package com.peopleosint.app

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class AnalyzerEngine(private val http: OkHttpClient) {

    private val verifyHttp: OkHttpClient = http.newBuilder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .followRedirects(true)
        .followSslRedirects(true)
        .build()

    companion object {
        private val BOILERPLATE_NAMES = setOf(
            "closed user", "members", "unknown", "deleted user", "deleted", "anonymous",
            "user", "guest", "none", "n/a", "null", "filtered", "not found", "error",
            "profile", "account", "home", "login", "log in", "sign in", "sign up",
            "undefined", "default", "untitled", "page not found", "404"
        )

        private val DEFAULT_AVATAR_PATTERNS = listOf(
            "logo-og", "default_open_graph", "default_group", "favicon",
            "default_avatar", "default-avatar", "og-image", "og_image",
            "placeholder", "no-image", "no_image", "static/images/logo",
            "apple-touch-icon", "mmcdn.com/images/logo", "chaturbate",
            "blank_avatar", "mystery-man", "default_profile"
        )

        private val GENERIC_BIO_PATTERNS = listOf(
            "just another wordpress", "has discovered on pinterest", "is an artist on deviantart",
            "no registration required", "create an account or log in", "sign up for",
            "join facebook", "watch, upload and share videos", "the world's largest",
            "see photos and videos from", "log in to", "connect with friends",
            "sign in to", "make a free website", "page not found", "404 not found",
            "parece que esta pÃ¡gina nÃ£o existe"
        )

        private val USERNAME_SCANNER_SOURCES = setOf("username-sweep", "sherlock", "maigret", "social-analyzer", "user-scanner")
    }

    private fun isValidName(raw: String): Boolean {
        val v = raw.trim()
        if (v.length < 2 || v.length > 80) return false
        if (v.lowercase() in BOILERPLATE_NAMES) return false
        if (v.startsWith("http://") || v.startsWith("https://") || '@' in v) return false
        if (v.matches(Regex("^[\\d\\W_]+$"))) return false
        return true
    }

    private fun isValidAvatar(url: String): Boolean {
        val u = url.trim()
        if (!u.startsWith("http://") && !u.startsWith("https://")) return false
        val low = u.lowercase()
        return DEFAULT_AVATAR_PATTERNS.none { it in low }
    }

    private fun isValidBio(text: String): Boolean {
        val t = text.replace(Regex("\\s+"), " ").trim()
        if (t.length < 12) return false
        if (t.matches(Regex("^https?://\\S+$"))) return false
        val low = t.lowercase()
        return GENERIC_BIO_PATTERNS.none { it in low }
    }

    private fun cleanBioSnippet(text: String): String {
        return text
            .replace(Regex("\\s+"), " ")
            .replace(Regex(",?\\s*image:\\s*https?://\\S+", RegexOption.IGNORE_CASE), "")
            .trim(' ', ',', '|')
            .take(180)
    }

    private fun normTokens(text: String): Set<String> =
        Regex("[a-z0-9]+").findAll(text.lowercase()).map { it.value }.filter { it.length >= 2 }.toSet()

    private fun lcsRatio(a: String, b: String): Double {
        if (a.isEmpty() || b.isEmpty()) return 0.0
        val n = a.length
        val m = b.length
        if (n > 120 || m > 120) return 0.0
        var prev = IntArray(m + 1)
        var curr = IntArray(m + 1)
        for (i in 1..n) {
            for (j in 1..m) {
                curr[j] = if (a[i - 1] == b[j - 1]) prev[j - 1] + 1 else maxOf(prev[j], curr[j - 1])
            }
            val tmp = prev
            prev = curr
            curr = tmp
        }
        return (2.0 * prev[m]) / (n + m)
    }

    private fun nameSimilarity(a: String, b: String): Double {
        val na = Regex("[a-z0-9]+").findAll(a.lowercase()).joinToString(" ") { it.value }
        val nb = Regex("[a-z0-9]+").findAll(b.lowercase()).joinToString(" ") { it.value }
        if (na.isEmpty() || nb.isEmpty()) return 0.0
        if (na == nb) return 1.0
        val ta = na.split(" ").toSet()
        val tb = nb.split(" ").toSet()
        val union = (ta + tb).size.coerceAtLeast(1)
        val overlap = (ta intersect tb).size.toDouble() / union
        val seq = lcsRatio(na, nb)
        return maxOf(overlap, seq)
    }

    private fun locationMatchSignal(candLoc: String, anchorLocs: List<String>): Int {
        val c = candLoc.trim()
        if (c.isEmpty() || anchorLocs.isEmpty()) return 0
        val cTokens = normTokens(c)
        val cState = OsintHelpers.parseUsState(c)
        var anyAnchorState = false
        for (aloc in anchorLocs) {
            val aTokens = normTokens(aloc)
            val aState = OsintHelpers.parseUsState(aloc)
            if (aState.isNotEmpty()) anyAnchorState = true
            if (cState.isNotEmpty() && aState.isNotEmpty() && cState == aState) return 1
            val shared = (cTokens intersect aTokens).filter { it.length >= 3 }
            if (shared.isNotEmpty()) return 1
        }
        if (cState.isNotEmpty() && anyAnchorState) return -1
        return 0
    }

    private fun normPlatformKey(rawPlat: String): String {
        val low = rawPlat.lowercase().trim()
        if (low.startsWith("breach:")) {
            var b = low.removePrefix("breach:").trim()
            b = b.replace(Regex("\\.(com|net|org|io|ru|me|fr|de|co|app|info|biz|uk)$"), "")
            b = b.replace(Regex("[^a-z0-9]"), "")
            return "breach:$b"
        }
        return low.replace(Regex("\\.(com|org|net|io|tv|co|app)$"), "")
    }

    private fun generateHandlePermutations(fullName: String, email: String, existingUsername: String): List<String> {
        val candidates = mutableListOf<String>()
        val seen = HashSet<String>()
        if (existingUsername.isNotBlank()) {
            seen.add(existingUsername.trim().trimStart('@').lowercase())
        }
        fun add(h: String) {
            val clean = h.trim().lowercase().replace(Regex("[^a-z0-9._\\-]"), "")
            if (clean.length >= 3 && seen.add(clean)) {
                candidates.add(clean)
            }
        }
        if (email.isNotBlank() && '@' in email) {
            val local = email.substringBefore('@').trim().lowercase()
            add(local)
            val stripped = local.replace(Regex("\\d+$"), "").trimEnd('.', '_', '-')
            if (stripped.isNotEmpty() && stripped != local) add(stripped)
            if ('.' in local) {
                add(local.replace(".", ""))
                add(local.replace(".", "_"))
            }
        }
        val parts = fullName.split(Regex("\\s+"))
            .map { it.lowercase().replace(Regex("[^a-z0-9]"), "") }
            .filter { it.isNotEmpty() }
        if (parts.size >= 2) {
            val first = parts.first()
            val last = parts.last()
            add("$first$last")
            add("$first.$last")
            add("${first}_$last")
            add("${first.first()}$last")
            add("$first${last.first()}")
            add("$last$first")
        }
        if (existingUsername.isNotBlank()) {
            val cleanU = existingUsername.trim().trimStart('@').lowercase()
            val base = cleanU.replace(Regex("\\d+$"), "").trimEnd('.', '_', '-')
            if (base.isNotEmpty() && base != cleanU) add(base)
        }
        return candidates.take(6)
    }

    private fun addUnique(list: MutableList<String>, value: String, limit: Int = 12) {
        val v = value.trim()
        if (v.isEmpty() || list.size >= limit) return
        if (list.none { it.equals(v, ignoreCase = true) }) {
            list.add(v)
        }
    }

    private fun scoreAndGradeFindings(
        findings: List<JSONObject>,
        seeds: JSONObject,
        anchorNames: List<String>,
        anchorLocs: List<String>,
        anchorBios: List<String>,
        anchorAvatars: Set<String>,
        anchorEmails: Set<String>
    ) {
        val usernameSeed = seeds.optStr("username").trimStart('@').lowercase()
        val emailSeed = seeds.optStr("email").lowercase()
        val emailDerivedName = OsintHelpers.inferNameFromEmail(emailSeed)

        val usernameHitCount = findings.count {
            it.optStr("_direct_proof") != "true" &&
                it.optStr("_is_public_record") != "true" &&
                it.optStr("_is_web_search") != "true"
        }

        val compareNames = mutableListOf<String>().apply {
            addAll(anchorNames)
            if (emailDerivedName.isNotEmpty() && none { it.equals(emailDerivedName, ignoreCase = true) }) {
                add(emailDerivedName)
            }
        }

        for (f in findings) {
            val src = f.optStr("source").lowercase()
            val plat = f.optStr("platform").lowercase()
            val meta = f.optStr("metadata")
            val reasons = mutableListOf<String>()

            // 1. Direct cryptographic / email / phone / breach / archive proof
            if (f.optStr("_direct_proof") == "true") {
                val (score, reason) = when {
                    "pgp" in src || "keybase" in plat -> 98 to "Cryptographic PGP/Keybase proof"
                    "gravatar" in src || "github-patch" in src || ".patch" in plat -> 95 to "Direct email-linked profile proof"
                    "email-recon" in src -> 92 to "Direct email account registration"
                    "breach-exposure" in src || "rich-profiles" in src -> 90 to "Direct email/exposure proof"
                    "phone-recon" in src -> 92 to "Direct phone carrier/account proof"
                    else -> 88 to "Direct URL/artifact extraction"
                }
                f.put("match_score", score)
                f.put("match_reason", reason)
                f.put("confidence", "Confirmed")
                continue
            }

            // 2. Public Records (FEC / NPI / SEC / ORCID / OpenAlex / Wikidata)
            if (f.optStr("_is_public_record") == "true") {
                var score = 32
                val candName = f.optStr("display_name").ifBlank { f.optStr("handle") }
                val candLoc = f.optStr("location")
                val bestNameSim = compareNames.maxOfOrNull { nameSimilarity(candName, it) } ?: 0.0
                if (bestNameSim >= 0.85) {
                    score += 25
                    reasons.add("exact name match")
                } else if (bestNameSim >= 0.60) {
                    score += 12
                    reasons.add("partial name match")
                }

                val locSig = locationMatchSignal(candLoc.ifBlank { meta }, anchorLocs)
                if (locSig == 1) {
                    score += 25
                    reasons.add("location match")
                } else if (locSig == -1) {
                    score -= 20
                    reasons.add("conflicting state/location")
                }

                val metaLow = meta.lowercase()
                if (anchorEmails.any { it in metaLow }) {
                    score += 40
                    reasons.add("email match")
                }

                score = score.coerceIn(5, 100)
                f.put("match_score", score)
                f.put("match_reason", if (reasons.isNotEmpty()) reasons.joinToString(", ") else "Name-only public record")
                f.put("confidence", when { score >= 75 -> "Confirmed"; score >= 40 -> "Corroborated"; else -> "Unverified" })
                continue
            }

            // 2b. Web People Search (Yahoo / DDG HTML)
            if (f.optStr("_is_web_search") == "true") {
                var score = 35
                val candName = f.optStr("display_name").ifBlank { f.optStr("handle") }
                val candText = "${f.optStr("platform")} $candName $meta ${f.optStr("url")}".lowercase()

                if (anchorEmails.any { it in candText }) {
                    score += 45
                    reasons.add("email match in web result")
                }

                val bestNameSim = compareNames.maxOfOrNull { nameSimilarity(candName, it) } ?: 0.0
                val multiWordSubstr = compareNames.any { ' ' in it && it.lowercase() in candText }
                if (bestNameSim >= 0.85 || multiWordSubstr) {
                    score += 22
                    reasons.add("full name match")
                } else if (bestNameSim >= 0.55) {
                    score += 10
                    reasons.add("partial name match")
                }

                val locSig = locationMatchSignal(f.optStr("location").ifBlank { meta }, anchorLocs)
                if (locSig == 1) {
                    score += 20
                    reasons.add("location match")
                } else if (locSig == -1) {
                    score -= 10
                    reasons.add("conflicting state/location")
                }

                if (f.optStr("confidence") == "Corroborated" && score < 45) {
                    score = 48
                    if ("location match" !in reasons) reasons.add("web search corroboration")
                }

                score = score.coerceIn(5, 100)
                f.put("match_score", score)
                f.put("match_reason", if (reasons.isNotEmpty()) reasons.joinToString(", ") else "Web people search result")
                f.put("confidence", when { score >= 75 -> "Confirmed"; score >= 40 -> "Corroborated"; else -> "Unverified" })
                continue
            }

            // 3. Username / profile hits
            var score = 20
            var hasAnchorCorrob = false
            val candName = f.optStr("display_name")
            val candBio = f.optStr("bio")
            val candLoc = f.optStr("location")
            val candAvatar = f.optStr("avatar")
            val candExtUrl = f.optStr("external_url")
            val candEmailsCsv = f.optStr("emails_csv")
            val candText = "$candName $candBio $candExtUrl $candEmailsCsv $meta".lowercase()

            if (anchorEmails.any { it in candText }) {
                score += 70
                hasAnchorCorrob = true
                reasons.add("email match in profile")
            }

            if (candName.isNotEmpty() && isValidName(candName) && compareNames.isNotEmpty()) {
                val bestSim = compareNames.maxOfOrNull { nameSimilarity(candName, it) } ?: 0.0
                if (bestSim >= 0.82) {
                    score += 35
                    hasAnchorCorrob = true
                    reasons.add("name matches anchor")
                } else if (bestSim >= 0.55) {
                    score += 18
                    hasAnchorCorrob = true
                    reasons.add("partial name match")
                } else if (anchorNames.isNotEmpty() && ' ' in candName && bestSim < 0.25) {
                    score -= 30
                    reasons.add("conflicting real name")
                }
            }

            if (candLoc.isNotEmpty() && anchorLocs.isNotEmpty()) {
                val locSig = locationMatchSignal(candLoc, anchorLocs)
                if (locSig == 1) {
                    score += 20
                    hasAnchorCorrob = true
                    reasons.add("location match")
                } else if (locSig == -1) {
                    score -= 15
                    reasons.add("conflicting location")
                }
            }

            if (candAvatar.isNotEmpty() && isValidAvatar(candAvatar) && candAvatar.lowercase() in anchorAvatars) {
                score += 35
                hasAnchorCorrob = true
                reasons.add("matching avatar")
            }

            if (candBio.isNotEmpty() && anchorBios.isNotEmpty()) {
                val cToks = normTokens(candBio)
                var bestBioOv = 0.0
                for (ab in anchorBios) {
                    val aToks = normTokens(ab)
                    if (cToks.isNotEmpty() && aToks.isNotEmpty()) {
                        val ov = (cToks intersect aToks).size.toDouble() / minOf(cToks.size, aToks.size)
                        if (ov > bestBioOv) bestBioOv = ov
                    }
                }
                if (bestBioOv >= 0.35) {
                    score += 25
                    hasAnchorCorrob = true
                    reasons.add("bio overlap with anchor")
                }
            }

            if (!hasAnchorCorrob && ((candName.isNotEmpty() && isValidName(candName)) || (candBio.isNotEmpty() && isValidBio(candBio)))) {
                score += 10
                reasons.add("profile metadata present")
            }

            if (!hasAnchorCorrob) {
                if ((usernameSeed.isNotEmpty() && usernameSeed.length <= 5) || usernameHitCount > 25) {
                    score -= 15
                    reasons.add("handle collision risk")
                }
            }

            score = score.coerceIn(5, 100)
            f.put("match_score", score)
            f.put("match_reason", if (reasons.isNotEmpty()) reasons.joinToString(", ") else "Username-only URL match")
            f.put("confidence", when { score >= 75 -> "Confirmed"; score >= 40 -> "Corroborated"; else -> "Unverified" })
        }
    }

    private fun validateFindingUrls(findings: List<JSONObject>, seeds: JSONObject): Pair<List<JSONObject>, Int> {
        if (findings.isEmpty()) return emptyList<JSONObject>() to 0
        val seedUsername = seeds.optStr("username").trimStart('@')
        val candidateIndices = mutableListOf<Int>()
        val dropIndices = ConcurrentHashMap.newKeySet<Int>()

        for ((idx, f) in findings.withIndex()) {
            val url = f.optStr("url")
            if (!url.startsWith("http://") && !url.startsWith("https://")) continue
            val src = f.optStr("source").lowercase()
            val conf = f.optStr("confidence")
            if (OsintHelpers.isDirectApiBackedUrl(url, src, conf)) {
                f.put("verified_http", true)
                continue
            }
            if (OsintHelpers.isApiOrNonHtmlUrl(url)) {
                f.put("verified_http", false)
                dropIndices.add(idx)
                continue
            }
            candidateIndices.add(idx)
        }

        if (candidateIndices.isNotEmpty()) {
            val pool = Executors.newFixedThreadPool(12)
            val futures = candidateIndices.map { idx ->
                pool.submit {
                    val f = findings[idx]
                    val url = f.optStr("url")
                    val src = f.optStr("source").lowercase()
                    val handle = f.optStr("handle").ifBlank { seedUsername }
                    try {
                        val req = Request.Builder()
                            .url(url)
                            .header("User-Agent", OsintHelpers.DEFAULT_UA)
                            .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
                            .header("Accept-Language", "en-US,en;q=0.9")
                            .build()
                        verifyHttp.newCall(req).execute().use { resp ->
                            val status = resp.code
                            val finalUrl = resp.request.url.toString()
                            if (status != 200) {
                                f.put("verified_http", false)
                                dropIndices.add(idx)
                                return@submit
                            }
                            if (OsintHelpers.isApiOrNonHtmlUrl(finalUrl)) {
                                f.put("verified_http", false)
                                dropIndices.add(idx)
                                return@submit
                            }
                            val ct = (resp.header("Content-Type") ?: "").lowercase()
                            if ("text/html" !in ct && "application/xhtml+xml" !in ct) {
                                f.put("verified_http", false)
                                dropIndices.add(idx)
                                return@submit
                            }
                            if (OsintHelpers.isLoginOrErrorRedirect(url, finalUrl)) {
                                f.put("verified_http", false)
                                dropIndices.add(idx)
                                return@submit
                            }
                            val body = try {
                                val reader = resp.body?.charStream()
                                if (reader == null) "" else {
                                    val buf = CharArray(8192)
                                    val sb = StringBuilder()
                                    var n = 0
                                    while (sb.length < 65536 && reader.read(buf).also { n = it } != -1) {
                                        sb.append(buf, 0, minOf(n, 65536 - sb.length))
                                    }
                                    sb.toString()
                                }
                            } catch (_: Exception) {
                                ""
                            }

                            if (OsintHelpers.detectSoft404OrChallenge(body)) {
                                f.put("verified_http", false)
                                dropIndices.add(idx)
                                return@submit
                            }

                            val primarySrc = src.substringBefore(",").trim()
                            if (primarySrc in USERNAME_SCANNER_SOURCES && handle.isNotEmpty() && '@' !in handle) {
                                val hLow = handle.lowercase()
                                val parsedFinal = try { URI(finalUrl) } catch (_: Exception) { null }
                                val finalScope = OsintHelpers.urlDecode(
                                    "${parsedFinal?.host ?: ""}${parsedFinal?.rawPath ?: ""}${parsedFinal?.rawQuery?.let { "?$it" } ?: ""}"
                                ).lowercase()
                                if (hLow !in finalScope) {
                                    f.put("verified_http", false)
                                    dropIndices.add(idx)
                                    return@submit
                                }
                                val titleLow = OsintHelpers.extractTitle(body).lowercase()
                                val visibleLow = OsintHelpers.visibleTextLower(body)
                                if (hLow !in titleLow && hLow !in visibleLow) {
                                    f.put("verified_http", false)
                                    dropIndices.add(idx)
                                    return@submit
                                }
                            }

                            f.put("verified_http", true)
                        }
                    } catch (_: Exception) {
                        f.put("verified_http", false)
                        dropIndices.add(idx)
                    }
                }
            }
            futures.forEach { try { it.get() } catch (_: Exception) {} }
            pool.shutdown()
        }

        val valid = findings.filterIndexed { idx, _ -> idx !in dropIndices }
        return valid to dropIndices.size
    }

    fun generateReport(
        session: JSONObject,
        provider: String = "builtin",
        model: String = "",
        apiKey: String = "",
        baseUrl: String = ""
    ): JSONObject {
        val rawFindings = mutableListOf<JSONObject>()
        val timeline = mutableListOf<JSONObject>()
        val timelineSeen = HashSet<String>()
        val notes = mutableListOf<String>()

        val seeds = session.optJSONObject("seeds") ?: JSONObject()
        val seedType = session.optStr("seed_type", "username")
        val seedValue = session.optStr("seed_value")
        val emailSeed = seeds.optStr("email")
        val usernameSeed = seeds.optStr("username").trimStart('@')
        val fullNameSeed = seeds.optStr("full_name")
        val locationSeed = seeds.optStr("location")
        val phoneSeed = seeds.optStr("phone")

        // Confirmed identity anchors (seeded by user + high-trust direct proofs)
        val anchorNames = mutableListOf<String>()
        val anchorLocations = mutableListOf<String>()
        val anchorBios = mutableListOf<String>()
        val anchorAvatars = mutableListOf<String>()
        val anchorEmails = mutableListOf<String>()

        if (fullNameSeed.isNotEmpty() && isValidName(fullNameSeed)) addUnique(anchorNames, fullNameSeed)
        if (locationSeed.isNotEmpty()) addUnique(anchorLocations, locationSeed)
        if (emailSeed.isNotEmpty()) addUnique(anchorEmails, emailSeed)

        val toolsObj = session.optJSONObject("tools") ?: JSONObject()
        val covCompleted = mutableListOf<String>()
        val covFailed = mutableListOf<String>()
        var covIdleCount = 0
        var totalTools = 0

        val keys = toolsObj.keys()
        while (keys.hasNext()) {
            val tid = keys.next()
            val tObj = toolsObj.optJSONObject(tid) ?: continue
            totalTools++
            when (tObj.optStr("status")) {
                "completed" -> covCompleted.add(tid)
                "failed" -> covFailed.add(tid)
                else -> covIdleCount++
            }

            val tNotes = tObj.optJSONArray("notes")
            if (tNotes != null) {
                for (i in 0 until tNotes.length()) {
                    val n = tNotes.optString(i, "").trim()
                    if (n.isNotEmpty() && n !in notes) notes.add(n)
                }
            }

            val arr = tObj.optJSONArray("findings") ?: continue
            for (i in 0 until arr.length()) {
                val f = arr.optJSONObject(i) ?: continue
                val copy = JSONObject(f.toString())
                rawFindings.add(copy)

                val isDirect = copy.optStr("_direct_proof") == "true"
                if (isDirect) {
                    val dName = copy.optStr("display_name").ifBlank { copy.optStr("name") }
                    if (isValidName(dName)) addUnique(anchorNames, dName)
                    copy.optStr("names_csv").split("||").forEach { n ->
                        if (isValidName(n)) addUnique(anchorNames, n)
                    }
                    copy.optStr("emails_csv").split("||").forEach { em ->
                        if ('@' in em) addUnique(anchorEmails, em.lowercase())
                    }
                    copy.optStr("email").takeIf { '@' in it }?.let { addUnique(anchorEmails, it.lowercase()) }
                    val loc = copy.optStr("location")
                    if (loc.isNotEmpty() && !loc.equals("Unknown", ignoreCase = true)) {
                        addUnique(anchorLocations, loc)
                    }
                    val bio = cleanBioSnippet(copy.optStr("bio"))
                    if (isValidBio(bio)) addUnique(anchorBios, bio, limit = 5)
                    val av = copy.optStr("avatar")
                    if (isValidAvatar(av)) addUnique(anchorAvatars, av, limit = 4)
                }

                val dt = copy.optStr("date")
                if (dt.isNotEmpty() && dt != "undated") {
                    val ev = "${copy.optStr("platform")}: ${copy.optStr("metadata").take(80)}"
                    val tKey = "$dt|${ev.lowercase()}"
                    if (timelineSeen.add(tKey)) {
                        timeline.add(JSONObject().put("date", dt).put("event", ev))
                    }
                }
            }
        }

        // Deduplicate by normalized platform WITHOUT fake Unverified -> Corroborated promotion
        val grouped = linkedMapOf<String, MutableList<JSONObject>>()
        for (f in rawFindings) {
            val baseKey = normPlatformKey(f.optStr("platform"))
            val key = when {
                f.optStr("_is_public_record") == "true" ->
                    "pub:$baseKey:${f.optStr("handle").lowercase()}:${f.optStr("url").lowercase()}"
                f.optStr("_is_web_search") == "true" ->
                    "wps:$baseKey:${f.optStr("url").lowercase()}"
                "breach-exposure" in f.optStr("source").lowercase() && f.optStr("url").isNotEmpty() ->
                    "be:$baseKey:${f.optStr("url").lowercase()}"
                else -> baseKey
            }
            grouped.getOrPut(key) { mutableListOf() }.add(f)
        }

        val deduped = mutableListOf<JSONObject>()
        for ((_, grp) in grouped) {
            grp.sortWith(
                compareBy<JSONObject>(
                    { if (it.optStr("_direct_proof") == "true") 0 else 1 },
                    { -listOf("display_name", "bio", "location", "avatar").count { k -> it.optStr(k).isNotEmpty() } },
                    { -it.optStr("metadata").length }
                )
            )
            val primary = grp[0]
            for (extra in grp.drop(1)) {
                val src = extra.optStr("source")
                if (src.isNotEmpty() && src !in primary.optStr("source")) {
                    primary.put("source", "${primary.optStr("source")}, $src")
                }
                if (primary.optStr("url").isBlank() && extra.optStr("url").isNotBlank()) {
                    primary.put("url", extra.optStr("url"))
                }
                if ("Date:" in extra.optStr("metadata") && "Date:" !in primary.optStr("metadata")) {
                    primary.put("metadata", extra.optStr("metadata"))
                }
                if (extra.optStr("_direct_proof") == "true") {
                    primary.put("_direct_proof", "true")
                }
                for (ek in listOf("display_name", "location", "bio", "avatar", "external_url", "emails_csv")) {
                    if (primary.optStr(ek).isBlank() && extra.optStr(ek).isNotBlank()) {
                        primary.put(ek, extra.optStr(ek))
                    }
                }
            }
            deduped.add(primary)
        }

        // Identity Match Scoring Engine (0-100)
        scoreAndGradeFindings(
            deduped,
            seeds,
            anchorNames,
            anchorLocations,
            anchorBios,
            anchorAvatars.map { it.lowercase() }.toSet(),
            anchorEmails.map { it.lowercase() }.toSet()
        )

        // Strict HTTP URL verification pass on ALL clickable web/username findings
        val (verifiedFindings, filteredLinksCount) = validateFindingUrls(deduped, seeds)
        if (filteredLinksCount > 0) {
            notes.add("Filtered $filteredLinksCount dead, bot-walled, or soft-404 link(s) via strict HTTP verification.")
        }

        // Sort Confirmed -> Corroborated -> Unverified, then match_score desc, then platform asc
        val rank = mapOf("Confirmed" to 0, "Corroborated" to 1, "Unverified" to 2)
        val sortedFindings = verifiedFindings.sortedWith(
            compareBy<JSONObject>(
                { rank[it.optStr("confidence")] ?: 3 },
                { -it.optInt("match_score", 0) },
                { it.optStr("platform").lowercase() }
            )
        )

        // Build sanitized Target Profile ONLY from seeds + Confirmed/Corroborated hits
        val namesSet = anchorNames.toMutableList()
        val handlesSet = mutableListOf<String>()
        val emailsSet = anchorEmails.toMutableList()
        val phonesSet = mutableListOf<String>()
        val locationsSet = anchorLocations.toMutableList()
        val biosSet = anchorBios.toMutableList()
        val avatarsSet = anchorAvatars.toMutableList()
        val discoveredUrls = mutableListOf<String>()

        if (usernameSeed.isNotEmpty()) addUnique(handlesSet, usernameSeed)
        if (phoneSeed.isNotEmpty()) addUnique(phonesSet, phoneSeed)

        for (f in sortedFindings) {
            val u = f.optStr("url")
            if (u.startsWith("http")) discoveredUrls.add(u)
            if (f.optStr("confidence") in setOf("Confirmed", "Corroborated")) {
                val dn = f.optStr("display_name").ifBlank { f.optStr("name") }
                if (isValidName(dn)) addUnique(namesSet, dn, limit = 8)
                f.optStr("names_csv").split("||").forEach { n ->
                    if (isValidName(n)) addUnique(namesSet, n, limit = 8)
                }
                f.optStr("emails_csv").split("||").forEach { em ->
                    if ('@' in em) addUnique(emailsSet, em.lowercase(), limit = 8)
                }
                val loc = f.optStr("location")
                if (loc.isNotEmpty() && !loc.equals("Unknown", ignoreCase = true)) {
                    addUnique(locationsSet, loc, limit = 8)
                }
                val bio = cleanBioSnippet(f.optStr("bio"))
                if (isValidBio(bio)) addUnique(biosSet, bio, limit = 5)
                val av = f.optStr("avatar")
                if (isValidAvatar(av)) addUnique(avatarsSet, av, limit = 4)
                val ph = f.optStr("phone")
                if (ph.isNotEmpty()) addUnique(phonesSet, ph, limit = 5)
                if ("email-recon" in f.optStr("source").lowercase()) {
                    val h = f.optStr("handle")
                    if (h.isNotEmpty() && '@' !in h) addUnique(handlesSet, h, limit = 8)
                }
            }
        }

        // Compute post-validation metrics
        val confCounts = linkedMapOf("Confirmed" to 0, "Corroborated" to 0, "Unverified" to 0)
        val catCounts = linkedMapOf<String, Int>()
        for (item in sortedFindings) {
            val c = item.optStr("confidence", "Unverified")
            confCounts[c] = (confCounts[c] ?: 0) + 1
            val cat = item.optStr("category", "Other")
            catCounts[cat] = (catCounts[cat] ?: 0) + 1
        }

        if ((confCounts["Unverified"] ?: 0) >= 25 || (usernameSeed.isNotEmpty() && usernameSeed.length <= 5 && (confCounts["Unverified"] ?: 0) >= 10)) {
            notes.add("Handle collision risk: ${confCounts["Unverified"]} unverified hit(s) detected. Prioritize Confirmed/Corroborated accounts with high Match Scores (40-100) before attributing username-only links.")
        }

        // Strip internal helper keys before serializing
        val privKeys = listOf(
            "_direct_proof", "_is_public_record", "_is_web_search",
            "display_name", "name", "names_csv", "emails_csv",
            "location", "bio", "avatar", "external_url", "date", "phone", "email"
        )
        for (item in sortedFindings) {
            privKeys.forEach { item.remove(it) }
        }

        // Smart handle-permutation & next pivots
        val pivots = mutableListOf<JSONObject>()
        val primaryFullName = fullNameSeed.ifBlank {
            namesSet.firstOrNull { ' ' in it && it.length >= 5 } ?: OsintHelpers.inferNameFromEmail(emailSeed)
        }
        val handlePerms = generateHandlePermutations(primaryFullName, emailSeed, usernameSeed)
        for (perm in handlePerms.take(3)) {
            pivots.add(JSONObject().apply {
                put("title", "Pivot to handle scan for '$perm'")
                put("reason", "Derived from email local-part / full name permutation; test on structured APIs & sweep.")
                put("action_type", "rescan")
                put("seed_type", "username")
                put("seed_value", perm)
            })
        }
        emailsSet.forEach { em ->
            if (!em.equals(emailSeed, ignoreCase = true)) {
                pivots.add(JSONObject().apply {
                    put("title", "Pivot to email scan for '$em'")
                    put("reason", "Uncovered via PGP keyservers or commit/profile correlation.")
                    put("action_type", "rescan")
                    put("seed_type", "email")
                    put("seed_value", em)
                })
            }
        }
        if (emailSeed.isNotEmpty()) {
            pivots.add(JSONObject().apply {
                put("title", "Run exact-match & paste web dork")
                put("reason", "Search public documents, Pastebin, and GitHub gists for leaked references.")
                put("action_type", "dork")
                put("dork_query", "\"$emailSeed\" OR (site:pastebin.com OR site:gist.github.com \"$emailSeed\")")
            })
        }
        if (discoveredUrls.isNotEmpty() && !seeds.has("url")) {
            pivots.add(JSONObject().apply {
                put("title", "Archive lookup on ${discoveredUrls[0]}")
                put("reason", "Recover historical bios or removed handles via Wayback Machine.")
                put("action_type", "rescan")
                put("seed_type", "url")
                put("seed_value", discoveredUrls[0])
            })
        }
        if (primaryFullName.isNotEmpty()) {
            if (fullNameSeed.isEmpty()) {
                pivots.add(JSONObject().apply {
                    put("title", "Run Public Records scan for '$primaryFullName'")
                    put("reason", "Query OpenFEC, CMS NPI, SEC EDGAR, ORCID, OpenAlex, and Wikidata for this resolved name.")
                    put("action_type", "rescan")
                    put("seed_type", "full_name")
                    put("seed_value", primaryFullName)
                })
            }
            val locPart = locationsSet.firstOrNull()?.let { " AND \"$it\"" } ?: ""
            pivots.add(JSONObject().apply {
                put("title", "Name + Location dork for '$primaryFullName'")
                put("reason", "Cross-reference resolved full name against public records, LinkedIn, and resumes.")
                put("action_type", "dork")
                put("dork_query", "\"$primaryFullName\"$locPart AND (\"@gmail.com\" OR \"LinkedIn\" OR \"GitHub\")")
            })
        }

        val topPlatforms = sortedFindings
            .filter { it.optStr("confidence") in setOf("Confirmed", "Corroborated") }
            .map { it.optStr("platform") }
            .take(12)

        val targetProfile = JSONObject().apply {
            put("display_names", JSONArray(namesSet))
            put("handles", JSONArray(handlesSet))
            put("emails", JSONArray(emailsSet))
            put("phones", JSONArray(phonesSet))
            put("locations", JSONArray(locationsSet))
            put("bios", JSONArray(biosSet))
            put("avatars", JSONArray(avatarsSet))
            put("interests", JSONArray(catCounts.keys.toList()))
            put("top_platforms", JSONArray(topPlatforms))
        }

        // Entity graph (post-validation)
        val nodes = JSONArray().put(JSONObject().put("id", "seed").put("label", seedValue).put("type", "seed").put("group", seedType))
        val edges = JSONArray()
        sortedFindings.take(18).forEachIndexed { idx, item ->
            val nid = "f_${idx + 1}"
            nodes.put(JSONObject().apply {
                put("id", nid)
                put("label", item.optStr("platform"))
                put("type", "finding")
                put("confidence", item.optStr("confidence"))
                put("category", item.optStr("category"))
                put("url", item.optStr("url"))
            })
            edges.put(JSONObject().put("from", "seed").put("to", nid).put("label", item.optStr("source")))
        }
        pivots.take(3).forEachIndexed { idx, p ->
            val pid = "p_$idx"
            nodes.put(JSONObject().put("id", pid).put("label", p.optStr("title").take(34)).put("type", "pivot"))
            edges.put(JSONObject().put("from", "seed").put("to", pid).put("label", "next pivot"))
        }

        val sourceCoverage = JSONObject().apply {
            put("completed", JSONArray(covCompleted))
            put("failed", JSONArray(covFailed))
            put("idle_count", covIdleCount)
            put("total_tools", totalTools)
        }

        val analysis = JSONObject().apply {
            put("seed_type", seedType)
            put("seed_value", seedValue)
            put("target_profile", targetProfile)
            put("findings", JSONArray(sortedFindings))
            put("total_findings", sortedFindings.size)
            put("filtered_links_count", filteredLinksCount)
            put("source_coverage", sourceCoverage)
            put("confidence_counts", JSONObject(confCounts))
            put("category_counts", JSONObject(catCounts))
            put("timeline", JSONArray(timeline.take(30)))
            put("notes", JSONArray(notes))
            put("next_pivots", JSONArray(pivots))
            put("graph", JSONObject().put("nodes", nodes).put("edges", edges))
        }

        var engineLabel = "Built-in Android OSINT Correlation Engine (Zero-API-Key)"
        var summary: String? = null
        val prov = provider.lowercase().trim()
        if (prov != "builtin" && (prov == "ollama" || apiKey.isNotBlank())) {
            try {
                summary = callAiProvider(prov, model.trim(), apiKey.trim(), baseUrl.trim(), analysis)
                if (!summary.isNullOrBlank()) {
                    engineLabel = "${prov.replaceFirstChar { it.uppercase() }} (${model.ifBlank { "default" }}) + Android Engine"
                }
            } catch (e: Exception) {
                notes.add("$prov synthesis skipped (${e.message}); using built-in correlation engine.")
                analysis.put("notes", JSONArray(notes))
            }
        }
        if (summary.isNullOrBlank()) {
            summary = buildBuiltinSummary(analysis, seeds, confCounts, sortedFindings)
        }

        analysis.put("engine", engineLabel)
        analysis.put("ai_summary", summary)
        analysis.put("markdown", buildMarkdown(analysis, targetProfile, summary))
        session.put("report", analysis)
        return analysis
    }

    private fun buildBuiltinSummary(
        analysis: JSONObject,
        seeds: JSONObject,
        conf: Map<String, Int>,
        findings: List<JSONObject>
    ): String {
        val tp = analysis.getJSONObject("target_profile")
        val names = tp.getJSONArray("display_names").let { a -> (0 until a.length()).map { a.getString(it) } }
        val locs = tp.getJSONArray("locations").let { a -> (0 until a.length()).map { a.getString(it) } }

        val confirmedN = conf["Confirmed"] ?: 0
        val corrobN = conf["Corroborated"] ?: 0
        val unverN = conf["Unverified"] ?: 0

        val idConf = when {
            confirmedN >= 2 || (confirmedN >= 1 && corrobN >= 1) -> "HIGH"
            confirmedN == 1 || corrobN >= 1 -> "MODERATE"
            else -> "LOW (username-only / uncorroborated)"
        }

        val seedParts = mutableListOf<String>()
        seeds.keys().forEach { k -> seedParts.add("$k: ${seeds.optStr(k)}") }

        val verifiedTop = findings
            .filter { it.optStr("confidence") in setOf("Confirmed", "Corroborated") }
            .take(7)
            .map { "${it.optStr("platform")} (${it.optInt("match_score", 0)})" }

        val p1 = buildString {
            append("Identity Confidence: $idConf. On-device passive reconnaissance across (${seedParts.joinToString(", ")}) surfaced ${analysis.optInt("total_findings")} verified finding(s) ($confirmedN Confirmed, $corrobN Corroborated, $unverN Unverified).")
            if (names.isNotEmpty()) append(" Resolved display name(s): ${names.take(4).joinToString(", ")}.")
            if (locs.isNotEmpty()) append(" Associated location(s): ${locs.take(4).joinToString(", ")}.")
            if (verifiedTop.isNotEmpty()) append(" Highest-scoring verified matches: ${verifiedTop.joinToString(", ")}.")
        }

        val pgpHits = findings.filter { "pgp" in it.optStr("source").lowercase() || it.optStr("category") == "Crypto/PGP" }
        val pubHits = findings.filter { "public-records" in it.optStr("source").lowercase() || it.optStr("category") in setOf("Public Records", "Academic") }
        val breaches = findings.filter { it.optStr("category") == "Breach/Paste" }
        val phoneHits = findings.filter { "phone-recon" in it.optStr("source").lowercase() }
        val metaHits = findings.filter { it.optStr("category") == "Metadata" }

        val p2Parts = mutableListOf<String>()
        if (pgpHits.isNotEmpty()) {
            p2Parts.add("Cryptographic / PGP Records: ${pgpHits.size} hit(s) (${pgpHits.take(4).joinToString(", ") { it.optStr("platform") }}).")
        }
        if (pubHits.isNotEmpty()) {
            val pubPlats = pubHits.map { it.optStr("platform") }.distinct().take(5).joinToString(", ")
            p2Parts.add("Public & Academic Records: ${pubHits.size} hit(s) across $pubPlats.")
        }
        if (breaches.isNotEmpty()) {
            val sampleB = breaches.take(6).joinToString(", ") { it.optStr("platform").removePrefix("Breach: ") }
            p2Parts.add("Breach Exposure: ${breaches.size} public breach/infostealer listing(s) detected (including $sampleB).")
        }
        if (phoneHits.isNotEmpty()) {
            p2Parts.add("Phone Intelligence: ${phoneHits[0].optStr("metadata")}.")
        }
        if (metaHits.isNotEmpty()) {
            p2Parts.add("EXIF Metadata: ${metaHits[0].optStr("metadata")}.")
        }
        val p2 = if (p2Parts.isNotEmpty()) p2Parts.joinToString(" ") else {
            "Exposure & Public Records: No public breach-index listings, PGP keys, or public registry records were surfaced in this pass."
        }

        val pivots = analysis.getJSONArray("next_pivots")
        val topPiv = if (pivots.length() > 0) pivots.getJSONObject(0).optStr("title") else "Review confirmed accounts"
        val uSeed = seeds.optStr("username").trimStart('@')
        val warn = when {
            unverN >= 25 -> " Caution: High unverified volume ($unverN) indicates handle-collision riskâ€”rely on Match Scores >= 40 before attributing accounts."
            uSeed.isNotEmpty() && uSeed.length <= 5 && unverN >= 8 -> " Caution: Short handle ('$uSeed') carries elevated collision riskâ€”rely on Match Scores >= 40."
            else -> ""
        }
        val p3 = "Verification & Next Steps:$warn Recommended immediate pivot: $topPiv."
        return "$p1\n\n$p2\n\n$p3"
    }

    private fun buildMarkdown(analysis: JSONObject, tp: JSONObject, summary: String): String {
        fun arrStr(k: String) = tp.optJSONArray(k)?.let { a -> (0 until a.length()).map { a.getString(it) } }?.joinToString(", ")?.ifBlank { "None" } ?: "None"
        val sb = StringBuilder()
        sb.appendLine("# People OSINT Dossier: `${analysis.optStr("seed_value")}`")
        sb.appendLine()
        sb.appendLine("## Target Profile (Unified Subject View)")
        sb.appendLine("- **Known Name(s):** ${arrStr("display_names")}")
        sb.appendLine("- **Handle(s):** ${arrStr("handles")}")
        sb.appendLine("- **Email(s):** ${arrStr("emails")}")
        sb.appendLine("- **Phone(s):** ${arrStr("phones")}")
        sb.appendLine("- **Location(s):** ${arrStr("locations")}")
        sb.appendLine()
        sb.appendLine("## Agent Analysis")
        sb.appendLine(summary)
        sb.appendLine()
        sb.appendLine("## Confirmed & Corroborated Accounts")
        sb.appendLine("| Platform | Handle / URL | Metadata | Confidence | Match Score | Source |")
        sb.appendLine("| :--- | :--- | :--- | :--- | :--- | :--- |")
        val findings = analysis.getJSONArray("findings")
        for (i in 0 until findings.length()) {
            val f = findings.getJSONObject(i)
            val u = f.optStr("url")
            val h = if (u.isNotBlank()) "[${f.optStr("handle")}]($u)" else "`${f.optStr("handle")}`"
            val scoreStr = "${f.optInt("match_score", 0)}/100 (${f.optStr("match_reason")})"
            sb.appendLine("| ${f.optStr("platform")} | $h | ${f.optStr("metadata").replace("|", "\\|")} | **${f.optStr("confidence")}** | $scoreStr | `${f.optStr("source")}` |")
        }
        return sb.toString()
    }

    private fun callAiProvider(provider: String, model: String, apiKey: String, baseUrl: String, analysis: JSONObject): String? {
        val sys = "You are an authorized passive OSINT & digital-footprint analyst. Summarize the public JSON findings in 2-3 concise paragraphs (identity profile, exposure risks, top 2 pivots) without inventing URLs."
        val compact = JSONObject().apply {
            put("target_profile", analysis.optJSONObject("target_profile"))
            put("counts", analysis.optJSONObject("confidence_counts"))
            put("top_findings", JSONArray().apply {
                val f = analysis.getJSONArray("findings")
                for (i in 0 until minOf(25, f.length())) put(f.getJSONObject(i))
            })
        }
        val prompt = "$sys\n\n${compact.toString(2)}"

        if (provider == "ollama") {
            val root = (baseUrl.ifBlank { "http://127.0.0.1:11434" }).trimEnd('/')
            var chosen = model
            if (chosen.isBlank()) {
                http.newCall(Request.Builder().url("$root/api/tags").build()).execute().use { r ->
                    if (r.isSuccessful) {
                        val ms = JSONObject(r.body?.string() ?: "{}").optJSONArray("models")
                        if (ms != null && ms.length() > 0) chosen = ms.getJSONObject(0).optStr("name")
                    }
                }
            }
            val body = JSONObject().apply {
                put("model", chosen.ifBlank { "llama3.2" })
                put("stream", false)
                put("messages", JSONArray().put(JSONObject().put("role", "user").put("content", prompt)))
            }.toString().toRequestBody("application/json".toMediaType())
            http.newCall(Request.Builder().url("$root/api/chat").post(body).build()).execute().use { r ->
                if (!r.isSuccessful) throw RuntimeException("HTTP ${r.code}")
                return JSONObject(r.body?.string() ?: "{}").optJSONObject("message")?.optStr("content")
            }
        }

        if (provider == "openrouter" || provider == "openai") {
            val url = if (baseUrl.isNotBlank()) "${baseUrl.trimEnd('/')}/chat/completions"
            else if (provider == "openrouter") "https://openrouter.ai/api/v1/chat/completions"
            else "https://api.openai.com/v1/chat/completions"
            val body = JSONObject().apply {
                put("model", model.ifBlank { if (provider == "openrouter") "deepseek/deepseek-chat" else "gpt-4o-mini" })
                put("messages", JSONArray().put(JSONObject().put("role", "user").put("content", prompt)))
            }.toString().toRequestBody("application/json".toMediaType())
            val req = Request.Builder().url(url).header("Authorization", "Bearer $apiKey").post(body).build()
            http.newCall(req).execute().use { r ->
                if (!r.isSuccessful) throw RuntimeException("HTTP ${r.code}")
                val choices = JSONObject(r.body?.string() ?: "{}").optJSONArray("choices")
                return choices?.optJSONObject(0)?.optJSONObject("message")?.optStr("content")
            }
        }

        if (provider == "anthropic") {
            val url = if (baseUrl.isNotBlank()) "${baseUrl.trimEnd('/')}/v1/messages" else "https://api.anthropic.com/v1/messages"
            val body = JSONObject().apply {
                put("model", model.ifBlank { "claude-3-5-haiku-latest" })
                put("max_tokens", 1024)
                put("messages", JSONArray().put(JSONObject().put("role", "user").put("content", prompt)))
            }.toString().toRequestBody("application/json".toMediaType())
            val req = Request.Builder().url(url).header("x-api-key", apiKey).header("anthropic-version", "2023-06-01").post(body).build()
            http.newCall(req).execute().use { r ->
                if (!r.isSuccessful) throw RuntimeException("HTTP ${r.code}")
                val arr = JSONObject(r.body?.string() ?: "{}").optJSONArray("content")
                return arr?.optJSONObject(0)?.optStr("text")
            }
        }

        if (provider == "gemini") {
            val m = model.ifBlank { "gemini-2.5-flash" }
            val url = "https://generativelanguage.googleapis.com/v1beta/models/$m:generateContent?key=$apiKey"
            val body = JSONObject().apply {
                put("contents", JSONArray().put(JSONObject().put("parts", JSONArray().put(JSONObject().put("text", prompt)))))
            }.toString().toRequestBody("application/json".toMediaType())
            http.newCall(Request.Builder().url(url).post(body).build()).execute().use { r ->
                if (!r.isSuccessful) throw RuntimeException("HTTP ${r.code}")
                return JSONObject(r.body?.string() ?: "{}").optJSONArray("candidates")
                    ?.optJSONObject(0)?.optJSONObject("content")?.optJSONArray("parts")
                    ?.optJSONObject(0)?.optStr("text")
            }
        }
        return null
    }
}
