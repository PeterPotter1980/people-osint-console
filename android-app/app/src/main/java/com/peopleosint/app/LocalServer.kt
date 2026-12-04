package com.peopleosint.app

import android.content.Context
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

class LocalServer(
    private val context: Context,
    private val engine: OsintEngine,
    private val analyzer: AnalyzerEngine
) {
    private var serverSocket: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool()
    @Volatile
    private var running = false

    val port: Int
        get() = serverSocket?.localPort ?: 0

    fun start(): Int {
        val ss = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        serverSocket = ss
        running = true
        pool.submit {
            while (running && !ss.isClosed) {
                try {
                    val client = ss.accept()
                    pool.submit { handleClient(client) }
                } catch (_: Exception) {
                    if (!running) break
                }
            }
        }
        return ss.localPort
    }

    fun stop() {
        running = false
        try { serverSocket?.close() } catch (_: Exception) {}
        pool.shutdownNow()
    }

    private fun readLineRaw(ins: InputStream): String? {
        val buf = ByteArrayOutputStream()
        while (true) {
            val b = ins.read()
            if (b == -1) return if (buf.size() == 0) null else buf.toString("UTF-8")
            if (b == '\n'.code) break
            if (b != '\r'.code) buf.write(b)
        }
        return buf.toString("UTF-8")
    }

    private fun readExact(ins: InputStream, len: Int): ByteArray {
        val data = ByteArray(len)
        var read = 0
        while (read < len) {
            val n = ins.read(data, read, len - read)
            if (n <= 0) break
            read += n
        }
        return data.copyOf(read)
    }

    private fun handleClient(socket: Socket) {
        socket.use { sock ->
            val ins = BufferedInputStream(sock.getInputStream())
            val out = sock.getOutputStream()
            val requestLine = readLineRaw(ins) ?: return
            val parts = requestLine.split(" ")
            if (parts.size < 2) return
            val method = parts[0].uppercase()
            val rawPath = parts[1].substringBefore("?")

            val headers = mutableMapOf<String, String>()
            while (true) {
                val h = readLineRaw(ins) ?: break
                if (h.isEmpty()) break
                val idx = h.indexOf(':')
                if (idx > 0) {
                    headers[h.substring(0, idx).trim().lowercase()] = h.substring(idx + 1).trim()
                }
            }

            val contentLen = headers["content-length"]?.toIntOrNull() ?: 0
            val bodyBytes = if (contentLen > 0) readExact(ins, contentLen) else ByteArray(0)

            if (method == "GET" && rawPath == "/api/events") {
                handleSse(out)
                return
            }

            try {
                route(method, rawPath, headers, bodyBytes, out)
            } catch (e: Exception) {
                sendJson(out, 500, JSONObject().put("detail", e.message ?: "Internal error").toString())
            }
        }
    }

    private fun handleSse(out: OutputStream) {
        val header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n"
        out.write(header.toByteArray(StandardCharsets.UTF_8))
        out.write("event: connected\ndata: {\"ok\":true}\n\n".toByteArray(StandardCharsets.UTF_8))
        out.flush()

        val q = LinkedBlockingQueue<Pair<String, JSONObject>>(400)
        val unsub = engine.subscribe { ev, data -> q.offer(ev to data) }
        try {
            while (running) {
                val item = q.poll(15, TimeUnit.SECONDS)
                if (item == null) {
                    out.write(": keepalive\n\n".toByteArray(StandardCharsets.UTF_8))
                } else {
                    val frame = "event: ${item.first}\ndata: ${item.second}\n\n"
                    out.write(frame.toByteArray(StandardCharsets.UTF_8))
                }
                out.flush()
            }
        } catch (_: Exception) {
        } finally {
            unsub()
        }
    }

    private fun route(method: String, path: String, headers: Map<String, String>, body: ByteArray, out: OutputStream) {
        if (method == "GET" && (path == "/" || path.startsWith("/static/"))) {
            val assetRel = if (path == "/") "static/index.html" else path.removePrefix("/")
            val mime = when {
                assetRel.endsWith(".html") -> "text/html; charset=utf-8"
                assetRel.endsWith(".css") -> "text/css; charset=utf-8"
                assetRel.endsWith(".js") -> "application/javascript; charset=utf-8"
                assetRel.endsWith(".json") -> "application/json; charset=utf-8"
                else -> "application/octet-stream"
            }
            try {
                val bytes = context.assets.open(assetRel).readBytes()
                sendBytes(out, 200, mime, bytes)
            } catch (_: Exception) {
                sendJson(out, 404, "{\"detail\":\"Not found\"}")
            }
            return
        }

        if (method == "GET" && path == "/api/tools") {
            sendJson(out, 200, engine.getToolsStatus().toString())
            return
        }

        if (method == "GET" && path == "/api/sessions") {
            sendJson(out, 200, engine.listSessions().toString())
            return
        }

        if (method == "POST" && path == "/api/sessions/wipe") {
            val wiped = engine.wipeAllSessions()
            sendJson(out, 200, JSONObject().put("wiped", wiped).toString())
            return
        }

        if (method == "POST" && path == "/api/sessions") {
            val req = JSONObject(String(body, StandardCharsets.UTF_8).ifBlank { "{}" })
            val seedsMap = linkedMapOf<String, String>()
            req.optJSONObject("seeds")?.let { s ->
                s.keys().forEach { k ->
                    val v = s.optString(k).trim()
                    if (v.isNotEmpty()) seedsMap[k] = v
                }
            }
            if (seedsMap.isEmpty()) {
                val st = req.optString("seed_type").trim()
                val sv = req.optString("seed_value").trim()
                if (st.isNotEmpty() && sv.isNotEmpty()) seedsMap[st] = sv
            }
            if (seedsMap.isEmpty()) {
                sendJson(out, 400, "{\"detail\":\"Provide at least one target seed\"}")
                return
            }
            val session = engine.createSession(seedsMap)
            sendJson(out, 200, session.toString())
            return
        }

        if (method == "POST" && path == "/api/upload") {
            val ct = headers["content-type"] ?: ""
            val boundary = ct.substringAfter("boundary=", "").trim().trim('"')
            if (boundary.isEmpty()) {
                sendJson(out, 400, "{\"detail\":\"Missing multipart boundary\"}")
                return
            }
            val (filename, fileBytes) = extractMultipartFile(body, boundary)
                ?: run {
                    sendJson(out, 400, "{\"detail\":\"No file in upload\"}")
                    return
                }
            val safeName = File(filename).name.ifBlank { "upload.jpg" }
            val dest = File(engine.uploadsDir, "${System.currentTimeMillis()}_$safeName")
            dest.writeBytes(fileBytes)
            sendJson(out, 200, JSONObject().put("path", dest.absolutePath).put("filename", safeName).put("size", fileBytes.size).toString())
            return
        }

        // /api/sessions/{id}/...
        val segs = path.trim('/').split('/')
        if (segs.size >= 3 && segs[0] == "api" && segs[1] == "sessions") {
            val sid = segs[2]
            val session = engine.getSession(sid)
            if (session == null) {
                sendJson(out, 404, "{\"detail\":\"Session not found\"}")
                return
            }
            if (method == "GET" && segs.size == 3) {
                sendJson(out, 200, session.toString())
                return
            }
            if (method == "POST" && segs.size == 4 && segs[3] == "run-all") {
                engine.runApplicable(sid)
                sendJson(out, 200, JSONObject().put("status", "started").put("session_id", sid).toString())
                return
            }
            if (method == "POST" && segs.size == 4 && segs[3] == "analyze") {
                val req = JSONObject(String(body, StandardCharsets.UTF_8).ifBlank { "{}" })
                val rep = analyzer.generateReport(
                    session,
                    provider = req.optString("provider", "builtin"),
                    model = req.optString("model", ""),
                    apiKey = req.optString("api_key", req.optString("gemini_api_key", "")),
                    baseUrl = req.optString("base_url", "")
                )
                engine.saveSession(sid)
                engine.emit("report_ready", JSONObject().put("session_id", sid).put("report", rep))
                sendJson(out, 200, rep.toString())
                return
            }
            if (method == "POST" && segs.size == 6 && segs[3] == "tools") {
                val tid = segs[4]
                val action = segs[5]
                if (action == "run") {
                    engine.runToolAsync(sid, tid)
                    sendJson(out, 200, JSONObject().put("status", "started").toString())
                    return
                }
                if (action == "stop") {
                    val stopped = engine.stopTool(sid, tid)
                    sendJson(out, 200, JSONObject().put("stopped", stopped).toString())
                    return
                }
            }
        }

        sendJson(out, 404, "{\"detail\":\"Not found\"}")
    }

    private fun extractMultipartFile(body: ByteArray, boundary: String): Pair<String, ByteArray>? {
        val raw = String(body, StandardCharsets.ISO_8859_1)
        val marker = "--$boundary"
        val partStart = raw.indexOf(marker)
        if (partStart == -1) return null
        val headerEnd = raw.indexOf("\r\n\r\n", partStart)
        if (headerEnd == -1) return null
        val headersBlock = raw.substring(partStart, headerEnd)
        val fname = Regex("filename=\"([^\"]+)\"").find(headersBlock)?.groupValues?.get(1) ?: "upload.jpg"
        val dataStart = headerEnd + 4
        val nextBoundary = raw.indexOf("\r\n--$boundary", dataStart)
        val dataEnd = if (nextBoundary != -1) nextBoundary else body.size
        return fname to body.copyOfRange(dataStart, dataEnd)
    }

    private fun sendJson(out: OutputStream, status: Int, json: String) {
        sendBytes(out, status, "application/json; charset=utf-8", json.toByteArray(StandardCharsets.UTF_8))
    }

    private fun sendBytes(out: OutputStream, status: Int, mime: String, data: ByteArray) {
        val statusText = when (status) {
            200 -> "OK"
            400 -> "Bad Request"
            404 -> "Not Found"
            else -> "Internal Server Error"
        }
        val header = "HTTP/1.1 $status $statusText\r\nContent-Type: $mime\r\nContent-Length: ${data.size}\r\nConnection: close\r\n\r\n"
        out.write(header.toByteArray(StandardCharsets.UTF_8))
        out.write(data)
        out.flush()
    }
}
