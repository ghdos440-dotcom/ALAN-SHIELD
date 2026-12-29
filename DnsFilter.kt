package com.alan.shield

import android.content.Context
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicLong

class DnsFilter(private val context: Context) {
    private val blocked = HashSet<String>()
    private val allowed = HashSet<String>()
    private val blockedCount = AtomicLong(0)
    private val allowedCount = AtomicLong(0)

    init {
        blocked.addAll(listOf(
            "doubleclick.net", "googlesyndication.com", "googleadservices.com",
            "adnxs.com", " app-measurement.com".trim(), "ads.facebook.com",
            "ads-twitter.com", "analytics.tiktok.com"
        ))
        loadLocal()
    }

    @Synchronized private fun loadLocal() {
        try {
            context.openFileInput("blocklist.txt").bufferedReader().useLines { lines ->
                lines.forEach { line -> clean(line)?.let { blocked.add(it) } }
            }
        } catch (_: Exception) {}
        try {
            context.openFileInput("allowlist.txt").bufferedReader().useLines { lines ->
                lines.forEach { line -> clean(line)?.let { allowed.add(it) } }
            }
        } catch (_: Exception) {}
    }

    fun isBlocked(domain: String): Boolean {
        val d = domain.lowercase().trimEnd('.')
        if (allowed.any { d == it || d.endsWith(".$it") }) return false
        return blocked.any { d == it || d.endsWith(".$it") }
    }

    fun countBlocked() { blockedCount.incrementAndGet() }
    fun countAllowed() { allowedCount.incrementAndGet() }

    private fun clean(line: String): String? {
        val s = line.substringBefore("#").trim().lowercase().trimEnd('.')
        if (s.isEmpty() || s.startsWith("!") || s.contains(" ")) return null
        if (s.length > 253 || !s.contains(".")) return null
        if (!s.matches(Regex("[a-z0-9.-]+"))) return null
        return s
    }

    companion object {
        fun readQuestionName(dns: ByteArray): String? {
            if (dns.size < 17) return null
            var p = 12
            val labels = ArrayList<String>()
            while (p < dns.size) {
                val len = dns[p].toInt() and 255
                p++
                if (len == 0) break
                if ((len and 0xC0) != 0 || len > 63 || p + len > dns.size) return null
                labels.add(String(dns, p, len, Charsets.US_ASCII))
                p += len
            }
            if (labels.isEmpty()) return null
            return labels.joinToString(".").lowercase()
        }

        fun nxdomain(query: ByteArray): ByteArray {
            val qEnd = questionEnd(query)
            val question = if (qEnd > 12) query.copyOfRange(12, qEnd) else ByteArray(0)
            val out = ByteArray(12 + question.size)
            out[0] = query[0]
            out[1] = query[1]
            out[2] = 0x81.toByte()
            out[3] = 0x83.toByte()
            out[4] = 0
            out[5] = 1
            System.arraycopy(question, 0, out, 12, question.size)
            return out
        }

        private fun questionEnd(q: ByteArray): Int {
            var p = 12
            while (p < q.size) {
                val n = q[p].toInt() and 255
                p++
                if (n == 0) return (p + 4).coerceAtMost(q.size)
                if ((n and 0xC0) != 0 || n > 63 || p + n > q.size) return 12
                p += n
            }
            return 12
        }
    }
}
