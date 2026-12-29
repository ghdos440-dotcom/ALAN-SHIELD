package com.alan.shield

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean

class ShieldVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.alan.shield.START"
        const val ACTION_STOP = "com.alan.shield.STOP"
        private const val CHANNEL = "alan_shield_vpn"
        private const val VPN_DNS = "10.77.0.1"
        private const val UPSTREAM = "94.140.14.14"
    }

    private var tun: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private var worker: Thread? = null
    private lateinit var engine: DnsFilter

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> stopShield()
            ACTION_START -> startShield()
        }
        return START_STICKY
    }

    private fun startShield() {
        if (running.get()) return
        createNotificationChannel()
        startForeground(7, notification())
        engine = DnsFilter(this)
        try {
            tun = Builder()
                .setSession("ALAN Shield")
                .addAddress("10.77.0.2", 32)
                .addDnsServer(VPN_DNS)
                .addRoute(VPN_DNS, 32)
                .setMtu(1500)
                .establish()
            if (tun == null) {
                stopSelf()
                return
            }
            running.set(true)
            worker = Thread { packetLoop() }.apply { name = "ALAN-DNS"; start() }
        } catch (_: Exception) {
            stopShield()
        }
    }

    private fun packetLoop() {
        val fd = tun ?: return
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buffer = ByteArray(32767)
        while (running.get()) {
            try {
                val length = input.read(buffer)
                if (length <= 0) continue
                val packet = buffer.copyOf(length)
                val response = handleIpv4UdpDns(packet) ?: continue
                output.write(response)
            } catch (_: Exception) {
                if (running.get()) continue
            }
        }
    }

    private fun handleIpv4UdpDns(packet: ByteArray): ByteArray? {
        if (packet.size < 28 || (packet[0].toInt() ushr 4 and 0xF) != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || packet.size < ihl + 8 || packet[9].toInt() != 17) return null
        val udpOffset = ihl
        val srcPort = u16(packet, udpOffset)
        val dstPort = u16(packet, udpOffset + 2)
        if (dstPort != 53) return null
        val udpLen = u16(packet, udpOffset + 4)
        if (udpLen < 8 || packet.size < udpOffset + udpLen) return null
        val dns = packet.copyOfRange(udpOffset + 8, udpOffset + udpLen)
        val domain = DnsFilter.readQuestionName(dns) ?: return null

        val dnsReply = if (engine.isBlocked(domain)) {
            engine.countBlocked()
            DnsFilter.nxdomain(dns)
        } else {
            engine.countAllowed()
            forwardDns(dns) ?: return null
        }

        val sourceIp = byteArrayOf(10, 77, 0, 1)
        val destIp = byteArrayOf(10, 77, 0, 2)
        return buildIpv4Udp(sourceIp, destIp, 53, srcPort, dnsReply)
    }

    private fun forwardDns(query: ByteArray): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            protect(socket)
            socket.soTimeout = 3500
            val address = InetAddress.getByName(UPSTREAM)
            socket.send(DatagramPacket(query, query.size, address, 53))
            val data = ByteArray(4096)
            val response = DatagramPacket(data, data.size)
            socket.receive(response)
            data.copyOf(response.length)
        } catch (_: Exception) {
            null
        } finally {
            socket?.close()
        }
    }

    private fun buildIpv4Udp(src: ByteArray, dst: ByteArray, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val udpLength = 8 + payload.size
        val total = 20 + udpLength
        val out = ByteArray(total)
        out[0] = 0x45
        out[1] = 0
        put16(out, 2, total)
        put16(out, 4, 0)
        put16(out, 6, 0x4000)
        out[8] = 64
        out[9] = 17
        System.arraycopy(src, 0, out, 12, 4)
        System.arraycopy(dst, 0, out, 16, 4)
        put16(out, 10, checksum(out, 0, 20))
        put16(out, 20, srcPort)
        put16(out, 22, dstPort)
        put16(out, 24, udpLength)
        put16(out, 26, 0)
        System.arraycopy(payload, 0, out, 28, payload.size)
        return out
    }

    private fun stopShield() {
        running.set(false)
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        worker?.interrupt()
        worker = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopShield()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            val channel = NotificationChannel(CHANNEL, "ALAN Shield", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun notification(): Notification {
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL) else Notification.Builder(this)
        return builder.setContentTitle("ALAN Shield aktif")
            .setContentText("DNS protection sedang berjalan")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .build()
    }

    private fun u16(b: ByteArray, p: Int): Int = ((b[p].toInt() and 255) shl 8) or (b[p + 1].toInt() and 255)
    private fun put16(b: ByteArray, p: Int, v: Int) { b[p] = (v shr 8).toByte(); b[p + 1] = v.toByte() }

    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i < offset + length) {
            val word = ((data[i].toInt() and 255) shl 8) or
                (if (i + 1 < offset + length) data[i + 1].toInt() and 255 else 0)
            sum += word.toLong()
            i += 2
        }
        while ((sum shr 16) != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv().toInt() and 0xFFFF
    }
}
