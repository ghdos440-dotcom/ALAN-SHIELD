package com.alan.shield

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 48, 32, 32)
            gravity = Gravity.CENTER_HORIZONTAL
        }
        val title = TextView(this).apply {
            text = "ALAN SHIELD"
            textSize = 28f
            setPadding(0, 0, 0, 24)
        }
        status = TextView(this).apply {
            text = "Status: tidak aktif"
            textSize = 18f
            setPadding(0, 0, 0, 24)
        }
        val start = Button(this).apply {
            text = "AKTIFKAN PROTEKSI"
            setOnClickListener {
                val intent = VpnService.prepare(this@MainActivity)
                if (intent != null) startActivityForResult(intent, 100)
                else startShield()
            }
        }
        val stop = Button(this).apply {
            text = "MATIKAN PROTEKSI"
            setOnClickListener {
                startService(Intent(this@MainActivity, ShieldVpnService::class.java).setAction(ShieldVpnService.ACTION_STOP))
                status.text = "Status: dimatikan"
            }
        }
        val info = TextView(this).apply {
            text = "\nDNS filtering lokal\nPemblokiran domain iklan dan pelacak\n\nCatatan: DNS-over-HTTPS dan iklan yang berasal dari domain utama aplikasi bisa lolos."
            textSize = 14f
        }
        root.addView(title)
        root.addView(status)
        root.addView(start)
        root.addView(stop)
        root.addView(info)
        setContentView(root)
    }

    @Deprecated("Deprecated in Android API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 100 && resultCode == RESULT_OK) startShield()
    }

    private fun startShield() {
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            startForegroundService(Intent(this, ShieldVpnService::class.java).setAction(ShieldVpnService.ACTION_START))
        } else {
            startService(Intent(this, ShieldVpnService::class.java).setAction(ShieldVpnService.ACTION_START))
        }
        status.text = "Status: meminta VPN lokal aktif"
    }
}
