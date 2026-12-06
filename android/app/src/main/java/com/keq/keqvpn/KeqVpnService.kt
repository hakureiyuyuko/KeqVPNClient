package com.keq.keqvpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import mobile.Mobile
import org.json.JSONObject

/**
 * Owns the VPN interface. The Go engine logs in before the interface exists so
 * that the assigned address and DNS servers are known; then it builds the
 * interface, detaches the fd and hands it to Go.
 */
class KeqVpnService : VpnService() {

    companion object {
        const val ACTION_CONNECT = "com.keq.keqvpn.CONNECT"
        const val ACTION_DISCONNECT = "com.keq.keqvpn.DISCONNECT"
        const val EXTRA_CFG = "config"
        private const val CHANNEL_ID = "keqvpn"
        private const val NOTIFICATION_ID = 1001
    }

    @Volatile private var running = false
    private var worker: Thread? = null
    private var poller: Thread? = null

    override fun onCreate() {
        super.onCreate()
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26 && nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, getString(R.string.vpn_channel), NotificationManager.IMPORTANCE_LOW)
            )
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> {
                val cfg = intent.getStringExtra(EXTRA_CFG)
                if (cfg.isNullOrEmpty()) {
                    stopSelf()
                } else {
                    startTunnel(cfg)
                }
            }
            ACTION_DISCONNECT -> stopTunnel("已断开")
            else -> stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun startTunnel(cfgJson: String) {
        if (running) return
        running = true
        Mobile.setProtector(SocketProtector(this))
        startInForeground("正在连接…")
        worker = Thread {
            try {
                val infoJson = Mobile.connect(cfgJson)
                if (!running) {
                    Mobile.disconnect()
                    return@Thread
                }
                val info = JSONObject(infoJson)
                val builder = Builder()
                builder.setSession("KeqVPN")
                builder.setMtu(info.optInt("mtu", 1400))
                builder.addAddress(info.getString("address"), info.optInt("prefix", 24))
                builder.addRoute("0.0.0.0", 0)
                val dns = info.optJSONArray("dns")
                if (dns != null) {
                    for (i in 0 until dns.length()) {
                        builder.addDnsServer(dns.getString(i))
                    }
                }
                // The client's own sockets must not be routed back into this
                // interface, otherwise the TLS connection loops.
                builder.addDisallowedApplication(packageName)
                val pfd = builder.establish() ?: throw IllegalStateException("无法创建 VPN 接口（授权被拒绝？）")
                if (!running) {
                    pfd.close()
                    return@Thread
                }
                val fd = pfd.detachFd() // ownership passes to Go
                Mobile.attach(fd)
                updateNotification("已连接 " + info.getString("address"))
                startPolling()
            } catch (t: Throwable) {
                val msg = t.message ?: t.javaClass.simpleName
                try {
                    Mobile.setLastError(msg)
                } catch (_: Throwable) {
                }
                if (running) {
                    stopTunnel("连接失败：$msg")
                } else {
                    try { Mobile.disconnect() } catch (_: Throwable) {}
                }
            }
        }.also { it.start() }
    }

    private fun startPolling() {
        if (poller != null) return
        poller = Thread {
            while (running) {
                try {
                    val st = JSONObject(Mobile.statusJSON())
                    if (st.optString("state") == "error") {
                        stopTunnel("连接中断：" + st.optString("error"))
                        return@Thread
                    }
                    updateNotification("已连接 " + st.optString("address"))
                } catch (_: Throwable) {
                }
                try {
                    Thread.sleep(2000L)
                } catch (_: InterruptedException) {
                    return@Thread
                }
            }
        }.also { it.start() }
    }

    private fun stopTunnel(text: String) {
        val wasRunning = running
        running = false
        worker?.interrupt()
        poller?.interrupt()
        worker = null
        poller = null
        try {
            Mobile.disconnect()
            Mobile.setProtector(null)
        } catch (_: Throwable) {
        }
        if (wasRunning) {
            updateNotification(text)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopTunnel("VPN 权限被撤销")
        super.onRevoke()
    }

    override fun onDestroy() {
        running = false
        try {
            Mobile.disconnect()
        } catch (_: Throwable) {
        }
        super.onDestroy()
    }

    private fun startInForeground(text: String) {
        val n = buildNotification(text)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, n)
        }
    }

    private fun updateNotification(text: String) {
        try {
            getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification(text))
        } catch (_: Throwable) {
        }
    }

    private class SocketProtector(private val service: VpnService) : mobile.Protector {
        override fun protect(fd: Int): Boolean = service.protect(fd)
    }

    private fun buildNotification(text: String): Notification {
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(pi)
            .build()
    }
}
