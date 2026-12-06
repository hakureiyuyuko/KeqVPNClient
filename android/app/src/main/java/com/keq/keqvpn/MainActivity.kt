package com.keq.keqvpn

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ScrollView
import android.widget.TextView
import mobile.Mobile
import org.json.JSONObject

class MainActivity : Activity() {

    private lateinit var server: EditText
    private lateinit var username: EditText
    private lateinit var password: EditText
    private lateinit var remember: CheckBox
    private lateinit var insecure: CheckBox
    private lateinit var connectBtn: Button
    private lateinit var statusView: TextView
    private lateinit var logView: TextView
    private lateinit var logScroll: ScrollView

    private val handler = Handler(Looper.getMainLooper())
    private var pendingConfig: String? = null
    private var lastLogs = ""

    private val poller = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, 800)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        server = findViewById(R.id.server)
        username = findViewById(R.id.username)
        password = findViewById(R.id.password)
        remember = findViewById(R.id.remember)
        insecure = findViewById(R.id.insecure)
        connectBtn = findViewById(R.id.connect)
        statusView = findViewById(R.id.status)
        logView = findViewById(R.id.logs)
        logScroll = findViewById(R.id.log_scroll)

        loadProfile()
        connectBtn.setOnClickListener { onConnectClicked() }
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 200)
        }
    }

    override fun onResume() {
        super.onResume()
        handler.post(poller)
    }

    override fun onPause() {
        handler.removeCallbacks(poller)
        super.onPause()
    }

    private fun loadProfile() {
        val p = getSharedPreferences("profile", MODE_PRIVATE)
        server.setText(p.getString("server", ""))
        username.setText(p.getString("username", ""))
        remember.isChecked = p.getBoolean("remember", false)
        insecure.isChecked = p.getBoolean("insecure", false)
        if (remember.isChecked) {
            password.setText(p.getString("password", ""))
        }
    }

    private fun saveProfile(cfg: JSONObject) {
        val p = getSharedPreferences("profile", MODE_PRIVATE).edit()
        p.putString("server", cfg.optString("server"))
        p.putString("username", cfg.optString("username"))
        p.putBoolean("remember", remember.isChecked)
        p.putBoolean("insecure", insecure.isChecked)
        if (remember.isChecked) {
            p.putString("password", password.text.toString())
        } else {
            p.remove("password")
        }
        p.apply()
    }

    private fun onConnectClicked() {
        val st = currentStatus()
        val state = st.optString("state", "idle")
        if (st.optBoolean("connected", false) || state == "connected" || state == "connecting") {
            sendAction(KeqVpnService.ACTION_DISCONNECT)
            return
        }

        val srv = server.text.toString().trim()
        val user = username.text.toString().trim()
        if (srv.isEmpty() || user.isEmpty()) {
            statusView.text = "请填写服务器地址和用户名"
            return
        }
        val cfg = JSONObject()
            .put("server", srv)
            .put("username", user)
            .put("password", password.text.toString())
            .put("insecure", insecure.isChecked)
            .put("mtu", 1400)
        saveProfile(cfg)

        hideKeyboard()
        val prep = VpnService.prepare(this)
        if (prep != null) {
            pendingConfig = cfg.toString()
            startActivityForResult(prep, 100)
        } else {
            startTunnel(cfg.toString())
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 100) {
            val cfg = pendingConfig
            pendingConfig = null
            if (resultCode == RESULT_OK && cfg != null) {
                startTunnel(cfg)
            } else {
                statusView.text = "未授予 VPN 权限"
            }
        }
    }

    private fun startTunnel(cfgJson: String) {
        val i = Intent(this, KeqVpnService::class.java)
            .setAction(KeqVpnService.ACTION_CONNECT)
            .putExtra(KeqVpnService.EXTRA_CFG, cfgJson)
        startForegroundService(i)
        statusView.text = "正在连接…"
    }

    private fun sendAction(action: String) {
        val i = Intent(this, KeqVpnService::class.java).setAction(action)
        startService(i)
        statusView.text = "正在断开…"
    }

    private fun currentStatus(): JSONObject = try {
        JSONObject(Mobile.statusJSON())
    } catch (_: Throwable) {
        JSONObject()
    }

    private fun refresh() {
        val st = currentStatus()
        val state = st.optString("state", "idle")
        val err = st.optString("error", "")
        val connected = st.optBoolean("connected", false)

        when {
            connected -> {
                val rx = st.optLong("rx", 0) / 1048576.0
                val tx = st.optLong("tx", 0) / 1048576.0
                statusView.text = String.format(
                    "已连接  %s/%d\nDNS %s\n接收 %.2f MB · 发送 %.2f MB",
                    st.optString("address"), st.optInt("prefix", 24),
                    st.optJSONArray("dns")?.toString() ?: "-", rx, tx
                )
                connectBtn.text = getString(R.string.disconnect)
            }
            state == "connected" -> {
                statusView.text = "正在创建 VPN 接口…"
                connectBtn.text = getString(R.string.disconnect)
            }
            state == "connecting" -> {
                statusView.text = getString(R.string.connecting)
                connectBtn.text = "取消"
            }
            err.isNotEmpty() -> {
                statusView.text = "连接失败：$err"
                connectBtn.text = getString(R.string.connect)
            }
            else -> {
                statusView.text = getString(R.string.not_connected)
                connectBtn.text = getString(R.string.connect)
            }
        }

        val logs = try { Mobile.logs() } catch (_: Throwable) { "" }
        if (logs != lastLogs) {
            lastLogs = logs
            logView.text = logs
            logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
        }
    }

    private fun hideKeyboard() {
        val imm = getSystemService(INPUT_METHOD_SERVICE) as InputMethodManager
        imm.hideSoftInputFromWindow(window.decorView.windowToken, 0)
    }
}
