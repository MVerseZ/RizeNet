package net.rizenet.smoke

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.util.Log
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import uniffi.network.NodeEvent

/**
 * Минимальный диалог поверх NodeService: журнал событий + отправка.
 * Узлом владеет сервис — приложение можно сворачивать, узел живёт.
 * Сценарий: десктоп-узел (`rizeNet -p 9091 -peers ""`), эмулятор
 * подключается через seed 10.0.2.2:9091 (хост из эмулятора).
 */
class MainActivity : Activity() {

    private lateinit var logView: TextView
    private lateinit var scroll: ScrollView
    private lateinit var statusView: TextView
    private lateinit var seedInput: EditText
    private lateinit var msgInput: EditText

    @Volatile
    private var peerId: ULong? = null

    @Volatile
    private var greeted = false

    private val nodeListener: (NodeEvent) -> Unit = { event ->
        when (event) {
            is NodeEvent.PeerOnline -> {
                peerId = event.peerId
                log("— пир online: ${event.peerId} (${event.addr})")
                if (!greeted) {
                    greeted = true
                    sendText(event.peerId, "привет с Android!")
                }
            }
            is NodeEvent.MessageReceived -> {
                peerId = event.from
                log("< ${event.text}")
            }
            is NodeEvent.Connected -> log("… соединение: ${event.addr}")
            is NodeEvent.Disconnected -> log("… отключение: ${event.addr}")
            else -> {}
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val pad = (12 * resources.displayMetrics.density).toInt()

        seedInput = EditText(this).apply {
            hint = "seed (host:port)"
            setText("10.0.2.2:9091")
            layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)
        }
        val startBtn = Button(this).apply { text = "Start" }
        statusView = TextView(this).apply { textSize = 12f }
        logView = TextView(this).apply {
            textSize = 14f
            setTextIsSelectable(true)
        }
        scroll = ScrollView(this).apply {
            addView(logView)
            layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f)
        }
        msgInput = EditText(this).apply {
            hint = "сообщение"
            layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)
        }
        val sendBtn = Button(this).apply { text = "Send" }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
            addView(LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                addView(seedInput)
                addView(startBtn)
            })
            addView(statusView)
            addView(scroll)
            addView(LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                addView(msgInput)
                addView(sendBtn)
            })
        }
        setContentView(root)

        startBtn.setOnClickListener { startService() }
        sendBtn.setOnClickListener { send() }

        NodeHolder.addListener(nodeListener)
        NodeHolder.node?.let { statusView.text = "nodeId=${it.nodeId()}" }

        // авто-старт сервиса: узел поднимается сразу
        startService()
    }

    override fun onDestroy() {
        NodeHolder.removeListener(nodeListener)
        super.onDestroy()
    }

    private fun startService() {
        val intent = Intent(this, NodeService::class.java)
            .putExtra(NodeService.EXTRA_SEED, seedInput.text.toString().trim())
        startForegroundService(intent)
        statusView.text = "сервис запущен, узел стартует…"
        statusView.setTextColor(Color.DKGRAY)
        // статус с nodeId подтянется после старта
        Thread {
            repeat(20) {
                Thread.sleep(500)
                val n = NodeHolder.node ?: return@repeat
                runOnUiThread { statusView.text = "nodeId=${n.nodeId()}" }
                return@Thread
            }
        }.start()
    }

    private fun send() {
        val text = msgInput.text.toString().trim()
        val to = peerId
        if (text.isEmpty()) return
        if (to == null) {
            log("! нет online-пира — сообщение некому отправить")
            return
        }
        msgInput.setText("")
        sendText(to, text)
    }

    private fun sendText(to: ULong, text: String) {
        val n = NodeHolder.node ?: run {
            log("! узел не запущен")
            return
        }
        Thread {
            try {
                val sent = n.sendMessage(to, text)
                if (sent == 0u) log("! нет online-сессий, сообщение в очереди")
            } catch (e: Throwable) {
                log("! ошибка отправки: ${e.message}")
            }
        }.start()
        log("> $text")
    }

    private fun log(line: String) {
        Log.i("smoke", line)
        runOnUiThread {
            logView.append(line + "\n")
            scroll.post { scroll.fullScroll(ScrollView.FOCUS_DOWN) }
        }
    }
}
