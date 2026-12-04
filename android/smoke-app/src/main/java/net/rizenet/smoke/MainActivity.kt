package net.rizenet.smoke

import android.app.Activity
import android.os.Bundle
import android.util.Log
import android.widget.TextView
import uniffi.network.Node
import uniffi.network.NodeConfig

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val view = TextView(this).apply {
            textSize = 16f
            gravity = android.view.Gravity.CENTER
        }
        setContentView(view)

        Thread {
            val status = try {
                val node = Node(
                    NodeConfig(
                        chainId = 1u,
                        listenAddr = "127.0.0.1:9091",
                        httpAddr = "127.0.0.1:8081",
                        seeds = emptyList(),
                        requireEncryption = false,
                        storageDir = filesDir.absolutePath,
                    )
                )
                node.start()
                "Node.start() OK, nodeId=${node.nodeId().toString().take(16)}…"
            } catch (e: Throwable) {
                "FAILED: ${e.message}"
            }
            Log.i("smoke", status)
            runOnUiThread { view.text = status }
        }.start()
    }
}
