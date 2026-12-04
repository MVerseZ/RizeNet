package net.rizenet.smoke

import android.util.Log
import uniffi.network.Node
import uniffi.network.NodeConfig
import uniffi.network.NodeEvent
import uniffi.network.NodeEventListener
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Владелец узла: uniffi-listener один на узел, поэтому события
 * раздаются подписчикам отсюда. Узел живёт в процессе, сервис
 * лишь держит процесс в foreground.
 */
object NodeHolder {

    @Volatile
    var node: Node? = null
        private set

    private val listeners = CopyOnWriteArrayList<(NodeEvent) -> Unit>()

    @Volatile
    private var started = false

    fun addListener(l: (NodeEvent) -> Unit) = listeners.add(l)

    fun removeListener(l: (NodeEvent) -> Unit) = listeners.remove(l)

    /** Идемпотентно: повторный вызов не пересоздаёт узел. */
    @Synchronized
    fun ensureStarted(storageDir: File, seed: String): Node {
        node?.let { return it }
        val n = Node(
            NodeConfig(
                chainId = 1u,
                listenAddr = "0.0.0.0:9091",
                httpAddr = "127.0.0.1:8081",
                seeds = if (seed.isEmpty()) emptyList() else listOf(seed),
                requireEncryption = false,
                storageDir = storageDir.absolutePath,
            )
        )
        n.setListener(object : NodeEventListener {
            override fun onEvent(event: NodeEvent) {
                Log.i("smoke", "event: $event")
                listeners.forEach { it(event) }
            }
        })
        n.start()
        started = true
        Log.i("smoke", "node started, nodeId=${n.nodeId()}")
        return n.also { node = it }
    }

    fun networkChanged() {
        node?.networkChanged()
    }
}
