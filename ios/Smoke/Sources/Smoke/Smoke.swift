import RizeNetNetwork

/// Smoke-тест: ядро линкуется и Node стартует под iOS.
/// Возвращает nodeId запущенного узла.
public func runSmoke() throws -> UInt64 {
    let node = Node(config: NodeConfig(
        chainId: 1,
        listenAddr: "127.0.0.1:9091",
        httpAddr: "127.0.0.1:8081",
        seeds: [],
        requireEncryption: false,
        storageDir: ""
    ))
    try node.start()
    return node.nodeId()
}
