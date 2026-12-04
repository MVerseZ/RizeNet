#!/usr/bin/env bash
# Собирает libnetwork.a под iOS-таргеты и упаковывает в RizeNetNetwork.xcframework.
# Запускать на macOS из корня репозитория (или откуда угодно — скрипт сам cd).
set -euo pipefail
cd "$(dirname "$0")/.."

# Минимальная версия iOS: Rust по умолчанию линкует под iOS 10.0, а C-код
# pqcrypto собирается clang'ом с вызовами ___chkstk_darwin — символ доступен
# только с iOS 13 (см. gobley.dev/docs/cross-compilation-tips). Держим в
# синхроне с platforms в ios/Package.swift.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-13.0}"

rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios

for t in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
    cargo build -p network --release --target "$t"
done

# симуляторные слайсы (Apple Silicon + Intel) склеиваются в одну fat-либу
mkdir -p target/ios-sim
lipo -create \
    target/aarch64-apple-ios-sim/release/libnetwork.a \
    target/x86_64-apple-ios/release/libnetwork.a \
    -output target/ios-sim/libnetwork.a

# заголовки для xcframework: modulemap должен называться module.modulemap
mkdir -p target/ios-headers
cp bindings/swift/networkFFI.h target/ios-headers/
cp bindings/swift/networkFFI.modulemap target/ios-headers/module.modulemap

rm -rf ios/RizeNetNetwork.xcframework
xcodebuild -create-xcframework \
    -library target/aarch64-apple-ios/release/libnetwork.a -headers target/ios-headers \
    -library target/ios-sim/libnetwork.a -headers target/ios-headers \
    -output ios/RizeNetNetwork.xcframework

# Swift-обёртка — исходник SPM-пакета
mkdir -p ios/Sources/RizeNetNetwork
cp bindings/swift/network.swift ios/Sources/RizeNetNetwork/

echo "OK: ios/RizeNetNetwork.xcframework + ios/Sources/RizeNetNetwork/network.swift"
