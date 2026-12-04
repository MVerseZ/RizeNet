#!/usr/bin/env bash
# Копирует собранные cargo ndk библиотеки и Kotlin-биндинги в android/-модуль.
# Запускать из корня репозитория после `cargo ndk ... build --release` (см. README).
set -euo pipefail

JNI=android/network/src/main/jniLibs
mkdir -p "$JNI/arm64-v8a" "$JNI/armeabi-v7a" "$JNI/x86_64" "$JNI/x86" \
    android/network/src/main/kotlin/uniffi/network

cp target/aarch64-linux-android/release/libnetwork.so        "$JNI/arm64-v8a/"
cp target/armv7-linux-androideabi/release/libnetwork.so      "$JNI/armeabi-v7a/"
cp target/x86_64-linux-android/release/libnetwork.so         "$JNI/x86_64/"
cp target/i686-linux-android/release/libnetwork.so           "$JNI/x86/"
cp bindings/kotlin/uniffi/network/network.kt                 android/network/src/main/kotlin/uniffi/network/

echo "OK: .so и network.kt скопированы в android/network"
