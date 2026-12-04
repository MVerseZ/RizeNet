plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "uniffi.network"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
    // libnetwork.so для каждого ABI собирается cargo ndk (см. README)
    // и копируется в src/main/jniLibs скриптом prepare-android-libs.sh
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_1_8)
    }
}

dependencies {
    // uniffi-биндинги используют JNA для вызовов в native-библиотеку;
    // нужен именно @aar — в jar нет libjnidispatch.so под Android ABI
    implementation("net.java.dev.jna:jna:5.14.0@aar")
}
