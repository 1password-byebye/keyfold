plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// An app store delivers updates itself and does not accept an app that installs packages:
// build for one with -PkeyfoldStoreBuild=true.
val selfUpdate = project.findProperty("keyfoldStoreBuild") != "true"

android {
    namespace = "app.keyfold.android"
    compileSdk = 36
    buildToolsVersion = "35.0.0"
    ndkVersion = "28.1.13356709"

    defaultConfig {
        applicationId = "app.keyfold"
        minSdk = 26
        targetSdk = 36
        versionCode = (project.findProperty("keyfoldVersionCode") as String?)?.toIntOrNull() ?: 1
        versionName = (project.findProperty("keyfoldVersionName") as String?)?.takeIf { it.isNotBlank() } ?: "0.1.0-dev"

        manifestPlaceholders["appLabel"] = "Keyfold"
        buildConfigField("String", "LAN_SERVICE_TYPE", "\"_keyfold._tcp.\"")
        buildConfigField("boolean", "SELF_UPDATE", "false")

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }

        externalNativeBuild {
            cmake {
                cFlags += listOf("-O2", "-Wall", "-Wextra")
            }
        }
    }

    val releaseKeystorePath = System.getenv("KEYFOLD_ANDROID_KEYSTORE_PATH")
        ?: (project.findProperty("keyfoldKeystorePath") as String?)
    val releaseKeystorePassword = System.getenv("KEYFOLD_ANDROID_KEYSTORE_PASSWORD")
        ?: (project.findProperty("keyfoldKeystorePassword") as String?)
    val releaseKeyAlias = System.getenv("KEYFOLD_ANDROID_KEY_ALIAS")
        ?: (project.findProperty("keyfoldKeyAlias") as String?)
    val releaseKeyPassword = System.getenv("KEYFOLD_ANDROID_KEY_PASSWORD")
        ?: (project.findProperty("keyfoldKeyPassword") as String?)
    val hasReleaseSigning = !releaseKeystorePath.isNullOrBlank() &&
        !releaseKeystorePassword.isNullOrBlank() &&
        !releaseKeyAlias.isNullOrBlank() &&
        !releaseKeyPassword.isNullOrBlank()

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseKeystorePath!!)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        // Installs next to the release with its own data, and only discovers other debug builds.
        debug {
            applicationIdSuffix = ".debug"
            manifestPlaceholders["appLabel"] = "Keyfold Debug"
            buildConfigField("String", "LAN_SERVICE_TYPE", "\"_keyfold-debug._tcp.\"")
        }
        release {
            isMinifyEnabled = false
            buildConfigField("boolean", "SELF_UPDATE", "$selfUpdate")
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    if (selfUpdate) {
        sourceSets.getByName("release") {
            manifest.srcFile("src/selfUpdate/AndroidManifest.xml")
            res.srcDir("src/selfUpdate/res")
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    testOptions {
        unitTests.all {
            // Only the host test JVM needs a library path outside the APK.
            it.systemProperty("java.library.path", layout.buildDirectory.dir("host-jni").get().asFile.absolutePath)
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.11.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.9.4")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.4")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.9.4")

    implementation("androidx.compose.ui:ui:1.9.5")
    implementation("androidx.compose.ui:ui-graphics:1.9.5")
    implementation("androidx.compose.ui:ui-tooling-preview:1.9.5")
    implementation("androidx.compose.foundation:foundation:1.9.5")
    implementation("androidx.compose.material3:material3:1.4.0")
    implementation("androidx.autofill:autofill:1.3.0")
    implementation("androidx.credentials.providerevents:providerevents:1.0.0-beta01")
    implementation("androidx.credentials.providerevents:providerevents-play-services:1.0.0-beta01")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.google.code.gson:gson:2.13.1")
    implementation("com.google.zxing:core:3.5.4")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
}
