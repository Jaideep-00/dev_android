import java.util.Properties
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("rust")
}

val keystoreProperties = Properties().apply {
    val candidates = listOf("../../../keystore.properties", "../../../signing.properties")
    for (rel in candidates) {
        val keystoreFile = rootProject.file(rel)
        if (keystoreFile.exists()) {
            keystoreFile.inputStream().use { load(it) }
            break
        }
    }
}

val envStoreFile = System.getenv("DEVCHAT_ANDROID_KEYSTORE")?.trim()?.takeIf { it.isNotEmpty() }
val envStorePass = System.getenv("DEVCHAT_ANDROID_STORE_PASSWORD")?.takeIf { it.isNotEmpty() }
val envKeyAlias = System.getenv("DEVCHAT_ANDROID_KEY_ALIAS")?.trim()?.takeIf { it.isNotEmpty() }
val envKeyPass = System.getenv("DEVCHAT_ANDROID_KEY_PASSWORD")?.takeIf { it.isNotEmpty() }

val releaseStoreFileProp = envStoreFile ?: keystoreProperties.getProperty("storeFile")?.trim()?.takeIf { it.isNotEmpty() }
val releaseStorePass = envStorePass ?: keystoreProperties.getProperty("storePassword")?.takeIf { it.isNotEmpty() }
val releaseKeyAliasProp = envKeyAlias ?: keystoreProperties.getProperty("keyAlias")?.trim()?.takeIf { it.isNotEmpty() }
val releaseKeyPassProp = envKeyPass ?: keystoreProperties.getProperty("keyPassword")?.takeIf { it.isNotEmpty() }
val resolvedReleaseKeystoreFile = releaseStoreFileProp?.let { rootProject.file(it) }
val hasCompleteReleaseSigning =
    resolvedReleaseKeystoreFile != null &&
        resolvedReleaseKeystoreFile.exists() &&
        !releaseStorePass.isNullOrEmpty() &&
        !releaseKeyAliasProp.isNullOrEmpty() &&
        !releaseKeyPassProp.isNullOrEmpty()

val tauriProperties = Properties().apply {
    val propFile = file("tauri.properties")
    if (propFile.exists()) {
        propFile.inputStream().use { load(it) }
    }
}

android {
    compileSdk = 36
    namespace = "com.devchat.android"
    defaultConfig {
        manifestPlaceholders["usesCleartextTraffic"] = "false"
        applicationId = "com.devchat.android"
        minSdk = 24
        targetSdk = 36
        versionCode = tauriProperties.getProperty("tauri.android.versionCode", "1").toInt()
        versionName = tauriProperties.getProperty("tauri.android.versionName", "1.0")
    }
    signingConfigs {
        create("release") {
            if (hasCompleteReleaseSigning) {
                storeFile = resolvedReleaseKeystoreFile
                storePassword = releaseStorePass
                keyAlias = releaseKeyAliasProp
                keyPassword = releaseKeyPassProp
            }
        }
    }
    buildTypes {
        getByName("debug") {
            manifestPlaceholders["usesCleartextTraffic"] = "true"
            isDebuggable = true
            isJniDebuggable = true
            isMinifyEnabled = false
            packaging {
                jniLibs.keepDebugSymbols.add("*/arm64-v8a/*.so")
                jniLibs.keepDebugSymbols.add("*/armeabi-v7a/*.so")
                jniLibs.keepDebugSymbols.add("*/x86/*.so")
                jniLibs.keepDebugSymbols.add("*/x86_64/*.so")
            }
        }
        getByName("release") {
            if (hasCompleteReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
            optimization {
               enable = true
            }
            proguardFiles(
                *fileTree(".") {
                  include("**/*.pro")
                  exclude("build/**")
                }.files.toTypedArray(),
                "proguard-rules.pro",
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        buildConfig = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
    }
}

rust {
    rootDirRel = "../../../"
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.webkit:webkit:1.14.0")
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("androidx.activity:activity-ktx:1.10.1")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.lifecycle:lifecycle-process:2.10.0")
    implementation("androidx.camera:camera-core:1.4.2")
    implementation("androidx.camera:camera-camera2:1.4.2")
    implementation("androidx.camera:camera-lifecycle:1.4.2")
    implementation("androidx.camera:camera-view:1.4.2")
    implementation("com.google.zxing:core:3.5.3")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.1.4")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.5.0")
}

apply(from = file("tauri.build.gradle.kts"))

gradle.taskGraph.whenReady {
    val runningReleasePackaging = allTasks.any { task ->
        task.name.contains("Release") &&
            (task.name.startsWith("assemble") ||
                task.name.startsWith("package") ||
                task.name.startsWith("bundle") ||
                task.name.startsWith("validateSigning"))
    }
    if (runningReleasePackaging && !hasCompleteReleaseSigning) {
        throw GradleException(
            "Android release build requires complete signing credentials: configure gitignored keystore.properties/signing.properties (storeFile, storePassword, keyAlias, keyPassword) or DEVCHAT_ANDROID_KEYSTORE/DEVCHAT_ANDROID_STORE_PASSWORD/DEVCHAT_ANDROID_KEY_ALIAS/DEVCHAT_ANDROID_KEY_PASSWORD. Debug builds do not require release signing."
        )
    }
}
