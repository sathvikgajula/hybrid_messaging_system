plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "app.sealed.mobile"
    compileSdk = 35

    defaultConfig {
        applicationId = "app.sealed.mobile"
        minSdk = 26
        targetSdk = 35
        testInstrumentationRunner = "app.sealed.mobile.OfflineQualification"
        versionCode = 1
        versionName = "2.0.0-dev"

        ndk {
            val abiProp = project.findProperty("sealedAbi")?.toString()
            if (!abiProp.isNullOrBlank()) {
                abiFilters += abiProp.split(",").map { it.trim() }.filter { it.isNotEmpty() }
            } else {
                abiFilters += listOf("arm64-v8a", "x86_64")
            }
        }
        externalNativeBuild {
            cmake {
                cppFlags += "-std=c++23"
                val opensslDir = project.findProperty("sealedOpensslDir")?.toString()
                val sqlcipherDir = project.findProperty("sealedSqlcipherDir")?.toString()
                if (!opensslDir.isNullOrBlank()) {
                    arguments += "-DSEALED_ANDROID_OPENSSL_DIR=$opensslDir"
                }
                if (!sqlcipherDir.isNullOrBlank()) {
                    arguments += "-DSEALED_SQLCIPHER_DIR=$sqlcipherDir"
                }
            }
        }
    }

    buildFeatures {
        compose = true
    }

    sourceSets {
        getByName("main") {
            java.srcDirs("../src/main/java")
            manifest.srcFile("src/main/AndroidManifest.xml")
        }
    }

    externalNativeBuild {
        cmake {
            path = file("../CMakeLists.txt")
            version = "3.25.0+"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-process:2.8.7")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui-tooling-preview")
}
