plugins {
    id("com.android.application") version "8.13.2"
}

android {
    namespace = "io.github.hikaede.hustconnect"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "io.github.hikaede.hustconnect"
        minSdk = 26
        targetSdk = 36
        versionCode = 3
        versionName = "0.1.0"

        ndk {
            abiFilters += "arm64-v8a"
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            isDebuggable = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(files("libs/hustcore.aar"))
    implementation("androidx.webkit:webkit:1.15.0")
}
