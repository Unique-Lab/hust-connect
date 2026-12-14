plugins {
    id("com.android.application") version "8.13.2"
}

android {
    namespace = "io.github.uniquelab.hustconnect"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "io.github.uniquelab.hustconnect"
        minSdk = 26
        targetSdk = 36
        versionCode = 5
        versionName = "0.3.0"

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
}
