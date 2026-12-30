plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Vigil on a Wear OS watch. It must have the same app ID and signing key as the phone app: Wear OS only lets
// the two talk when both match. Its version follows the phone app's, so there is nothing extra to bump.
val phoneGradle = file("../app/build.gradle.kts").readText()
val phoneVersionCode = Regex("""versionCode\s*=\s*(\d+)""").find(phoneGradle)!!.groupValues[1].toInt()
val phoneVersionName = Regex("""versionName\s*=\s*"([^"]+)"""").find(phoneGradle)!!.groupValues[1]

fun ksSecret(env: String): String =
    System.getenv(env) ?: file("../keys/vigil-release-v2.pass").takeIf { it.exists() }?.readText()?.trim()
        ?: "" // Debug builds in a fresh checkout have no signing credentials.

android {
    namespace = "app.vigil.watch"
    compileSdk = 35

    defaultConfig {
        applicationId = "app.vigil.security"
        minSdk = 30            // Wear OS 3 and newer
        targetSdk = 35
        // Google Play needs every upload's version code to be unique, so watch builds sit above phone builds.
        versionCode = 1_000_000 + phoneVersionCode
        versionName = phoneVersionName
    }

    signingConfigs {
        create("release") {
            storeFile = file("../keys/vigil-release-v2.jks")
            storePassword = ksSecret("VIGIL_KS_PASS")
            keyAlias = "vigil"
            keyPassword = ksSecret("VIGIL_KS_PASS")
        }
    }
    buildTypes {
        // Build with:  gradle :wear:bundleRelease   (output: wear/build/outputs/bundle/release/wear-release.aab)
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.getByName("release")
        }
        debug { applicationIdSuffix = ".debug" }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures { compose = true }
}

kotlin {
    compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }
}

dependencies {
    implementation("com.google.android.gms:play-services-wearable:18.2.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-play-services:1.9.0")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.fragment:fragment-ktx:1.8.5")   // Play services pulls an old Fragment; result APIs need 1.3+
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.wear.compose:compose-material:1.4.0")
    implementation("androidx.wear.compose:compose-foundation:1.4.0")
    implementation("androidx.wear.tiles:tiles:1.4.1")
    implementation("androidx.wear.protolayout:protolayout:1.2.1")
    implementation("androidx.wear.protolayout:protolayout-material:1.2.1")
    implementation("androidx.wear:wear-phone-interactions:1.0.1")
    implementation("androidx.work:work-runtime-ktx:2.9.1")
    implementation("androidx.concurrent:concurrent-futures:1.2.0")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
