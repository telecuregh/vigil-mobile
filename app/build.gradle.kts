import java.net.URI
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}


val firebaseKey = System.getenv("VIGIL_FIREBASE_API_KEY")
    ?: file("../keys/firebase-android.api-key").takeIf { it.isFile }?.readText()?.trim().orEmpty()
require(firebaseKey.matches(Regex("[A-Za-z0-9_-]*"))) { "Invalid Android Firebase configuration" }

val aiLab = providers.gradleProperty("vigilAiLab").orNull == "true"

// Keystore password comes from the environment or a local file kept OUT of the repo/web root — never hardcoded.
fun ksSecret(env: String): String =
    System.getenv(env) ?: file("../keys/vigil-release-v2.pass").takeIf { it.exists() }?.readText()?.trim()
        ?: "" // Debug builds in a fresh checkout have no signing credentials.

// The natural voice's engine (sherpa-onnx, Apache 2.0) is not on any Maven repository this project uses. The build fetches
// the publisher's own file once, into app/libs, and refuses any other bytes. ONNX Runtime is inside it, so it does not
// clash with the onnxruntime-android used elsewhere. Not used by the Google Play build. See docs/RELEASE-2.7.0.md.
val sherpaVersion = "2.0.4"
val sherpaSha256 = "0a8a733aeec4da28f0a22375606ee1c7d8b9c7125babd707a9a0d4e3a3975087"
val sherpaAar = layout.projectDirectory.file("libs/sherpa-onnx-static-link-onnxruntime-$sherpaVersion.aar").asFile
/** The same file with only the 64-bit ARM code. Its other copies would collide with onnxruntime-android's, and are not used. */
val sherpaArm64 = layout.projectDirectory.file("libs/sherpa-onnx-$sherpaVersion-arm64.aar").asFile
val fetchSherpaOnnx = tasks.register("fetchSherpaOnnx") {
    val file = sherpaAar
    val slim = sherpaArm64
    val want = sherpaSha256
    val from = "https://github.com/k2-fsa/sherpa-onnx/releases/download/v$sherpaVersion/${sherpaAar.name}"
    outputs.file(slim)
    outputs.upToDateWhen { false }   // checked every build
    doLast {
        fun sum(f: File) = MessageDigest.getInstance("SHA-256").digest(f.readBytes()).joinToString("") { "%02x".format(it) }
        file.parentFile.mkdirs()
        if (!file.exists() || sum(file) != want) {
            val part = File(file.path + ".part")
            URI(from).toURL().openStream().use { input -> part.outputStream().use { input.copyTo(it) } }
            val got = sum(part)
            if (got != want) { part.delete(); throw GradleException("$from has SHA-256 $got, not the pinned $want") }
            file.delete()
            if (!part.renameTo(file)) throw GradleException("cannot write $file")
        }
        ZipFile(file).use { zip ->
            ZipOutputStream(slim.outputStream()).use { out ->
                for (entry in zip.entries()) {
                    if (entry.name.startsWith("jni/") && !entry.name.startsWith("jni/arm64-v8a/")) continue
                    out.putNextEntry(ZipEntry(entry.name).apply { time = 0 })
                    zip.getInputStream(entry).use { it.copyTo(out) }
                    out.closeEntry()
                }
            }
        }
    }
}

// Vigil's ears: the English speech-to-text model (Kroko by Banafo, CC BY-SA 4.0), fetched once like the engine above and
// refused if a byte differs. It turns speech into words inside the app, so Android's own recognizer is not used.
val earsArchive = layout.projectDirectory.file("libs/sherpa-onnx-streaming-zipformer-en-kroko-2025-08-06.tar.bz2").asFile
val earsAssets = layout.buildDirectory.dir("generated/ears")
val fetchEars = tasks.register<Sync>("fetchEars") {
    val file = earsArchive
    val want = "c8676e5ff9ac2a85296e53ee0fd4d5fb1db6770e7a7647166eeafe349ade6834"
    val from = "https://github.com/k2-fsa/sherpa-onnx/releases/download/asr-models/${file.name}"
    into(earsAssets)
    from(provider {
        fun sum(f: File) = MessageDigest.getInstance("SHA-256").let { d -> f.inputStream().use { i -> val b = ByteArray(1 shl 16); while (true) { val n = i.read(b); if (n < 0) break; d.update(b, 0, n) } }; d.digest().joinToString("") { "%02x".format(it) } }
        file.parentFile.mkdirs()
        if (!file.exists() || sum(file) != want) {
            val part = File(file.path + ".part")
            URI(from).toURL().openStream().use { input -> part.outputStream().use { input.copyTo(it) } }
            val got = sum(part)
            if (got != want) { part.delete(); throw GradleException("$from has SHA-256 $got, not the pinned $want") }
            file.delete()
            if (!part.renameTo(file)) throw GradleException("cannot write $file")
        }
        tarTree(resources.bzip2(file))
    }) {
        include("*/encoder.onnx", "*/decoder.onnx", "*/joiner.onnx", "*/tokens.txt")
        eachFile { path = "ears/$name" }
        includeEmptyDirs = false
    }
}
tasks.matching { it.name in setOf("preReleaseBuild", "preDebugBuild", "preGalaxyBuild") }.configureEach { dependsOn(fetchEars) }

// A separate copy of the verified x86_64 engine for the offline voice fixture.
// The full archive also includes an incompatible 32-bit ONNX runtime.
val voiceFixtureLibs = tasks.register<Sync>("voiceFixtureLibs") {
    dependsOn(fetchSherpaOnnx)
    from(zipTree(sherpaAar)) {
        include("jni/x86_64/libsherpa-onnx-jni.so")
        eachFile { path = "x86_64/$name" }
        includeEmptyDirs = false
    }
    into(layout.buildDirectory.dir("generated/voiceFixtureLibs"))
}

android {
    if (providers.gradleProperty("vigilVoiceLab").orNull == "true") {
        sourceSets.getByName("debug").jniLibs.srcDir(layout.buildDirectory.dir("generated/voiceFixtureLibs").get().asFile)
        tasks.matching { it.name == "mergeDebugJniLibFolders" }.configureEach { dependsOn(voiceFixtureLibs) }
    }
    namespace = "app.vigil.security"
    compileSdk = 36

    defaultConfig {
        applicationId = "app.vigil.security"
        minSdk = 29
        testInstrumentationRunner = "app.vigil.security.DeviceChecks"
        targetSdk = 36   // Google Play has required Android 16 (API 36) for new apps and updates since Aug 31, 2026
        versionCode = 219
        versionName = "2.46.39"
        // Update channel: host your own update.json (see docs/UPDATES.md). Leave empty to disable network entirely.
        buildConfigField("String", "UPDATE_MANIFEST_URL", "\"https://vigil.getonthejob.com/api/phone-updates/manifest\"")
        // Ed25519 public key (hex) used to verify update manifests. Generate with tools/gen_update_keys.py
        buildConfigField("String", "UPDATE_PUBKEY_HEX", "\"782fc92708efb5ca08ba9f12005da7e3ca11e3ea546f325d0657b1b46e1eb586\"")
        // Ed25519 public key (hex) that signs license keys. MUST match LICENSE_PRIVATE_KEY_HEX in
        // the server's .env — derive it with: node -e "process.env.LICENSE_PRIVATE_KEY_HEX='<hex>'; import('./dist/license.js').then(m=>console.log(m.publicKeyHex()))"
        // (run from vigil/server after `npm run build`). Rotating the private key without updating
        // this constant means every license the server issues silently fails to verify in the app.
        buildConfigField("String", "LICENSE_PUBKEY_HEX", "\"50eb988677ef83815ed52772476662c3e134c69000eddac30b2a61d8fda1da81\"")
        // Where "Buy" buttons send people — the real Amdan checkout page for this deployment.
        buildConfigField("String", "WEBSITE_URL", "\"https://shieldlark.holysteps.org\"")
        buildConfigField("String", "PURCHASE_URL", "\"https://shieldlark.holysteps.org/pricing\"")
        // SHA-256 of the release signing certificate — IntegrityGuard checks this at runtime
        // to detect repackaging. Get it with: keytool -printcert -jarfile app-release.apk | grep SHA-256
        // then lowercase and remove colons. Set to "" to skip the check during development.
        buildConfigField("String", "RELEASE_CERT_SHA256", "\"1b25efd6c5f29f94fbe278b46df496753dee1ddd5d36ed7819aaf7a4484de73b\"")
        // Default server for license-only API calls (breach monitoring, IoT scanner) when the
        // user has a premium license but never enrolled in an org — see EnterpriseClient.kt's
        // requireDeviceOrLicense usage. Self-hosters can still override via Settings -> Organization;
        // this is just the default so a solo premium buyer doesn't have to find and type a URL.
        buildConfigField("String", "FIREBASE_APP_ID", "\"1:319458663387:android:2df07f33b20c9e0534e5fe\"")
        buildConfigField("String", "FIREBASE_API_KEY", "\"${firebaseKey}\"")
        buildConfigField("String", "FIREBASE_PROJECT_ID", "\"vigil-security-54ce9\"")
        buildConfigField("String", "FIREBASE_SENDER_ID", "\"319458663387\"")
        // Store build: true only for the Google Play build type (./gradlew bundlePlay). Disables the self-updater.
        buildConfigField("boolean", "PLAY_BUILD", "false")
        // false only for Google Play: that edition may not send one person's data to another (see edition/Edition.kt and docs/PLAY-STORE.md).
        // Compile-time constants, so the left-out features are not in the Play file at all.
        buildConfigField("boolean", "AI_LAB", "false")
        buildConfigField("boolean", "FULL_EDITION", "true")
        buildConfigField("String", "EDITION", "\"direct\"")
        // Private build for the phone of Vigil's maker: it knows him by name and starts with "Hey Vigil" and reading aloud on.
        // Off unless asked for with -PownerBuild=true (./build-android.sh owner). Never in a store build, see the guard below.
        buildConfigField("boolean", "OWNER_BUILD", "${(project.findProperty("ownerBuild") as String?) == "true"}")
        // Which app store this build is for ("" = Vigil's own download, which updates itself). Shown in "updates come from ...".
        buildConfigField("String", "STORE", "\"\"")
        // Play build only: show "Get a license" buttons that open the Amdan page. Default OFF (safest). Turn on ONLY after enrolling in Google Play's US External Content Links program: -PplayLinks=true
        buildConfigField("boolean", "PLAY_PURCHASE_LINKS", "${(project.findProperty("playLinks") as String?) == "true"}")
        // Google re-signs Play builds with its own key; paste that cert's SHA-256 (Play Console > App integrity) via -PplayCert=... or here.
        buildConfigField("String", "PLAY_CERT_SHA256", "\"${(project.findProperty("playCert") as String?) ?: ""}\"")
        buildConfigField("String", "ENTERPRISE_URL", "\"https://vigil.getonthejob.com\"")
        // OAuth client IDs for email scanning (PKCE flow, no client secret needed)
        buildConfigField("String", "GOOGLE_OAUTH_CLIENT_ID", "\"201068831441-4805gmsgel8qklcsi1vdv14uvajfmk8i.apps.googleusercontent.com\"")
        buildConfigField("String", "AZURE_OAUTH_CLIENT_ID", "\"0c68f16b-784e-4756-9e98-93b218d8807a\"")

        // Register the OAuth redirect URI scheme so AppAuth / Custom Tabs can return to Vigil
        manifestPlaceholders["appAuthRedirectScheme"] = "app.vigil.security"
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
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro", "proguard-components.pro")
            signingConfig = signingConfigs.getByName("release")
        }
        // Google Play build: same code and signing (upload) key, but no self-updater and no install-packages permission.
        // Build with:  gradle bundlePlay   (output: app/build/outputs/bundle/play/app-play.aab). The normal `assembleRelease` is unchanged.
        create("play") {
            initWith(getByName("release"))
            matchingFallbacks += listOf("release")
            buildConfigField("boolean", "PLAY_BUILD", "true")
            buildConfigField("String", "STORE", "\"Google Play\"")
            buildConfigField("boolean", "FULL_EDITION", "false")
            buildConfigField("String", "EDITION", "\"play\"")
            buildConfigField("boolean", "OWNER_BUILD", "false")
            // Without proguard-components.pro: it keeps every Service and Receiver class, also the ones the Play manifest removes.
            setProguardFiles(listOf(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro"))
        }
        // Samsung Galaxy Store and other Android stores (Xiaomi, OPPO, vivo, Huawei AppGallery...): the same store build as Play
        // (no self-updater), as an APK. Samsung allows selling through your own checkout, so the "Get a license" links stay on.
        // Build with:  ./gradlew assembleGalaxy   (output: app/build/outputs/apk/galaxy/app-galaxy.apk). Its manifest rules are in src/galaxy.
        create("galaxy") {
            initWith(getByName("play"))
            matchingFallbacks += listOf("release")
            buildConfigField("String", "STORE", "\"Galaxy Store\"")
            buildConfigField("boolean", "FULL_EDITION", "true")
            buildConfigField("String", "EDITION", "\"galaxy\"")
            buildConfigField("boolean", "OWNER_BUILD", "false")
            proguardFile("proguard-components.pro")
            buildConfigField("boolean", "PLAY_PURCHASE_LINKS", "true")
        }
        debug {
            applicationIdSuffix = ".debug"
            buildConfigField("boolean", "AI_LAB", aiLab.toString())
        }
    }
    androidResources { noCompress += listOf("task", "vhs") }
    listOf("release", "debug").forEach { sourceSets.getByName(it).assets.srcDir("src/privateAi/assets") }
    // The natural voice: every build except Google Play, which gets the empty stand-in.
    listOf("release", "debug", "galaxy").forEach {
        sourceSets.getByName(it).java.srcDir("src/neural/kotlin")
        sourceSets.getByName(it).assets.srcDir("src/neural/assets")
        sourceSets.getByName(it).assets.srcDir(earsAssets.get().asFile)
    }
    sourceSets.getByName("play").java.srcDir("src/noneural/kotlin")
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures { compose = true; buildConfig = true }
    packaging {
        resources.excludes += listOf("/META-INF/{AL2.0,LGPL2.1}", "META-INF/versions/9/OSGI-INF/MANIFEST.MF", "META-INF/LICENSE.md", "META-INF/NOTICE.md", "META-INF/LICENSE", "META-INF/NOTICE", "META-INF/DEPENDENCIES")
        jniLibs.useLegacyPackaging = true
    }
}

// The emulator engines are large. Only an explicit test build needs the x86_64 copies.
androidComponents.onVariants { variant ->
    val excluded = if (variant.buildType == "debug" && aiLab) listOf("x86", "armeabi-v7a")
        else listOf("x86", "x86_64", "armeabi-v7a")
    variant.packaging.jniLibs.excludes.addAll(excluded.flatMap { abi ->
        listOf("libllm_inference_engine_jni.so", "liblitertlm_jni.so", "libLiteRt.so", "libLiteRtClGlAccelerator.so")
            .map { "lib/$abi/$it" }
    })
}

// A Play build must know Google's signing certificate: without it Vigil can't recognize its own store copy.
tasks.matching { it.name == "generatePlayBuildConfig" }.configureEach {
    val cert = (project.findProperty("playCert") as String?).orEmpty()
    doFirst {
        if (!Regex("[0-9a-fA-F]{64}").matches(cert))
            throw GradleException("Play build needs -PplayCert=<Play app signing certificate SHA-256, 64 hex digits, no colons>")
    }
}

// The maker's private build must never reach a store: asking for both stops the build.
tasks.matching { it.name == "generatePlayBuildConfig" || it.name == "generateGalaxyBuildConfig" }.configureEach {
    val owner = (project.findProperty("ownerBuild") as String?) == "true"
    doFirst { if (owner) throw GradleException("-PownerBuild=true is only for the maker's own phone. Google Play and Galaxy Store builds must not use it.") }
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }

dependencies {
    add("playImplementation", "com.android.billingclient:billing:8.1.0")
    implementation("org.jsoup:jsoup:1.24.1")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.navigation:navigation-compose:2.8.3")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.work:work-runtime-ktx:2.9.1")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.credentials:credentials:1.5.0")   // passkey provider (Android 14+); 1.6 needs a newer Kotlin
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    // Vigil on a Wear OS watch: phone and watch talk directly through Google Play services (no server).
    implementation("com.google.android.gms:play-services-wearable:18.2.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-play-services:1.9.0")
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.79")
    implementation("com.googlecode.libphonenumber:libphonenumber:8.13.50")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    // On-device conversational AI (Ask Vigil): MediaPipe LLM engine, model downloaded on demand
    // Reads printed text in "Look at this", on the phone; the Latin model is inside the app.
    implementation("com.google.mlkit:text-recognition:16.0.1")
    implementation("com.google.mediapipe:tasks-genai:0.10.35")
    // The engine for the current on-device models (ai/LiteRtEngine). MediaPipe above only reads the older model file.
    implementation("com.google.ai.edge.litertlm:litertlm-android:0.19.1")
    // Native family map (OpenStreetMap)
    implementation("org.osmdroid:osmdroid-android:6.1.20")
    implementation("com.sun.mail:android-mail:1.6.7")
    implementation("com.sun.mail:android-activation:1.6.7")
    implementation("com.googlecode.libphonenumber:geocoder:2.240")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    implementation("com.google.zxing:core:3.5.3")
    // Chrome Custom Tabs for OAuth flows (lightweight, no Play Services dependency)
    implementation("androidx.browser:browser:1.8.0")
    // Family location sharing: fused location provider (free, part of Play Services)
    implementation("com.google.android.gms:play-services-location:21.0.1")
    implementation("com.google.android.gms:play-services-auth:21.2.0")
    implementation("com.google.android.play:integrity:1.4.0")
    // EXIF metadata reading for AI image detection
    implementation("androidx.exifinterface:exifinterface:1.3.7")
    // Optional on-device AI image / face-swap classifier (see assets/models/DEEPFAKE_MODEL.md)
    implementation("com.google.ai.edge.litert:litert:1.4.0")
    implementation("com.microsoft.onnxruntime:onnxruntime-android:1.23.2")
    implementation("com.google.firebase:firebase-messaging:24.1.0")
    // WebView for OpenStreetMap Leaflet maps (already in Android SDK, no extra dep)
    // Natural voice (not in the Play build): the engine, and bzip2/tar reading for the downloaded voice archive.
    listOf("releaseImplementation", "debugImplementation", "galaxyImplementation").forEach {
        add(it, files(sherpaArm64).builtBy(fetchSherpaOnnx))
        add(it, "org.apache.commons:commons-compress:1.27.1")
    }
    testImplementation("junit:junit:4.13.2")
    // The same model engine for the build computer, so tests run the real message model.
    testImplementation("com.microsoft.onnxruntime:onnxruntime:1.23.2")
}
