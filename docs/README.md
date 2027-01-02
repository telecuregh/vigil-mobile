# ShieldLark mobile

This repository contains the Android phone app in `app/`, Wear OS sources in `wear/`, and a separate SwiftUI iPhone beta in `ios/`. Signing credentials, private test corpora, server deployments and signed packages stay outside Git. Git LFS holds the model files.

## Android

Use JDK 17, Android SDK 36, Git LFS and the Gradle wrapper. In a new checkout, run `git lfs install` and `git lfs pull`, then set `ANDROID_HOME` or `sdk.dir` in local.properties. The first build fetches pinned speech dependencies. Run `./gradlew :app:testDebugUnitTest :app:assembleDebug`. Push messaging requires the local Firebase Android configuration. The debug APK is not the Play edition.

For Play, use the existing authorized upload keystore in `keys/vigil-release-v2.jks`, its password through `VIGIL_KS_PASS` or the ignored local password file and the Android client key in `VIGIL_FIREBASE_API_KEY` or the ignored local client file. Set `VIGIL_PLAY_CERT_SHA256` to the **app signing certificate** and `BUNDLETOOL_JAR` to the official [bundletool](https://github.com/google/bundletool/releases) JAR. Run `tools/prepare-play-beta.sh`. It does not upload anything. Check the [testing packet](STORE-TESTING.md) before distribution.

The public checkout runs standalone tests. Integration cases that need external training data or backend files report a skip when their inputs are absent. Run the full suite with those files present before publishing. Use [Android hardware checks](../tools/qa_hardware.py) for device readiness and [mail checks](../tools/qa_mail.py) for a dedicated debug installation.

## iPhone

See [the native test guide](../ios/Tests/README.md) for simulator and paired-device commands.

Open [Vigil.xcodeproj](../ios/Vigil.xcodeproj) in Xcode 26 or later. The iPhone version checks text and links, reads text from user-selected screenshots, and can read the advice aloud. It does not mirror Android system services or require a login. The macOS workflow can be run manually from Actions. It needs no signing credentials. For a local signed archive use `ios/archive.sh` after configuring the developer team, registered app ID and unused build number. See the [testing packet](STORE-TESTING.md).

## Scope

The private Android updater, ARM speech models, remote phone control and background wake listener are outside the Play edition. Do not use direct-download screenshots for the store or describe the iPhone app as a system-wide scanner.
