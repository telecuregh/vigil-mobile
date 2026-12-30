#!/usr/bin/env bash
# Prepare a Google Play phone AAB without publishing or changing the private update feed.
set -euo pipefail
cd "$(dirname "$0")/.."
cert=$(printf '%s' "${VIGIL_PLAY_CERT_SHA256:-}" | tr -d ':[:space:]' | tr A-F a-f)
[[ "$cert" =~ ^[a-f0-9]{64}$ ]] || { echo "Set VIGIL_PLAY_CERT_SHA256 from Play Console > App integrity > App signing key certificate."; exit 1; }
[[ -s keys/vigil-release-v2.jks ]] || { echo "Missing local upload keystore."; exit 1; }
[[ -n "${VIGIL_FIREBASE_API_KEY:-}" || -s keys/firebase-android.api-key ]] || { echo "Supply the Firebase Android client configuration for push."; exit 1; }
: "${BUNDLETOOL_JAR:?Set BUNDLETOOL_JAR to the verified Google bundletool-all JAR}"
export PATH="$HOME/.local/bin:$PATH"
git lfs fsck --objects
python3 tools/audit-accessibility.py
./gradlew :app:testDebugUnitTest :app:bundlePlay -PownerBuild=false -PplayLinks=false "-PplayCert=$cert"
aab=app/build/outputs/bundle/play/app-play.aab
java -jar "$BUNDLETOOL_JAR" validate --bundle="$aab"
manifest=$(mktemp)
trap 'unlink "$manifest"' EXIT
java -jar "$BUNDLETOOL_JAR" dump manifest --module=base --bundle="$aab" > "$manifest"
python3 tools/audit-play.py --built --manifest "$manifest" --bundle "$aab"
jarsigner -J-Duser.language=en -verify "$aab" | grep 'jar verified'
version=$(sed -n 's/.*versionName = "\([^"]*\)".*/\1/p' app/build.gradle.kts | head -1)
mkdir -p store
dest="store/Vigil-$version-play.aab"
cp "$aab" "$dest"
sha256sum "$dest" > "$dest.sha256"
printf 'Local candidate only: %s\n' "$dest"
