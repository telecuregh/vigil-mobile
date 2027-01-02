#!/usr/bin/env bash
# Run on a disposable Android 15 x86_64 emulator after installing the two
# debug APKs from ./gradlew -PvigilAiLab=true -PvigilVoiceLab=true :app:assembleDebug :app:assembleDebugAndroidTest
set -euo pipefail
: "${ANDROID_SERIAL:?Choose a disposable emulator with ANDROID_SERIAL}"
[[ "$ANDROID_SERIAL" == emulator-* ]]
[[ "$(adb shell getprop ro.hardware | tr -d '\r')" == ranchu* ]]
[[ "$(adb shell getprop ro.product.cpu.abi | tr -d '\r')" == x86_64 ]]
[[ "$(adb shell settings get global airplane_mode_on | tr -d '\r')" == 1 ]]
adb shell cmd wifi status | tr -d '\r' | grep -Fx 'Wifi is disabled' >/dev/null
adb shell dumpsys connectivity | tr -d '\r' | grep -E '^ *Active default network: none$' >/dev/null
package=app.vigil.security.debug
runner="$package.test/app.vigil.security.DeviceChecks"
# Test speech is generated locally. No recorded voice, account, or microphone needed.
espeak-ng -v en-us -s 145 --stdout 'Check my phone.' |
    ffmpeg -loglevel error -i pipe:0 -ar 16000 -ac 1 -f s16le pipe:1 |
    adb shell -T "run-as $package sh -c 'cat > cache/qa-voice.pcm'"
wake_sample() {
    espeak-ng -v en-us -s "$2" --stdout "$3" |
        ffmpeg -loglevel error -i pipe:0 -ar 16000 -ac 1 -f s16le pipe:1 |
        adb shell -T "run-as $package sh -c 'cat > cache/qa-wake-$1.pcm'"
}
wake_sample normal 145 'Hey Vigil'
wake_sample slow 105 'Hey Vigil'
wake_sample control 145 'Check my phone.'
result=$(adb shell am instrument -w -e suite voice "$runner")
printf '%s\n' "$result"
grep -q 'INSTRUMENTATION_RESULT: suite=completed' <<<"$result"
