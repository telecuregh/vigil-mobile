#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -f "$work/classpath" "$work/OfflineScore.class" "$work/examples.html"; rmdir "$work"' EXIT
export VIGIL_TEST_CLASSPATH="$work/classpath"
./gradlew --offline -I tools/message-eval/classpath.gradle :app:testDebugUnitTest \
    --tests app.vigil.security.ml.PublicReportsTest --rerun >&2
cp=$(cat "$work/classpath")
javac -proc:none -cp "$cp" -d "$work" tools/message-eval/OfflineScore.java
python3 tools/message-eval/evaluate.py "$work:$cp" "$@"
python3 tools/message-eval/examples.py "$work:$cp" > "$work/examples.html"
mv "$work/examples.html" docs/Vigil-examples.html
