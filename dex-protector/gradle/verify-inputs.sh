#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
sha256sum -c gradle/inputs.sha256
diff -u <(awk '{print $2}' gradle/inputs.sha256 | sort) \
  <(find gradle/wrapper parallax/libs parallax/src/main/assets -iname '*.jar' | sort)
