#!/usr/bin/env bash
# Wrapper around audit.py.
# Runs the static audit, then, if jdeps is installed and the project has been built,
# runs "jdeps --jdk-internals" on the JARs in target/ or build/libs/.
#
# Usage: ./audit.sh /path/to/repo [audit.py options]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 /path/to/repo [--format markdown|json] [--output FILE] [--jar JAR]" >&2
  exit 2
fi

REPO=""
HAS_JAR=0
SKIP_NEXT=0
for arg in "$@"; do
  if [[ $SKIP_NEXT -eq 1 ]]; then SKIP_NEXT=0; continue; fi
  case "$arg" in
    --format|--output|-o) SKIP_NEXT=1 ;;
    --jar|--jar=*) HAS_JAR=1; [[ "$arg" == "--jar" ]] && SKIP_NEXT=1 ;;
    -*) ;;
    *) [[ -z "$REPO" ]] && REPO="$arg" ;;
  esac
done

EXTRA=()
if [[ $HAS_JAR -eq 0 && -n "$REPO" && -d "$REPO" ]]; then
  if command -v jdeps >/dev/null 2>&1; then
    while IFS= read -r -d '' jar; do
      EXTRA+=(--jar "$jar")
    done < <(find "$REPO" \( -path '*/target/*.jar' -o -path '*/build/libs/*.jar' \) \
               ! -name '*-sources.jar' ! -name '*-javadoc.jar' ! -name '*.jar.original' -print0 2>/dev/null | sort -z)
    if [[ ${#EXTRA[@]} -eq 0 ]]; then
      echo "audit.sh: no built JARs found in target/ or build/libs/; skipping jdeps (build first with mvn -DskipTests package)." >&2
    fi
  else
    echo "audit.sh: jdeps not found on PATH; skipping the JDK internal API scan." >&2
  fi
fi

exec python3 "$HERE/audit.py" "$@" "${EXTRA[@]}"
