#!/usr/bin/env bash
# Checks the live GitHub Pages site against what was built (#191): every file in the manifest ("<path> <bytes>" per line)
# must come back from the site at that exact size. GitHub Pages has published files as 0 bytes (#188, #190), and nothing
# else notices, so the deploy workflow runs this after deploying and fails if any file is wrong.
#   usage: verify-pages.sh <site url> <manifest> [attempts] [seconds between attempts]
# Each fetch carries a cache-buster so a stale CDN copy is not mistaken for the new one; the retries cover a slow publish.
set -u
url="${1:?site url}"; manifest="${2:?manifest}"; attempts="${3:-4}"; wait_s="${4:-20}"
url="${url%/}"
[ -s "$manifest" ] || { echo "empty or missing manifest: $manifest" >&2; exit 2; }

for try in $(seq 1 "$attempts"); do
  bad=0
  while read -r path size; do
    [ -n "$path" ] || continue
    got=$(curl -fsS --max-time 30 "$url/$path?cb=$RANDOM$RANDOM" 2>/dev/null | wc -c | tr -d ' ')
    if [ "$got" != "$size" ]; then
      echo "attempt $try: $path is $got bytes on the site, built as $size" >&2
      bad=$((bad + 1))
    fi
  done < "$manifest"
  if [ "$bad" -eq 0 ]; then
    echo "live site matches the build: $(grep -c . "$manifest") files, all the right size"
    exit 0
  fi
  [ "$try" -lt "$attempts" ] && sleep "$wait_s"
done
echo "the live site does not match the build after $attempts attempts" >&2
exit 1
