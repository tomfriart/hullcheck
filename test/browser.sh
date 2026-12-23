#!/bin/sh
# Opens every page of the demo in Chrome, on phone and desktop sizes.
# PICTURES=<folder> keeps a picture of each page; ONLY=pages|keys|flows runs one part.
set -eu
cd "$(dirname "$0")/.."
out=$(pwd)/.browser; mkdir -p "$out/pictures"
./go.sh build -o .browser/hullcheck .
./go.sh build -o .browser/check ./test/browser
# its files are kept in memory: on a busy disk, saving can take longer than the check waits
exec docker run --rm --network none --tmpfs /tmp --user 0 --entrypoint /check \
  -v "$out/hullcheck":/hullcheck:ro -v "$out/check":/check:ro -v "${PICTURES:-$out/pictures}":/pictures \
  -e PICTURES="${PICTURES:+/pictures}" -e ONLY="${ONLY:-}" zenika/alpine-chrome:latest
