#!/bin/sh
# Checks the pages in a real browser, then builds the image. The other tests
# run inside the image build; a failing one stops it.
set -eu
cd "$(dirname "$0")"
test/browser.sh
docker build -t "${1:-hullcheck:local}" .
