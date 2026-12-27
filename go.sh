#!/bin/sh
# Runs Go in a container, so it does not have to be installed. HULLCHECK_DEV=<folder>
# keeps downloads and build files there instead of in Docker's storage.
d=${HULLCHECK_DEV:+$HULLCHECK_DEV/}
exec docker run --rm -v "$PWD":/src -v "${d:-hullcheck-}gocache":/go -v "${d:-hullcheck-}buildcache":/root/.cache -w /src golang:1.26-alpine go "$@"
