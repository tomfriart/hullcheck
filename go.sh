#!/bin/sh
# Go runs in a container: the Unraid host has no Go.
exec docker run --rm -v "$PWD":/src -v hullcheck-gocache:/go -v hullcheck-buildcache:/root/.cache -w /src golang:1.26-alpine go "$@"
