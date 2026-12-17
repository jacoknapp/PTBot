#!/usr/bin/env bash
# Select official stable channels, then use only immutable image references.
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  sudo apt-get update -y >&2
  sudo apt-get install -y jq >&2
fi
digest() {
  local value
  value=$(docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}')
  [[ "$value" =~ ^sha256:[a-f0-9]{64}$ ]] || return 1
  printf '%s\n' "$value"
}

builder=$(digest golang:latest)
runtime=$(digest gcr.io/distroless/static:nonroot)
version=$(docker buildx imagetools inspect "golang@$builder" --format '{{json .Image}}' |
  jq -er '.["linux/amd64"].config.Env[] | select(startswith("GOLANG_VERSION=")) | split("=")[1]')
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
printf 'go_image=golang@%s\n' "$builder"
printf 'go_version=%s\n' "$version"
printf 'runtime_image=gcr.io/distroless/static@%s\n' "$runtime"
printf 'runtime_digest=%s\n' "$runtime"
