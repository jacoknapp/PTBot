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

# Resolve the compiler from one pinned index. Read only the build host's
# version rather than downloading image metadata for every architecture.
resolve_builder() {
  local repo=$1 builder child version
  builder=$(digest "$repo:latest") || return 1
  child=$(docker buildx imagetools inspect --raw "$repo@$builder" |
    jq -er '.manifests[] | select(.platform.os=="linux" and .platform.architecture=="amd64") | .digest') || return 1
  [[ "$child" =~ ^sha256:[a-f0-9]{64}$ ]] || return 1
  version=$(docker buildx imagetools inspect "$repo@$child" --format '{{json .Image}}' |
    jq -er '.config.Env[] | select(startswith("GOLANG_VERSION=")) | split("=")[1]') || return 1
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  printf 'go_image=%s@%s\ngo_version=%s\n' "$repo" "$builder" "$version"
}

resolve_builder docker.io/library/golang || resolve_builder mirror.gcr.io/library/golang
runtime=$(digest gcr.io/distroless/static:nonroot)
printf 'runtime_image=gcr.io/distroless/static@%s\n' "$runtime"
printf 'runtime_digest=%s\n' "$runtime"
