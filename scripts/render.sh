#!/usr/bin/env bash
# Shim: the engine is mgmt/lib/render.sh (it has to ship inside the mgmt bundle, which has no scripts/).
here=$(dirname "${BASH_SOURCE[0]}")
exec bash "$here/../mgmt/lib/render.sh" "$@"
