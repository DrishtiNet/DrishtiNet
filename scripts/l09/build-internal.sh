#!/bin/bash
# [INPUT]: Accepts the Apple Silicon installer builder arguments.
# [OUTPUT]: Forwards arguments and returns the builder's exit status.
# [POS]: Preserves the documented L09 path for the installer builder.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

exec /bin/bash "$(dirname -- "${BASH_SOURCE[0]}")/../installer/build-internal.sh" "$@"
