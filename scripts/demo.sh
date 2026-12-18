#!/bin/bash
# Run the full demo with assertions. Exits non-zero if any assertion fails.
source "$(dirname "$0")/common.sh"
exec "$pslips" demo "$@"
