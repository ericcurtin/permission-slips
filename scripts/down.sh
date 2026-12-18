#!/bin/bash
# Stop everything the stack started and remove leftover sandboxes and demo containers.
source "$(dirname "$0")/common.sh"
exec "$pslips" stack down "$@"
