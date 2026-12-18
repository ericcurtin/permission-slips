#!/bin/bash
# Bring the stack up: OpenShell gateway (docker driver), llmman, mock services, OpenClaw instance.
source "$(dirname "$0")/common.sh"
exec "$pslips" stack up "$@"
