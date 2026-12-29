#!/usr/bin/env bash
set -euo pipefail
# Ensures Burp Suite, Ollama, and the configured browser are open before an assessment.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec "${SCRIPT_DIR}/firecracker" ensure-services "$@"
