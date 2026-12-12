#!/usr/bin/env bash
set -euo pipefail
runtime="${HOME}/.local/libexec/acedia"
source "${runtime}/graphics-env.sh"
if [ -z "${VK_ICD_FILENAMES:-}" ] && [ -e /run/opengl-driver/share/vulkan/icd.d/nvidia_icd.json ]; then
  export VK_ICD_FILENAMES=/run/opengl-driver/share/vulkan/icd.d/nvidia_icd.json
fi
exec "${runtime}/acedia-bin" "$@"
