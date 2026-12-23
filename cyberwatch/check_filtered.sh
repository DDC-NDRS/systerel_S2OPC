#!/bin/bash

# Licensed to Systerel under one or more contributor license
# agreements. See the NOTICE file distributed with this work
# for additional information regarding copyright ownership.
# Systerel licenses this file to you under the Apache
# License, Version 2.0 (the "License"); you may not use this
# file except in compliance with the License. You may obtain
# a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

#
# Check that the packages of INPUT_FILE are in SBOM_FILE, to detect filters of CVEs of old package versions.
# Any error (missing file, invalid JSON) or old filter makes the script fail, so that the CI job fails too.
#

set -euo pipefail

INPUT_FILE="cyberwatch/vex-input.csv"
SBOM_FILE="cyberwatch/sbom-enriched.json"

# PURLs have the format pkg:type/name@version: keep name@version.
# The commands run in command substitutions because the shell ignores errors of a process substitution.
sbom_list=$(jq -r '.components[].purl | strings | split("/")[1]' "$SBOM_FILE")
vex_list=$(awk -F',' '$2 ~ /pkg:/ {split($2, p, "/"); print p[2]}' "$INPUT_FILE")

mapfile -t sbom_packages < <(sort -u <<< "$sbom_list")
mapfile -t vex_packages < <(sort -u <<< "$vex_list")

old_packages=()
for package in "${vex_packages[@]}"; do
    if [[ -n "$package" && " ${sbom_packages[*]} " != *" $package "* ]]; then
        old_packages+=("$package")
    fi
done

if [[ ${#old_packages[@]} -gt 0 ]]; then
    echo "ERROR: $INPUT_FILE filters CVEs of packages that are not in $SBOM_FILE (old versions?):"
    printf '%s\n' "${old_packages[@]}"
    exit 1
fi
