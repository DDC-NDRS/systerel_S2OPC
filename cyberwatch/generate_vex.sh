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
#  Generate an OpenVEX type file to use as an ignore file while scanning for CVE in dependencies.
#  Expectes a CSV input file.
#

set -euo pipefail

INPUT_FILE="cyberwatch/vex-input.csv"
VEX_FILE="vex.json"

first=true

# Check input file
if [[ ! -f "$INPUT_FILE" ]]; then
    echo "ERROR: Input file not found: $INPUT_FILE"
    exit 1
fi

# Prevent accidental reuse of an old VEX document
rm -f "$VEX_FILE"

while IFS=, read -r CVE PURL STATUS JUSTIFICATION; do

    # Skip comments and empty lines
    [[ "$CVE" =~ ^[[:space:]]*# ]] && continue
    [[ "$CVE" == "CVE" || -z "$CVE" ]] && continue

    echo "Processing $CVE ($PURL)"

    ARGS=(
        --product="$PURL"
        --vuln="$CVE"
        --status="$STATUS"
    )

    # Add justification if provided
    if [[ -n "$JUSTIFICATION" ]]; then
        ARGS+=(--justification="$JUSTIFICATION")
    fi

    if [[ "$first" == true ]]; then

        vexctl create "${ARGS[@]}" --file="$VEX_FILE"

        first=false

    else

        vexctl add --in-place "$VEX_FILE" "${ARGS[@]}"

    fi

done < "$INPUT_FILE"

if [[ "$first" == true ]]; then
    echo "No VEX statements generated"
    exit 1
fi

echo "VEX successfully generated: $VEX_FILE"

