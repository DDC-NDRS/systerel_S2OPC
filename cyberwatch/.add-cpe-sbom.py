#!/usr/bin/env python3
# -*- coding: utf-8 -*-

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
# Add to the Conan components of a CycloneDX SBOM the CPEs (Common Platform Enumeration) of their NVD entries,
# so that grype finds the CVEs of the C dependencies (trivy finds CVEs from package URLs only).
#
# Usage: .add-cpe-sbom.py [INPUT [OUTPUT]]
#   INPUT   SBOM produced by trivy (default: cyberwatch/sbom.json)
#   OUTPUT  enriched SBOM (default: cyberwatch/sbom-enriched.json), written even if a component has an error
# The default paths are relative to the current directory, which is the repository root in the CI.
#
# Exit code:
#   0  success
#   1  a Conan component is in none of CPE_MAPPING, NO_CPE and IGNORED_CPE, or has no version,
#      or the input file cannot be read or parsed
#

import json
import string
import sys


# Conan package name -> list of (vendor, product) of its NVD CPEs.
# A package needs several CPEs when NVD registers its CVEs under several names (e.g. deprecated vendor).
CPE_MAPPING = {
    # S2OPC library dependencies
    "gcc": [("gnu", "gcc")],
    "binutils": [("gnu", "binutils")],
    "make": [("gnu", "make")],
    "mbedtls": [("trustedfirmware", "mbed_tls"), ("arm", "mbed_tls")],
    "cmake": [("cmake_project", "cmake")],
    "doxygen": [("doxygen", "doxygen")],
    "expat": [("libexpat_project", "libexpat")],
    "paho-mqtt-c": [("eclipse", "paho_mqtt_c/c++_client")],

    # Sub dependencies

    # gmp, mpfr: libraries required to build gcc
    "gmp": [("gmplib", "gmp")],

    # Build requirement of the binutils and doxygen recipes
    "bison": [("gnu", "bison")],

   # Build requirement of the libtool and subunit recipes
    "automake": [("gnu", "automake")],

    # Build requirement of the binutils, bison, doxygen and gcc recipes
    "flex": [("flex_project", "flex")],

    # Build requirement of the subunit recipe
    "libtool": [("gnu", "libtool")],

    # The NVD vendor is "mpfr", the product "gnu_mpfr"
    "mpfr": [("mpfr", "gnu_mpfr")],

    # Required by paho-mqtt-c (TLS support)
    "openssl": [("openssl", "openssl")],

    # Build requirement of the subunit recipe
    "pkgconf": [("pkgconf", "pkgconf")],

    # Search engine required by doxygen
    "xapian-core": [("xapian", "xapian-core")],

    # Required by binutils, doxygen, gcc, openssl, paho-mqtt-c and xapian-core
    "zlib": [("zlib", "zlib")],
}

# Conan packages without entry in the NVD CPE dictionary (checked 2026-10-22):
# their vulnerabilities must be followed through the vendor advisories.
NO_CPE = {
    "cyclone_common",
    "cyclone_crypto",
    "libcheck",
    # Build requirement of the automake, libtool and subunit recipes
    "autoconf",
    # Test framework required by the libcheck and subunit recipes
    "cppunit",
    # config.guess and config.sub scripts, build requirement of flex and libtool
    "gnu-config",
    # isl, mpc: libraries required to build gcc
    "isl",
    # Required by doxygen
    "libiconv",
    # Build requirement of most autotools based recipes (bison, flex, gcc, ...)
    "m4",
    # meson, ninja: build system of the pkgconf recipe
    "meson",
    "mpc",
    "ninja",
    # Test protocol library required by libcheck
    "subunit"
}

IGNORED_CPE = {
    # The util-linux-libuuid library is a sub dependency of doxygen which is not included in S2OPC at compilation
    # It is only used to generate documentation at delivery time
    "util-linux-libuuid"
}

# Prefix of the purl of the components produced by trivy from conan.lock.
CONAN_PURL_PREFIX = "pkg:conan/"

# CycloneDX allows one "cpe" per component, so the next CPEs go to properties with this name.
# Syft decodes them when grype reads the SBOM, so grype matches every CPE of the component.
SYFT_CPE_PROPERTY = "syft:cpe23"

# Characters left unquoted in a CPE 2.3 formatted string attribute. Any other
# character must be preceded by a backslash (e.g. "c++" -> "c\+\+").
CPE_UNQUOTED_CHARS = set(string.ascii_letters + string.digits + "_-.")


def cpe_escape(value):
    """Quote the special characters of a CPE 2.3 formatted string attribute (NISTIR 7695)."""
    return "".join(c if c in CPE_UNQUOTED_CHARS else "\\" + c for c in value)


def main(argv):
    input_path = argv[1] if len(argv) > 1 else "cyberwatch/sbom.json"
    output_path = argv[2] if len(argv) > 2 else "cyberwatch/sbom-enriched.json"

    with open(input_path, encoding="utf-8") as f:
        sbom = json.load(f)

    # Errors are collected to report all the uncovered components in one run
    errors = []
    for comp in sbom.get("components", []):
        if not comp.get("purl", "").startswith(CONAN_PURL_PREFIX):
            continue
        name = comp.get("name")
        version = comp.get("version")

        if name in NO_CPE or name in IGNORED_CPE:
            continue
        # A missing CPE would silently hide the CVEs of the package: fail instead
        if name not in CPE_MAPPING:
            errors.append(f"{name}: unknown Conan package, add it to CPE_MAPPING or NO_CPE")
            continue
        # Without version, grype cannot tell which CVEs apply
        if not version:
            errors.append(f"{name}: no version in the SBOM")
            continue

        cpes = [
            f"cpe:2.3:a:{cpe_escape(vendor)}:{cpe_escape(product)}:{cpe_escape(version)}:*:*:*:*:*:*:*"
            for vendor, product in CPE_MAPPING[name]
        ]
        # trivy may already set a CPE: CPE_MAPPING prevails, but the change is traced
        if comp.get("cpe", cpes[0]) != cpes[0]:
            print(f"{name}: replacing CPE {comp['cpe']} with {cpes[0]}")
        comp["cpe"] = cpes[0]
        # Previous CPE properties are replaced so that a second run does not duplicate them
        properties = [p for p in comp.get("properties", []) if p.get("name") != SYFT_CPE_PROPERTY]
        properties += [{"name": SYFT_CPE_PROPERTY, "value": cpe} for cpe in cpes[1:]]
        if properties:
            comp["properties"] = properties

    # Write output file
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2)

    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    return 1 if errors else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
