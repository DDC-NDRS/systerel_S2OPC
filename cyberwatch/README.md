# Dependency vulnerability scan
This directory holds the files that the CI uses to detect known vulnerabilities in the S2OPC external dependencies.
Concepts

- **SBOM** (Software Bill Of Materials): list of the third-party components of S2OPC with their versions, in CycloneDX format.
- **CVE** (Common Vulnerabilities and Exposures): public identifier of a vulnerability. It contains a name and a description.
- **PURL** (Package URL): identifier of a package in its ecosystem, Conan for S2OPC.
- **CPE** (Common Platform Enumeration): identifier of a product in the NVD (NIST Nation Vulnerability Database). It contains the vendor, the name and the version of the product.
- **VEX** (Vulnerability Exploitability eXchange): format to declare the status (not affected, affected, fixed, under investigation) of external dependency CVE with an associated predefined justification. VEX type documents can be used for filtering CVE.
- **OpenVEX**: implementation of simplified VEX format.

## Tools

- **Conan**: C/C++ package manager. Its lock file fixes the exact version of each dependency, sub-dependencies included.
- **Trivy**: generates the SBOM and scans it for CVEs.
- **Grype**: second CVE scanner, used because its vulnerability database differs from the Trivy one.
- **vexctl**: generates the VEX document in OpenVEX format.

The `cyberwatch` docker image provides these tools.

## Directory content

- `conanfile.py`: lists the S2OPC external dependencies used to generate the SBOM.
- `.add-cpe-sbom.py`: adds the CPE of each Conan dependency to the SBOM.
If a dependency is in neither the CPE list nor the list of dependencies without CPE, the script fails so that no CVE is silently missed. The CVEs of the dependencies without CPE must be followed through the vendor advisories.
- `vex-input.csv`: lists the CVEs to ignore because they do not apply to S2OPC.
Each entry gives the CVE, the package, the status, the justification and a comment that explains why the CVE does not apply.
- `generate_vex.sh`: converts `vex-input.csv` into the VEX document given to the scanners. It can also be run manually.
- `check_filtered.sh`: reports the ignored CVEs whose package version is no longer in the SBOM, so that obsolete entries can be removed. The script does not make the job fail.

## CI jobs

1. `generate_sbom` generates the SBOM from the Conan lock file, then adds the CPEs.
2. `scan_sbom` generates the VEX document, then runs both scanners on the SBOM.
The job fails if a HIGH or CRITICAL CVE remains that vex-input.csv does not ignore.
It also fails if vex-input.csv ignores CVEs of a package version that the SBOM does not contain.
3. `scan_repository` scans the whole repository for exposed secrets and vulnerabilities.

The first two jobs run when a file of this directory changes. All three jobs run when the `SCAN_SBOM` variable is set.

To ignore a new CVE, add an entry with its explanation comment to `vex-input.csv`.
