
# NETHUNT

**Network Enumeration & Security Assessment Framework**

![Version](https://img.shields.io/badge/version-2.0.0-blue)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)
![Bash](https://img.shields.io/badge/Bash-Scripting-green)
![Python](https://img.shields.io/badge/Python-3-blue)
![License](https://img.shields.io/badge/license-MIT-green)

NETHUNT is an automated network enumeration and security
assessment framework developed using Bash and Python.

It combines network discovery, port enumeration, service
fingerprinting, online CVE lookup and protocol-specific
security checks into a single command-line workflow.

The framework is designed for penetration testing laboratories,
authorized security assessments and network security research.

## Features

- Automated host discovery
- TCP and UDP port enumeration
- Quick, standard and full scan profiles
- Service and version fingerprinting
- Application and platform CPE identification
- Real-time CVE lookup through the NVD API
- Service-specific Nmap NSE selection
- Integration with external enumeration tools
- Multiple targets and target-list support
- IP, hostname and HTTP(S) URL input
- Live terminal output
- HTML, JSON and TXT reporting
- Structured evidence preservation
- Timeout and API error handling
- Dry-run configuration validation

## Workflow

```mermaid
flowchart TD
    A[Target Input] --> B[Host Discovery]
    B --> C[Port Enumeration]
    C --> D[Service Fingerprinting]
    D --> E[Online CVE Lookup]
    E --> F[Deep Service Enumeration]
    F --> G[Final Summary]
    G --> H[HTML]
    G --> I[JSON]
    G --> J[TXT]
```

## Technology Stack

| Component | Technology |
|---|---|
| Core framework | Bash |
| Data processing | Python |
| Network enumeration | Nmap |
| Host discovery | Nmap, Fping |
| Vulnerability intelligence | NVD API |
| Service checks | Nmap NSE |
| Web fingerprinting | WhatWeb |
| SSH assessment | SSH-Audit |
| DNS enumeration | Dig |
| Data processing | JSON, XML, jq |
| Reporting | HTML, JSON, TXT |

## Installation

Recommended environment: Kali Linux.

```bash
git clone https://github.com/Dark-Devil-Lucifer/NETHUNT.git

cd NETHUNT

sudo apt update

sudo apt install -y \
    nmap \
    python3 \
    curl \
    jq \
    coreutils \
    fping \
    netcat-openbsd \
    whatweb \
    dnsutils

chmod +x nethunt.sh
```

Optional dependency:

```bash
sudo apt install -y ssh-audit
```

Missing optional tools are skipped during enumeration.

## Usage

Display available options:

```bash
bash nethunt.sh --help
```

Quick TCP assessment:

```bash
bash nethunt.sh -t 127.0.0.1 --quick --tcp
```

Generate all report formats:

```bash
sudo bash nethunt.sh -t 127.0.0.1 --quick --all
```

Full TCP port coverage:

```bash
bash nethunt.sh -t 127.0.0.1 --full --tcp --html
```

UDP enumeration:

```bash
sudo bash nethunt.sh -t 127.0.0.1 --quick --udp --json
```

Multiple targets:

```bash
bash nethunt.sh -t 127.0.0.1,::1 --quick --tcp --all
```

Target list:

```bash
bash nethunt.sh -l targets.txt --quick --tcp --all
```

URL input:

```bash
bash nethunt.sh -t http://127.0.0.1:80 --quick --tcp --html
```

Validate configuration without scanning:

```bash
bash nethunt.sh -t 127.0.0.1 --full --all --dry-run
```
## Screenshots

### Network Enumeration

![Enumeration](screenshots/02-enumeration.png)

### Online CVE Lookup

![CVE Lookup](screenshots/03-cve-lookup.png)

### Service Enumeration

![Service Checks](screenshots/04-service-checks.png)

### Assessment Report

![HTML Report](screenshots/05-html-report.png)

## Command-Line Options

| Option | Description |
|---|---|
| -t, --target | Specify one or multiple targets |
| -l, --list | Load targets from a text file |
| --quick | Quick scan profile |
| --full | Full port coverage |
| --tcp | TCP enumeration |
| --udp | UDP enumeration |
| --html | Generate HTML report |
| --json | Generate JSON report |
| --txt | Generate text report |
| --all | Generate all report formats |
| -o, --output | Custom output directory |
| --timeout | Per-scan timeout |
| --threads | Worker count; currently supports 1 |
| --dry-run | Validate configuration |
| --no-color | Disable framework terminal colors |
| -v, --verbose | Verbose logging |
| -V, --version | Display version |
| -h, --help | Display help |

## Scan Profiles

| Profile | TCP coverage | UDP coverage |
|---|---|---|
| Quick | Ports 1-1024 | 5 selected ports |
| Standard | Ports 1-1024 and additional ports | 14 selected ports |
| Full | Ports 1-65535 | Ports 1-65535 |

Full UDP enumeration can be time-consuming and may
require a longer scan timeout.

## Online Vulnerability Intelligence

NETHUNT queries the National Vulnerability Database
using detected application CPE identifiers.

The lookup engine supports:

- CVE identifier extraction
- Duplicate record removal
- API pagination
- Request rate limiting
- Retry handling
- Lookup status tracking

An NVD API key is optional.

Official API key registration:

https://nvd.nist.gov/developers/request-an-api-key

CVE associations are potential version matches and
must not be treated as confirmed vulnerabilities.

## Project Structure

```text
NETHUNT/
├── nethunt.sh
├── config/
│   └── settings.conf
├── modules/
│   ├── core.sh
│   ├── logger.sh
│   ├── discovery.sh
│   ├── portscan.sh
│   ├── parser.py
│   ├── fingerprint.py
│   └── inventory.sh
├── intelligence/
│   └── cve_lookup.py
├── database/
├── templates/
├── tests/
├── screenshots/
├── output/
├── logs/
├── README.md
├── LICENSE
└── .gitignore
```

The project also retains legacy offline intelligence
components from earlier development versions.

The current scan workflow does not require the offline
vulnerability database.

## Reports

Each target receives a separate evidence directory
and selected final reports.

```text
output/
└── nethunt_SESSION/
    ├── reports/
    │   └── summary.json
    └── target_1/
        ├── evidence/
        └── reports/
            ├── services.json
            ├── session.json
            ├── service_checks.json
            ├── nethunt_report.html
            ├── nethunt_report.json
            └── nethunt_report.txt
```

Final reports contain service fingerprints, potential CVE
associations, NSE results, external tool evidence and
assessment limitations.

## Testing

The framework has been tested on Kali Linux using
local services and automated module-level checks.

Validation covers:

- XML parsing
- Service fingerprinting
- Version normalization
- CPE extraction
- Online CVE lookup
- Service-specific script selection
- Evidence consolidation
- Report generation
- HTML escaping
- Error handling

Run the parser and fingerprinting regression tests:

```bash
bash tests/test_phase2.sh
bash tests/test_phase3.sh
```

## Current Limitations

- Online CVE lookup currently uses NVD.
- CVE matches require independent verification.
- Multiple targets are processed sequentially.
- URL input is converted to host and port information.
- URL paths are not preserved during service checks.
- Optional tools depend on local availability.
- Some legacy offline intelligence interfaces may differ
  from the current online workflow.

## Roadmap

- Additional vulnerability intelligence providers
- Improved vendor-specific applicability verification
- Expanded service enumeration integrations
- Parallel target processing
- Persistent online intelligence caching
- Improved cross-target reporting
- Additional automated integration tests

## Disclaimer

NETHUNT is intended exclusively for authorized security
assessments, educational environments and research.

Only use this framework against systems you own or
have explicit permission to assess.

The developer is not responsible for unauthorized use.

## Author

**Ajay Chouhan**

Cybersecurity | Penetration Testing | Security Research

- GitHub: https://github.com/Dark-Devil-Lucifer
- LinkedIn: https://linkedin.com/in/ajay-chouhan-0b66b6282

## License

Distributed under the MIT License.
