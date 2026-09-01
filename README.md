# Subdomain Enumerator

A threaded subdomain discovery tool that performs DNS resolution, probes HTTP
and HTTPS, and fingerprints common web technologies using headers, HTML, and
cookies.

> Use this tool only on domains you own or have explicit permission to test.

## Requirements

- Python 3.10 or newer
- Dependencies listed in `requirements.txt`

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows, activate the environment with `.venv\\Scripts\\activate`.

## Usage

```bash
python sub-scanner.py --domain example.com --wordlist wordlists/mini-wordlist.txt --threads 20
```

Run `python sub-scanner.py --help` to see all options.

