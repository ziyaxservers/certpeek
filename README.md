# certpeek

Inspect TLS certificates and warn before they expire.

## Features

- subject/issuer/SAN, validity window, days remaining
- hostname-match, expiry threshold and not-yet-valid checks
- accepts `host`, `host:port` and `[ipv6]:port` targets
- scan many hosts in parallel; CI exit code; stdlib ssl only (no pyOpenSSL)

## Usage

```
    python certpeek.py github.com
    python certpeek.py host1:443 host2 -w 14
    python certpeek.py "[2606:4700::1111]:443"
    python certpeek.py example.com -j
```

Run `python certpeek.py -h` for all options.

## Requirements

Python 3.9+ and the standard library only (no third-party packages).
Running the tests needs `pytest` (`pip install pytest`).

## Tests

```
    python -m pytest -q
```

CI runs the suite on Python 3.9, 3.11 and 3.13 for every push and pull request.

## Scope / ethics

This is a security tool. Only use it against systems you own or are explicitly
authorised to test.

## Credits & license

Reworked from [h4r5h1t/CertCheck](https://github.com/h4r5h1t/CertCheck) by Harshit Raj Singh,
used under the MIT License. The original license text is kept in `LICENSE`.
This reworked version is a substantial rewrite; significant new code is
Copyright (c) 2026 and released under the same MIT License.
