"""Free domain verification: a DNS TXT record or a well-known HTTPS file.

Same idea Let's Encrypt and Google Search Console use to prove domain ownership
before acting on a domain -- no paid service, no account with us. GateCrash never
contacts the domain on its own until this challenge has passed.
"""
from __future__ import annotations

import json
import secrets
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

TTL_SECONDS = 24 * 60 * 60            # a verification is good for 24 hours, then must be redone
STORE_PATH = Path("verified_domains.json")
LABEL = "_gatecrash-challenge"        # DNS record name: _gatecrash-challenge.<domain>
WELL_KNOWN = "/.well-known/gatecrash-verify.txt"


class VerificationError(Exception):
    """The domain does not (yet) prove ownership."""


@dataclass(frozen=True)
class Challenge:
    domain: str
    token: str

    def dns_instructions(self) -> str:
        return (f"Add a DNS TXT record:\n"
                f"  name:  {LABEL}.{self.domain}\n"
                f"  value: {self.token}")

    def http_instructions(self) -> str:
        return (f"Or host a file at:\n"
                f"  https://{self.domain}{WELL_KNOWN}\n"
                f"  content: {self.token}")


def start(domain: str) -> Challenge:
    """Make a fresh, random challenge. Nothing is checked yet; print the
    instructions and run `check` once the DNS record or file is in place."""
    return Challenge(domain=domain, token=secrets.token_hex(16))


def _dns_txt_records(domain: str) -> list[str]:
    try:
        import dns.resolver  # dnspython; optional extra: pip install "gatecrash[live]"
    except ImportError as e:
        raise VerificationError('DNS check needs: pip install "gatecrash[live]"') from e
    try:
        answer = dns.resolver.resolve(f"{LABEL}.{domain}", "TXT")
    except Exception as e:
        raise VerificationError(f"no TXT record found at {LABEL}.{domain}: {e}") from e
    return [b"".join(r.strings).decode() for r in answer]


def _http_file(domain: str) -> str:
    url = f"https://{domain}{WELL_KNOWN}"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            return resp.read().decode().strip()
    except Exception as e:
        raise VerificationError(f"could not fetch {url}: {e}") from e


def check(challenge: Challenge, method: str) -> None:
    """Raise VerificationError, or return quietly if the challenge is proven."""
    if method == "dns":
        if challenge.token not in _dns_txt_records(challenge.domain):
            raise VerificationError(f"TXT record at {LABEL}.{challenge.domain} does not match")
    elif method == "http":
        if _http_file(challenge.domain) != challenge.token:
            raise VerificationError(f"file at {challenge.domain}{WELL_KNOWN} does not match")
    else:
        raise ValueError(f"unknown method {method!r}")


class Store:
    """Local record of domains that passed a challenge, each with an expiry.
    Lives in the current folder (like results/) -- never shared, never a server."""

    def __init__(self, path: Path = STORE_PATH):
        self.path = path
        self.data: dict[str, dict] = json.loads(path.read_text()) if path.exists() else {}

    def mark_verified(self, domain: str, method: str) -> None:
        self.data[domain] = {"verified_at": time.time(), "expires_at": time.time() + TTL_SECONDS, "method": method}
        self.path.write_text(json.dumps(self.data, indent=2))

    def is_verified(self, domain: str) -> bool:
        record = self.data.get(domain)
        return bool(record and record["expires_at"] > time.time())

    def require(self, domain: str) -> None:
        if not self.is_verified(domain):
            raise VerificationError(
                f"{domain} is not verified, or the verification expired (24h limit). "
                f"Run: gatecrash verify start {domain}")
