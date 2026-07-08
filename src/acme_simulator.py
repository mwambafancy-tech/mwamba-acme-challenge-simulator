#!/usr/bin/env python3
import hashlib
from dataclasses import dataclass


def thumbprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass
class Challenge:
    domain: str
    token: str
    account_key_thumbprint: str

    @property
    def key_authorization(self):
        return f"{self.token}.{self.account_key_thumbprint}"

    @property
    def dns_value(self):
        return thumbprint(self.key_authorization)


def validate_http_01(challenge: Challenge, served_value: str) -> bool:
    return served_value == challenge.key_authorization


def validate_dns_01(challenge: Challenge, txt_value: str) -> bool:
    return txt_value == challenge.dns_value


def validate_tls_alpn_01(challenge: Challenge, cert_extension_value: str) -> bool:
    return cert_extension_value == challenge.dns_value


def main():
    account_thumbprint = thumbprint("mwamba-mutale-acme-account")
    challenge = Challenge(
        domain="pki.lab.local",
        token="sample-token-123",
        account_key_thumbprint=account_thumbprint,
    )

    print("ACME Challenge Simulation")
    print("=" * 28)
    print(f"Domain: {challenge.domain}")
    print(f"Token: {challenge.token}")
    print(f"Key Authorization: {challenge.key_authorization}")
    print(f"DNS TXT Value: {challenge.dns_value}")
    print()
    print("Validation Results")
    print("-" * 28)
    print(f"HTTP-01: {validate_http_01(challenge, challenge.key_authorization)}")
    print(f"DNS-01: {validate_dns_01(challenge, challenge.dns_value)}")
    print(f"TLS-ALPN-01: {validate_tls_alpn_01(challenge, challenge.dns_value)}")


if __name__ == "__main__":
    main()
