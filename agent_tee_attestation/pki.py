"""X.509 certificate path checks for Nitro and Apple App Attest evidence.

A signature made by a document's own leaf certificate proves nothing until
that certificate is shown to chain to a root the verifier already trusts:
anyone can mint a key, a certificate and a matching signature. This module
builds that path and checks every link.
"""

from __future__ import annotations

import datetime
from typing import Iterable, List, Optional, Sequence, Union

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

CertLike = Union[bytes, str, x509.Certificate]

# AWS Nitro Enclaves Root G1, as published by AWS at
# https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip
# SHA-256 fingerprint 641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b
AWS_NITRO_ROOT_G1_PEM = b"""-----BEGIN CERTIFICATE-----
MIICETCCAZagAwIBAgIRAPkxdWgbkK/hHUbMtOTn+FYwCgYIKoZIzj0EAwMwSTEL
MAkGA1UEBhMCVVMxDzANBgNVBAoMBkFtYXpvbjEMMAoGA1UECwwDQVdTMRswGQYD
VQQDDBJhd3Mubml0cm8tZW5jbGF2ZXMwHhcNMTkxMDI4MTMyODA1WhcNNDkxMDI4
MTQyODA1WjBJMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGQW1hem9uMQwwCgYDVQQL
DANBV1MxGzAZBgNVBAMMEmF3cy5uaXRyby1lbmNsYXZlczB2MBAGByqGSM49AgEG
BSuBBAAiA2IABPwCVOumCMHzaHDimtqQvkY4MpJzbolL//Zy2YlES1BR5TSksfbb
48C8WBoyt7F2Bw7eEtaaP+ohG2bnUs990d0JX28TcPQXCEPZ3BABIeTPYwEoCWZE
h8l5YoQwTcU/9KNCMEAwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUkCW1DdkF
R+eWw5b6cp3PmanfS5YwDgYDVR0PAQH/BAQDAgGGMAoGCCqGSM49BAMDA2kAMGYC
MQCjfy+Rocm9Xue4YnwWmNJVA44fA0P5W2OpYow9OYCVRaEevL8uO1XYru5xtMPW
rfMCMQCi85sWBbJwKKXdS6BptQFuZbT73o/gBh1qUxl/nNr12UO8Yfwr6wPLb+6N
IwLz3/Y=
-----END CERTIFICATE-----
"""
AWS_NITRO_ROOT_G1_SHA256 = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"

MAX_CHAIN_LENGTH = 8


class ChainError(ValueError):
    """The certificate path could not be built or a link failed a check."""


def load_certificate(cert: CertLike) -> x509.Certificate:
    """Load a certificate given as DER bytes, PEM bytes or text, or an object."""
    if isinstance(cert, x509.Certificate):
        return cert
    if isinstance(cert, str):
        cert = cert.encode("ascii")
    if not isinstance(cert, (bytes, bytearray)):
        raise ChainError(f"certificate must be bytes, text or x509.Certificate, not {type(cert).__name__}")
    data = bytes(cert)
    if b"-----BEGIN CERTIFICATE-----" in data:
        return x509.load_pem_x509_certificate(data, default_backend())
    return x509.load_der_x509_certificate(data, default_backend())


def load_certificates(certs: Optional[Iterable[CertLike]]) -> List[x509.Certificate]:
    """Load several certificates; a PEM blob may hold more than one."""
    out: List[x509.Certificate] = []
    for item in certs or []:
        if isinstance(item, (bytes, bytearray, str)):
            raw = item.encode("ascii") if isinstance(item, str) else bytes(item)
            if raw.count(b"-----BEGIN CERTIFICATE-----") > 1:
                for block in raw.split(b"-----END CERTIFICATE-----")[:-1]:
                    out.append(load_certificate(block + b"-----END CERTIFICATE-----\n"))
                continue
        out.append(load_certificate(item))
    return out


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _validity(cert: x509.Certificate):
    before = getattr(cert, "not_valid_before_utc", None)
    after = getattr(cert, "not_valid_after_utc", None)
    if before is None:  # cryptography < 42 returns naive UTC datetimes
        before = cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
        after = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return before, after


def _name(cert: x509.Certificate) -> str:
    return cert.subject.rfc4514_string() or fingerprint(cert)[:16]


def _check_time(cert: x509.Certificate, at: datetime.datetime) -> None:
    before, after = _validity(cert)
    if at < before:
        raise ChainError(f"certificate {_name(cert)} is not valid until {before.isoformat()}")
    if at > after:
        raise ChainError(f"certificate {_name(cert)} expired at {after.isoformat()}")


def _signed_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    """True when issuer's key made cert's signature."""
    if cert.issuer != issuer.subject:
        return False
    key = issuer.public_key()
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
        elif isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes)
        else:
            return False
    except Exception:
        return False
    return True


def _require_ca(cert: x509.Certificate, cas_below: int) -> None:
    """Check that cert may issue a path with ``cas_below`` CA certificates under it."""
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        raise ChainError(f"issuing certificate {_name(cert)} has no basicConstraints extension") from None
    if not bc.ca:
        raise ChainError(f"issuing certificate {_name(cert)} is not a CA")
    # RFC 5280 section 4.2.1.9: pathLenConstraint caps how many CA
    # certificates may follow this one in the path, the leaf not counted.
    if bc.path_length is not None and cas_below > bc.path_length:
        raise ChainError(
            f"issuing certificate {_name(cert)} allows {bc.path_length} CA certificates below it, "
            f"the path has {cas_below}"
        )


def verify_chain(
    leaf: x509.Certificate,
    intermediates: Sequence[x509.Certificate],
    trust_anchors: Sequence[x509.Certificate],
    at: Optional[datetime.datetime] = None,
) -> List[x509.Certificate]:
    """Check that leaf chains through intermediates to one of trust_anchors.

    Every certificate on the path must be valid at ``at`` (default: now),
    each issuer must be a CA whose path length limit the path respects, and
    every signature must verify. Returns the
    path from leaf to anchor. Raises ChainError otherwise.
    """
    if not trust_anchors:
        raise ChainError("no trusted root certificate is configured")
    at = at or datetime.datetime.now(datetime.timezone.utc)
    anchor_prints = {fingerprint(a) for a in trust_anchors}
    if fingerprint(leaf) in anchor_prints:
        raise ChainError("the signing certificate is itself a root, not an issued leaf")

    path = [leaf]
    current = leaf
    _check_time(current, at)
    used = {fingerprint(leaf)}
    for _ in range(MAX_CHAIN_LENGTH):
        anchor = next((a for a in trust_anchors if _signed_by(current, a)), None)
        if anchor is not None:
            _check_time(anchor, at)
            path.append(anchor)
            return path
        issuer = next(
            (
                c
                for c in intermediates
                if fingerprint(c) not in used and fingerprint(c) not in anchor_prints and _signed_by(current, c)
            ),
            None,
        )
        if issuer is None:
            raise ChainError(
                f"no trusted issuer found for {_name(current)} (issuer {current.issuer.rfc4514_string()})"
            )
        # Everything on the path so far except the leaf is a CA below issuer.
        _require_ca(issuer, cas_below=len(path) - 1)
        _check_time(issuer, at)
        used.add(fingerprint(issuer))
        path.append(issuer)
        current = issuer
    raise ChainError("certificate chain is too long")
