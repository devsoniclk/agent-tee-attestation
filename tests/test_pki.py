"""Certificate chain checks for Nitro and Apple App Attest evidence."""

import datetime
import hashlib

import pytest
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

from agent_tee_attestation.cbor import CBORDecoder
from agent_tee_attestation.engine import ConfidentialAttestationEngine
from agent_tee_attestation.fixtures import ConfidentialMockFixtureGenerator as Gen
from agent_tee_attestation.pki import (
    AWS_NITRO_ROOT_G1_PEM,
    AWS_NITRO_ROOT_G1_SHA256,
    ChainError,
    fingerprint,
    load_certificate,
    load_certificates,
    verify_chain,
)
from agent_tee_attestation.types import TEEPlatform

NOW = datetime.datetime.now(datetime.timezone.utc)


def _key():
    return ec.generate_private_key(ec.SECP384R1(), default_backend())


def _cert(name, key, issuer_name, issuer_key, ca=None, days=(-1, 30)):
    b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW + datetime.timedelta(days=days[0]))
        .not_valid_after(NOW + datetime.timedelta(days=days[1]))
    )
    if ca is not None:
        b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    return b.sign(issuer_key, hashes.SHA384(), default_backend())


@pytest.fixture
def chain():
    rk, ik, lk = _key(), _key(), _key()
    root = _cert("root", rk, "root", rk, ca=True)
    inter = _cert("inter", ik, "root", rk, ca=True)
    leaf = _cert("leaf", lk, "inter", ik)
    return root, inter, leaf, (rk, ik, lk)


@pytest.fixture
def pubkey_der():
    return Gen.generate_ephemeral_keypair()[1]


def test_pinned_aws_root_fingerprint():
    root = load_certificate(AWS_NITRO_ROOT_G1_PEM)
    assert fingerprint(root) == AWS_NITRO_ROOT_G1_SHA256
    assert root.subject.rfc4514_string() == "CN=aws.nitro-enclaves,OU=AWS,O=Amazon,C=US"
    engine = ConfidentialAttestationEngine()
    assert [fingerprint(c) for c in engine.trusted_nitro_roots] == [AWS_NITRO_ROOT_G1_SHA256]
    assert engine.trusted_apple_roots == []


def test_verify_chain_returns_path(chain):
    root, inter, leaf, _ = chain
    path = verify_chain(leaf, [inter], [root])
    assert path == [leaf, inter, root]


def test_verify_chain_ignores_unrelated_bundle_entries(chain):
    root, inter, leaf, _ = chain
    stray = _cert("stray", _key(), "stray", _key(), ca=True)
    assert verify_chain(leaf, [stray, root, inter], [root])[-1] == root


def test_verify_chain_needs_an_anchor(chain):
    root, inter, leaf, _ = chain
    with pytest.raises(ChainError, match="no trusted root"):
        verify_chain(leaf, [inter], [])


def test_verify_chain_rejects_untrusted_root(chain):
    root, inter, leaf, _ = chain
    other = _cert("root", _key(), "root", _key(), ca=True)  # same name, other key
    with pytest.raises(ChainError, match="no trusted issuer"):
        verify_chain(leaf, [inter, root], [other])


def test_verify_chain_rejects_missing_intermediate(chain):
    root, _inter, leaf, _ = chain
    with pytest.raises(ChainError, match="no trusted issuer"):
        verify_chain(leaf, [], [root])


def test_verify_chain_rejects_non_ca_issuer(chain):
    root, _inter, _leaf, (rk, ik, lk) = chain
    not_ca = _cert("inter", ik, "root", rk, ca=False)
    leaf = _cert("leaf", lk, "inter", ik)
    with pytest.raises(ChainError, match="not a CA"):
        verify_chain(leaf, [not_ca], [root])
    no_bc = _cert("inter", ik, "root", rk)
    with pytest.raises(ChainError, match="basicConstraints"):
        verify_chain(leaf, [no_bc], [root])


def test_verify_chain_checks_validity_dates(chain):
    root, inter, _leaf, (_rk, ik, lk) = chain
    expired = _cert("leaf", lk, "inter", ik, days=(-30, -1))
    with pytest.raises(ChainError, match="expired"):
        verify_chain(expired, [inter], [root])
    future = _cert("leaf", lk, "inter", ik, days=(1, 30))
    with pytest.raises(ChainError, match="not valid until"):
        verify_chain(future, [inter], [root])


def test_verify_chain_rejects_root_as_leaf(chain):
    root, _inter, _leaf, _ = chain
    with pytest.raises(ChainError, match="itself a root"):
        verify_chain(root, [], [root])


def test_load_certificates_splits_pem_bundles(chain):
    root, inter, _leaf, _ = chain
    bundle = root.public_bytes(serialization.Encoding.PEM) + inter.public_bytes(serialization.Encoding.PEM)
    loaded = load_certificates([bundle, inter.public_bytes(serialization.Encoding.DER)])
    assert [fingerprint(c) for c in loaded] == [fingerprint(root), fingerprint(inter), fingerprint(inter)]


# --------------------------------------------------------------------------
# AWS Nitro: a valid signature from an untrusted certificate is not enough
# --------------------------------------------------------------------------


def _forged_nitro(pubkey_der, issuer_cert=None, issuer_key=None, cabundle=None):
    """A Nitro document signed correctly by a leaf the caller controls."""
    leaf_key = _key()
    if issuer_cert is None:
        issuer_key = _key()
        issuer_cert = _cert("aws.nitro-enclaves", issuer_key, "aws.nitro-enclaves", issuer_key, ca=True)
    leaf = _cert("leaf", leaf_key, issuer_cert.subject.rfc4514_string()[3:], issuer_key)
    payload = Gen._encode_cbor(
        {
            "module_id": "forged",
            "timestamp": int(NOW.timestamp() * 1000),
            "digest": "SHA384",
            "pcrs": {0: b"\x33" * 48},
            "certificate": leaf.public_bytes(serialization.Encoding.DER),
            "cabundle": [issuer_cert.public_bytes(serialization.Encoding.DER)] if cabundle is None else cabundle,
            "user_data": hashlib.sha384(pubkey_der).digest(),
            "nonce": b"n",
        }
    )
    protected = Gen._encode_cbor({1: -35})
    r, s = decode_dss_signature(
        leaf_key.sign(Gen._create_cose_sig_structure(protected, payload), ec.ECDSA(hashes.SHA384()))
    )
    return Gen._encode_cbor([protected, {}, payload, r.to_bytes(48, "big") + s.to_bytes(48, "big")])


def _ids(report):
    return [f.id for f in report.findings]


def test_nitro_self_made_chain_rejected_by_default_engine(pubkey_der):
    # Before chain checks this document verified: its signature is valid for
    # the certificate it carries, which the attacker made.
    report = ConfidentialAttestationEngine().verify(
        _forged_nitro(pubkey_der), TEEPlatform.AWS_NITRO, ephemeral_pubkey_bytes=pubkey_der
    )
    assert report.valid_signature is False
    assert "TEE-014" in _ids(report)
    assert report.is_secure is False


def test_nitro_fixture_rejected_by_default_engine(pubkey_der):
    report = ConfidentialAttestationEngine().verify(
        Gen.create_aws_nitro_cose(ephemeral_pubkey_der=pubkey_der), TEEPlatform.AWS_NITRO
    )
    assert report.valid_signature is False
    assert "TEE-014" in _ids(report)


def test_nitro_fixture_accepted_with_fixture_root(pubkey_der):
    engine = ConfidentialAttestationEngine(**Gen.trusted_roots())
    report = engine.verify(
        Gen.create_aws_nitro_cose(ephemeral_pubkey_der=pubkey_der),
        TEEPlatform.AWS_NITRO,
        ephemeral_pubkey_bytes=pubkey_der,
    )
    assert report.valid_signature is True
    assert report.findings == []


def test_nitro_forged_leaf_rejected_even_with_trusted_root_in_bundle(pubkey_der):
    # Copying the trusted root into cabundle does not help a leaf that root
    # never signed.
    engine = ConfidentialAttestationEngine(**Gen.trusted_roots())
    trusted_root = Gen.trusted_roots()["trusted_nitro_roots"][0]
    doc = _forged_nitro(pubkey_der, cabundle=[trusted_root.public_bytes(serialization.Encoding.DER)])
    report = engine.verify(doc, TEEPlatform.AWS_NITRO)
    assert report.valid_signature is False
    assert "TEE-014" in _ids(report)


def test_nitro_cabundle_must_be_a_list(pubkey_der):
    doc = _forged_nitro(pubkey_der, cabundle=b"not a list")
    report = ConfidentialAttestationEngine().verify(doc, TEEPlatform.AWS_NITRO)
    assert report.valid_signature is False
    assert "TEE-014" in _ids(report)


# --------------------------------------------------------------------------
# Apple App Attest: the extension alone is not proof
# --------------------------------------------------------------------------


def test_apple_without_configured_root_not_verified(pubkey_der):
    att = Gen.create_apple_secure_enclave_attestation(ephemeral_pubkey_der=pubkey_der, counter=5)
    report = ConfidentialAttestationEngine().verify(
        att, TEEPlatform.APPLE_SECURE_ENCLAVE, ephemeral_pubkey_bytes=pubkey_der
    )
    assert report.valid_signature is False
    assert "TEE-014" in _ids(report)
    assert "no trusted root" in next(f.evidence for f in report.findings if f.id == "TEE-014")


def test_apple_fixture_accepted_with_fixture_root(pubkey_der):
    att = Gen.create_apple_secure_enclave_attestation(ephemeral_pubkey_der=pubkey_der, counter=5)
    report = ConfidentialAttestationEngine(**Gen.trusted_roots()).verify(
        att, TEEPlatform.APPLE_SECURE_ENCLAVE, ephemeral_pubkey_bytes=pubkey_der
    )
    assert report.valid_signature is True
    assert report.findings == []


def test_apple_cert_with_oid_from_other_ca_rejected(pubkey_der):
    # A self-issued credCert with the App Attest extension used to pass.
    k = _key()
    other_root = _cert("Other Root", k, "Other Root", k, ca=True)
    att = Gen.create_apple_secure_enclave_attestation(ephemeral_pubkey_der=pubkey_der, counter=5)
    engine = ConfidentialAttestationEngine(trusted_apple_roots=[other_root])
    report = engine.verify(att, TEEPlatform.APPLE_SECURE_ENCLAVE)
    assert report.valid_signature is False
    assert "TEE-014" in _ids(report)


def test_apple_parser_reads_x5c_and_legacy_credcert(pubkey_der):
    engine = ConfidentialAttestationEngine()
    att = Gen.create_apple_secure_enclave_attestation(ephemeral_pubkey_der=pubkey_der)
    parsed = engine.parse_apple_secure_enclave_attestation(att)
    assert parsed["cred_cert_der"] and len(parsed["intermediates_der"]) == 1

    obj = CBORDecoder(att).decode()
    legacy = Gen._encode_cbor(
        {"fmt": obj["fmt"], "attStmt": {"credCert": obj["attStmt"]["x5c"][0]}, "authData": obj["authData"]}
    )
    parsed_legacy = engine.parse_apple_secure_enclave_attestation(legacy)
    assert parsed_legacy["cred_cert_der"] == obj["attStmt"]["x5c"][0]
    assert parsed_legacy["intermediates_der"] == []
    # Without its intermediate the legacy credCert cannot reach the root.
    report = ConfidentialAttestationEngine(**Gen.trusted_roots()).verify(legacy, TEEPlatform.APPLE_SECURE_ENCLAVE)
    assert report.valid_signature is False
    assert "TEE-014" in _ids(report)


def _ca_with_path_len(name, key, issuer_name, issuer_key, path_length):
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - datetime.timedelta(days=1))
        .not_valid_after(NOW + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .sign(issuer_key, hashes.SHA384(), default_backend())
    )


def test_verify_chain_enforces_path_length_constraint():
    # inter may only issue end-entity certificates, so a CA it issued must
    # not be able to sign a leaf that chains to the root.
    rk, ik, sk, lk = _key(), _key(), _key(), _key()
    root = _cert("root", rk, "root", rk, ca=True)
    inter = _ca_with_path_len("inter", ik, "root", rk, path_length=0)
    sub = _cert("sub", sk, "inter", ik, ca=True)
    leaf = _cert("leaf", lk, "sub", sk)
    with pytest.raises(ChainError, match="allows 0 CA certificates"):
        verify_chain(leaf, [sub, inter], [root])


def test_verify_chain_accepts_path_within_length_constraint():
    rk, ik, sk, lk = _key(), _key(), _key(), _key()
    root = _cert("root", rk, "root", rk, ca=True)
    inter = _ca_with_path_len("inter", ik, "root", rk, path_length=1)
    sub = _ca_with_path_len("sub", sk, "inter", ik, path_length=0)
    leaf = _cert("leaf", lk, "sub", sk)
    assert verify_chain(leaf, [sub, inter], [root]) == [leaf, sub, inter, root]
