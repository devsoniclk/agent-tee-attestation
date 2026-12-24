#!/usr/bin/env python3
"""
Confidential Mock Fixture Generator
Generates mathematically and structurally valid synthetic attestation quotes and proofs
for Intel TDX, AMD SEV-SNP, AWS Nitro Enclaves, Apple Secure Enclave, NIZK proofs,
and memory scrubbing verification.
"""

import datetime
import hashlib
import os
import struct
import time
from typing import Any, Dict, Tuple

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID


class ConfidentialMockFixtureGenerator:
    """Generates synthetic TEE quotes, certificates, and NIZK proofs."""

    APPLE_ATTEST_OID = x509.ObjectIdentifier("1.2.840.113635.100.8.2")

    # Test-only roots, made once per process. Fixture evidence chains to these,
    # never to a real vendor root, so a default engine rejects it; use
    # trusted_roots() to build an engine that accepts fixtures.
    _test_roots: Dict[str, Tuple[ec.EllipticCurvePrivateKey, x509.Certificate]] = {}

    @staticmethod
    def _make_ca(
        name: str,
        key: ec.EllipticCurvePrivateKey,
        issuer_name: str,
        issuer_key: ec.EllipticCurvePrivateKey,
        hash_alg,
    ) -> x509.Certificate:
        now = datetime.datetime.now(datetime.timezone.utc)
        return (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(issuer_key, hash_alg, default_backend())
        )

    @classmethod
    def _test_root(cls, platform: str) -> Tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
        if platform not in cls._test_roots:
            if platform == "nitro":
                key = ec.generate_private_key(ec.SECP384R1(), default_backend())
                name, alg = "test.nitro-enclaves.root", hashes.SHA384()
            else:
                key = ec.generate_private_key(ec.SECP384R1(), default_backend())
                name, alg = "Test App Attestation Root CA", hashes.SHA384()
            cls._test_roots[platform] = (key, cls._make_ca(name, key, name, key, alg))
        return cls._test_roots[platform]

    @classmethod
    def trusted_roots(cls) -> Dict[str, list]:
        """Keyword arguments for an engine that trusts the fixture roots.

        ConfidentialAttestationEngine(**ConfidentialMockFixtureGenerator.trusted_roots())
        """
        return {
            "trusted_nitro_roots": [cls._test_root("nitro")[1]],
            "trusted_apple_roots": [cls._test_root("apple")[1]],
        }

    @staticmethod
    def generate_ephemeral_keypair() -> Tuple[ec.EllipticCurvePrivateKey, bytes, bytes]:
        privkey = ec.generate_private_key(ec.SECP384R1(), default_backend())
        pubkey = privkey.public_key()
        pubkey_der = pubkey.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        pubkey_pem = pubkey.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return privkey, pubkey_der, pubkey_pem

    # -------------------------------------------------------------------------
    # 1. Intel TDX Fixtures
    # -------------------------------------------------------------------------
    @staticmethod
    def create_intel_tdx_quote(
        ephemeral_pubkey_der: bytes,
        debug_mode: bool = False,
        mrtd_hex: str = "11" * 48,
        rtmr0_hex: str = "01" * 48,
        tampered_key_hash: bool = False,
    ) -> bytes:
        version = 4
        att_key_type = 2
        tee_type = 0x00000081
        reserved = 0
        qe_vendor_id = bytes.fromhex("939a7233f79c4ca9940a0dbd83ac7723")
        user_data = b"\x00" * 20

        header = struct.pack("<HHII", version, att_key_type, tee_type, reserved) + qe_vendor_id + user_data

        tee_tcb_svn = b"\x02" * 16
        mrseam = b"\xaa" * 48
        mrsignerseam = b"\xbb" * 48
        seam_attributes = 0
        td_attributes = 1 if debug_mode else 0
        xfam = 0
        mrtd = bytes.fromhex(mrtd_hex)
        mrconfigid = b"\xcc" * 48
        mrowner = b"\xdd" * 48
        mrownerconfigid = b"\xee" * 48
        rtmr0 = bytes.fromhex(rtmr0_hex)
        rtmr1 = b"\x02" * 48
        rtmr2 = b"\x03" * 48
        rtmr3 = b"\x04" * 48

        if tampered_key_hash:
            report_data = hashlib.sha256(b"tampered_key").digest() + b"\x00" * 32
        else:
            report_data = hashlib.sha256(ephemeral_pubkey_der).digest() + b"\x00" * 32

        body = (
            tee_tcb_svn
            + mrseam
            + mrsignerseam
            + struct.pack("<Q", seam_attributes)
            + struct.pack("<Q", td_attributes)
            + struct.pack("<Q", xfam)
            + mrtd
            + mrconfigid
            + mrowner
            + mrownerconfigid
            + rtmr0
            + rtmr1
            + rtmr2
            + rtmr3
            + report_data
        )

        sig_len = struct.pack("<I", 0)
        return header + body + sig_len

    # -------------------------------------------------------------------------
    # 2. AMD SEV-SNP Fixtures
    # -------------------------------------------------------------------------
    @staticmethod
    def create_amd_sev_snp_report(
        ephemeral_pubkey_der: bytes,
        debug_mode: bool = False,
        migration_allowed: bool = False,
        measurement_hex: str = "22" * 48,
        tampered_key_hash: bool = False,
    ) -> bytes:
        version = 2
        guest_svn = 1
        policy = 0
        if debug_mode:
            policy |= 1 << 19
        if migration_allowed:
            policy |= 1 << 18

        family_id = b"\x01" * 16
        image_id = b"\x02" * 16
        vmpl = 0
        sig_algo = 1
        platform_version = 0x0102030405060708
        platform_info = 1
        flags = 0
        reserved_head = b"\x00" * 4

        header = (
            struct.pack("<II", version, guest_svn)
            + struct.pack("<Q", policy)
            + family_id
            + image_id
            + struct.pack("<II", vmpl, sig_algo)
            + struct.pack("<Q", platform_version)
            + struct.pack("<Q", platform_info)
            + struct.pack("<I", flags)
            + reserved_head
        )

        if tampered_key_hash:
            report_data = hashlib.sha384(b"tampered_key").digest() + b"\x00" * 16
        else:
            report_data = hashlib.sha384(ephemeral_pubkey_der).digest() + b"\x00" * 16

        measurement = bytes.fromhex(measurement_hex)
        host_data = b"\x00" * 32
        id_key_digest = b"\x00" * 48
        author_key_digest = b"\x00" * 48
        report_id = b"\x55" * 32
        report_id_ma = b"\xff" * 32
        reported_tcb = 0x0001000200030004
        reserved_mid = b"\x00" * 24
        chip_id = b"\x99" * 64
        committed_tcb = 0x0001000200030004
        current_build = 1
        current_minor = 2
        current_major = 1
        reserved_ver = 0
        committed_build = 1
        committed_minor = 2
        committed_major = 1
        reserved_com = 0
        launch_tcb = 0x0001000200030004
        reserved_pad = b"\x00" * 168

        mid = (
            report_data
            + measurement
            + host_data
            + id_key_digest
            + author_key_digest
            + report_id
            + report_id_ma
            + struct.pack("<Q", reported_tcb)
            + reserved_mid
            + chip_id
            + struct.pack("<Q", committed_tcb)
            + struct.pack("<BBBB", current_build, current_minor, current_major, reserved_ver)
            + struct.pack("<BBBB", committed_build, committed_minor, committed_major, reserved_com)
            + struct.pack("<Q", launch_tcb)
            + reserved_pad
        )

        sig = b"\x77" * 72 + b"\x88" * 72 + b"\x00" * 368
        report = header + mid + sig
        assert len(report) == 1184
        return report

    # -------------------------------------------------------------------------
    # 3. AWS Nitro Enclaves Fixtures
    # -------------------------------------------------------------------------
    @classmethod
    def create_aws_nitro_cose(
        cls,
        ephemeral_pubkey_der: bytes,
        pcr0_hex: str = "33" * 48,
        nonce: bytes = b"test_nitro_nonce",
        age_seconds_offset: float = 0.0,
        tampered_signature: bool = False,
        tampered_key_hash: bool = False,
        timestamp_ms: Any = None,
    ) -> bytes:
        root_key, root_cert = cls._test_root("nitro")
        leaf_key = ec.generate_private_key(ec.SECP384R1(), default_backend())

        now = datetime.datetime.now(datetime.timezone.utc)
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "aws.nitro-enclaves.leaf")]))
            .issuer_name(root_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .sign(root_key, hashes.SHA384(), default_backend())
        )
        leaf_cert_der = leaf_cert.public_bytes(serialization.Encoding.DER)

        if timestamp_ms is None:
            timestamp_ms = int((time.time() - age_seconds_offset) * 1000)
        user_data = (
            hashlib.sha384(b"tampered_key").digest()
            if tampered_key_hash
            else hashlib.sha384(ephemeral_pubkey_der).digest()
        )

        payload_dict = {
            "module_id": "aws-nitro-enclave-01",
            "timestamp": timestamp_ms,
            "digest": "SHA384",
            "pcrs": {0: bytes.fromhex(pcr0_hex), 1: b"\x11" * 48, 2: b"\x22" * 48},
            "certificate": leaf_cert_der,
            # Like a real document: the root first, then any intermediates.
            "cabundle": [root_cert.public_bytes(serialization.Encoding.DER)],
            "user_data": user_data,
            "nonce": nonce,
        }

        payload_bytes = cls._encode_cbor(payload_dict)
        protected_header_bytes = cls._encode_cbor({1: -35})

        sig_structure = cls._create_cose_sig_structure(protected_header_bytes, payload_bytes)
        if tampered_signature:
            signature = b"\x00" * 96
        else:
            # COSE (RFC 8152 section 8.1) carries ECDSA signatures as r || s,
            # 48 bytes each for P-384, the way the Nitro secure module emits them.
            r, s = decode_dss_signature(leaf_key.sign(sig_structure, ec.ECDSA(hashes.SHA384())))
            signature = r.to_bytes(48, "big") + s.to_bytes(48, "big")

        return cls._encode_cbor([protected_header_bytes, {}, payload_bytes, signature])

    # -------------------------------------------------------------------------
    # 4. Apple Secure Enclave Fixtures
    # -------------------------------------------------------------------------
    @classmethod
    def create_apple_secure_enclave_attestation(
        cls,
        ephemeral_pubkey_der: bytes,
        counter: int = 1,
        include_apple_oid: bool = True,
        tampered_pubkey: bool = False,
    ) -> bytes:
        # Build credCert with/without Apple App Attest OID
        root_key, root_cert = cls._test_root("apple")
        ca_key = ec.generate_private_key(ec.SECP384R1(), default_backend())
        ca_cert = cls._make_ca(
            "Test App Attestation CA 1",
            ca_key,
            root_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
            root_key,
            hashes.SHA384(),
        )
        attested_key = ec.generate_private_key(ec.SECP256R1(), default_backend())

        # If matching, use ephemeral_pubkey_der as the certified pubkey (or attested_key)
        pubkey_to_certify = (
            attested_key.public_key()
            if tampered_pubkey
            else serialization.load_der_public_key(ephemeral_pubkey_der, default_backend())
        )

        now = datetime.datetime.now(datetime.timezone.utc)
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Apple App Attest Leaf")]))
            .issuer_name(ca_cert.subject)
            .public_key(pubkey_to_certify)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
        )

        if include_apple_oid:
            builder = builder.add_extension(
                x509.UnrecognizedExtension(cls.APPLE_ATTEST_OID, b"\x01\x02\x03\x04"),
                critical=False,
            )

        cred_cert = builder.sign(ca_key, hashes.SHA256(), default_backend())
        cred_cert_der = cred_cert.public_bytes(serialization.Encoding.DER)

        # authData: 32 bytes RP ID hash + 1 byte flags + 4 bytes counter + 16 bytes AAGUID
        rp_id_hash = hashlib.sha256(b"com.openbot.confidential-agent").digest()
        flags = 0x45  # UP + UV + AT
        counter_bytes = struct.pack(">I", counter)
        aaguid = b"appattestdevelop"  # 16 bytes ASCII

        auth_data = rp_id_hash + bytes([flags]) + counter_bytes + aaguid

        attestation_dict = {
            "fmt": "apple-appattest",
            "attStmt": {
                "x5c": [cred_cert_der, ca_cert.public_bytes(serialization.Encoding.DER)],
                "receipt": b"mock_receipt_data_from_apple",
            },
            "authData": auth_data,
        }
        return cls._encode_cbor(attestation_dict)

    # -------------------------------------------------------------------------
    # 5. NIZK Execution Proof Fixtures
    # -------------------------------------------------------------------------
    @staticmethod
    def create_nizk_execution_proof(
        circuit_id: str = "agent-integrity-v1",
        prompt_commitment: str = "sha256_prompt_commit_12345",
        post_state_root: str = "0x" + "aa" * 32,
        tampered_transcript: bool = False,
    ) -> Dict[str, Any]:
        pi_a = "0x" + "11" * 32
        pi_b = "0x" + "22" * 32
        pi_c = "0x" + "33" * 32

        canonical_str = f"{circuit_id}:{prompt_commitment}:{post_state_root}:{pi_a[:16]}:{pi_b[:16]}:{pi_c[:16]}"
        transcript_hash = (
            "tampered_transcript_hash"
            if tampered_transcript
            else hashlib.sha256(canonical_str.encode()).hexdigest()
        )

        return {
            "circuit_id": circuit_id,
            "public_inputs": {
                "prompt_commitment": prompt_commitment,
                "post_state_root": post_state_root,
                "execution_step_count": 42,
            },
            "proof_data": {
                "pi_a": pi_a,
                "pi_b": pi_b,
                "pi_c": pi_c,
                "protocol": "groth16_bn254",
            },
            "transcript_hash": transcript_hash,
        }

    # -------------------------------------------------------------------------
    # Helpers: CBOR Encoding
    # -------------------------------------------------------------------------
    @classmethod
    def _create_cose_sig_structure(cls, protected_header: bytes, payload: bytes) -> bytes:
        context = b"Signature1"
        cbor = bytearray()
        cbor.append(0x84)
        cbor.append(0x60 | len(context))
        cbor.extend(context)
        cls._write_cbor_bstr(cbor, protected_header)
        cbor.append(0x40)
        cls._write_cbor_bstr(cbor, payload)
        return bytes(cbor)

    @classmethod
    def _write_cbor_bstr(cls, buf: bytearray, data: bytes):
        length = len(data)
        if length < 24:
            buf.append(0x40 | length)
        elif length < 256:
            buf.extend([0x58, length])
        elif length < 65536:
            buf.append(0x59)
            buf.extend(struct.pack(">H", length))
        else:
            buf.append(0x5A)
            buf.extend(struct.pack(">I", length))
        buf.extend(data)

    @classmethod
    def _encode_cbor(cls, obj) -> bytes:
        buf = bytearray()
        if isinstance(obj, bool):
            buf.append(0xF5 if obj else 0xF4)
        elif obj is None:
            buf.append(0xF6)
        elif isinstance(obj, float):
            buf.append(0xFB)
            buf.extend(struct.pack(">d", obj))
        elif isinstance(obj, int):
            if obj >= 0:
                cls._encode_header(buf, 0, obj)
            else:
                cls._encode_header(buf, 1, -1 - obj)
        elif isinstance(obj, bytes):
            cls._encode_header(buf, 2, len(obj))
            buf.extend(obj)
        elif isinstance(obj, str):
            encoded = obj.encode("utf-8")
            cls._encode_header(buf, 3, len(encoded))
            buf.extend(encoded)
        elif isinstance(obj, list):
            cls._encode_header(buf, 4, len(obj))
            for item in obj:
                buf.extend(cls._encode_cbor(item))
        elif isinstance(obj, dict):
            cls._encode_header(buf, 5, len(obj))
            for k, v in obj.items():
                buf.extend(cls._encode_cbor(k))
                buf.extend(cls._encode_cbor(v))
        return bytes(buf)

    @classmethod
    def _encode_header(cls, buf: bytearray, major: int, val: int):
        major_bits = major << 5
        if val < 24:
            buf.append(major_bits | val)
        elif val < 256:
            buf.append(major_bits | 24)
            buf.append(val)
        elif val < 65536:
            buf.append(major_bits | 25)
            buf.extend(struct.pack(">H", val))
        elif val < 4294967296:
            buf.append(major_bits | 26)
            buf.extend(struct.pack(">I", val))
        else:
            buf.append(major_bits | 27)
            buf.extend(struct.pack(">Q", val))
