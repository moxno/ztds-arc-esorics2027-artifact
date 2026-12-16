from datetime import datetime, timezone
from pathlib import Path

import cbor2

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    rsa,
    padding,
)
from cryptography.hazmat.primitives.asymmetric.utils import (
    encode_dss_signature,
)


class AttestationVerificationError(RuntimeError):
    pass


def _cert_time(cert, field):
    utc_name = field + "_utc"

    if hasattr(cert, utc_name):
        return getattr(cert, utc_name)

    value = getattr(cert, field)

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)

    return value


def _verify_certificate_signature(child, issuer):
    public_key = issuer.public_key()

    if isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(
            child.signature,
            child.tbs_certificate_bytes,
            ec.ECDSA(child.signature_hash_algorithm),
        )

    elif isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(
            child.signature,
            child.tbs_certificate_bytes,
            padding.PKCS1v15(),
            child.signature_hash_algorithm,
        )

    else:
        raise AttestationVerificationError(
            "Unsupported certificate public-key type"
        )


def verify_attestation_claims(
    *,
    document_path,
    nonce_path,
    trusted_root_sha256,
    now=None,
):
    """
    Cryptographically verify a Nitro Enclaves attestation document.

    This function does NOT decide whether PCRs or user_data are
    authorized. It returns verified claims to the policy engine.
    """

    if now is None:
        now = datetime.now(timezone.utc)

    raw = Path(document_path).read_bytes()
    outer = cbor2.loads(raw)

    # COSE_Sign1 may be tagged or untagged.
    if isinstance(outer, cbor2.CBORTag):
        if outer.tag != 18:
            raise AttestationVerificationError(
                f"Unexpected CBOR tag: {outer.tag}"
            )

        cose = outer.value

    else:
        cose = outer

    if not isinstance(cose, list) or len(cose) != 4:
        raise AttestationVerificationError(
            "Invalid COSE_Sign1 structure"
        )

    protected, unprotected, payload, signature = cose

    protected_headers = cbor2.loads(protected)
    algorithm = protected_headers.get(1)

    if algorithm != -35:
        raise AttestationVerificationError(
            f"Unexpected COSE algorithm: {algorithm}"
        )

    doc = cbor2.loads(payload)

    digest = doc.get("digest")

    if digest != "SHA384":
        raise AttestationVerificationError(
            f"Unexpected PCR digest: {digest}"
        )

    # ---------------------------------------------------------
    # Certificate-chain verification
    # ---------------------------------------------------------

    certificate_der = doc.get("certificate")

    if not certificate_der:
        raise AttestationVerificationError(
            "Missing attestation signing certificate"
        )

    leaf = x509.load_der_x509_certificate(
        certificate_der
    )

    bundle = [
        x509.load_der_x509_certificate(cert_der)
        for cert_der in doc.get("cabundle", [])
    ]

    if not bundle:
        raise AttestationVerificationError(
            "Empty Nitro CA bundle"
        )

    # Nitro bundle order:
    # root -> intermediate ... -> final intermediate
    root = bundle[0]

    root_sha256 = (
        root.fingerprint(hashes.SHA256())
        .hex()
        .upper()
    )

    root_verified = (
        root_sha256
        == trusted_root_sha256.upper()
    )

    if not root_verified:
        raise AttestationVerificationError(
            "AWS Nitro root fingerprint mismatch"
        )

    # Certificate validity.
    for cert in [leaf] + bundle:
        not_before = _cert_time(
            cert,
            "not_valid_before",
        )

        not_after = _cert_time(
            cert,
            "not_valid_after",
        )

        if not (
            not_before <= now <= not_after
        ):
            raise AttestationVerificationError(
                "Certificate outside validity period"
            )

    # Leaf -> final intermediate.
    if leaf.issuer != bundle[-1].subject:
        raise AttestationVerificationError(
            "Leaf issuer mismatch"
        )

    _verify_certificate_signature(
        leaf,
        bundle[-1],
    )

    # Intermediates -> root.
    for index in range(
        len(bundle) - 1,
        0,
        -1,
    ):
        child = bundle[index]
        issuer = bundle[index - 1]

        if child.issuer != issuer.subject:
            raise AttestationVerificationError(
                "Certificate-chain issuer mismatch"
            )

        _verify_certificate_signature(
            child,
            issuer,
        )

    if root.issuer != root.subject:
        raise AttestationVerificationError(
            "Pinned root is not self-issued"
        )

    _verify_certificate_signature(
        root,
        root,
    )

    certificate_chain_verified = True

    # ---------------------------------------------------------
    # COSE ES384 signature verification
    # ---------------------------------------------------------

    if len(signature) != 96:
        raise AttestationVerificationError(
            "Unexpected ES384 signature length"
        )

    r = int.from_bytes(
        signature[:48],
        "big",
    )

    s = int.from_bytes(
        signature[48:],
        "big",
    )

    der_signature = encode_dss_signature(
        r,
        s,
    )

    sig_structure = [
        "Signature1",
        protected,
        b"",
        payload,
    ]

    signed_bytes = cbor2.dumps(
        sig_structure
    )

    leaf_public_key = leaf.public_key()

    if not isinstance(
        leaf_public_key,
        ec.EllipticCurvePublicKey,
    ):
        raise AttestationVerificationError(
            "Attestation certificate is not EC"
        )

    leaf_public_key.verify(
        der_signature,
        signed_bytes,
        ec.ECDSA(hashes.SHA384()),
    )

    cose_signature_verified = True

    # ---------------------------------------------------------
    # Challenge binding
    # ---------------------------------------------------------

    expected_nonce = bytes.fromhex(
        Path(nonce_path)
        .read_text()
        .strip()
    )

    nonce_verified = (
        doc.get("nonce")
        == expected_nonce
    )

    if not nonce_verified:
        raise AttestationVerificationError(
            "Attestation nonce mismatch"
        )

    # ---------------------------------------------------------
    # Extract signed claims
    # ---------------------------------------------------------

    timestamp_ms = doc.get("timestamp")

    if not isinstance(timestamp_ms, int):
        raise AttestationVerificationError(
            "Invalid attestation timestamp"
        )

    attestation_time = datetime.fromtimestamp(
        timestamp_ms / 1000,
        tz=timezone.utc,
    )

    age_seconds = (
        now - attestation_time
    ).total_seconds()

    pcrs = {}

    for index, value in doc.get(
        "pcrs",
        {}
    ).items():
        if isinstance(value, bytes):
            pcrs[int(index)] = value.hex()

    return {
        "root_verified": root_verified,
        "certificate_chain_verified":
            certificate_chain_verified,
        "cose_signature_verified":
            cose_signature_verified,
        "nonce_verified": nonce_verified,

        "root_sha256": root_sha256,
        "cose_algorithm": "ES384",
        "pcr_digest": digest,

        "user_data": doc.get("user_data"),
        "attestation_age_seconds":
            age_seconds,

        "module_id": doc.get(
            "module_id",
            "unknown",
        ),

        "timestamp": timestamp_ms,
        "pcrs": pcrs,
    }
