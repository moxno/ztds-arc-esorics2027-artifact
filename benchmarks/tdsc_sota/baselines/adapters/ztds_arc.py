from __future__ import annotations

import importlib.util
import time
import uuid
from pathlib import Path
from typing import Any

from benchmarks.tdsc_sota.baselines.base import (
    PrivacyBaseline,
    ProtectedPrompt,
)

from testbed.arc.client_verify import ARCClientVerifier
from testbed.arc.crypto import ARCKeyPair
from testbed.arc.models import (
    ARCRequest,
    ARCGrant,
    ARCResponse,
)
from testbed.arc.signed import (
    SignedARCGrant,
    SignedARCResponse,
)


def _load_ztds_engine_class():
    repo_root = Path(__file__).resolve().parents[4]

    engine_path = (
        repo_root
        / "testbed"
        / "client-ztds"
        / "engine.py"
    )

    spec = importlib.util.spec_from_file_location(
        "ztds_client_engine",
        engine_path,
    )

    if spec is None or spec.loader is None:
        raise ImportError(
            f"Unable to load ZTDS engine from {engine_path}"
        )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module.ZTDSEngine


ZTDSEngine = _load_ztds_engine_class()


def _rehydrate_from_mapping(
    tokenized_response: str,
    mapping: dict[str, str],
) -> str:
    restored = tokenized_response

    for token, original in mapping.items():
        restored = restored.replace(
            token,
            original,
        )

    return restored


class ZTDSARCAdapter(PrivacyBaseline):
    """
    Benchmark adapter around the production ZTDS in-memory
    tokenizer and ARC v1 authorized rehydration path.

    No detector grammars or ARC verification rules are added
    or modified here.
    """

    name = "ztds_arc"
    provenance = "production-ztds-arc-adapter"

    policy_id = "policy-ztds"
    policy_version = 2
    enclave_module_id = "ztds-site1-nitro"

    def __init__(self):
        # Key generation is adapter initialization, not per-document
        # protection latency.
        self.verifier = ARCKeyPair.generate()
        self.enclave = ARCKeyPair.generate()

    def protect(
        self,
        text: str,
    ) -> ProtectedPrompt:
        start_ns = time.perf_counter_ns()

        # New volatile engine/session per document prevents mapping
        # carry-over between benchmark samples.
        engine = ZTDSEngine()

        result = engine.tokenize(text)

        protected_text = result[
            "sanitized_text"
        ]

        mapping = dict(
            engine.session_map
        )

        detected = []

        for token, original in mapping.items():
            inner = token.strip("[]")
            entity_type = inner.rsplit(
                "_",
                1,
            )[0]

            detected.append(
                {
                    "type": entity_type,
                    "text": original,
                    "token": token,
                }
            )

        # ARC request is bound to the exact protected query.
        rid = f"benchmark-{uuid.uuid4().hex}"

        request = ARCRequest(
            version=1,
            rid=rid,
            cnonce=b"N" * 32,
            gamma=b"G" * 32,
            qt=protected_text,
        )

        client = ARCClientVerifier(
            self.verifier.public_key
        )

        client.register_request(
            request=request,
            map_ref=mapping,
            expected_policy_id=self.policy_id,
            expected_policy_version=self.policy_version,
            expected_enclave_id=self.enclave_module_id,
            expected_enclave_key=(
                self.enclave.public_bytes()
            ),
        )

        issued_at = 1000
        expires_at = 1060

        grant = ARCGrant(
            version=1,
            grant_id=f"grant-{uuid.uuid4().hex}",
            rid=request.rid,
            request_digest=request.digest(),
            policy_id=self.policy_id,
            policy_version=self.policy_version,
            enclave_module_id=self.enclave_module_id,
            pcr_digest=b"P" * 32,
            enclave_key=(
                self.enclave.public_bytes()
            ),
            issued_at=issued_at,
            expires_at=expires_at,
        )

        signed_grant = SignedARCGrant.issue(
            grant,
            self.verifier.private_key,
        )

        client.accept_grant(
            signed_grant,
            now=1010,
        )

        elapsed_ms = (
            time.perf_counter_ns()
            - start_ns
        ) / 1_000_000.0

        state = {
            "client": client,
            "request": request,
            "grant": grant,
            "mapping": mapping,
            "enclave": self.enclave,
            "restore_now": 1020,
        }

        return ProtectedPrompt(
            protected_text=protected_text,
            state=state,
            detected_entities=detected,
            processing_ms=elapsed_ms,
            restorable=True,
            metadata={
                "mode": "ztds_arc",
                "token_count": result[
                    "token_count"
                ],
                "session_tokens": result[
                    "session_tokens"
                ],
                "policy_id": self.policy_id,
                "policy_version": (
                    self.policy_version
                ),
                "enclave_module_id": (
                    self.enclave_module_id
                ),
                "mapping_storage": (
                    "client-memory-only"
                ),
                "arc_version": 1,
            },
        )

    def restore(
        self,
        response: str,
        state: Any,
    ) -> str:
        if not isinstance(state, dict):
            raise ValueError(
                "ZTDS+ARC restoration requires "
                "protected prompt state"
            )

        request = state["request"]
        grant = state["grant"]
        enclave = state["enclave"]
        client = state["client"]

        arc_response = ARCResponse(
            version=1,
            grant_id=grant.grant_id,
            rid=request.rid,
            request_digest=(
                request.digest()
            ),
            response_seq=0,
            rt=response,
        )

        signed_response = (
            SignedARCResponse.issue(
                arc_response,
                enclave.private_key,
            )
        )

        return client.accept_and_rehydrate(
            signed_response,
            rehydrate_fn=(
                _rehydrate_from_mapping
            ),
            now=state["restore_now"],
        )
