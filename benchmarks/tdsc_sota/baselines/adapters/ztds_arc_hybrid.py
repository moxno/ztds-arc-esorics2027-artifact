from __future__ import annotations

import re
import time
import uuid
import spacy

from benchmarks.tdsc_sota.baselines.base import (
    PrivacyBaseline,
    ProtectedPrompt,
)
from benchmarks.tdsc_sota.baselines.adapters.ztds_arc import (
    ZTDSEngine,
    _rehydrate_from_mapping,
)
from testbed.arc.client_verify import ARCClientVerifier
from testbed.arc.crypto import ARCKeyPair
from testbed.arc.models import ARCGrant, ARCRequest, ARCResponse
from testbed.arc.signed import SignedARCGrant, SignedARCResponse

# Non-PII structural / clinical / tax / SecOps guard terms that lightweight
# statistical NER models sometimes misclassify as PERSON or ORG.
DOMAIN_TERM_EXCLUSIONS = (
    r"\b(?:ICD-?10|CPT|Lisinopril|Metformin|Ibuprofen|Amoxicillin|"
    r"Box\s+\d+\s+Wages|Employer\s+EIN|Admin\s+User|Node\s+IP|"
    r"HTTP\s+status|Bearer|SQLSTATE|SHA-?256|GDPR|HIPAA|SOC\s*2)\b"
)
DOMAIN_GUARD_RE = re.compile(DOMAIN_TERM_EXCLUSIONS, re.IGNORECASE)
LEADING_TOKEN_PLACEHOLDER_RE = re.compile(r"^\[[A-Z0-9_]+\]$")


class ZTDSARCHybridAdapter(PrivacyBaseline):
    """
    Hybrid ZTDS+ARC adapter combining:
      1. Fast deterministic DFA protection for structured PII/PHI/secrets
         and titled names; and
      2. Compact local NER (spaCy en_core_web_sm) targeting untitled free-text
         PERSON entities guarded against non-PII domain-code over-masking.
    Retains the identical volatile local session map and ARC P7-P8 cryptographic
    return-path verification as ZTDSARCAdapter.
    """

    name = "ztds_arc_hybrid"
    provenance = "production-ztds-hybrid-arc-adapter"

    policy_id = "policy-ztds"
    policy_version = 2
    enclave_module_id = "ztds-site1-nitro"

    def __init__(self, model_name: str = "en_core_web_sm"):
        self.verifier = ARCKeyPair.generate()
        self.enclave = ARCKeyPair.generate()
        self.model_name = model_name
        self._nlp = None
        for candidate in (model_name, "en_core_web_lg", "en_core_web_sm"):
            try:
                self._nlp = spacy.load(candidate)
                self.model_name = candidate
                break
            except OSError:
                continue
        if self._nlp is None:
            raise OSError("Unable to load spaCy model for ZTDSARCHybridAdapter")

    def protect(self, text: str) -> ProtectedPrompt:
        start_ns = time.perf_counter_ns()

        # Pass 1: Deterministic ZTDS DFA Engine
        engine = ZTDSEngine()
        dfa_res = engine.tokenize(text)
        sanitized = dfa_res["sanitized_text"]
        mapping = dict(engine.session_map)
        reverse_map = dict(engine.reverse_map)
        counters = dict(engine.entity_counters)

        # Pass 2: Selective Local NER strictly on untitled PERSON spans outside placeholders
        doc = self._nlp(sanitized)
        person_spans: list[tuple[int, int, str]] = []
        for ent in doc.ents:
            if ent.label_ != "PERSON":
                continue
            val = sanitized[ent.start_char : ent.end_char].strip()
            if not val or "[" in val or "]" in val:
                continue
            if LEADING_TOKEN_PLACEHOLDER_RE.match(val):
                continue
            if DOMAIN_GUARD_RE.search(val):
                continue
            # Require at least one alphabetic character of length >= 2
            if not re.search(r"[A-Za-z]{2,}", val):
                continue
            person_spans.append((ent.start_char, ent.end_char, val))

        # Deduplicate overlapping spans and replace in strict descending offset order
        person_spans.sort(key=lambda x: (x[0], -(x[1] - x[0])))
        filtered_spans: list[tuple[int, int, str]] = []
        last_end = -1
        for s_idx, e_idx, val in person_spans:
            if s_idx >= last_end:
                filtered_spans.append((s_idx, e_idx, val))
                last_end = e_idx

        protected_text = sanitized
        for s_idx, e_idx, val in reversed(filtered_spans):
            token = reverse_map.get(val)
            if not token:
                cnt = counters.get("NAME", 0) + 1
                counters["NAME"] = cnt
                token = f"[NAME_{cnt}]"
                reverse_map[val] = token
                mapping[token] = val
            protected_text = protected_text[:s_idx] + token + protected_text[e_idx:]

        detected = []
        for token, original in mapping.items():
            inner = token.strip("[]")
            entity_type = inner.rsplit("_", 1)[0]
            detected.append(
                {
                    "type": entity_type,
                    "text": original,
                    "token": token,
                }
            )

        rid = f"benchmark-{uuid.uuid4().hex}"
        request = ARCRequest(
            version=1,
            rid=rid,
            cnonce=b"N" * 32,
            gamma=b"G" * 32,
            qt=protected_text,
        )
        client = ARCClientVerifier(self.verifier.public_key)
        client.register_request(
            request=request,
            map_ref=mapping,
            expected_policy_id=self.policy_id,
            expected_policy_version=self.policy_version,
            expected_enclave_id=self.enclave_module_id,
            expected_enclave_key=self.enclave.public_bytes(),
        )
        grant = ARCGrant(
            version=1,
            grant_id=f"grant-{uuid.uuid4().hex}",
            rid=request.rid,
            request_digest=request.digest(),
            policy_id=self.policy_id,
            policy_version=self.policy_version,
            enclave_module_id=self.enclave_module_id,
            pcr_digest=b"P" * 32,
            enclave_key=self.enclave.public_bytes(),
            issued_at=1000,
            expires_at=1060,
        )
        signed_grant = SignedARCGrant.issue(grant, self.verifier.private_key)
        client.accept_grant(signed_grant, now=1010)

        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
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
                "mode": "ztds_arc_hybrid",
                "ner_model": self.model_name,
                "token_count": len(mapping),
                "session_tokens": list(mapping.keys()),
                "policy_id": self.policy_id,
                "policy_version": self.policy_version,
                "enclave_module_id": self.enclave_module_id,
                "mapping_storage": "client-memory-only",
                "arc_version": 1,
            },
        )

    def restore(self, response: str, state: object) -> str:
        if not isinstance(state, dict):
            raise ValueError("ZTDS+ARC Hybrid restoration requires protected prompt state")
        request = state["request"]
        grant = state["grant"]
        enclave = state["enclave"]
        client = state["client"]
        arc_response = ARCResponse(
            version=1,
            grant_id=grant.grant_id,
            rid=request.rid,
            request_digest=request.digest(),
            response_seq=0,
            rt=response,
        )
        signed_response = SignedARCResponse.issue(arc_response, enclave.private_key)
        return client.accept_and_rehydrate(
            signed_response,
            rehydrate_fn=_rehydrate_from_mapping,
            now=state["restore_now"],
        )
