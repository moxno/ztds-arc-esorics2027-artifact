# Casper Default Baseline Provenance

Classification: Official-artifact adapter

Repository:
- redoubt-lab/Casper

Pinned commit:
- 282a35680c21aa1fe1f04037e83da4f5191ee7c5

Adapted source:
- src/service-worker/sw-check.ts

Evaluated mode:
- Casper default rule-based filtering

Artifact behavior:
- Detects/warns on configured generic privacy patterns.
- Does not modify the prompt in the default configuration.
- User-specific saved values and customized regexes are excluded because
  they are user-profile-dependent rather than corpus-independent detectors.

Important interpretation:
- Detection metrics measure whether Casper warns about an annotated value.
- Residual plaintext leakage is evaluated separately.
- Since default Casper does not rewrite the prompt, a detected entity remains
  present in protected_text unless the user declines to send the prompt.

Not included in this baseline:
- optional BERT NER mode;
- optional local-WebLLM sensitive-topic mode;
- optional local-WebLLM redaction/pseudonymization mode.

Those are treated as separate Casper configurations rather than silently
combining them with the default artifact behavior.
