# Hide-and-Seek Label Baseline Provenance

Classification:
- Official-artifact adapter

Repository:
- alohachen/Hide-and-Seek

Pinned commit:
- e985c79f72f66ccba1cac5ba757a8dfcf49efed8

Adapted source:
- utils.py
- get_labelled_text()

Evaluated mode:
- HaS-label

Published behavior:
- Uses spaCy NER for English.
- Retains only the entity labels configured by the artifact.
- Replaces detected values with generic labels such as:
  - <PERSON>
  - <ORG>
  - <GPE>
  - <DATE>

English entity classes:
- DATE
- MONEY
- PERCENT
- QUANTITY
- TIME
- GPE
- LOC
- PERSON
- WORK_OF_ART
- ORG
- NORP
- LAW
- FAC
- LANGUAGE

spaCy model:
- en_core_web_trf

Restoration:
- HaS-label itself does not retain a reversible mapping.
- The separate HaS Seek generative model performs recovery and is
  evaluated as a separate configuration ("HaS-model").

Important methodological rule:
- No additional regex detectors or ZTDS entity grammars are added.
- Unsupported entity classes remain unsupported.
- Adapter code changes only invocation/interface mechanics, not the
  published labeling algorithm.
