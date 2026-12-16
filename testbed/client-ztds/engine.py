"""
ZTDS Client Volatile Sanitization Runtime (S_RAM) — Python Reference Engine
────────────────────────────────────────────────────────────────────────────
1-to-1 Python implementation of testbed/client-ztds/engine.js.
Executes in-memory DFA tokenization and reverse rehydration with zero disk writes.
"""

import re
from typing import Dict, List, Tuple, Any

REGEX_PATTERNS = {
    'EMAIL': re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'),
        'PHONE': re.compile(r'(?<!\w)(?:\+?1[-.\s]?)?\(?[2-9]\d{2}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)'),
    'SSN': re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
    'EIN': re.compile(r'\b\d{2}-\d{7}\b'),
    'CREDIT_CARD': re.compile(r'\b(?:\d{4}[-\s]?){3}\d{4}\b'),
    'IBAN': re.compile(r'\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}(?:[A-Z0-9]?){0,16}\b'),
    'IPV4': re.compile(r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'),
    'API_KEY': re.compile(r'\b(?:sk-[a-zA-Z0-9]{20,48}|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{36})\b'),
    'MRN': re.compile(r'\bMRN[-\s]?\d{6,10}\b', re.IGNORECASE),
    'NAME': re.compile(r'\b(?:Dr\.|Mr\.|Ms\.|Mrs\.)\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\b')
}

class ZTDSEngine:
    def __init__(self):
        self.session_map: Dict[str, str] = {}    # [TOKEN] -> original plaintext
        self.reverse_map: Dict[str, str] = {}    # original plaintext -> [TOKEN]
        self.entity_counters: Dict[str, int] = {}

    def reset_session(self):
        self.session_map.clear()
        self.reverse_map.clear()
        self.entity_counters.clear()

    def tokenize(self, text: str) -> Dict[str, Any]:
        if not text or not isinstance(text, str):
            return {'sanitized_text': '', 'token_count': 0, 'session_tokens': []}

        matches = []
        for entity_type, pattern in REGEX_PATTERNS.items():
            for m in pattern.finditer(text):
                matches.append({
                    'start': m.start(),
                    'end': m.end(),
                    'value': m.group(0),
                    'type': entity_type
                })

        # Sort descending by offset to prevent index drift
        matches.sort(key=lambda x: x['start'], reverse=True)

        # Filter out overlapping intervals
        filtered_matches = []
        last_start = float('inf')
        for match in matches:
            if match['end'] <= last_start:
                filtered_matches.append(match)
                last_start = match['start']

        sanitized = text
        for match in filtered_matches:
            token = self.reverse_map.get(match['value'])
            if not token:
                count = self.entity_counters.get(match['type'], 0) + 1
                self.entity_counters[match['type']] = count
                token = f"[{match['type']}_{count}]"
                self.session_map[token] = match['value']
                self.reverse_map[match['value']] = token

            sanitized = sanitized[:match['start']] + token + sanitized[match['end']:]

        return {
            'sanitized_text': sanitized,
            'token_count': len(filtered_matches),
            'session_tokens': list(self.session_map.keys())
        }

    def rehydrate(self, tokenized_response: str) -> str:
        if not tokenized_response or not isinstance(tokenized_response, str):
            return ''

        restored = tokenized_response
        for token, original in self.session_map.items():
            restored = restored.replace(token, original)
        return restored

if __name__ == '__main__':
    engine = ZTDSEngine()
    sample = "Employee Mr. Johnathan Vance (SSN: 987-65-4321, Email: jvance.corp@acme-defense.com) verified."
    res = engine.tokenize(sample)
    print("Sanitized:", res['sanitized_text'])
    print("Tokens:", res['session_tokens'])
    llm_resp = "CONFIRMED: Processed record for [NAME_1] ([EMAIL_1])."
    rehydrated = engine.rehydrate(llm_resp)
    print("Rehydrated:", rehydrated)
