/**
 * ZTDS Client Volatile Sanitization Runtime (S_RAM)
 * ────────────────────────────────────────────────────────────
 * Ephemeral in-memory tokenization and reverse rehydration engine.
 * Guarantees zero persistent disk writes and zero plaintext egress.
 */

const REGEX_PATTERNS = {
  EMAIL: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
  PHONE: /\b(?:\+?1[-.\s]?)?\(?[2-9]\d{2}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g,
  SSN: /\b\d{3}-\d{2}-\d{4}\b/g,
  EIN: /\b\d{2}-\d{7}\b/g,
  CREDIT_CARD: /\b(?:\d{4}[-\s]?){3}\d{4}\b/g,
  IBAN: /\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}([A-Z0-9]?){0,16}\b/g,
  IPV4: /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g,
  API_KEY: /\b(?:sk-[a-zA-Z0-9]{20,48}|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{36})\b/g,
  MRN: /\bMRN[-\s]?\d{6,10}\b/gi,
  NAME: /\b(?:Dr\.|Mr\.|Ms\.|Mrs\.)\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\b/g
};

class ZTDSEngine {
  constructor() {
    this.sessionMap = new Map(); // [TOKEN] -> original plaintext
    this.reverseMap = new Map(); // original plaintext -> [TOKEN]
    this.entityCounters = {};
  }

  resetSession() {
    this.sessionMap.clear();
    this.reverseMap.clear();
    this.entityCounters = {};
  }

  tokenize(text) {
    if (!text || typeof text !== 'string') {
      return { sanitizedText: '', sessionMap: new Map(), entityCount: 0 };
    }

    const matches = [];

    for (const [entityType, regex] of Object.entries(REGEX_PATTERNS)) {
      regex.lastIndex = 0;
      let m;
      while ((m = regex.exec(text)) !== null) {
        matches.push({
          start: m.index,
          end: m.index + m[0].length,
          value: m[0],
          type: entityType
        });
      }
    }

    // Sort descending by offset to prevent index drift
    matches.sort((a, b) => b.start - a.start);

    // Filter out overlapping intervals
    const filteredMatches = [];
    let lastStart = Infinity;
    for (const match of matches) {
      if (match.end <= lastStart) {
        filteredMatches.push(match);
        lastStart = match.start;
      }
    }

    let sanitized = text;
    for (const match of filteredMatches) {
      let token = this.reverseMap.get(match.value);
      if (!token) {
        this.entityCounters[match.type] = (this.entityCounters[match.type] || 0) + 1;
        token = `[${match.type}_${this.entityCounters[match.type]}]`;
        this.sessionMap.set(token, match.value);
        this.reverseMap.set(match.value, token);
      }

      sanitized = sanitized.slice(0, match.start) + token + sanitized.slice(match.end);
    }

    return {
      sanitizedText: sanitized,
      tokenCount: filteredMatches.length,
      sessionTokens: Array.from(this.sessionMap.keys())
    };
  }

  rehydrate(tokenizedResponse) {
    if (!tokenizedResponse || typeof tokenizedResponse !== 'string') {
      return '';
    }

    let restored = tokenizedResponse;
    for (const [token, original] of this.sessionMap.entries()) {
      restored = restored.split(token).join(original);
    }
    return restored;
  }
}

module.exports = { ZTDSEngine, REGEX_PATTERNS };
