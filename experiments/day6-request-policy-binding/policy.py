import json
from pathlib import Path


class PolicyError(ValueError):
    pass


def _require(condition, message):
    if not condition:
        raise PolicyError(message)


def _is_hex(value, length):
    if not isinstance(value, str) or len(value) != length:
        return False

    try:
        int(value, 16)
        return True
    except ValueError:
        return False


class ZTDSPolicy:
    def __init__(self, document):
        self.document = document
        self._validate()

    @classmethod
    def load(cls, path):
        path = Path(path)

        try:
            document = json.loads(path.read_text())
        except FileNotFoundError as exc:
            raise PolicyError(
                f"Policy file not found: {path}"
            ) from exc
        except json.JSONDecodeError as exc:
            raise PolicyError(
                f"Invalid JSON policy: {exc}"
            ) from exc

        return cls(document)

    def _validate(self):
        d = self.document

        _require(
            isinstance(d, dict),
            "Policy must be a JSON object"
        )

        _require(
            d.get("policy_id") == "ztds-nitro-attestation-v1",
            "Unsupported policy_id"
        )

        _require(
            isinstance(d.get("version"), int)
            and d["version"] >= 1,
            "Policy version must be a positive integer"
        )

        for section in (
            "attestation",
            "authorization",
            "transport"
        ):
            _require(
                isinstance(d.get(section), dict),
                f"Missing or invalid section: {section}"
            )

        att = d["attestation"]
        auth = d["authorization"]
        transport = d["transport"]

        trust = att.get("trust_anchor")

        _require(
            isinstance(trust, dict),
            "Missing attestation.trust_anchor"
        )

        _require(
            trust.get("name")
            == "AWS Nitro Enclaves Root-G1",
            "Unexpected trust anchor name"
        )

        _require(
            _is_hex(trust.get("sha256"), 64),
            "Trust-anchor SHA-256 must be 64 hex characters"
        )

        _require(
            att.get("cose_algorithm") == "ES384",
            "Unsupported COSE algorithm"
        )

        _require(
            att.get("pcr_digest") == "SHA384",
            "Unsupported PCR digest"
        )

        age = att.get("max_attestation_age_seconds")

        _require(
            isinstance(age, int) and 1 <= age <= 3600,
            "Invalid attestation freshness window"
        )

        user_data = att.get("required_user_data")

        _require(
            isinstance(user_data, str) and user_data,
            "required_user_data must be a non-empty string"
        )

        expected_pcrs = att.get("expected_pcrs")

        _require(
            isinstance(expected_pcrs, dict),
            "expected_pcrs must be an object"
        )

        _require(
            set(expected_pcrs.keys()) == {"0", "1", "2"},
            "Policy must define exactly PCR0, PCR1, and PCR2"
        )

        for index, value in expected_pcrs.items():
            _require(
                _is_hex(value, 96),
                f"PCR{index} must be a 96-character SHA-384 hex value"
            )

        ttl = auth.get("session_ttl_seconds")

        _require(
            isinstance(ttl, int) and 1 <= ttl <= 3600,
            "Invalid authorization session TTL"
        )

        actions = auth.get("allowed_actions")

        _require(
            isinstance(actions, list)
            and actions
            and all(
                isinstance(action, str) and action
                for action in actions
            ),
            "allowed_actions must contain non-empty strings"
        )

        cid = transport.get("enclave_cid")
        port = transport.get("vsock_port")

        _require(
            isinstance(cid, int) and cid >= 4,
            "Invalid enclave CID"
        )

        _require(
            isinstance(port, int) and 1 <= port <= 65535,
            "Invalid vsock port"
        )

    @property
    def expected_pcrs(self):
        return {
            int(index): value.lower()
            for index, value
            in self.document["attestation"]["expected_pcrs"].items()
        }

    @property
    def root_sha256(self):
        return self.document[
            "attestation"
        ]["trust_anchor"]["sha256"].upper()

    @property
    def max_attestation_age_seconds(self):
        return self.document[
            "attestation"
        ]["max_attestation_age_seconds"]

    @property
    def required_user_data(self):
        return self.document[
            "attestation"
        ]["required_user_data"].encode("utf-8")

    @property
    def session_ttl_seconds(self):
        return self.document[
            "authorization"
        ]["session_ttl_seconds"]

    @property
    def allowed_actions(self):
        return frozenset(
            self.document[
                "authorization"
            ]["allowed_actions"]
        )

    @property
    def enclave_cid(self):
        return self.document[
            "transport"
        ]["enclave_cid"]

    @property
    def vsock_port(self):
        return self.document[
            "transport"
        ]["vsock_port"]
