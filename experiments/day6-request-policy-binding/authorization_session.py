from dataclasses import dataclass
import hashlib
import hmac
import secrets
import time


class AuthorizationError(PermissionError):
    pass


def workload_digest(payload):
    if isinstance(payload, str):
        payload = payload.encode("utf-8")

    if not isinstance(payload, bytes):
        raise TypeError(
            "Workload payload must be str or bytes"
        )

    return hashlib.sha256(payload).hexdigest()


def validate_request_id(request_id):
    if (
        not isinstance(request_id, str)
        or not request_id.strip()
        or len(request_id) > 256
    ):
        raise ValueError(
            "request_id must be a non-empty string <= 256 characters"
        )

    return request_id


@dataclass(frozen=True)
class AuthorizationSession:
    session_id: str

    policy_id: str
    policy_version: int

    issued_at: float
    expires_at: float

    allowed_actions: frozenset

    enclave_module_id: str
    pcrs: tuple

    request_id: str
    workload_sha256: str

    @classmethod
    def issue(
        cls,
        *,
        decision,
        policy,
        enclave_module_id,
        verified_pcrs,
        request_id,
        workload,
        now=None,
    ):
        if decision != "ACCEPT":
            raise AuthorizationError(
                "Authorization session may only be issued after ACCEPT"
            )

        request_id = validate_request_id(
            request_id
        )

        if now is None:
            now = time.time()

        return cls(
            session_id=secrets.token_urlsafe(24),

            policy_id=policy.document["policy_id"],
            policy_version=policy.document["version"],

            issued_at=now,
            expires_at=(
                now
                + policy.session_ttl_seconds
            ),

            allowed_actions=policy.allowed_actions,

            enclave_module_id=enclave_module_id,

            pcrs=tuple(
                sorted(
                    (
                        int(index),
                        value.lower(),
                    )
                    for index, value
                    in verified_pcrs.items()
                )
            ),

            request_id=request_id,

            workload_sha256=workload_digest(
                workload
            ),
        )

    def is_valid(self, now=None):
        if now is None:
            now = time.time()

        return (
            self.issued_at
            <= now
            < self.expires_at
        )

    def authorize(
        self,
        *,
        action,
        request_id,
        workload,
        policy,
        enclave_module_id,
        verified_pcrs,
        now=None,
    ):
        if not self.is_valid(now):
            raise AuthorizationError(
                "Authorization session expired"
            )

        if action not in self.allowed_actions:
            raise AuthorizationError(
                f"Action not permitted by session: {action}"
            )

        if not hmac.compare_digest(
            request_id,
            self.request_id,
        ):
            raise AuthorizationError(
                "Request binding mismatch"
            )

        if (
            policy.document["policy_id"]
            != self.policy_id
        ):
            raise AuthorizationError(
                "Policy ID mismatch"
            )

        if (
            policy.document["version"]
            != self.policy_version
        ):
            raise AuthorizationError(
                "Policy version mismatch"
            )

        if enclave_module_id != self.enclave_module_id:
            raise AuthorizationError(
                "Enclave identity mismatch"
            )

        current_pcrs = tuple(
            sorted(
                (
                    int(index),
                    value.lower(),
                )
                for index, value
                in verified_pcrs.items()
            )
        )

        if current_pcrs != self.pcrs:
            raise AuthorizationError(
                "Enclave PCR context mismatch"
            )

        if not hmac.compare_digest(
            workload_digest(workload),
            self.workload_sha256,
        ):
            raise AuthorizationError(
                "Workload binding mismatch"
            )

        return True
