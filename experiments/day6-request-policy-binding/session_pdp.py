from policy_engine import PolicyEngine
from authorization_session import (
    AuthorizationSession,
    AuthorizationError,
)


class SessionPDP:
    def __init__(self, policy):
        self.policy = policy
        self.engine = PolicyEngine(policy)

        self._session = None
        self._last_decision = None

        self._consumed_session_ids = set()
        self._consumed_request_ids = set()

    @property
    def active_session(self):
        return self._session

    @property
    def last_decision(self):
        return self._last_decision

    def evaluate_attestation(
        self,
        claims,
        *,
        request_id,
        workload,
        now=None,
    ):
        if request_id in self._consumed_request_ids:
            self._session = None

            raise AuthorizationError(
                "Request ID already consumed"
            )

        decision = self.engine.evaluate(
            claims
        )

        self._last_decision = decision

        if not decision.accepted:
            self._session = None
            return decision

        self._session = AuthorizationSession.issue(
            decision=decision.decision,
            policy=self.policy,
            enclave_module_id=decision.enclave_module_id,
            verified_pcrs=decision.verified_pcrs,
            request_id=request_id,
            workload=workload,
            now=now,
        )

        return decision

    def authorize_action(
        self,
        *,
        action,
        request_id,
        workload,
        enclave_module_id,
        verified_pcrs,
        now=None,
        consume=True,
    ):
        if self._session is None:
            raise AuthorizationError(
                "No active attestation authorization session"
            )

        session_id = self._session.session_id

        if session_id in self._consumed_session_ids:
            raise AuthorizationError(
                "Authorization session already consumed"
            )

        if request_id in self._consumed_request_ids:
            raise AuthorizationError(
                "Request ID already consumed"
            )

        result = self._session.authorize(
            action=action,
            request_id=request_id,
            workload=workload,
            policy=self.policy,
            enclave_module_id=enclave_module_id,
            verified_pcrs=verified_pcrs,
            now=now,
        )

        if result and consume:
            self._consumed_session_ids.add(
                session_id
            )

            self._consumed_request_ids.add(
                request_id
            )

        return result

    def update_policy(self, new_policy):
        old_policy_id = self.policy.document["policy_id"]
        old_version = self.policy.document["version"]

        new_policy_id = new_policy.document["policy_id"]
        new_version = new_policy.document["version"]

        self.policy = new_policy
        self.engine = PolicyEngine(new_policy)

        # Fail closed: any policy identity/version transition
        # invalidates an authorization derived from the old policy.
        if (
            old_policy_id != new_policy_id
            or old_version != new_version
        ):
            self._session = None

    def revoke(self):
        self._session = None

    def is_consumed(self, session_id):
        return (
            session_id
            in self._consumed_session_ids
        )

    def is_request_consumed(self, request_id):
        return (
            request_id
            in self._consumed_request_ids
        )
