"""Receipt verification and provider-local replay protection."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ._custodian_protocol import (
    MAX_RESPONSE_BYTES,
    RECEIPT_VERSION,
    CallContext,
    CustodianAuthority,
    CustodianProtocolError,
    CustodiedRequest,
    CustodiedResponse,
    Receipt,
    sha256_hex,
    strict_json_loads,
)


@dataclass(frozen=True)
class ReceiptEvidence:
    receipt_id: str
    receipt_hash: str
    sequence_id: str
    call_id: str
    logical_span_id: str
    response_id: str
    served_model: str
    status: str
    endpoint: str
    deployment: str


class ReplayGuard:
    """Reject cross-call response reuse; permit only exact call idempotency."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls: dict[str, tuple[object, ...]] = {}
        self._responses: dict[str, str] = {}
        self._receipts: dict[str, str] = {}
        self._sequences: dict[str, str] = {}

    def check_and_record(
        self,
        *,
        context: CallContext,
        request_hash: str,
        evidence: ReceiptEvidence,
    ) -> None:
        call_binding = (
            context.evaluation_id,
            context.root_session_id,
            context.session_id,
            context.parent_session_id,
            context.logical_span_id,
            context.route_lease_digest,
            request_hash,
            evidence.receipt_hash,
            evidence.response_id,
            evidence.served_model,
            evidence.status,
        )
        with self._lock:
            prior = self._calls.get(context.call_id)
            if prior is not None and prior != call_binding:
                raise CustodianProtocolError(
                    "call id reused with different context or request"
                )

            response_call = self._responses.get(evidence.response_id)
            if response_call is not None and response_call != context.call_id:
                raise CustodianProtocolError(
                    "response id replayed under a different call id"
                )

            receipt_call = self._receipts.get(evidence.receipt_id)
            if receipt_call is not None and receipt_call != context.call_id:
                raise CustodianProtocolError(
                    "receipt id replayed under a different call id"
                )

            sequence_call = self._sequences.get(evidence.sequence_id)
            if sequence_call is not None and sequence_call != context.call_id:
                raise CustodianProtocolError(
                    "receipt sequence replayed under a different call id"
                )

            self._calls[context.call_id] = call_binding
            self._responses[evidence.response_id] = context.call_id
            self._receipts[evidence.receipt_id] = context.call_id
            self._sequences[evidence.sequence_id] = context.call_id


class ReceiptVerifier:
    def __init__(
        self,
        authority: CustodianAuthority,
        replay_guard: ReplayGuard | None = None,
    ) -> None:
        self._authority = authority
        self._replay_guard = replay_guard or ReplayGuard()

    def verify(
        self,
        request: CustodiedRequest,
        response: CustodiedResponse,
    ) -> tuple[dict[str, Any], ReceiptEvidence]:
        context = request.context
        if context.evaluation_id != self._authority.evaluation_id:
            raise CustodianProtocolError(
                "request evaluation does not match trusted authority"
            )
        if context.root_session_id != self._authority.root_session_id:
            raise CustodianProtocolError(
                "request root session does not match trusted authority"
            )
        if context.route_lease_digest != self._authority.route_lease_digest:
            raise CustodianProtocolError(
                "request route lease does not match trusted authority"
            )

        receipt = Receipt.parse(response.signed_receipt)

        if receipt.version != RECEIPT_VERSION:
            raise CustodianProtocolError("receipt version is invalid")
        if receipt.persistence != "persisted":
            raise CustodianProtocolError("receipt persistence indication is invalid")
        if receipt.operation != "responses.create":
            raise CustodianProtocolError("receipt operation is invalid")
        if receipt.provider != self._authority.provider:
            raise CustodianProtocolError("receipt provider is invalid")
        if receipt.endpoint != self._authority.endpoint:
            raise CustodianProtocolError("receipt endpoint is invalid")
        if receipt.deployment != self._authority.deployment:
            raise CustodianProtocolError("receipt deployment is invalid")

        key_bytes = self._authority.public_keys.get(receipt.key_id)
        if key_bytes is None:
            raise CustodianProtocolError("receipt signing key is not pinned")
        try:
            Ed25519PublicKey.from_public_bytes(key_bytes).verify(
                receipt.signature_bytes,
                receipt.signing_bytes,
            )
        except (InvalidSignature, ValueError) as error:
            raise CustodianProtocolError(
                "receipt signature verification failed"
            ) from error

        if receipt.evaluation_id != context.evaluation_id:
            raise CustodianProtocolError("receipt evaluation lineage is invalid")
        if receipt.root_session_id != context.root_session_id:
            raise CustodianProtocolError("receipt root session lineage is invalid")
        if receipt.session_id != context.session_id:
            raise CustodianProtocolError("receipt session lineage is invalid")
        if receipt.parent_session_id != context.parent_session_id:
            raise CustodianProtocolError("receipt parent session lineage is invalid")
        if receipt.logical_span_id != context.logical_span_id:
            raise CustodianProtocolError("receipt logical span binding is invalid")
        if receipt.call_id != context.call_id:
            raise CustodianProtocolError("receipt call binding is invalid")
        if receipt.route_lease_digest != context.route_lease_digest:
            raise CustodianProtocolError("receipt route lease binding is invalid")

        request_hash = sha256_hex(request.canonical_request)
        if receipt.request_hash != request_hash:
            raise CustodianProtocolError("receipt request hash is invalid")
        if receipt.requested_model != request.requested_model:
            raise CustodianProtocolError("receipt requested model binding is invalid")

        raw_response_hash = sha256_hex(response.raw_response)
        if receipt.raw_response_hash != raw_response_hash:
            raise CustodianProtocolError("receipt raw response hash is invalid")
        # Do not parse broker-controlled response bytes until their signed
        # digest has been bound to this request.  In particular, a malformed
        # body paired with an invalid digest must fail on the digest check,
        # rather than reaching a JSON parser or downstream response handling.
        raw_response = strict_json_loads(
            response.raw_response,
            max_bytes=MAX_RESPONSE_BYTES,
        )

        response_id = raw_response.get("id")
        served_model = raw_response.get("model")
        status = raw_response.get("status")
        if not isinstance(response_id, str) or not response_id:
            raise CustodianProtocolError(
                "raw API response lacks required identity fields"
            )
        if not isinstance(served_model, str) or not served_model:
            raise CustodianProtocolError(
                "raw API response lacks required identity fields"
            )
        if not isinstance(status, str) or not status:
            raise CustodianProtocolError(
                "raw API response lacks required identity fields"
            )
        if receipt.api_response_id != response_id:
            raise CustodianProtocolError(
                "receipt response id does not match raw response"
            )
        if receipt.api_response_model != served_model:
            raise CustodianProtocolError(
                "receipt served model does not match raw response"
            )
        if receipt.api_response_status != status:
            raise CustodianProtocolError("receipt status does not match raw response")

        evidence = ReceiptEvidence(
            receipt_id=receipt.receipt_id,
            receipt_hash=response.receipt_hash,
            sequence_id=receipt.sequence_id,
            call_id=context.call_id,
            logical_span_id=context.logical_span_id,
            response_id=response_id,
            served_model=served_model,
            status=status,
            endpoint=self._authority.endpoint,
            deployment=self._authority.deployment,
        )
        self._replay_guard.check_and_record(
            context=context,
            request_hash=request_hash,
            evidence=evidence,
        )
        return raw_response, evidence
