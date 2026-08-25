"""Strict verification of V2 broker receipts, releases, and final closure."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ._custodian_protocol import (
    MAX_RESPONSE_BYTES,
    CustodianProtocolError,
    CustodiedResponse,
    sha256_hex,
    strict_json_loads,
)
from ._custodian_protocol_v2 import (
    RECEIPT_OPERATION_V2,
    RECEIPT_PERSISTENCE_V2,
    RECEIPT_VERSION_V2,
    RELEASE_ACK_VERSION_V2,
    RUN_CLOSURE_VERSION_V2,
    CustodianAuthorityV2,
    CustodiedRequestV2,
    ReceiptV2,
    ReleaseRequestV2,
    ReleaseResponseV2,
    SignedReleaseAckV2,
    SignedRunClosureV2,
    V2CallScope,
)


@dataclass(frozen=True)
class ReceiptEvidenceV2:
    scope: V2CallScope
    receipt_id: str
    receipt_hash: str
    broker_call_id: str
    broker_span_id: str
    broker_sequence: int
    response_id: str
    served_model: str


@dataclass(frozen=True)
class ReleaseEvidenceV2:
    release_ack_hash: str
    released_response_hash: str
    release_number: int
    run_closure_hash: str | None


class ReceiptVerifierV2:
    """Provider defence-in-depth verifier; broker durable state remains authoritative."""

    def __init__(self, authority: CustodianAuthorityV2) -> None:
        if type(authority) is not CustodianAuthorityV2:
            raise CustodianProtocolError(
                "V2 verifier needs an exact custodian authority"
            )
        self._authority = authority

    def _signature(self, fields: Any, signature: bytes, signing: bytes) -> None:
        self._authority.verify_signature(fields["key_id"], signature, signing)

    def verify_receipt(
        self, request: CustodiedRequestV2, response: CustodiedResponse
    ) -> tuple[dict[str, Any], ReceiptEvidenceV2]:
        if type(request) is not CustodiedRequestV2:
            raise CustodianProtocolError("V2 receipt request has an invalid type")
        if type(response) is not CustodiedResponse:
            raise CustodianProtocolError("V2 broker response has an invalid type")
        scope = request.scope
        if (
            scope.evaluation_id != self._authority.evaluation_id
            or scope.root_session_id != self._authority.root_session_id
        ):
            raise CustodianProtocolError("V2 request scope does not match authority")
        receipt = ReceiptV2.parse(response.signed_receipt)
        fields = receipt.fields
        self._signature(fields, receipt.signature_bytes, receipt.signing_bytes)
        if fields["version"] != RECEIPT_VERSION_V2:
            raise CustodianProtocolError("receipt version is invalid")
        for name, expected in scope.as_dict().items():
            if fields[name] != expected:
                raise CustodianProtocolError("receipt caller binding is invalid")
        expected_route = {
            "operation": RECEIPT_OPERATION_V2,
            "provider": self._authority.provider,
            "endpoint": self._authority.endpoint,
            "deployment": self._authority.deployment,
            "requested_model": self._authority.requested_model,
            "route_policy_digest": self._authority.route_policy_digest,
            "key_set_digest": self._authority.key_set_digest,
            "persistence": RECEIPT_PERSISTENCE_V2,
        }
        if any(fields[name] != value for name, value in expected_route.items()):
            raise CustodianProtocolError("receipt route lease binding is invalid")
        if request.requested_model != self._authority.requested_model:
            raise CustodianProtocolError(
                "V2 requested model is not the pinned route model"
            )
        if (
            tuple(fields["approved_served_models"])
            != self._authority.approved_served_models
        ):
            raise CustodianProtocolError(
                "receipt served-model allowlist binding is invalid"
            )
        if fields["request_hash"] != sha256_hex(request.canonical_request):
            raise CustodianProtocolError("receipt request hash is invalid")
        if fields["raw_response_hash"] != sha256_hex(response.raw_response):
            raise CustodianProtocolError("receipt raw response hash is invalid")
        raw = strict_json_loads(response.raw_response, max_bytes=MAX_RESPONSE_BYTES)
        for raw_name, signed_name in (
            ("id", "api_response_id"),
            ("model", "api_response_model"),
            ("status", "api_response_status"),
        ):
            actual = raw.get(raw_name)
            if (
                not isinstance(actual, str)
                or not actual
                or actual != fields[signed_name]
            ):
                raise CustodianProtocolError("receipt API response binding is invalid")
        if raw["status"] != "completed":
            raise CustodianProtocolError("V2 only releases a completed API response")
        if raw["model"] not in self._authority.approved_served_models:
            raise CustodianProtocolError(
                "API served model is outside the approved route lease"
            )
        self._authority._verification_state.accept(
            fields["sequence"],
            fields["receipt_id"],
            fields["broker_call_id"],
            fields["broker_span_id"],
            raw["id"],
        )
        return raw, ReceiptEvidenceV2(
            scope,
            fields["receipt_id"],
            response.receipt_hash,
            fields["broker_call_id"],
            fields["broker_span_id"],
            fields["sequence"],
            raw["id"],
            raw["model"],
        )

    def verify_release(
        self,
        request: ReleaseRequestV2,
        response: ReleaseResponseV2,
        *,
        expected_receipt_manifest: str | None = None,
        expected_release_manifest: str | None = None,
    ) -> ReleaseEvidenceV2:
        if type(request) is not ReleaseRequestV2:
            raise CustodianProtocolError("V2 release request has an invalid type")
        if type(response) is not ReleaseResponseV2:
            raise CustodianProtocolError(
                "V2 broker release response has an invalid type"
            )
        ack = SignedReleaseAckV2.parse(response.signed_release_ack)
        self._signature(ack.fields, ack.signature_bytes, ack.signing_bytes)
        if ack.fields["version"] != RELEASE_ACK_VERSION_V2 or any(
            ack.fields[name] != value for name, value in request.as_dict().items()
        ):
            raise CustodianProtocolError("release acknowledgement binding is invalid")
        final = request.release_number == self._authority.expected_release_count
        if (expected_receipt_manifest is None) != (expected_release_manifest is None):
            raise CustodianProtocolError(
                "release evidence manifests must be supplied as a pair"
            )
        if not final and expected_receipt_manifest is not None:
            raise CustodianProtocolError(
                "release evidence manifests are only valid for the final release"
            )
        closure_hash = None
        if not final and response.signed_run_closure is not None:
            raise CustodianProtocolError("run closure is invalid before final release")
        if final:
            if expected_receipt_manifest is None or expected_release_manifest is None:
                raise CustodianProtocolError(
                    "final release requires expected evidence manifests"
                )
            if response.signed_run_closure is None:
                raise CustodianProtocolError(
                    "final release requires a signed run closure"
                )
            closure = SignedRunClosureV2.parse(response.signed_run_closure)
            self._signature(
                closure.fields, closure.signature_bytes, closure.signing_bytes
            )
            expected = {
                **request.scope.as_dict(),
                "version": RUN_CLOSURE_VERSION_V2,
                "route_policy_digest": self._authority.route_policy_digest,
                "key_set_digest": self._authority.key_set_digest,
                "expected_release_count": self._authority.expected_release_count,
                "total_dispatched": self._authority.expected_release_count,
                "total_released": self._authority.expected_release_count,
                "ordered_receipt_manifest_digest": expected_receipt_manifest,
                "ordered_release_manifest_digest": expected_release_manifest,
                "final_release_number": request.release_number,
                "final_receipt_hash": request.receipt_hash,
                "final_release_ack_hash": response.release_ack_hash,
                "terminal_status": "completed",
            }
            if any(closure.fields[name] != value for name, value in expected.items()):
                raise CustodianProtocolError("run closure binding is invalid")
            closure_hash = response.run_closure_hash
        return ReleaseEvidenceV2(
            response.release_ack_hash,
            request.released_response_hash,
            request.release_number,
            closure_hash,
        )
