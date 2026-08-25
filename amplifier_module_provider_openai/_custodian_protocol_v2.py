"""Strict provider boundary for the experimental V2 broker protocol.

The Harness broker is the durable authority for peer authentication, uniqueness,
ledger persistence/recovery, route enforcement, and terminal artifacts.  These
in-process guards are defence in depth only and deliberately fail closed.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import math
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Literal, Protocol

from amplifier_core.message_models import (
    ChatResponse,
    TextBlock,
    ThinkingBlock,
    ToolCall,
    ToolCallBlock,
    Usage,
)
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ._custodian_protocol import (
    MAX_RECEIPT_BYTES,
    MAX_REQUEST_BYTES,
    RECEIPT_MODE_REQUIRED,
    CustodianProtocolError,
    CustodiedResponse,
    _require_nonempty_string,
    _require_optional_string,
    _require_sha256,
    canonical_json,
    sha256_hex,
    strict_json_loads,
)

RECEIPT_CAPABILITY_V2 = "provider.openai.custodian-receipts.v2"
RECEIPT_VERSION_V2 = "custodian-response-receipt-v2"
RELEASE_ACK_VERSION_V2 = "custodian-release-ack-v2"
ABORT_ACK_VERSION_V2 = "custodian-abort-ack-v2"
RUN_CLOSURE_VERSION_V2 = "custodian-run-closure-v2"
RELEASE_ENVELOPE_VERSION_V2 = "openai-release-envelope-v1"
RECEIPT_SIGNATURE_DOMAIN_V2 = b"amplifier/custodian-response-receipt/v2\0"
RELEASE_ACK_SIGNATURE_DOMAIN_V2 = b"amplifier/custodian-release-ack/v2\0"
ABORT_ACK_SIGNATURE_DOMAIN_V2 = b"amplifier/custodian-abort-ack/v2\0"
RUN_CLOSURE_SIGNATURE_DOMAIN_V2 = b"amplifier/custodian-run-closure/v2\0"
RECEIPT_OPERATION_V2 = "responses.create"
RECEIPT_PERSISTENCE_V2 = "persisted"
ABORT_CLEANUP_TIMEOUT_SECONDS = 1.0
# The provider retains receipt, release, and replay evidence until the final
# closure is verified. Bound that local defence-in-depth state even when a
# trusted policy supplies an unexpectedly large run length.
MAX_V2_RELEASE_COUNT = 1_000
_FORBIDDEN_REQUEST_IDS = frozenset(
    {"call_id", "span_id", "sequence", "broker_call_id", "broker_span_id"}
)


def _positive(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise CustodianProtocolError(f"{name} must be a positive integer")
    return value


def _signature(value: Any) -> bytes:
    value = _require_nonempty_string("signature", value)
    try:
        result = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError, TypeError) as error:
        raise CustodianProtocolError("signature is not valid base64") from error
    if len(result) != 64:
        raise CustodianProtocolError("signature is not an Ed25519 signature")
    return result


def ordered_manifest_digest(items: tuple[str, ...]) -> str:
    """Commits to order and cardinality, not merely the set of hashes."""
    return sha256_hex(canonical_json({"version": 1, "items": list(items)}))


@dataclass(frozen=True)
class V2CallScope:
    evaluation_id: str
    root_session_id: str
    session_id: str
    parent_session_id: str | None
    evaluation_policy_digest: str
    broker_channel_id: str
    broker_lease_id: str

    def __post_init__(self) -> None:
        for name in (
            "evaluation_id",
            "root_session_id",
            "session_id",
            "broker_channel_id",
            "broker_lease_id",
        ):
            _require_nonempty_string(name, getattr(self, name))
        _require_optional_string("parent_session_id", self.parent_session_id)
        _require_sha256("evaluation_policy_digest", self.evaluation_policy_digest)

    def as_dict(self) -> dict[str, Any]:
        return {
            "evaluation_id": self.evaluation_id,
            "root_session_id": self.root_session_id,
            "session_id": self.session_id,
            "parent_session_id": self.parent_session_id,
            "evaluation_policy_digest": self.evaluation_policy_digest,
            "broker_channel_id": self.broker_channel_id,
            "broker_lease_id": self.broker_lease_id,
        }


@dataclass(frozen=True)
class CustodiedRequestV2:
    scope: V2CallScope
    canonical_request: bytes
    timeout_seconds: float
    _requested_model: str = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if type(self.scope) is not V2CallScope:
            raise CustodianProtocolError("V2 request scope has an invalid type")
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or not math.isfinite(self.timeout_seconds)
            or not 0 < self.timeout_seconds <= 3600
        ):
            raise CustodianProtocolError("timeout is outside the permitted range")
        document = strict_json_loads(
            self.canonical_request, max_bytes=MAX_REQUEST_BYTES
        )
        if not isinstance(document, dict):
            raise CustodianProtocolError("custodied request must be a JSON object")
        if canonical_json(document) != self.canonical_request:
            raise CustodianProtocolError(
                "custodied request is not RFC8785 canonical JSON"
            )
        if _FORBIDDEN_REQUEST_IDS.intersection(document):
            raise CustodianProtocolError(
                "V2 custodied request must not contain call, span, or sequence identity"
            )
        requested_model = _require_nonempty_string(
            "request.model", document.get("model")
        )
        object.__setattr__(self, "_requested_model", requested_model)

    @property
    def request_object(self) -> dict[str, Any]:
        """Return an independently parsed object, matching V1 request semantics."""
        return strict_json_loads(self.canonical_request, max_bytes=MAX_REQUEST_BYTES)

    @property
    def requested_model(self) -> str:
        return self._requested_model


@dataclass(frozen=True)
class ReleaseEnvelopeIdentityV2:
    """Signed receipt identity that is inseparable from a released response."""

    receipt_id: str
    receipt_hash: str
    broker_call_id: str
    broker_span_id: str
    broker_sequence: int
    response_id: str
    served_model: str
    status: Literal["completed"]

    def __post_init__(self) -> None:
        for name in (
            "receipt_id",
            "broker_call_id",
            "broker_span_id",
            "response_id",
            "served_model",
        ):
            _require_nonempty_string(name, getattr(self, name))
        _require_sha256("receipt_hash", self.receipt_hash)
        _positive("broker_sequence", self.broker_sequence)
        if self.status != "completed":
            raise CustodianProtocolError(
                "release envelope identity has an invalid terminal status"
            )

    def as_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "receipt_hash": self.receipt_hash,
            "broker_call_id": self.broker_call_id,
            "broker_span_id": self.broker_span_id,
            "broker_sequence": self.broker_sequence,
            "response_id": self.response_id,
            "served_model": self.served_model,
            "status": self.status,
        }


@dataclass(frozen=True)
class ReleaseRequestV2:
    scope: V2CallScope
    receipt_hash: str
    broker_call_id: str
    broker_span_id: str
    broker_sequence: int
    release_number: int
    released_response_hash: str

    def __post_init__(self) -> None:
        if type(self.scope) is not V2CallScope:
            raise CustodianProtocolError("V2 release scope has an invalid type")
        _require_sha256("receipt_hash", self.receipt_hash)
        _require_sha256("released_response_hash", self.released_response_hash)
        _require_nonempty_string("broker_call_id", self.broker_call_id)
        _require_nonempty_string("broker_span_id", self.broker_span_id)
        _positive("broker_sequence", self.broker_sequence)
        _positive("release_number", self.release_number)

    def as_dict(self) -> dict[str, Any]:
        return {
            **self.scope.as_dict(),
            "receipt_hash": self.receipt_hash,
            "broker_call_id": self.broker_call_id,
            "broker_span_id": self.broker_span_id,
            "broker_sequence": self.broker_sequence,
            "release_number": self.release_number,
            "released_response_hash": self.released_response_hash,
        }


@dataclass(frozen=True)
class AbortRequestV2:
    scope: V2CallScope
    release_number: int
    receipt_hash: str | None = None
    broker_call_id: str | None = None
    broker_span_id: str | None = None
    broker_sequence: int | None = None
    operation: Literal["responses.create"] = RECEIPT_OPERATION_V2
    reason: Literal["provider-abort"] = "provider-abort"

    def __post_init__(self) -> None:
        if type(self.scope) is not V2CallScope:
            raise CustodianProtocolError("V2 abort scope has an invalid type")
        if self.operation != RECEIPT_OPERATION_V2:
            raise CustodianProtocolError("abort operation is invalid")
        if self.reason != "provider-abort":
            raise CustodianProtocolError("abort reason is invalid")
        _positive("release_number", self.release_number)
        values = (
            self.receipt_hash,
            self.broker_call_id,
            self.broker_span_id,
            self.broker_sequence,
        )
        if any(value is not None for value in values) and any(
            value is None for value in values
        ):
            raise CustodianProtocolError("abort receipt binding must be complete")
        if self.receipt_hash is not None:
            _require_sha256("receipt_hash", self.receipt_hash)
            _require_nonempty_string("broker_call_id", self.broker_call_id)
            _require_nonempty_string("broker_span_id", self.broker_span_id)
            _positive("broker_sequence", self.broker_sequence)

    def as_dict(self) -> dict[str, Any]:
        return {
            **self.scope.as_dict(),
            "release_number": self.release_number,
            "receipt_hash": self.receipt_hash,
            "broker_call_id": self.broker_call_id,
            "broker_span_id": self.broker_span_id,
            "broker_sequence": self.broker_sequence,
            "operation": self.operation,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ReleaseResponseV2:
    signed_release_ack: bytes
    release_ack_hash: str
    signed_run_closure: bytes | None = None
    run_closure_hash: str | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.signed_release_ack, bytes)
            or not self.signed_release_ack
            or len(self.signed_release_ack) > MAX_RECEIPT_BYTES
        ):
            raise CustodianProtocolError(
                "signed release acknowledgement bytes are invalid"
            )
        if _require_sha256("release_ack_hash", self.release_ack_hash) != sha256_hex(
            self.signed_release_ack
        ):
            raise CustodianProtocolError(
                "release acknowledgement hash does not match acknowledgement bytes"
            )
        if (self.signed_run_closure is None) != (self.run_closure_hash is None):
            raise CustodianProtocolError("run closure bytes and hash must be paired")
        if self.signed_run_closure is not None:
            if (
                not isinstance(self.signed_run_closure, bytes)
                or not self.signed_run_closure
                or len(self.signed_run_closure) > MAX_RECEIPT_BYTES
            ):
                raise CustodianProtocolError("signed run closure bytes are invalid")
            if _require_sha256("run_closure_hash", self.run_closure_hash) != sha256_hex(
                self.signed_run_closure
            ):
                raise CustodianProtocolError(
                    "run closure hash does not match closure bytes"
                )


@dataclass(frozen=True)
class AbortResponseV2:
    signed_abort_ack: bytes
    abort_ack_hash: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.signed_abort_ack, bytes)
            or not self.signed_abort_ack
            or len(self.signed_abort_ack) > MAX_RECEIPT_BYTES
        ):
            raise CustodianProtocolError(
                "signed abort acknowledgement bytes are invalid"
            )
        if _require_sha256("abort_ack_hash", self.abort_ack_hash) != sha256_hex(
            self.signed_abort_ack
        ):
            raise CustodianProtocolError(
                "abort acknowledgement hash does not match acknowledgement bytes"
            )


class CustodianClientV2(Protocol):
    async def create(self, request: CustodiedRequestV2) -> CustodiedResponse: ...
    async def commit_release(self, request: ReleaseRequestV2) -> ReleaseResponseV2: ...
    async def abort(self, request: AbortRequestV2) -> AbortResponseV2: ...
    async def hard_abort(self, request: AbortRequestV2) -> None: ...


class _DispatchPhase(StrEnum):
    """Lifecycle phases held by each V2 dispatch reservation."""

    RESERVED = "RESERVED"
    RECEIPT_VERIFIED = "RECEIPT_VERIFIED"
    RELEASING = "RELEASING"
    RELEASED = "RELEASED"
    ABORTING = "ABORTING"
    ABORTED = "ABORTED"
    TERMINALIZATION_FAILED = "TERMINALIZATION_FAILED"


class DispatchReservationV2(Protocol):
    """The provider-visible portion of a V2 dispatch reservation."""

    @property
    def release_number(self) -> int: ...


@dataclass
class _V2DispatchReservation:
    """One dispatch's local lifecycle and private release authority."""

    release_number: int
    phase: _DispatchPhase = field(
        default=_DispatchPhase.RESERVED, init=False, compare=False
    )
    _release_ownership_token: object = field(
        default_factory=object, init=False, repr=False, compare=False
    )
    abort_request_hash: str | None = field(default=None, init=False, compare=False)
    abort_result: asyncio.Future[None] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    terminal_owner_task: asyncio.Task[None] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    abort_worker: asyncio.Task[None] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    hard_close_task: asyncio.Task[None] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    verified_abort_ack_hash: str | None = field(default=None, init=False, compare=False)
    terminalization_failure: str | None = field(default=None, init=False, compare=False)


def _private_dispatch_reservation(
    reservation: DispatchReservationV2,
) -> _V2DispatchReservation:
    """Keep a reservation's private release authority inaccessible to callers."""

    if type(reservation) is not _V2DispatchReservation:
        raise CustodianProtocolError("V2 dispatch reservation has an invalid type")
    return reservation


class _ReleaseState:
    """Short-held run ordering state; reservations own their phase machines."""

    def __init__(self) -> None:
        self.lock = asyncio.Lock()
        self.next_release = 1
        self.active: _V2DispatchReservation | None = None
        self.closed = False
        self.receipts: list[str] = []
        self.acks: list[str] = []

    async def reserve(self, count: int) -> _V2DispatchReservation:
        async with self.lock:
            if self.active is not None or self.next_release > count or self.closed:
                raise CustodianProtocolError(
                    "custodian run is unavailable or already closed"
                )
            self.active = _V2DispatchReservation(self.next_release)
            return self.active

    def _require_active(
        self, reservation: _V2DispatchReservation, phase: _DispatchPhase
    ) -> None:
        if self.active is not reservation or reservation.phase != phase:
            raise CustodianProtocolError("V2 dispatch reservation phase is invalid")

    async def receipt(self, reservation: _V2DispatchReservation, value: str) -> None:
        async with self.lock:
            self._require_active(reservation, _DispatchPhase.RESERVED)
            if reservation.release_number != len(self.receipts) + 1:
                raise CustodianProtocolError("V2 receipt ordering is invalid")
            self.receipts.append(_require_sha256("receipt_hash", value))
            reservation.phase = _DispatchPhase.RECEIPT_VERIFIED

    async def claim_release(self, reservation: _V2DispatchReservation) -> object:
        async with self.lock:
            self._require_active(reservation, _DispatchPhase.RECEIPT_VERIFIED)
            if reservation.release_number != self.next_release:
                raise CustodianProtocolError("V2 dispatch reservation is out of order")
            reservation.phase = _DispatchPhase.RELEASING
            return reservation._release_ownership_token

    async def manifests(
        self, reservation: _V2DispatchReservation, token: object, next_ack: str
    ) -> tuple[str, str]:
        async with self.lock:
            self._require_active(reservation, _DispatchPhase.RELEASING)
            if token is not reservation._release_ownership_token:
                raise CustodianProtocolError("V2 release ownership token is invalid")
            if len(self.receipts) != reservation.release_number:
                raise CustodianProtocolError(
                    "V2 closure has incomplete receipt evidence"
                )
            return ordered_manifest_digest(
                tuple(self.receipts)
            ), ordered_manifest_digest(
                (*self.acks, _require_sha256("release_ack_hash", next_ack))
            )

    async def complete_release(
        self, reservation: _V2DispatchReservation, token: object, value: str
    ) -> None:
        async with self.lock:
            self._require_active(reservation, _DispatchPhase.RELEASING)
            if token is not reservation._release_ownership_token:
                raise CustodianProtocolError("V2 release ownership token is invalid")
            if reservation.release_number != len(self.acks) + 1:
                raise CustodianProtocolError(
                    "V2 release acknowledgement ordering is invalid"
                )
            self.acks.append(_require_sha256("release_ack_hash", value))
            self.next_release += 1
            reservation.phase = _DispatchPhase.RELEASED
            self.active = None

    async def begin_abort(
        self,
        reservation: _V2DispatchReservation,
        request_hash: str,
        terminalizer: Callable[[asyncio.Future[None]], asyncio.Task[None]],
        *,
        release_token: object | None = None,
    ) -> asyncio.Future[None] | None:
        """Claim the sole abort owner or join an equivalent existing owner."""
        async with self.lock:
            if (
                reservation.release_number <= len(self.acks)
                or reservation.phase == _DispatchPhase.RELEASED
            ):
                return None
            # Re-entrant provider cleanup after a failed release must observe the
            # already-owned stable result even though terminalization cleared
            # ``active``. It must never start a second broker abort.
            if reservation.phase in {
                _DispatchPhase.ABORTING,
                _DispatchPhase.ABORTED,
                _DispatchPhase.TERMINALIZATION_FAILED,
            }:
                if reservation.abort_request_hash != request_hash:
                    raise CustodianProtocolError(
                        "V2 abort request conflicts with owner"
                    )
                if reservation.abort_result is None:
                    raise CustodianProtocolError("V2 abort result is unavailable")
                return reservation.abort_result
            if self.active is not reservation:
                raise CustodianProtocolError("V2 abort reservation is not active")
            if release_token is not None:
                if (
                    reservation.phase != _DispatchPhase.RELEASING
                    or release_token is not reservation._release_ownership_token
                ):
                    raise CustodianProtocolError(
                        "V2 failed release ownership is invalid"
                    )
            elif reservation.phase == _DispatchPhase.RELEASING:
                raise CustodianProtocolError("V2 abort cannot preempt an owned release")
            if (
                reservation.phase
                not in {_DispatchPhase.RESERVED, _DispatchPhase.RECEIPT_VERIFIED}
                and release_token is None
            ):
                raise CustodianProtocolError("V2 abort reservation phase is invalid")
            reservation.abort_request_hash = request_hash
            reservation.phase = _DispatchPhase.ABORTING
            result = asyncio.get_running_loop().create_future()
            reservation.abort_result = result

            def start_terminal_owner() -> None:
                """Replace an owner cancelled before its coroutine can run."""
                owner = terminalizer(result)
                reservation.terminal_owner_task = owner
                owner.add_done_callback(restart_cancelled_owner)

            def restart_cancelled_owner(owner: asyncio.Task[None]) -> None:
                # A Task cancelled before its first step cannot handle cancellation
                # inside its coroutine. Keep a current, strongly held owner until
                # the stable result is settled by a terminalizing replacement.
                if owner.cancelled() and not result.done():
                    start_terminal_owner()

            start_terminal_owner()
            return result

    async def record_verified_abort(
        self, reservation: _V2DispatchReservation, ack_hash: str
    ) -> bool:
        async with self.lock:
            if (
                self.active is not reservation
                or reservation.phase != _DispatchPhase.ABORTING
                or reservation.terminalization_failure is not None
            ):
                return False
            reservation.verified_abort_ack_hash = _require_sha256(
                "abort_ack_hash", ack_hash
            )
            return True

    async def record_abort_worker(
        self, reservation: _V2DispatchReservation, worker: asyncio.Task[None]
    ) -> None:
        async with self.lock:
            self._require_active(reservation, _DispatchPhase.ABORTING)
            reservation.abort_worker = worker

    async def record_hard_close(
        self, reservation: _V2DispatchReservation, hard_close: asyncio.Task[None]
    ) -> None:
        async with self.lock:
            self._require_active(reservation, _DispatchPhase.ABORTING)
            reservation.hard_close_task = hard_close

    async def finish_abort(
        self,
        reservation: _V2DispatchReservation,
        phase: Literal[_DispatchPhase.ABORTED, _DispatchPhase.TERMINALIZATION_FAILED],
        failure: str | None = None,
    ) -> None:
        async with self.lock:
            self._require_active(reservation, _DispatchPhase.ABORTING)
            if reservation.abort_worker is None or not reservation.abort_worker.done():
                raise CustodianProtocolError(
                    "V2 abort cannot finish while its worker remains active"
                )
            if (
                reservation.hard_close_task is not None
                and not reservation.hard_close_task.done()
            ):
                raise CustodianProtocolError(
                    "V2 abort cannot finish while its hard close remains active"
                )
            if (
                phase == _DispatchPhase.ABORTED
                and reservation.verified_abort_ack_hash is None
            ):
                raise CustodianProtocolError(
                    "V2 abort cannot finish without acknowledgement"
                )
            if phase == _DispatchPhase.TERMINALIZATION_FAILED:
                reservation.terminalization_failure = failure or "abort-failed"
            reservation.phase = phase
            self.active = None
            self.closed = True


class _VerificationState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.sequence = 0
        self.ids: set[str] = set()

    def accept(self, sequence: int, *identities: str) -> None:
        with self.lock:
            if sequence <= self.sequence:
                raise CustodianProtocolError("broker sequence is not monotonic")
            if any(value in self.ids for value in identities):
                raise CustodianProtocolError("broker identity was replayed")
            self.sequence = sequence
            self.ids.update(identities)


@dataclass(frozen=True)
class CustodianAuthorityV2:
    receipt_mode: Literal["required"]
    evaluation_id: str
    root_session_id: str
    evaluation_policy_digest: str
    broker_channel_id: str
    broker_lease_id: str
    requested_model: str
    approved_served_models: tuple[str, ...]
    route_policy_digest: str
    key_set_digest: str
    deployment: str
    public_keys: Mapping[str, bytes]
    client: CustodianClientV2
    expected_release_count: int
    provider: Literal["openai"] = "openai"
    endpoint: Literal["responses"] = "responses"
    _release_state: _ReleaseState = field(
        default_factory=_ReleaseState, init=False, repr=False, compare=False
    )
    _verification_state: _VerificationState = field(
        default_factory=_VerificationState, init=False, repr=False, compare=False
    )
    _verification_keys: Mapping[str, Ed25519PublicKey] = field(
        init=False, repr=False, compare=False
    )
    _terminal_abort_reservation: _V2DispatchReservation | None = field(
        default=None, init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        if self.receipt_mode != RECEIPT_MODE_REQUIRED:
            raise CustodianProtocolError("invalid V2 required-mode authority")
        for name in (
            "evaluation_id",
            "root_session_id",
            "broker_channel_id",
            "broker_lease_id",
            "requested_model",
            "deployment",
        ):
            _require_nonempty_string(name, getattr(self, name))
        for name in (
            "evaluation_policy_digest",
            "route_policy_digest",
            "key_set_digest",
        ):
            _require_sha256(name, getattr(self, name))
        if self.provider != "openai" or self.endpoint != "responses":
            raise CustodianProtocolError("V2 authority has an invalid provider route")
        if (
            _positive("expected_release_count", self.expected_release_count)
            > MAX_V2_RELEASE_COUNT
        ):
            raise CustodianProtocolError(
                f"expected_release_count exceeds maximum of {MAX_V2_RELEASE_COUNT}"
            )
        if (
            not isinstance(self.approved_served_models, tuple)
            or not self.approved_served_models
            or len(set(self.approved_served_models)) != len(self.approved_served_models)
        ):
            raise CustodianProtocolError(
                "V2 approved served models must be a unique nonempty tuple"
            )
        for model in self.approved_served_models:
            _require_nonempty_string("approved_served_model", model)
        if not isinstance(self.public_keys, Mapping) or not self.public_keys:
            raise CustodianProtocolError("V2 required mode needs pinned public keys")
        keys: dict[str, bytes] = {}
        verification_keys: dict[str, Ed25519PublicKey] = {}
        for key_id, key in self.public_keys.items():
            _require_nonempty_string("key_id", key_id)
            if not isinstance(key, bytes) or len(key) != 32:
                raise CustodianProtocolError("Ed25519 public keys must be 32 raw bytes")
            keys[key_id] = bytes(key)
            try:
                verification_keys[key_id] = Ed25519PublicKey.from_public_bytes(key)
            except ValueError as error:
                raise CustodianProtocolError(
                    "Ed25519 public keys must be valid raw public keys"
                ) from error
        object.__setattr__(self, "public_keys", MappingProxyType(keys))
        object.__setattr__(
            self, "_verification_keys", MappingProxyType(verification_keys)
        )
        if not all(
            callable(getattr(self.client, name, None))
            for name in ("create", "commit_release", "abort", "hard_abort")
        ):
            raise CustodianProtocolError(
                "V2 authority needs create, commit_release, and abort client methods"
            )

    async def reserve_dispatch(self) -> DispatchReservationV2:
        return await self._release_state.reserve(self.expected_release_count)

    async def record_verified_receipt(
        self, reservation: DispatchReservationV2, receipt_hash: str
    ) -> None:
        await self._release_state.receipt(
            _private_dispatch_reservation(reservation), receipt_hash
        )

    async def claim_release(self, reservation: DispatchReservationV2) -> object:
        return await self._release_state.claim_release(
            _private_dispatch_reservation(reservation)
        )

    async def expected_manifests(
        self, reservation: DispatchReservationV2, token: object, ack_hash: str
    ) -> tuple[str, str]:
        return await self._release_state.manifests(
            _private_dispatch_reservation(reservation), token, ack_hash
        )

    async def complete_release(
        self, reservation: DispatchReservationV2, token: object, ack_hash: str
    ) -> None:
        await self._release_state.complete_release(
            _private_dispatch_reservation(reservation), token, ack_hash
        )

    @property
    def verified_abort_ack_hash(self) -> str | None:
        reservation = self._terminal_abort_reservation
        return None if reservation is None else reservation.verified_abort_ack_hash

    @property
    def abort_terminalization_failure(self) -> str | None:
        reservation = self._terminal_abort_reservation
        return None if reservation is None else reservation.terminalization_failure

    def verify_signature(
        self,
        key_id: str,
        signature: bytes,
        signing_bytes: bytes,
        *,
        unknown_key_error: str = "custodian signing key is not pinned",
        verification_error: str = "custodian signature verification failed",
    ) -> None:
        """Verify with a pinned key object constructed during policy validation."""
        key = self._verification_keys.get(key_id)
        if key is None:
            raise CustodianProtocolError(unknown_key_error)
        try:
            key.verify(signature, signing_bytes)
        except InvalidSignature as error:
            raise CustodianProtocolError(verification_error) from error

    def _verify_abort_ack(
        self, request: AbortRequestV2, response: AbortResponseV2
    ) -> None:
        acknowledgement = SignedAbortAckV2.parse(response.signed_abort_ack)
        self.verify_signature(
            acknowledgement.fields["key_id"],
            acknowledgement.signature_bytes,
            acknowledgement.signing_bytes,
            unknown_key_error="abort acknowledgement key is not pinned",
            verification_error="abort acknowledgement signature verification failed",
        )
        if any(
            acknowledgement.fields[name] != value
            for name, value in request.as_dict().items()
        ):
            raise CustodianProtocolError("abort acknowledgement binding is invalid")

    async def abort_dispatch(
        self,
        reservation: DispatchReservationV2,
        request: AbortRequestV2,
        *,
        timeout_seconds: float,
    ) -> None:
        """Join exactly one durable abort result for a canonical request."""
        if type(request) is not AbortRequestV2:
            raise CustodianProtocolError("V2 abort request has an invalid type")
        reservation = _private_dispatch_reservation(reservation)
        if request.release_number != reservation.release_number:
            raise CustodianProtocolError(
                "V2 abort request has an invalid release number"
            )
        result = await self._begin_abort(
            reservation, request, timeout_seconds=timeout_seconds
        )
        if result is not None:
            await self._join_abort(result)

    async def fail_release_to_abort(
        self,
        reservation: DispatchReservationV2,
        release_token: object,
        request: AbortRequestV2,
        *,
        timeout_seconds: float,
    ) -> None:
        """Atomically transfer the exact failed-release owner to terminal abort."""
        if type(request) is not AbortRequestV2:
            raise CustodianProtocolError("V2 abort request has an invalid type")
        reservation = _private_dispatch_reservation(reservation)
        if request.release_number != reservation.release_number:
            raise CustodianProtocolError(
                "V2 abort request has an invalid release number"
            )
        result = await self._begin_abort(
            reservation,
            request,
            timeout_seconds=timeout_seconds,
            release_token=release_token,
        )
        if result is not None:
            await self._join_abort(result)

    async def _begin_abort(
        self,
        reservation: _V2DispatchReservation,
        request: AbortRequestV2,
        *,
        timeout_seconds: float,
        release_token: object | None = None,
    ) -> asyncio.Future[None] | None:
        request_hash = sha256_hex(canonical_json(request.as_dict()))
        return await self._release_state.begin_abort(
            reservation,
            request_hash,
            lambda result: asyncio.create_task(
                self._terminalize_abort_result(
                    reservation,
                    request,
                    result,
                    timeout_seconds=min(timeout_seconds, 5.0),
                )
            ),
            release_token=release_token,
        )

    @staticmethod
    async def _join_abort(result: asyncio.Future[None]) -> None:
        """Join the reservation's stable terminal result, not its owner task."""
        await CustodianAuthorityV2._wait_task_done(result)
        result.result()

    @staticmethod
    async def _wait_task_done(task: asyncio.Future[Any]) -> None:
        """Join a provider-owned child without leaking its result yet.

        Cancellation belongs to a caller, not to a durable terminalization owner:
        repeated cancellation cannot detach the child or clear the reservation
        before the child has stopped.
        """
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue

    @staticmethod
    async def _wait_task_until(task: asyncio.Task[Any], deadline_at: float) -> None:
        """Wait for a child through a deadline without transferring cancellation."""
        loop = asyncio.get_running_loop()
        while not task.done():
            remaining = deadline_at - loop.time()
            if remaining <= 0:
                return
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=remaining)
            except asyncio.TimeoutError:
                return
            except asyncio.CancelledError:
                continue

    @staticmethod
    async def _await_terminal_state(awaitable: Any) -> Any:
        """Complete a short state transition despite cancellation of its owner."""
        transition = asyncio.ensure_future(awaitable)
        while not transition.done():
            try:
                await asyncio.shield(transition)
            except asyncio.CancelledError:
                continue
        return transition.result()

    async def _terminalize_abort_result(
        self,
        reservation: _V2DispatchReservation,
        request: AbortRequestV2,
        result: asyncio.Future[None],
        *,
        timeout_seconds: float,
    ) -> None:
        """Resolve the stable result after terminal state and child joins complete."""
        try:
            await self._terminalize_abort(
                reservation, request, timeout_seconds=timeout_seconds
            )
        except asyncio.CancelledError as error:
            object.__setattr__(self, "_terminal_abort_reservation", reservation)
            if not result.done():
                result.set_exception(error)
        except Exception as error:  # noqa: BLE001 - preserve terminal result failure
            object.__setattr__(self, "_terminal_abort_reservation", reservation)
            if not result.done():
                result.set_exception(error)
        else:
            object.__setattr__(self, "_terminal_abort_reservation", reservation)
            if not result.done():
                result.set_result(None)

    async def _terminalize_abort(
        self,
        reservation: _V2DispatchReservation,
        request: AbortRequestV2,
        *,
        timeout_seconds: float,
    ) -> None:
        """Own the broker abort task and never finish while that task remains live."""
        loop = asyncio.get_running_loop()
        deadline_at = loop.time() + timeout_seconds

        async def obtain_acknowledgement() -> None:
            response = await self.client.abort(request)
            self._verify_abort_ack(request, response)
            if loop.time() >= deadline_at:
                raise TimeoutError
            if not await self._release_state.record_verified_abort(
                reservation, response.abort_ack_hash
            ):
                raise CustodianProtocolError(
                    "V2 abort completed after terminalization had already failed"
                )

        worker = asyncio.create_task(obtain_acknowledgement())
        await self._await_terminal_state(
            self._release_state.record_abort_worker(reservation, worker)
        )
        await self._wait_task_until(worker, deadline_at)
        if worker.done():
            try:
                worker.result()
            except TimeoutError as error:
                await self._await_terminal_state(
                    self._release_state.finish_abort(
                        reservation,
                        _DispatchPhase.TERMINALIZATION_FAILED,
                        "terminalization-timeout",
                    )
                )
                raise CustodianProtocolError(
                    "V2 durable abort terminalization timed out"
                ) from error
            except (asyncio.CancelledError, Exception) as error:
                await self._await_terminal_state(
                    self._release_state.finish_abort(
                        reservation,
                        _DispatchPhase.TERMINALIZATION_FAILED,
                        "abort-failed",
                    )
                )
                raise CustodianProtocolError(
                    "V2 durable abort could not be acknowledged"
                ) from error
            await self._await_terminal_state(
                self._release_state.finish_abort(reservation, _DispatchPhase.ABORTED)
            )
            return

        cleanup_error = await self._hard_abort_and_join(reservation, request, worker)
        await self._await_terminal_state(
            self._release_state.finish_abort(
                reservation,
                _DispatchPhase.TERMINALIZATION_FAILED,
                "terminalization-cleanup-failed"
                if cleanup_error is not None
                else "terminalization-timeout",
            )
        )
        if cleanup_error is not None:
            raise CustodianProtocolError(
                "V2 durable abort terminalization cleanup failed"
            ) from cleanup_error
        raise CustodianProtocolError("V2 durable abort terminalization timed out")

    async def _hard_abort_and_join(
        self,
        reservation: _V2DispatchReservation,
        request: AbortRequestV2,
        worker: asyncio.Task[None],
    ) -> BaseException | None:
        """Hard-close transport and join its worker under one fixed cleanup deadline.

        A transport that ignores hard close cannot be made safe by detaching it.  In
        that external-supervisor case the reservation and provider-owned children stay
        pending; this provider does not falsely claim bounded completion.
        """
        loop = asyncio.get_running_loop()
        cleanup_deadline = loop.time() + ABORT_CLEANUP_TIMEOUT_SECONDS
        cleanup_error: BaseException | None = None
        hard_close = asyncio.create_task(self.client.hard_abort(request))
        await self._await_terminal_state(
            self._release_state.record_hard_close(reservation, hard_close)
        )
        await self._wait_task_until(hard_close, cleanup_deadline)
        if not hard_close.done():
            cleanup_error = TimeoutError(
                "hard abort did not terminate within cleanup bound"
            )
            hard_close.cancel()
            # A conforming close must stop within the cleanup deadline.  If a
            # transport ignores cancellation, this intentionally remains pending:
            # an external supervisor, not this provider, must eventually end it.
            await self._wait_task_done(hard_close)
        try:
            hard_close.result()
        except asyncio.CancelledError as error:
            cleanup_error = error
        except Exception as error:  # noqa: BLE001 - preserve broker cleanup failure
            cleanup_error = error

        if not worker.done():
            worker.cancel()
        await self._wait_task_until(worker, cleanup_deadline)
        if not worker.done():
            cleanup_error = cleanup_error or TimeoutError(
                "abort worker did not terminate within cleanup bound"
            )
            # Never detach an abort worker. A cancellation-ignoring transport may
            # exceed this bound, and remains pending under external supervision.
            await self._wait_task_done(worker)
        try:
            worker.result()
        except (asyncio.CancelledError, CustodianProtocolError, TimeoutError):
            pass
        except Exception as error:  # noqa: BLE001 - preserve broker cleanup failure
            cleanup_error = cleanup_error or error
        return cleanup_error


def create_custodian_authority_v2(
    *,
    evaluation_id: str,
    root_session_id: str,
    evaluation_policy_digest: str,
    broker_channel_id: str,
    broker_lease_id: str,
    requested_model: str,
    approved_served_models: tuple[str, ...],
    route_policy_digest: str,
    key_set_digest: str,
    deployment: str,
    public_keys: Mapping[str, bytes],
    client: CustodianClientV2,
    expected_release_count: int,
) -> CustodianAuthorityV2:
    return CustodianAuthorityV2(
        receipt_mode=RECEIPT_MODE_REQUIRED,
        evaluation_id=evaluation_id,
        root_session_id=root_session_id,
        evaluation_policy_digest=evaluation_policy_digest,
        broker_channel_id=broker_channel_id,
        broker_lease_id=broker_lease_id,
        requested_model=requested_model,
        approved_served_models=approved_served_models,
        route_policy_digest=route_policy_digest,
        key_set_digest=key_set_digest,
        deployment=deployment,
        public_keys=public_keys,
        client=client,
        expected_release_count=expected_release_count,
    )


def _optional_visibility(value: Any) -> str | None:
    if value is None:
        return None
    if value not in {"internal", "developer", "user"}:
        raise CustodianProtocolError("release envelope visibility is invalid")
    return value


def _reject_extra_fields(value: Any, label: str) -> None:
    """Reject Pydantic extensions instead of silently omitting semantics."""
    extras = getattr(value, "model_extra", None)
    if extras is None:
        extras = getattr(value, "__pydantic_extra__", None)
    if extras:
        raise CustodianProtocolError(f"release envelope {label} has unknown fields")


def _content(value: Any) -> dict[str, Any]:
    if type(value) is TextBlock:
        _reject_extra_fields(value, "text block")
        if not isinstance(value.text, str):
            raise CustodianProtocolError("release envelope text block is invalid")
        return {
            "type": "text",
            "text": value.text,
            "visibility": _optional_visibility(value.visibility),
        }
    if type(value) is ThinkingBlock:
        _reject_extra_fields(value, "thinking block")
        if (
            not isinstance(value.thinking, str)
            or not isinstance(value.signature, str | type(None))
            or not isinstance(value.content, list | type(None))
        ):
            raise CustodianProtocolError("release envelope thinking block is invalid")
        return {
            "type": "thinking",
            "thinking": value.thinking,
            "signature": value.signature,
            "content": value.content,
            "visibility": _optional_visibility(value.visibility),
        }
    if type(value) is ToolCallBlock:
        _reject_extra_fields(value, "tool call block")
        if (
            not isinstance(value.id, str)
            or not value.id
            or not isinstance(value.name, str)
            or not value.name
            or not isinstance(value.input, dict)
        ):
            raise CustodianProtocolError("release envelope tool call block is invalid")
        return {
            "type": "tool_call",
            "id": value.id,
            "name": value.name,
            "input": value.input,
            "visibility": _optional_visibility(value.visibility),
        }
    raise CustodianProtocolError("release envelope has unsupported content block")


def _tool_call(value: Any) -> dict[str, Any]:
    if type(value) is not ToolCall:
        raise CustodianProtocolError("release envelope tool call is invalid")
    _reject_extra_fields(value, "tool call")
    if (
        not isinstance(value.id, str)
        or not value.id
        or not isinstance(value.name, str)
        or not value.name
        or not isinstance(value.arguments, dict)
    ):
        raise CustodianProtocolError("release envelope tool call is invalid")
    return {"id": value.id, "name": value.name, "arguments": value.arguments}


def _usage_envelope(usage: Usage | None) -> dict[str, Any] | None:
    if usage is None:
        return None
    if type(usage) is not Usage:
        raise CustodianProtocolError("release envelope usage has an invalid type")
    _reject_extra_fields(usage, "usage")
    values: dict[str, Any] = {}
    for name in (
        "input_tokens",
        "output_tokens",
        "total_tokens",
        "reasoning_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
    ):
        value = getattr(usage, name)
        required = name in {"input_tokens", "output_tokens", "total_tokens"}
        if value is None and not required:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise CustodianProtocolError("release envelope usage is invalid")
        values[name] = value
    if usage.cost_usd is not None:
        if (
            not isinstance(usage.cost_usd, Decimal)
            or not usage.cost_usd.is_finite()
            or usage.cost_usd < 0
        ):
            raise CustodianProtocolError("release envelope cost is invalid")
        values["cost_usd"] = str(usage.cost_usd)
    return values


def canonical_release_envelope(
    response: ChatResponse, identity: ReleaseEnvelopeIdentityV2
) -> bytes:
    """Canonicalize only the explicit V2 response semantics and receipt identity."""
    if not isinstance(response, ChatResponse):
        raise CustodianProtocolError("release envelope response has an invalid type")
    _reject_extra_fields(response, "response")
    if type(identity) is not ReleaseEnvelopeIdentityV2:
        raise CustodianProtocolError("release envelope identity has an invalid type")
    if response.degradation is not None:
        raise CustodianProtocolError("release envelope degradation is unsupported")
    # These provider-specific projections can carry semantics which are not in
    # the supported V2 envelope.  Required-V2 sanitizes them before release and
    # adds only receipt-derived metadata after the broker acknowledgement.
    if (
        response.metadata is not None
        or getattr(response, "content_blocks", None) is not None
    ):
        raise CustodianProtocolError(
            "release envelope has unsupported metadata or content projections"
        )
    if not isinstance(response.content, list):
        raise CustodianProtocolError("release envelope content is invalid")
    tool_calls = response.tool_calls
    if tool_calls is not None and not isinstance(tool_calls, list):
        raise CustodianProtocolError("release envelope tool calls are invalid")
    values = {
        "version": RELEASE_ENVELOPE_VERSION_V2,
        "receipt": identity.as_dict(),
        "content": [_content(item) for item in response.content],
        "tool_calls": None
        if tool_calls is None
        else [_tool_call(item) for item in tool_calls],
        "text": getattr(response, "text", None),
        "output_text": getattr(response, "output_text", None),
        "finish_reason": response.finish_reason,
        "usage": _usage_envelope(response.usage),
    }
    if any(
        value is not None and not isinstance(value, str)
        for value in (
            values["text"],
            values["output_text"],
            values["finish_reason"],
        )
    ):
        raise CustodianProtocolError("release envelope scalar is invalid")
    return canonical_json(values)


def canonical_released_response_hash(
    response: ChatResponse, identity: ReleaseEnvelopeIdentityV2
) -> str:
    return sha256_hex(canonical_release_envelope(response, identity))


_SCOPE_FIELDS = frozenset(V2CallScope.__dataclass_fields__)
RECEIPT_FIELDS_V2 = frozenset(
    {
        "version",
        "receipt_id",
        *_SCOPE_FIELDS,
        "broker_call_id",
        "broker_span_id",
        "sequence",
        "operation",
        "provider",
        "endpoint",
        "deployment",
        "requested_model",
        "approved_served_models",
        "route_policy_digest",
        "key_set_digest",
        "api_response_id",
        "api_response_model",
        "api_response_status",
        "request_hash",
        "raw_response_hash",
        "persistence",
        "key_id",
        "signature",
    }
)
RELEASE_ACK_FIELDS_V2 = frozenset(
    {
        "version",
        *_SCOPE_FIELDS,
        "receipt_hash",
        "broker_call_id",
        "broker_span_id",
        "broker_sequence",
        "release_number",
        "released_response_hash",
        "key_id",
        "signature",
    }
)
RUN_CLOSURE_FIELDS_V2 = frozenset(
    {
        "version",
        *_SCOPE_FIELDS,
        "route_policy_digest",
        "key_set_digest",
        "expected_release_count",
        "total_dispatched",
        "total_released",
        "ordered_receipt_manifest_digest",
        "ordered_release_manifest_digest",
        "ledger_manifest_digest",
        "ledger_root_digest",
        "final_release_number",
        "final_receipt_hash",
        "final_release_ack_hash",
        "terminal_status",
        "key_id",
        "signature",
    }
)
ABORT_ACK_FIELDS_V2 = frozenset(
    {
        "version",
        *_SCOPE_FIELDS,
        "release_number",
        "receipt_hash",
        "broker_call_id",
        "broker_span_id",
        "broker_sequence",
        "operation",
        "reason",
        "key_id",
        "signature",
    }
)


@dataclass(frozen=True)
class _Signed:
    fields: Mapping[str, Any]
    signature_bytes: bytes
    domain: bytes

    @property
    def signing_bytes(self) -> bytes:
        data = dict(self.fields)
        del data["signature"]
        return self.domain + canonical_json(data)


def _parse(raw: bytes, keys: frozenset[str], domain: bytes, label: str) -> _Signed:
    fields = strict_json_loads(raw, max_bytes=MAX_RECEIPT_BYTES, required_keys=keys)
    if canonical_json(fields) != raw:
        raise CustodianProtocolError(f"{label} is not RFC8785 canonical JSON")
    _require_nonempty_string("key_id", fields["key_id"])
    _require_nonempty_string("version", fields["version"])
    return _Signed(
        MappingProxyType(dict(fields)), _signature(fields["signature"]), domain
    )


class ReceiptV2(_Signed):
    @classmethod
    def parse(cls, raw: bytes) -> ReceiptV2:
        data = _parse(raw, RECEIPT_FIELDS_V2, RECEIPT_SIGNATURE_DOMAIN_V2, "receipt")
        for name in (
            "receipt_id",
            "broker_call_id",
            "broker_span_id",
            "operation",
            "provider",
            "endpoint",
            "deployment",
            "requested_model",
            "api_response_id",
            "api_response_model",
            "api_response_status",
            "persistence",
        ):
            _require_nonempty_string(name, data.fields[name])
        V2CallScope(**{name: data.fields[name] for name in _SCOPE_FIELDS})
        for name in (
            "route_policy_digest",
            "key_set_digest",
            "request_hash",
            "raw_response_hash",
        ):
            _require_sha256(name, data.fields[name])
        _positive("sequence", data.fields["sequence"])
        if (
            not isinstance(data.fields["approved_served_models"], list)
            or not data.fields["approved_served_models"]
            or len(set(data.fields["approved_served_models"]))
            != len(data.fields["approved_served_models"])
        ):
            raise CustodianProtocolError("receipt approved served models are invalid")
        for model in data.fields["approved_served_models"]:
            _require_nonempty_string("approved_served_model", model)
        return cls(data.fields, data.signature_bytes, data.domain)


class SignedReleaseAckV2(_Signed):
    @classmethod
    def parse(cls, raw: bytes) -> SignedReleaseAckV2:
        data = _parse(
            raw,
            RELEASE_ACK_FIELDS_V2,
            RELEASE_ACK_SIGNATURE_DOMAIN_V2,
            "release acknowledgement",
        )
        V2CallScope(**{name: data.fields[name] for name in _SCOPE_FIELDS})
        for name in ("receipt_hash", "released_response_hash"):
            _require_sha256(name, data.fields[name])
        for name in ("broker_call_id", "broker_span_id"):
            _require_nonempty_string(name, data.fields[name])
        _positive("broker_sequence", data.fields["broker_sequence"])
        _positive("release_number", data.fields["release_number"])
        return cls(data.fields, data.signature_bytes, data.domain)


class SignedAbortAckV2(_Signed):
    @classmethod
    def parse(cls, raw: bytes) -> SignedAbortAckV2:
        data = _parse(
            raw,
            ABORT_ACK_FIELDS_V2,
            ABORT_ACK_SIGNATURE_DOMAIN_V2,
            "abort acknowledgement",
        )
        V2CallScope(**{name: data.fields[name] for name in _SCOPE_FIELDS})
        AbortRequestV2(
            scope=V2CallScope(**{name: data.fields[name] for name in _SCOPE_FIELDS}),
            release_number=data.fields["release_number"],
            receipt_hash=data.fields["receipt_hash"],
            broker_call_id=data.fields["broker_call_id"],
            broker_span_id=data.fields["broker_span_id"],
            broker_sequence=data.fields["broker_sequence"],
            reason=data.fields["reason"],
        )
        if data.fields["version"] != ABORT_ACK_VERSION_V2:
            raise CustodianProtocolError("abort acknowledgement version is invalid")
        return cls(data.fields, data.signature_bytes, data.domain)


class SignedRunClosureV2(_Signed):
    @classmethod
    def parse(cls, raw: bytes) -> SignedRunClosureV2:
        data = _parse(
            raw, RUN_CLOSURE_FIELDS_V2, RUN_CLOSURE_SIGNATURE_DOMAIN_V2, "run closure"
        )
        V2CallScope(**{name: data.fields[name] for name in _SCOPE_FIELDS})
        for name in (
            "route_policy_digest",
            "key_set_digest",
            "ordered_receipt_manifest_digest",
            "ordered_release_manifest_digest",
            "ledger_manifest_digest",
            "ledger_root_digest",
            "final_receipt_hash",
            "final_release_ack_hash",
        ):
            _require_sha256(name, data.fields[name])
        for name in (
            "expected_release_count",
            "total_dispatched",
            "total_released",
            "final_release_number",
        ):
            _positive(name, data.fields[name])
        if data.fields["terminal_status"] != "completed":
            raise CustodianProtocolError("run closure terminal status is invalid")
        return cls(data.fields, data.signature_bytes, data.domain)
