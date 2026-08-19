"""Strict custodian protocol types and parsing for fail-closed response receipts."""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal, Protocol

import rfc8785

RECEIPT_MODE_REQUIRED = "required"
RECEIPT_CAPABILITY = "provider.openai.custodian-receipts.v1"
RECEIPT_VERSION = "custodian-response-receipt-v1"
SIGNATURE_DOMAIN = b"amplifier/custodian-response-receipt/v1\0"
MAX_RECEIPT_BYTES = 64 * 1024
MAX_REQUEST_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024

_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_RFC3339_TIMESTAMP = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


class CustodianProtocolError(ValueError):
    """A malformed, untrusted, or policy-incompatible custodian artifact."""


class CustodianTransientError(RuntimeError):
    """A broker transport failure that may safely be retried as a new attempt."""


def sha256_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def canonical_json(value: Any) -> bytes:
    """Serialize JSON using RFC 8785 canonical form."""
    try:
        encoded = rfc8785.dumps(value)
    except Exception as error:  # pragma: no cover - library-specific subclass surface
        raise CustodianProtocolError("value is not canonicalizable JSON") from error
    if isinstance(encoded, bytes):
        return encoded
    return encoded.encode("utf-8")


def strict_json_loads(
    raw: bytes, *, max_bytes: int, required_keys: frozenset[str] | None = None
) -> dict[str, Any]:
    """Parse one bounded UTF-8 JSON object, rejecting duplicate object keys."""
    if not isinstance(raw, bytes) or not raw or len(raw) > max_bytes:
        raise CustodianProtocolError("JSON document is empty or exceeds its size limit")

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        parsed: dict[str, Any] = {}
        for key, value in pairs:
            if key in parsed:
                raise CustodianProtocolError(f"duplicate JSON key: {key}")
            parsed[key] = value
        return parsed

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=lambda constant: (_ for _ in ()).throw(
                CustodianProtocolError(f"invalid JSON numeric constant: {constant}")
            ),
        )
    except CustodianProtocolError:
        raise
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
        ValueError,
    ) as error:
        raise CustodianProtocolError("invalid UTF-8 JSON") from error
    if not isinstance(value, dict):
        raise CustodianProtocolError("JSON document must be an object")
    if required_keys is not None and set(value) != required_keys:
        raise CustodianProtocolError("JSON document has missing or unknown keys")
    return value


def _require_nonempty_string(field_name: str, value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise CustodianProtocolError(f"{field_name} must be a nonempty string")
    return value


def _require_optional_string(field_name: str, value: Any) -> str | None:
    if value is None:
        return None
    return _require_nonempty_string(field_name, value)


def _require_sha256(field_name: str, value: Any) -> str:
    value = _require_nonempty_string(field_name, value)
    if _SHA256_HEX.fullmatch(value) is None:
        raise CustodianProtocolError(
            f"{field_name} must be a lowercase SHA-256 hex digest"
        )
    return value


def _require_observed_time(value: Any) -> str:
    value = _require_nonempty_string("observed_at", value)
    if _RFC3339_TIMESTAMP.fullmatch(value) is None:
        raise CustodianProtocolError("receipt observed_at must be an RFC3339 timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError as error:
        raise CustodianProtocolError(
            "receipt observed_at must be an RFC3339 timestamp"
        ) from error
    if parsed.tzinfo is None:
        raise CustodianProtocolError("receipt observed_at must include a UTC offset")
    return value


@dataclass(frozen=True)
class CallContext:
    evaluation_id: str
    root_session_id: str
    session_id: str
    parent_session_id: str | None
    logical_span_id: str
    call_id: str
    route_lease_digest: str

    def __post_init__(self) -> None:
        _require_nonempty_string("evaluation_id", self.evaluation_id)
        _require_nonempty_string("root_session_id", self.root_session_id)
        _require_nonempty_string("session_id", self.session_id)
        _require_optional_string("parent_session_id", self.parent_session_id)
        _require_nonempty_string("logical_span_id", self.logical_span_id)
        _require_nonempty_string("call_id", self.call_id)
        _require_sha256("route_lease_digest", self.route_lease_digest)

    def as_dict(self) -> dict[str, Any]:
        return {
            "evaluation_id": self.evaluation_id,
            "root_session_id": self.root_session_id,
            "session_id": self.session_id,
            "parent_session_id": self.parent_session_id,
            "logical_span_id": self.logical_span_id,
            "call_id": self.call_id,
            "route_lease_digest": self.route_lease_digest,
        }


@dataclass(frozen=True)
class CustodiedRequest:
    context: CallContext
    canonical_request: bytes
    timeout_seconds: float

    def __post_init__(self) -> None:
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or not math.isfinite(self.timeout_seconds)
            or not 0 < self.timeout_seconds <= 3600
        ):
            raise CustodianProtocolError("timeout is outside the permitted range")
        parsed = strict_json_loads(self.canonical_request, max_bytes=MAX_REQUEST_BYTES)
        if canonical_json(parsed) != self.canonical_request:
            raise CustodianProtocolError(
                "custodied request is not RFC8785 canonical JSON"
            )
        _require_nonempty_string("request.model", parsed.get("model"))

    @property
    def request_object(self) -> dict[str, Any]:
        return strict_json_loads(self.canonical_request, max_bytes=MAX_REQUEST_BYTES)

    @property
    def requested_model(self) -> str:
        return _require_nonempty_string(
            "request.model", self.request_object.get("model")
        )


@dataclass(frozen=True)
class CustodiedResponse:
    raw_response: bytes
    signed_receipt: bytes
    receipt_hash: str

    def __post_init__(self) -> None:
        if not isinstance(self.raw_response, bytes) or not self.raw_response:
            raise CustodianProtocolError("response bytes are required")
        if not isinstance(self.signed_receipt, bytes) or not self.signed_receipt:
            raise CustodianProtocolError("signed receipt bytes are required")
        if len(self.raw_response) > MAX_RESPONSE_BYTES:
            raise CustodianProtocolError("response exceeds its size limit")
        if len(self.signed_receipt) > MAX_RECEIPT_BYTES:
            raise CustodianProtocolError("receipt exceeds its size limit")
        if _require_sha256("receipt_hash", self.receipt_hash) != sha256_hex(
            self.signed_receipt
        ):
            raise CustodianProtocolError("receipt hash does not match receipt bytes")


class CustodianClient(Protocol):
    """A broker client with credentials and egress outside this provider."""

    async def create(self, request: CustodiedRequest) -> CustodiedResponse: ...


@dataclass(frozen=True)
class CustodianAuthority:
    """Pinned evaluation policy installed by trusted coordinator bootstrap code."""

    receipt_mode: Literal["required"]
    evaluation_id: str
    root_session_id: str
    route_lease_digest: str
    deployment: str
    public_keys: Mapping[str, bytes]
    client: CustodianClient
    provider: Literal["openai"] = "openai"
    endpoint: Literal["responses"] = "responses"

    def __post_init__(self) -> None:
        if self.receipt_mode != RECEIPT_MODE_REQUIRED:
            raise CustodianProtocolError("invalid required-mode authority")
        _require_nonempty_string("evaluation_id", self.evaluation_id)
        _require_nonempty_string("root_session_id", self.root_session_id)
        _require_sha256("route_lease_digest", self.route_lease_digest)
        _require_nonempty_string("deployment", self.deployment)
        if self.provider != "openai" or self.endpoint != "responses":
            raise CustodianProtocolError(
                "required authority has an invalid provider route"
            )
        if not callable(getattr(self.client, "create", None)):
            raise CustodianProtocolError("required authority needs a custodian client")
        if not isinstance(self.public_keys, Mapping) or not self.public_keys:
            raise CustodianProtocolError("required mode needs pinned public keys")

        normalized_keys: dict[str, bytes] = {}
        for key_id, public_key in self.public_keys.items():
            _require_nonempty_string("key_id", key_id)
            if not isinstance(public_key, bytes) or len(public_key) != 32:
                raise CustodianProtocolError("Ed25519 public keys must be 32 raw bytes")
            normalized_keys[key_id] = bytes(public_key)
        object.__setattr__(self, "public_keys", MappingProxyType(normalized_keys))


RECEIPT_FIELDS = frozenset(
    {
        "version",
        "receipt_id",
        "evaluation_id",
        "sequence_id",
        "observed_at",
        "root_session_id",
        "session_id",
        "parent_session_id",
        "logical_span_id",
        "call_id",
        "operation",
        "provider",
        "endpoint",
        "deployment",
        "route_lease_digest",
        "requested_model",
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


@dataclass(frozen=True)
class Receipt:
    version: str
    receipt_id: str
    evaluation_id: str
    sequence_id: str
    observed_at: str
    root_session_id: str
    session_id: str
    parent_session_id: str | None
    logical_span_id: str
    call_id: str
    operation: str
    provider: str
    endpoint: str
    deployment: str
    route_lease_digest: str
    requested_model: str
    api_response_id: str
    api_response_model: str
    api_response_status: str
    request_hash: str
    raw_response_hash: str
    persistence: str
    key_id: str
    signature: str
    signature_bytes: bytes
    raw_bytes: bytes

    @classmethod
    def parse(cls, raw: bytes) -> Receipt:
        parsed = strict_json_loads(
            raw,
            max_bytes=MAX_RECEIPT_BYTES,
            required_keys=RECEIPT_FIELDS,
        )
        if canonical_json(parsed) != raw:
            raise CustodianProtocolError("receipt is not RFC8785 canonical JSON")

        try:
            signature_bytes = base64.b64decode(parsed["signature"], validate=True)
        except (binascii.Error, ValueError, TypeError) as error:
            raise CustodianProtocolError(
                "receipt signature is not valid base64"
            ) from error
        if len(signature_bytes) != 64:
            raise CustodianProtocolError(
                "receipt signature is not an Ed25519 signature"
            )

        return cls(
            version=_require_nonempty_string("version", parsed["version"]),
            receipt_id=_require_nonempty_string("receipt_id", parsed["receipt_id"]),
            evaluation_id=_require_nonempty_string(
                "evaluation_id", parsed["evaluation_id"]
            ),
            sequence_id=_require_nonempty_string("sequence_id", parsed["sequence_id"]),
            observed_at=_require_observed_time(parsed["observed_at"]),
            root_session_id=_require_nonempty_string(
                "root_session_id", parsed["root_session_id"]
            ),
            session_id=_require_nonempty_string("session_id", parsed["session_id"]),
            parent_session_id=_require_optional_string(
                "parent_session_id", parsed["parent_session_id"]
            ),
            logical_span_id=_require_nonempty_string(
                "logical_span_id", parsed["logical_span_id"]
            ),
            call_id=_require_nonempty_string("call_id", parsed["call_id"]),
            operation=_require_nonempty_string("operation", parsed["operation"]),
            provider=_require_nonempty_string("provider", parsed["provider"]),
            endpoint=_require_nonempty_string("endpoint", parsed["endpoint"]),
            deployment=_require_nonempty_string("deployment", parsed["deployment"]),
            route_lease_digest=_require_sha256(
                "route_lease_digest", parsed["route_lease_digest"]
            ),
            requested_model=_require_nonempty_string(
                "requested_model", parsed["requested_model"]
            ),
            api_response_id=_require_nonempty_string(
                "api_response_id", parsed["api_response_id"]
            ),
            api_response_model=_require_nonempty_string(
                "api_response_model", parsed["api_response_model"]
            ),
            api_response_status=_require_nonempty_string(
                "api_response_status", parsed["api_response_status"]
            ),
            request_hash=_require_sha256("request_hash", parsed["request_hash"]),
            raw_response_hash=_require_sha256(
                "raw_response_hash", parsed["raw_response_hash"]
            ),
            persistence=_require_nonempty_string("persistence", parsed["persistence"]),
            key_id=_require_nonempty_string("key_id", parsed["key_id"]),
            signature=_require_nonempty_string("signature", parsed["signature"]),
            signature_bytes=signature_bytes,
            raw_bytes=raw,
        )

    @property
    def fields(self) -> Mapping[str, Any]:
        return MappingProxyType(self.as_dict())

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "receipt_id": self.receipt_id,
            "evaluation_id": self.evaluation_id,
            "sequence_id": self.sequence_id,
            "observed_at": self.observed_at,
            "root_session_id": self.root_session_id,
            "session_id": self.session_id,
            "parent_session_id": self.parent_session_id,
            "logical_span_id": self.logical_span_id,
            "call_id": self.call_id,
            "operation": self.operation,
            "provider": self.provider,
            "endpoint": self.endpoint,
            "deployment": self.deployment,
            "route_lease_digest": self.route_lease_digest,
            "requested_model": self.requested_model,
            "api_response_id": self.api_response_id,
            "api_response_model": self.api_response_model,
            "api_response_status": self.api_response_status,
            "request_hash": self.request_hash,
            "raw_response_hash": self.raw_response_hash,
            "persistence": self.persistence,
            "key_id": self.key_id,
            "signature": self.signature,
        }

    @property
    def signing_bytes(self) -> bytes:
        unsigned = self.as_dict()
        del unsigned["signature"]
        return SIGNATURE_DOMAIN + canonical_json(unsigned)
