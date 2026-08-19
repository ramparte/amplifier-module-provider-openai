"""Focused protocol and verifier tests for custodian response receipts."""

from __future__ import annotations

import base64
import json
import string
from dataclasses import replace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given, settings, strategies as st

from amplifier_module_provider_openai._custodian_protocol import (
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    RECEIPT_VERSION,
    SIGNATURE_DOMAIN,
    CallContext,
    CustodianAuthority,
    CustodianProtocolError,
    CustodiedRequest,
    CustodiedResponse,
    Receipt,
    canonical_json,
    sha256_hex,
    strict_json_loads,
)
from amplifier_module_provider_openai._receipt_verifier import ReceiptVerifier

ROUTE_DIGEST = sha256_hex(b"route-lease-1")
OTHER_ROUTE_DIGEST = sha256_hex(b"route-lease-2")
PROPERTY_SETTINGS = settings(
    max_examples=32,
    derandomize=True,
    database=None,
    deadline=None,
)
SAFE_TEXT = st.text(
    alphabet=string.ascii_letters + string.digits + "-_. ",
    min_size=1,
    max_size=32,
)
SAFE_JSON_VALUE = st.recursive(
    st.one_of(st.none(), st.booleans(), st.integers(-1_000_000, 1_000_000), SAFE_TEXT),
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(SAFE_TEXT, children, max_size=4),
    ),
    max_leaves=12,
)


class DummyClient:
    async def create(
        self, request: CustodiedRequest
    ) -> CustodiedResponse:  # pragma: no cover
        raise NotImplementedError


def make_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def make_authority(
    private_key: Ed25519PrivateKey,
    *,
    key_id: str = "key-1",
    route_lease_digest: str = ROUTE_DIGEST,
    deployment: str = "deployment-1",
) -> CustodianAuthority:
    return CustodianAuthority(
        receipt_mode="required",
        evaluation_id="evaluation-1",
        root_session_id="root-session-1",
        route_lease_digest=route_lease_digest,
        deployment=deployment,
        public_keys={key_id: private_key.public_key().public_bytes_raw()},
        client=DummyClient(),
    )


def make_context(
    *,
    session_id: str = "session-1",
    parent_session_id: str | None = "parent-1",
    logical_span_id: str = "span-1",
    call_id: str = "call-1",
    route_lease_digest: str = ROUTE_DIGEST,
) -> CallContext:
    return CallContext(
        evaluation_id="evaluation-1",
        root_session_id="root-session-1",
        session_id=session_id,
        parent_session_id=parent_session_id,
        logical_span_id=logical_span_id,
        call_id=call_id,
        route_lease_digest=route_lease_digest,
    )


def make_request(
    *,
    context: CallContext | None = None,
    model: str = "requested-alias",
    payload: dict[str, Any] | None = None,
) -> CustodiedRequest:
    context = context or make_context()
    request_object = {"input": "hello", "model": model}
    if payload is not None:
        request_object = payload
    return CustodiedRequest(
        context=context,
        canonical_request=canonical_json(request_object),
        timeout_seconds=30,
    )


def make_raw_response(
    *,
    response_id: str = "resp-1",
    served_model: str = "served-model-1",
    status: str = "completed",
    extra: dict[str, Any] | None = None,
) -> bytes:
    payload: dict[str, Any] = {
        "id": response_id,
        "model": served_model,
        "output": [],
        "status": status,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }
    if extra:
        payload.update(extra)
    return canonical_json(payload)


def make_receipt_bytes(
    private_key: Ed25519PrivateKey,
    request: CustodiedRequest,
    raw_response: bytes,
    *,
    key_id: str = "key-1",
    sequence_id: str = "sequence-1",
    receipt_id: str = "receipt-1",
    deployment: str = "deployment-1",
    provider: str = "openai",
    endpoint: str = "responses",
    operation: str = "responses.create",
    persistence: str = "persisted",
    overrides: dict[str, Any] | None = None,
    sign_with_domain: bool = True,
    api_response_id: str | None = None,
    api_response_model: str | None = None,
    api_response_status: str | None = None,
) -> bytes:
    raw_object = json.loads(raw_response)
    if api_response_id is None:
        api_response_id = raw_object.get("id")
    if api_response_model is None:
        api_response_model = raw_object.get("model")
    if api_response_status is None:
        api_response_status = raw_object.get("status")

    fields = {
        "version": RECEIPT_VERSION,
        "receipt_id": receipt_id,
        "evaluation_id": request.context.evaluation_id,
        "sequence_id": sequence_id,
        "observed_at": "2026-08-19T00:00:00Z",
        "root_session_id": request.context.root_session_id,
        "session_id": request.context.session_id,
        "parent_session_id": request.context.parent_session_id,
        "logical_span_id": request.context.logical_span_id,
        "call_id": request.context.call_id,
        "operation": operation,
        "provider": provider,
        "endpoint": endpoint,
        "deployment": deployment,
        "route_lease_digest": request.context.route_lease_digest,
        "requested_model": request.requested_model,
        "api_response_id": api_response_id,
        "api_response_model": api_response_model,
        "api_response_status": api_response_status,
        "request_hash": sha256_hex(request.canonical_request),
        "raw_response_hash": sha256_hex(raw_response),
        "persistence": persistence,
        "key_id": key_id,
        "signature": "",
    }
    if overrides:
        fields.update(overrides)

    unsigned = dict(fields)
    del unsigned["signature"]
    signing_bytes = canonical_json(unsigned)
    if sign_with_domain:
        signing_bytes = SIGNATURE_DOMAIN + signing_bytes
    fields["signature"] = base64.b64encode(private_key.sign(signing_bytes)).decode(
        "ascii"
    )
    return canonical_json(fields)


def make_signed_response(
    private_key: Ed25519PrivateKey,
    request: CustodiedRequest,
    raw_response: bytes,
    **receipt_kwargs: Any,
) -> CustodiedResponse:
    receipt = make_receipt_bytes(private_key, request, raw_response, **receipt_kwargs)
    return CustodiedResponse(
        raw_response=raw_response,
        signed_receipt=receipt,
        receipt_hash=sha256_hex(receipt),
    )


def rewrite_receipt_field(receipt: bytes, field_name: str, value: Any) -> bytes:
    payload = json.loads(receipt)
    payload[field_name] = value
    return canonical_json(payload)


def test_canonical_json_uses_rfc8785_semantics() -> None:
    assert canonical_json({"b": 1, "a": 1.0}) == b'{"a":1,"b":1}'


@PROPERTY_SETTINGS
@given(
    model=SAFE_TEXT,
    request_input=SAFE_JSON_VALUE,
    metadata=st.dictionaries(SAFE_TEXT, SAFE_JSON_VALUE, max_size=4),
)
def test_property_canonical_custodied_requests_round_trip(
    model: str,
    request_input: Any,
    metadata: dict[str, Any],
) -> None:
    """Bounded canonical request objects must survive strict parse/serialize."""
    payload = {"input": request_input, "metadata": metadata, "model": model}
    request = CustodiedRequest(
        context=make_context(),
        canonical_request=canonical_json(payload),
        timeout_seconds=30,
    )

    assert request.request_object == payload
    assert canonical_json(request.request_object) == request.canonical_request
    assert request.requested_model == model


@PROPERTY_SETTINGS
@given(fragment=st.binary(max_size=128))
def test_property_strict_json_rejects_bounded_malformed_documents(
    fragment: bytes,
) -> None:
    """A NUL suffix makes every generated document invalid JSON."""
    malformed = b'{"untrusted":' + fragment + b"\x00"

    with pytest.raises(CustodianProtocolError):
        strict_json_loads(malformed, max_bytes=256)


@PROPERTY_SETTINGS
@given(
    key=st.text(alphabet=string.ascii_letters, min_size=1, max_size=16),
    first_value=st.integers(-1_000_000, 1_000_000),
    second_value=st.integers(-1_000_000, 1_000_000),
)
def test_property_strict_json_rejects_duplicate_keys(
    key: str,
    first_value: int,
    second_value: int,
) -> None:
    duplicate_key_document = f'{{"{key}":{first_value},"{key}":{second_value}}}'.encode(
        "ascii"
    )

    with pytest.raises(CustodianProtocolError, match="duplicate JSON key"):
        strict_json_loads(duplicate_key_document, max_bytes=128)


def _binding_mutation_value(field: str, marker: str) -> str:
    if field == "route_lease_digest":
        return OTHER_ROUTE_DIGEST
    if field in {"request_hash", "raw_response_hash"}:
        return sha256_hex(f"property-mutation-{field}-{marker}".encode("ascii"))
    if field == "version":
        return f"other-version-{marker}"
    if field == "operation":
        return "responses.retrieve"
    if field == "provider":
        return "other-provider"
    if field == "endpoint":
        return "chat.completions"
    if field == "deployment":
        return f"other-deployment-{marker}"
    if field == "persistence":
        return "ephemeral"
    return f"attacker-{field}-{marker}"


@PROPERTY_SETTINGS
@given(
    field=st.sampled_from(
        (
            "version",
            "evaluation_id",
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
        )
    ),
    marker=st.text(
        alphabet=string.ascii_letters + string.digits, min_size=1, max_size=16
    ),
)
def test_property_verifier_rejects_signed_mutated_bindings(
    field: str,
    marker: str,
) -> None:
    """Even a properly signed changed binding cannot authorize another response."""
    private_key = make_private_key()
    request = make_request()
    raw_response = make_raw_response()
    response = make_signed_response(
        private_key,
        request,
        raw_response,
        overrides={field: _binding_mutation_value(field, marker)},
    )

    with pytest.raises(CustodianProtocolError):
        ReceiptVerifier(make_authority(private_key)).verify(request, response)


def test_strict_json_loads_rejects_duplicate_unknown_and_oversized_documents() -> None:
    with pytest.raises(CustodianProtocolError, match="duplicate JSON key"):
        strict_json_loads(b'{"a":1,"a":2}', max_bytes=32)

    with pytest.raises(CustodianProtocolError, match="duplicate JSON key"):
        strict_json_loads(b'{"a":{"b":1,"b":2}}', max_bytes=32)

    with pytest.raises(CustodianProtocolError, match="missing or unknown"):
        strict_json_loads(
            canonical_json({"a": 1, "b": 2}),
            max_bytes=32,
            required_keys=frozenset({"a"}),
        )

    with pytest.raises(CustodianProtocolError, match="size limit"):
        strict_json_loads(b"x" * 33, max_bytes=32)

    with pytest.raises(CustodianProtocolError, match="invalid UTF-8 JSON"):
        strict_json_loads(b'{"a":' + b"1" * 5_000, max_bytes=6_000)


def test_call_context_and_custodied_request_validation_is_strict() -> None:
    with pytest.raises(CustodianProtocolError, match="route_lease_digest"):
        make_context(route_lease_digest="not-a-digest")

    context = make_context()
    with pytest.raises(CustodianProtocolError, match="session_id"):
        replace(context, session_id="")

    with pytest.raises(CustodianProtocolError, match="RFC8785 canonical"):
        CustodiedRequest(
            context=context,
            canonical_request=b'{"model": "requested-alias"}',
            timeout_seconds=30,
        )

    with pytest.raises(CustodianProtocolError, match="request.model"):
        make_request(context=context, payload={"input": "hello"})

    with pytest.raises(CustodianProtocolError, match="timeout"):
        CustodiedRequest(
            context=context,
            canonical_request=canonical_json({"model": "requested-alias"}),
            timeout_seconds=float("nan"),
        )

    with pytest.raises(CustodianProtocolError, match="size limit"):
        CustodiedRequest(
            context=context,
            canonical_request=b'{"input":"'
            + b"x" * MAX_REQUEST_BYTES
            + b'","model":"m"}',
            timeout_seconds=30,
        )


def test_custodied_response_validates_hash_and_size() -> None:
    raw_response = make_raw_response()
    receipt = b"receipt"

    with pytest.raises(CustodianProtocolError, match="receipt hash"):
        CustodiedResponse(
            raw_response=raw_response,
            signed_receipt=receipt,
            receipt_hash="0" * 64,
        )

    with pytest.raises(CustodianProtocolError, match="size limit"):
        CustodiedResponse(
            raw_response=b"x" * (MAX_RESPONSE_BYTES + 1),
            signed_receipt=receipt,
            receipt_hash=sha256_hex(receipt),
        )


def test_receipt_parse_rejects_duplicate_and_unknown_documents() -> None:
    with pytest.raises(CustodianProtocolError, match="duplicate JSON key"):
        Receipt.parse(b'{"version":"x","version":"y"}')

    with pytest.raises(CustodianProtocolError, match="missing or unknown"):
        Receipt.parse(canonical_json({"unknown": "field"}))

    with pytest.raises(CustodianProtocolError, match="size limit"):
        Receipt.parse(b"x" * 65_537)


def test_receipt_parse_rejects_noncanonical_and_invalid_scalar_fields() -> None:
    private_key = make_private_key()
    request = make_request()
    raw_response = make_raw_response()
    canonical_receipt = make_receipt_bytes(private_key, request, raw_response)
    noncanonical_receipt = json.dumps(
        json.loads(canonical_receipt),
        ensure_ascii=False,
        separators=(", ", ": "),
        sort_keys=False,
    ).encode("utf-8")

    with pytest.raises(CustodianProtocolError, match="RFC8785 canonical"):
        Receipt.parse(noncanonical_receipt)

    invalid_signature = rewrite_receipt_field(canonical_receipt, "signature", "Zm9v")
    with pytest.raises(CustodianProtocolError, match="Ed25519 signature"):
        Receipt.parse(invalid_signature)

    invalid_timestamp = make_receipt_bytes(
        private_key,
        request,
        raw_response,
        overrides={"observed_at": "2026-08-19 00:00:00"},
    )
    with pytest.raises(CustodianProtocolError, match="RFC3339"):
        Receipt.parse(invalid_timestamp)

    invalid_digest = make_receipt_bytes(
        private_key,
        request,
        raw_response,
        overrides={"request_hash": "not-a-digest"},
    )
    with pytest.raises(CustodianProtocolError, match="SHA-256"):
        Receipt.parse(invalid_digest)


def test_receipt_verifier_accepts_requested_alias_and_returns_served_identity() -> None:
    private_key = make_private_key()
    authority = make_authority(private_key)
    verifier = ReceiptVerifier(authority)
    request = make_request(model="alias-model")
    raw_response = make_raw_response(served_model="served-model-9", status="incomplete")
    response = make_signed_response(private_key, request, raw_response)

    raw_object, evidence = verifier.verify(request, response)

    assert raw_object["id"] == "resp-1"
    assert evidence.served_model == "served-model-9"
    assert evidence.response_id == "resp-1"
    assert evidence.status == "incomplete"
    assert evidence.receipt_id == "receipt-1"


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ("version", "version"),
        ("evaluation", "evaluation lineage"),
        ("root-lineage", "root session lineage"),
        ("route", "route lease"),
        ("lineage", "session lineage"),
        ("parent-lineage", "parent session lineage"),
        ("call", "call binding"),
        ("span", "logical span binding"),
        ("request-hash", "request hash"),
        ("requested-model", "requested model"),
        ("raw-hash", "raw response hash"),
        ("response-id", "response id"),
        ("served-model", "served model"),
        ("status", "status"),
        ("deployment", "deployment"),
        ("provider", "provider"),
        ("endpoint", "endpoint"),
        ("operation", "operation"),
        ("persistence", "persistence indication"),
    ],
)
def test_receipt_verifier_rejects_mutated_signed_bindings(
    mutation: str,
    message: str,
) -> None:
    private_key = make_private_key()
    authority = make_authority(private_key)
    verifier = ReceiptVerifier(authority)
    request = make_request()
    raw_response = make_raw_response()

    overrides: dict[str, Any] = {}
    if mutation == "version":
        overrides["version"] = "other-receipt-version"
    elif mutation == "evaluation":
        overrides["evaluation_id"] = "attacker-evaluation"
    elif mutation == "root-lineage":
        overrides["root_session_id"] = "attacker-root-session"
    elif mutation == "route":
        overrides["route_lease_digest"] = OTHER_ROUTE_DIGEST
    elif mutation == "lineage":
        overrides["session_id"] = "attacker-session"
    elif mutation == "parent-lineage":
        overrides["parent_session_id"] = None
    elif mutation == "call":
        overrides["call_id"] = "attacker-call"
    elif mutation == "span":
        overrides["logical_span_id"] = "attacker-span"
    elif mutation == "request-hash":
        overrides["request_hash"] = sha256_hex(b"other-request")
    elif mutation == "requested-model":
        overrides["requested_model"] = "attacker-model"
    elif mutation == "raw-hash":
        overrides["raw_response_hash"] = sha256_hex(b"other-response")
    elif mutation == "response-id":
        overrides["api_response_id"] = "resp-attacker"
    elif mutation == "served-model":
        overrides["api_response_model"] = "served-model-attacker"
    elif mutation == "status":
        overrides["api_response_status"] = "failed"
    elif mutation == "deployment":
        overrides["deployment"] = "deployment-attacker"
    elif mutation == "provider":
        overrides["provider"] = "attacker"
    elif mutation == "endpoint":
        overrides["endpoint"] = "chat.completions"
    elif mutation == "operation":
        overrides["operation"] = "responses.retrieve"
    elif mutation == "persistence":
        overrides["persistence"] = "ephemeral"
    else:  # pragma: no cover
        raise AssertionError(f"unexpected mutation {mutation}")

    response = make_signed_response(
        private_key,
        request,
        raw_response,
        overrides=overrides,
    )

    with pytest.raises(CustodianProtocolError, match=message):
        verifier.verify(request, response)


@pytest.mark.parametrize("missing_field", ["id", "model", "status"])
def test_receipt_verifier_rejects_missing_raw_identity_fields(
    missing_field: str,
) -> None:
    private_key = make_private_key()
    authority = make_authority(private_key)
    verifier = ReceiptVerifier(authority)
    request = make_request()
    raw_object = json.loads(make_raw_response())
    expected_id = raw_object["id"]
    expected_model = raw_object["model"]
    expected_status = raw_object["status"]
    del raw_object[missing_field]
    raw_response = canonical_json(raw_object)
    response = make_signed_response(
        private_key,
        request,
        raw_response,
        api_response_id=expected_id,
        api_response_model=expected_model,
        api_response_status=expected_status,
    )

    with pytest.raises(CustodianProtocolError, match="required identity"):
        verifier.verify(request, response)


def test_receipt_verifier_rejects_unpinned_key_and_missing_public_verification() -> (
    None
):
    private_key = make_private_key()
    request = make_request()
    raw_response = make_raw_response()
    response = make_signed_response(private_key, request, raw_response, key_id="key-2")
    authority = make_authority(private_key, key_id="key-1")

    with pytest.raises(CustodianProtocolError, match="not pinned"):
        ReceiptVerifier(authority).verify(request, response)


def test_receipt_verifier_rejects_signature_from_another_key_with_the_same_id() -> None:
    pinned_private_key = make_private_key()
    unpinned_private_key = make_private_key()
    authority = make_authority(pinned_private_key)
    request = make_request()
    raw_response = make_raw_response()
    response = make_signed_response(unpinned_private_key, request, raw_response)

    with pytest.raises(CustodianProtocolError, match="signature verification failed"):
        ReceiptVerifier(authority).verify(request, response)


def test_receipt_verifier_rejects_tampered_valid_length_signature() -> None:
    private_key = make_private_key()
    authority = make_authority(private_key)
    request = make_request()
    raw_response = make_raw_response()
    response = make_signed_response(private_key, request, raw_response)
    receipt_object = json.loads(response.signed_receipt)
    signature = base64.b64decode(receipt_object["signature"], validate=True)
    receipt_object["signature"] = base64.b64encode(
        bytes([signature[0] ^ 1]) + signature[1:]
    ).decode("ascii")
    tampered_receipt = canonical_json(receipt_object)
    tampered_response = CustodiedResponse(
        raw_response=response.raw_response,
        signed_receipt=tampered_receipt,
        receipt_hash=sha256_hex(tampered_receipt),
    )

    with pytest.raises(CustodianProtocolError, match="signature verification failed"):
        ReceiptVerifier(authority).verify(request, tampered_response)


def test_receipt_verifier_rejects_signature_without_domain_separator() -> None:
    private_key = make_private_key()
    authority = make_authority(private_key)
    verifier = ReceiptVerifier(authority)
    request = make_request()
    raw_response = make_raw_response()
    response = make_signed_response(
        private_key,
        request,
        raw_response,
        sign_with_domain=False,
    )

    with pytest.raises(CustodianProtocolError, match="signature verification failed"):
        verifier.verify(request, response)


@pytest.mark.parametrize(
    ("field_name", "value", "message"),
    [
        ("evaluation_id", "other-evaluation", "evaluation"),
        ("root_session_id", "other-root-session", "root session"),
        ("route_lease_digest", OTHER_ROUTE_DIGEST, "route lease"),
    ],
)
def test_receipt_verifier_rejects_context_outside_trusted_authority(
    field_name: str,
    value: str,
    message: str,
) -> None:
    private_key = make_private_key()
    authority = make_authority(private_key)
    context = replace(make_context(), **{field_name: value})
    request = make_request(context=context)
    raw_response = make_raw_response()
    response = make_signed_response(private_key, request, raw_response)

    with pytest.raises(CustodianProtocolError, match=message):
        ReceiptVerifier(authority).verify(request, response)


def test_receipt_verifier_rejects_mutated_raw_response_bytes() -> None:
    private_key = make_private_key()
    authority = make_authority(private_key)
    verifier = ReceiptVerifier(authority)
    request = make_request()
    response = make_signed_response(private_key, request, make_raw_response())
    mutated_raw_response = make_raw_response(served_model="served-model-attacker")
    mutated_response = CustodiedResponse(
        raw_response=mutated_raw_response,
        signed_receipt=response.signed_receipt,
        receipt_hash=response.receipt_hash,
    )

    with pytest.raises(CustodianProtocolError, match="raw response hash"):
        verifier.verify(request, mutated_response)


def test_raw_response_hash_is_checked_before_untrusted_body_is_parsed() -> None:
    """A bad body digest must fail before an attacker-controlled JSON parse."""
    private_key = make_private_key()
    authority = make_authority(private_key)
    request = make_request()
    valid_raw_response = make_raw_response()
    signed_response = make_signed_response(private_key, request, valid_raw_response)
    invalid_json = b'{"id":'
    malformed_response = CustodiedResponse(
        raw_response=invalid_json,
        signed_receipt=signed_response.signed_receipt,
        receipt_hash=signed_response.receipt_hash,
    )

    with pytest.raises(CustodianProtocolError, match="raw response hash"):
        ReceiptVerifier(authority).verify(request, malformed_response)


def test_replay_guard_allows_exact_idempotency_only() -> None:
    private_key = make_private_key()
    authority = make_authority(private_key)
    verifier = ReceiptVerifier(authority)

    request = make_request()
    raw_response = make_raw_response(response_id="resp-idempotent")
    response = make_signed_response(private_key, request, raw_response)

    verifier.verify(request, response)
    verifier.verify(request, response)

    mutated_request = make_request(
        context=replace(request.context, call_id=request.context.call_id),
        model="different-requested-model",
    )
    mutated_response = make_signed_response(
        private_key,
        mutated_request,
        make_raw_response(response_id="resp-idempotent-2"),
        receipt_id="receipt-idempotent-2",
        sequence_id="sequence-idempotent-2",
    )

    with pytest.raises(CustodianProtocolError, match="call id reused"):
        verifier.verify(mutated_request, mutated_response)

    different_context_request = make_request(
        context=replace(request.context, session_id="other-session"),
    )
    different_context_response = make_signed_response(
        private_key,
        different_context_request,
        make_raw_response(response_id="resp-idempotent-3"),
        receipt_id="receipt-idempotent-3",
        sequence_id="sequence-idempotent-3",
    )

    with pytest.raises(CustodianProtocolError, match="call id reused"):
        verifier.verify(different_context_request, different_context_response)


def test_replay_guard_rejects_response_id_and_sequence_replay_across_calls() -> None:
    private_key = make_private_key()
    authority = make_authority(private_key)
    verifier = ReceiptVerifier(authority)

    first_request = make_request()
    first_response = make_signed_response(
        private_key,
        first_request,
        make_raw_response(response_id="resp-reused", served_model="served-model-a"),
        receipt_id="receipt-a",
        sequence_id="sequence-a",
    )
    verifier.verify(first_request, first_response)

    second_request = make_request(
        context=make_context(call_id="call-2", logical_span_id="span-1"),
    )
    second_response = make_signed_response(
        private_key,
        second_request,
        make_raw_response(response_id="resp-reused", served_model="served-model-a"),
        receipt_id="receipt-b",
        sequence_id="sequence-b",
    )
    with pytest.raises(CustodianProtocolError, match="response id replayed"):
        verifier.verify(second_request, second_response)

    third_request = make_request(
        context=make_context(call_id="call-3", logical_span_id="span-1"),
    )
    third_response = make_signed_response(
        private_key,
        third_request,
        make_raw_response(response_id="resp-fresh", served_model="served-model-b"),
        receipt_id="receipt-c",
        sequence_id="sequence-a",
    )
    with pytest.raises(CustodianProtocolError, match="sequence replayed"):
        verifier.verify(third_request, third_response)
