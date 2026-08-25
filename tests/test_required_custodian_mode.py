"""Integration tests for the provider's required custodian receipt mode.

These tests exercise the real provider control flow with an in-memory broker.
They deliberately never construct an OpenAI SDK client or make network calls.
"""

from __future__ import annotations

import asyncio
import base64
import json
from dataclasses import replace
from typing import Any

import pytest
from amplifier_core.message_models import ChatRequest, Message, ToolSpec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from amplifier_module_provider_openai import OpenAIProvider
from amplifier_module_provider_openai._custodian_protocol import (
    RECEIPT_CAPABILITY,
    RECEIPT_VERSION,
    SIGNATURE_DOMAIN,
    CustodianAuthority,
    CustodianProtocolError,
    CustodianTransientError,
    CustodiedRequest,
    CustodiedResponse,
    canonical_json,
    sha256_hex,
)


ROUTE_DIGEST = sha256_hex(b"required-mode-route")


class RecordingHooks:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    async def emit(self, name: str, payload: dict[str, Any]) -> None:
        self.events.append((name, payload))


class TrustedCoordinator:
    """Minimal coordinator exposing only bootstrap capability and lineage."""

    def __init__(
        self,
        authority: CustodianAuthority,
        *,
        session_id: str = "child-session",
        parent_id: str | None = "parent-session",
    ) -> None:
        self._authority = authority
        self.session_id = session_id
        self.parent_id = parent_id
        self.hooks = RecordingHooks()

    def get_capability(self, key: str) -> CustodianAuthority | None:
        return self._authority if key == RECEIPT_CAPABILITY else None


class SigningBroker:
    """Custodian stand-in that signs each exact request it receives."""

    def __init__(
        self, private_key: Ed25519PrivateKey, responses: list[dict[str, Any]]
    ) -> None:
        self.private_key = private_key
        self.responses = list(responses)
        self.requests: list[CustodiedRequest] = []
        self.mutate_response: Any = None

    async def create(self, request: CustodiedRequest) -> CustodiedResponse:
        self.requests.append(request)
        if not self.responses:
            raise AssertionError("unexpected broker call")
        raw_response = canonical_json(self.responses.pop(0))
        fields: dict[str, Any] = {
            "version": RECEIPT_VERSION,
            "receipt_id": f"receipt-{len(self.requests)}",
            "evaluation_id": request.context.evaluation_id,
            "sequence_id": f"sequence-{len(self.requests)}",
            "observed_at": "2026-08-19T00:00:00Z",
            "root_session_id": request.context.root_session_id,
            "session_id": request.context.session_id,
            "parent_session_id": request.context.parent_session_id,
            "logical_span_id": request.context.logical_span_id,
            "call_id": request.context.call_id,
            "operation": "responses.create",
            "provider": "openai",
            "endpoint": "responses",
            "deployment": "tested-deployment",
            "route_lease_digest": request.context.route_lease_digest,
            "requested_model": request.requested_model,
            "api_response_id": self.responses_identity(raw_response, "id"),
            "api_response_model": self.responses_identity(raw_response, "model"),
            "api_response_status": self.responses_identity(raw_response, "status"),
            "request_hash": sha256_hex(request.canonical_request),
            "raw_response_hash": sha256_hex(raw_response),
            "persistence": "persisted",
            "key_id": "key-1",
            "signature": "",
        }
        unsigned = dict(fields)
        del unsigned["signature"]
        fields["signature"] = base64.b64encode(
            self.private_key.sign(SIGNATURE_DOMAIN + canonical_json(unsigned))
        ).decode("ascii")
        receipt = canonical_json(fields)
        response = CustodiedResponse(
            raw_response=raw_response,
            signed_receipt=receipt,
            receipt_hash=sha256_hex(receipt),
        )
        if self.mutate_response is not None:
            response = self.mutate_response(response)
        return response

    @staticmethod
    def responses_identity(raw: bytes, field: str) -> str:
        import json

        value = json.loads(raw)[field]
        assert isinstance(value, str)
        return value


def _response(
    *,
    response_id: str,
    model: str = "gpt-served-2026",
    status: str = "completed",
    text: str = "verified response",
    output: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "id": response_id,
        "model": model,
        "status": status,
        "output": output
        if output is not None
        else [
            {
                "type": "message",
                "content": [{"type": "output_text", "text": text}],
            }
        ],
        "usage": {"input_tokens": 3, "output_tokens": 2},
    }


def _required_provider(
    responses: list[dict[str, Any]],
    *,
    config: dict[str, Any] | None = None,
    session_id: str = "child-session",
    parent_id: str | None = "parent-session",
) -> tuple[OpenAIProvider, SigningBroker, TrustedCoordinator]:
    private_key = Ed25519PrivateKey.generate()
    broker = SigningBroker(private_key, responses)
    authority = CustodianAuthority(
        receipt_mode="required",
        evaluation_id="evaluation-1",
        root_session_id="root-session",
        route_lease_digest=ROUTE_DIGEST,
        deployment="tested-deployment",
        public_keys={"key-1": private_key.public_key().public_bytes_raw()},
        client=broker,
    )
    coordinator = TrustedCoordinator(
        authority, session_id=session_id, parent_id=parent_id
    )
    provider = OpenAIProvider(
        config={"use_streaming": False, "max_retries": 0, **(config or {})},
        coordinator=coordinator,  # type: ignore[arg-type]
    )
    return provider, broker, coordinator


def _request(*, metadata: dict[str, Any] | None = None) -> ChatRequest:
    return ChatRequest(
        messages=[Message(role="user", content="hello")],
        metadata=metadata or {},
    )


def _success_events(coordinator: TrustedCoordinator) -> list[dict[str, Any]]:
    return [
        payload
        for name, payload in coordinator.hooks.events
        if name == "llm:response" and payload.get("status") == "ok"
    ]


def test_required_mode_brokers_and_verifies_before_success_event() -> None:
    provider, broker, coordinator = _required_provider(
        [_response(response_id="resp-1")]
    )
    provider.raw = True  # Must not cause raw broker bytes to be emitted.
    direct_create_called = False

    async def direct_create_must_not_run(_: dict[str, Any]) -> Any:
        nonlocal direct_create_called
        direct_create_called = True
        raise AssertionError("required mode reached the direct SDK boundary")

    provider._create_response = direct_create_must_not_run  # type: ignore[method-assign]

    result = asyncio.run(provider.complete(_request()))

    assert result.text == "verified response"
    assert direct_create_called is False
    assert len(broker.requests) == 1
    request = broker.requests[0]
    assert request.context.evaluation_id == "evaluation-1"
    assert request.context.root_session_id == "root-session"
    assert request.context.session_id == "child-session"
    assert request.context.parent_session_id == "parent-session"
    assert request.context.call_id
    assert result.metadata["served_model"] == "gpt-served-2026"
    assert result.metadata["model_source"] == "custodian-signed-response"
    assert result.metadata["response_id"] == "resp-1"
    success = _success_events(coordinator)
    assert len(success) == 1
    assert success[0]["model"] == "gpt-served-2026"
    assert success[0]["model_source"] == "custodian-signed-response"
    assert success[0]["response_id"] == "resp-1"
    assert "raw" not in success[0]
    with pytest.raises(CustodianProtocolError, match="direct OpenAI client"):
        _ = provider.client


def test_v1_required_mode_allows_explicit_none_api_key() -> None:
    provider, broker, _ = _required_provider(
        [_response(response_id="resp-explicit-none-key")],
        config={"api_key": None},
    )

    result = asyncio.run(provider.complete(_request()))

    assert result.metadata["response_id"] == "resp-explicit-none-key"
    assert len(broker.requests) == 1


def test_required_mode_preserves_verified_receipt_metadata_when_raw_is_false() -> None:
    provider, broker, coordinator = _required_provider(
        [_response(response_id="resp-raw-false")]
    )
    assert provider.raw is False
    broker.responses[0]["custodian_test_secret"] = "sk-no-event-leak-1234567890123456"

    result = asyncio.run(provider.complete(_request()))

    assert result.metadata is not None
    assert result.metadata["receipt_id"] == "receipt-1"
    assert result.metadata["receipt_hash"]
    assert result.metadata["response_id"] == "resp-raw-false"
    assert result.metadata["model_source"] == "custodian-signed-response"
    assert len(_success_events(coordinator)) == 1
    serialized_events = repr(coordinator.hooks.events)
    assert "custodian_test_secret" not in serialized_events
    assert "sk-no-event-leak-1234567890123456" not in serialized_events


def test_required_mode_has_no_event_before_broker_and_receipt_verification() -> None:
    provider, broker, coordinator = _required_provider(
        [_response(response_id="resp-ordered")]
    )
    original_create = broker.create

    async def assert_no_premature_success(
        request: CustodiedRequest,
    ) -> CustodiedResponse:
        assert _success_events(coordinator) == []
        return await original_create(request)

    broker.create = assert_no_premature_success  # type: ignore[method-assign]

    result = asyncio.run(provider.complete(_request()))

    assert result.metadata is not None
    response_events = [
        name for name, _ in coordinator.hooks.events if name == "llm:response"
    ]
    assert response_events == ["llm:response"]
    assert _success_events(coordinator)[0]["response_id"] == "resp-ordered"


def test_invalid_receipt_cannot_be_parsed_or_emitted_as_success() -> None:
    provider, broker, coordinator = _required_provider(
        [_response(response_id="resp-1")]
    )
    broker.mutate_response = lambda response: replace(
        response, raw_response=canonical_json({"id": "unverified"})
    )

    with pytest.raises(CustodianProtocolError, match="raw response hash"):
        asyncio.run(provider.complete(_request()))

    assert len(broker.requests) == 1
    assert _success_events(coordinator) == []


def test_required_mode_uses_fresh_attempt_ids_and_shared_span_for_continuation() -> (
    None
):
    provider, broker, coordinator = _required_provider(
        [
            _response(response_id="resp-1", status="incomplete", text="first"),
            _response(response_id="resp-2", text="final"),
        ]
    )

    result = asyncio.run(provider.complete(_request()))

    assert result.text is not None
    assert len(broker.requests) == 2
    contexts = [request.context for request in broker.requests]
    assert contexts[0].call_id != contexts[1].call_id
    assert contexts[0].logical_span_id == contexts[1].logical_span_id
    success = _success_events(coordinator)
    assert len(success) == 1
    assert success[0]["response_id"] == "resp-2"
    assert success[0]["call_id"] == contexts[1].call_id
    receipt_chain = result.metadata["receipt_chain"]
    assert isinstance(receipt_chain, tuple)
    assert [entry["response_id"] for entry in receipt_chain] == ["resp-1", "resp-2"]
    assert [entry["status"] for entry in receipt_chain] == ["incomplete", "completed"]
    assert [entry["served_model"] for entry in receipt_chain] == [
        "gpt-served-2026",
        "gpt-served-2026",
    ]
    assert [entry["call_id"] for entry in receipt_chain] == [
        contexts[0].call_id,
        contexts[1].call_id,
    ]
    assert all(
        set(entry)
        == {
            "receipt_id",
            "receipt_hash",
            "response_id",
            "served_model",
            "status",
            "call_id",
            "logical_span_id",
            "endpoint",
            "deployment",
        }
        for entry in receipt_chain
    )
    assert success[0]["receipt_chain"] == receipt_chain
    # Hook payloads cross a JSON serialization boundary in the runtime.
    json.dumps(success[0])
    with pytest.raises(TypeError, match="immutable"):
        receipt_chain[0]["response_id"] = "tampered"


def test_required_mode_rejects_mixed_served_models_before_returning_output() -> None:
    """Regression for the audit reproducer: verified segments cannot mix models."""
    provider, broker, coordinator = _required_provider(
        [
            _response(
                response_id="resp-model-a",
                model="served-model-A",
                status="incomplete",
                text="first must not be returned",
            ),
            _response(
                response_id="resp-model-b",
                model="served-model-B",
                text="second must not be returned",
            ),
        ]
    )

    with pytest.raises(CustodianProtocolError, match="inconsistent served models"):
        asyncio.run(provider.complete(_request()))

    assert len(broker.requests) == 2
    assert _success_events(coordinator) == []


def test_required_mode_retries_transient_broker_failure_with_a_new_call_id() -> None:
    provider, broker, coordinator = _required_provider(
        [_response(response_id="resp-after-retry")],
        config={"max_retries": 1, "min_retry_delay": 0, "max_retry_delay": 0},
    )
    broker_create = broker.create
    calls = 0

    async def fail_once_then_sign(request: CustodiedRequest) -> CustodiedResponse:
        nonlocal calls
        calls += 1
        if calls == 1:
            broker.requests.append(request)
            raise CustodianTransientError("transport failure must not become output")
        return await broker_create(request)

    broker.create = fail_once_then_sign  # type: ignore[method-assign]

    result = asyncio.run(provider.complete(_request()))

    assert result.text == "verified response"
    assert len(broker.requests) == 2
    first, second = (request.context for request in broker.requests)
    assert first.call_id != second.call_id
    assert first.logical_span_id == second.logical_span_id
    assert len(_success_events(coordinator)) == 1


def test_required_mode_discards_verified_partial_output_when_continuation_fails() -> (
    None
):
    provider, broker, coordinator = _required_provider(
        [
            _response(
                response_id="resp-incomplete",
                status="incomplete",
                text="must never be returned",
            ),
        ]
    )

    with pytest.raises(CustodianProtocolError, match="continuation failed"):
        asyncio.run(provider.complete(_request()))

    assert len(broker.requests) == 2
    assert broker.requests[0].context.call_id != broker.requests[1].context.call_id
    assert _success_events(coordinator) == []


def test_required_mode_retries_truncated_function_call_through_custodian() -> None:
    provider, broker, coordinator = _required_provider(
        [
            _response(
                response_id="resp-truncated",
                status="incomplete",
                output=[
                    {
                        "type": "function_call",
                        "id": "fc-truncated",
                        "call_id": "call-truncated",
                        "name": "write_file",
                        "arguments": '{"path":',
                        "status": "incomplete",
                    }
                ],
            ),
            _response(response_id="resp-retried", text="safe result"),
        ],
        config={"max_tokens": 1},
    )

    result = asyncio.run(provider.complete(_request()))

    assert result.text == "safe result"
    assert len(broker.requests) == 2
    first, second = (request.context for request in broker.requests)
    assert first.call_id != second.call_id
    assert first.logical_span_id == second.logical_span_id
    success = _success_events(coordinator)
    assert len(success) == 1
    assert success[0]["response_id"] == "resp-retried"
    # The first receipt is verified but its output was discarded wholesale;
    # provenance must name only the segment that reached the caller.
    assert [entry["response_id"] for entry in result.metadata["receipt_chain"]] == [
        "resp-retried"
    ]
    assert success[0]["receipt_chain"] == result.metadata["receipt_chain"]


@pytest.mark.parametrize(
    ("config", "metadata", "kwargs", "match"),
    [
        ({"base_url": "https://actor.example"}, {}, {}, "custom base_url"),
        ({}, {"stream": True}, {}, "background, retrieve, and streaming"),
        ({}, {"background": True}, {}, "background, retrieve, and streaming"),
        ({}, {"retrieve": True}, {}, "background, retrieve, and streaming"),
        ({}, {}, {"stream": True}, "background, retrieve, and streaming"),
        ({}, {}, {"background": True}, "background, retrieve, and streaming"),
        ({}, {}, {"retrieve": True}, "background, retrieve, and streaming"),
    ],
)
def test_required_mode_rejects_unsupported_paths_before_broker_dispatch(
    config: dict[str, Any],
    metadata: dict[str, Any],
    kwargs: dict[str, Any],
    match: str,
) -> None:
    provider, broker, coordinator = _required_provider(
        [_response(response_id="unused")], config=config
    )

    with pytest.raises(CustodianProtocolError, match=match):
        asyncio.run(provider.complete(_request(metadata=metadata), **kwargs))

    assert broker.requests == []
    assert _success_events(coordinator) == []


def test_required_mode_rejects_configured_sdk_streaming_before_dispatch() -> None:
    with pytest.raises(CustodianProtocolError, match="streaming is unsupported"):
        _required_provider(
            [_response(response_id="unused")],
            config={"use_streaming": True},
        )


def test_required_mode_rejects_broker_error_without_success_or_error_leakage() -> None:
    provider, broker, coordinator = _required_provider(
        [_response(response_id="unused")]
    )

    async def failing_broker(_: CustodiedRequest) -> CustodiedResponse:
        raise RuntimeError("broker detail: sk-super-secret-value-1234567890")

    broker.create = failing_broker  # type: ignore[method-assign]

    with pytest.raises(Exception):
        asyncio.run(provider.complete(_request()))

    assert _success_events(coordinator) == []
    event_text = repr(coordinator.hooks.events)
    assert "sk-super-secret-value-1234567890" not in event_text


def test_required_mode_rejects_secret_shaped_request_before_any_event_or_dispatch() -> (
    None
):
    provider, broker, coordinator = _required_provider(
        [_response(response_id="unused")]
    )
    secret_request = ChatRequest(
        messages=[
            Message(
                role="user",
                content="do not disclose sk-request-secret-1234567890123456",
            )
        ]
    )

    with pytest.raises(CustodianProtocolError, match="secret-shaped"):
        asyncio.run(provider.complete(secret_request))

    assert broker.requests == []
    assert coordinator.hooks.events == []


def test_required_mode_rejects_missing_trusted_session_lineage_before_dispatch() -> (
    None
):
    provider, broker, coordinator = _required_provider(
        [_response(response_id="unused")], session_id=""
    )

    with pytest.raises(CustodianProtocolError, match="session lineage"):
        asyncio.run(provider.complete(_request()))

    assert broker.requests == []
    assert _success_events(coordinator) == []


def test_required_mode_rejects_missing_broker_verifier_before_dispatch() -> None:
    provider, broker, coordinator = _required_provider(
        [_response(response_id="unused")]
    )
    provider._receipt_verifier = None

    with pytest.raises(CustodianProtocolError, match="custodian client is unavailable"):
        asyncio.run(provider.complete(_request()))

    assert broker.requests == []
    assert _success_events(coordinator) == []


def test_required_mode_rejects_computer_use_before_broker_dispatch() -> None:
    provider, broker, coordinator = _required_provider(
        [_response(response_id="unused")]
    )
    computer_tool = ToolSpec(
        name="computer",
        description="Control the computer",
        parameters={"type": "object", "properties": {}},
    )
    # Native tool declarations are extra fields on the coordinator-produced
    # ToolSpec. This is the actual path converted into {"type": "computer"}.
    setattr(computer_tool, "type", "computer")
    computer_request = ChatRequest(
        messages=[Message(role="user", content="hello")],
        tools=[computer_tool],
    )

    with pytest.raises(CustodianProtocolError, match="computer-use"):
        asyncio.run(provider.complete(computer_request))

    assert broker.requests == []
    assert _success_events(coordinator) == []


def test_actor_metadata_cannot_substitute_trusted_lineage() -> None:
    provider, broker, _ = _required_provider([_response(response_id="resp-1")])
    actor_request = _request(
        metadata={
            "evaluation_id": "actor-evaluation",
            "root_session_id": "actor-root",
            "session_id": "actor-session",
            "parent_session_id": "actor-parent",
        }
    )

    asyncio.run(provider.complete(actor_request))

    context = broker.requests[0].context
    assert context.evaluation_id == "evaluation-1"
    assert context.root_session_id == "root-session"
    assert context.session_id == "child-session"
    assert context.parent_session_id == "parent-session"
