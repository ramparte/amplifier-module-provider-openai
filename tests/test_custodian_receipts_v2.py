"""Adversarial tests for the provider-owned V2 broker boundary."""

from __future__ import annotations

import asyncio
import base64
from typing import Any

import pytest
from amplifier_core.message_models import (
    ChatRequest,
    ChatResponse,
    Message,
    TextBlock,
    Usage,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import amplifier_module_provider_openai as provider_module
import amplifier_module_provider_openai._custodian_protocol_v2 as protocol_v2
from amplifier_module_provider_openai import (
    OpenAIProvider,
    create_custodian_authority_v2,
)
from amplifier_module_provider_openai._custodian_protocol import (
    CustodianProtocolError,
    CustodiedResponse,
    canonical_json,
    sha256_hex,
)
from amplifier_module_provider_openai._custodian_protocol_v2 import (
    ABORT_ACK_SIGNATURE_DOMAIN_V2,
    ABORT_ACK_VERSION_V2,
    RECEIPT_CAPABILITY_V2,
    RECEIPT_OPERATION_V2,
    RECEIPT_PERSISTENCE_V2,
    RECEIPT_SIGNATURE_DOMAIN_V2,
    RECEIPT_VERSION_V2,
    RELEASE_ACK_SIGNATURE_DOMAIN_V2,
    RELEASE_ACK_VERSION_V2,
    RUN_CLOSURE_SIGNATURE_DOMAIN_V2,
    RUN_CLOSURE_VERSION_V2,
    AbortRequestV2,
    AbortResponseV2,
    CustodiedRequestV2,
    ReleaseEnvelopeIdentityV2,
    ReleaseRequestV2,
    ReleaseResponseV2,
    canonical_release_envelope,
    ordered_manifest_digest,
)


def D(value: str) -> str:
    return sha256_hex(value.encode())


EVAL_POLICY, ROUTE, KEYS = D("evaluation"), D("route"), D("keys")


class Hooks:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    async def emit(self, name: str, payload: dict[str, Any]) -> None:
        self.events.append((name, payload))


class Coordinator:
    def __init__(self, authority: Any | None) -> None:
        self.authority, self.session_id, self.parent_id, self.hooks = (
            authority,
            "child",
            "parent",
            Hooks(),
        )

    def get_capability(self, name: str) -> Any:
        return self.authority if name == RECEIPT_CAPABILITY_V2 else None


class StrictBroker:
    """Fake protocol peer: persistence is emulated, never attributed to provider state."""

    def __init__(self, private: Ed25519PrivateKey, count: int = 1) -> None:
        self.private, self.count = private, count
        self.creates: list[CustodiedRequestV2] = []
        self.releases: list[ReleaseRequestV2] = []
        self.aborts: list[AbortRequestV2] = []
        self.abort_ack_hashes: list[str] = []
        self.receipt_hashes: list[str] = []
        self.ack_hashes: list[str] = []
        self.served_model = "served-model"
        self.cancel_at: str | None = None
        self.tamper: str | None = None
        self.hooks: Hooks | None = None
        self.events_before_create: int | None = None
        self.create_entered = asyncio.Event()
        self.create_gate: asyncio.Event | None = None
        self.release_entered = asyncio.Event()
        self.release_gate: asyncio.Event | None = None
        self.abort_started = asyncio.Event()
        self.abort_finished = asyncio.Event()
        self.abort_active = 0
        self.abort_ack_gate: asyncio.Event | None = None
        self.abort_ignores_cancellation = False
        self.hard_abort_requests: list[AbortRequestV2] = []
        self.hard_abort_error: BaseException | None = None
        self.hard_abort_gate: asyncio.Event | None = None
        self.hard_abort_ignores_cancellation = False
        self.hard_abort_sets_abort_gate = True

    def signed(self, domain: bytes, fields: dict[str, Any]) -> bytes:
        unsigned = dict(fields)
        del unsigned["signature"]
        fields["signature"] = base64.b64encode(
            self.private.sign(domain + canonical_json(unsigned))
        ).decode()
        return canonical_json(fields)

    async def create(self, request: CustodiedRequestV2) -> CustodiedResponse:
        self.events_before_create = len(self.hooks.events) if self.hooks else None
        self.creates.append(request)
        self.create_entered.set()
        if self.create_gate is not None:
            await self.create_gate.wait()
        if self.cancel_at == "create":
            raise asyncio.CancelledError()
        number = len(self.creates)
        raw = canonical_json(
            {
                "id": f"response-{number}",
                "model": self.served_model,
                "status": "completed",
                "output": [
                    {
                        "type": "message",
                        "content": [{"type": "output_text", "text": "ok"}],
                    }
                ],
                "usage": {"input_tokens": 1, "output_tokens": 1},
            }
        )
        fields = {
            "version": RECEIPT_VERSION_V2,
            "receipt_id": f"receipt-{number}",
            **request.scope.as_dict(),
            "broker_call_id": f"call-{number}",
            "broker_span_id": f"span-{number}",
            "sequence": number,
            "operation": RECEIPT_OPERATION_V2,
            "provider": "openai",
            "endpoint": "responses",
            "deployment": "deployment",
            "requested_model": request.requested_model,
            "approved_served_models": ["served-model"],
            "route_policy_digest": ROUTE,
            "key_set_digest": KEYS,
            "api_response_id": f"response-{number}",
            "api_response_model": self.served_model,
            "api_response_status": "completed",
            "request_hash": sha256_hex(request.canonical_request),
            "raw_response_hash": sha256_hex(raw),
            "persistence": RECEIPT_PERSISTENCE_V2,
            "key_id": "test",
            "signature": "",
        }
        if self.tamper == "served":
            fields["api_response_model"] = "not-allowed"
        elif self.tamper == "requested-model":
            fields["requested_model"] = "not-requested"
        signed = self.signed(RECEIPT_SIGNATURE_DOMAIN_V2, fields)
        self.receipt_hashes.append(sha256_hex(signed))
        return CustodiedResponse(raw, signed, sha256_hex(signed))

    async def commit_release(self, request: ReleaseRequestV2) -> ReleaseResponseV2:
        self.releases.append(request)
        self.release_entered.set()
        if self.release_gate is not None:
            await self.release_gate.wait()
        if self.cancel_at == "release":
            raise asyncio.CancelledError()
        ack = self.signed(
            RELEASE_ACK_SIGNATURE_DOMAIN_V2,
            {
                "version": RELEASE_ACK_VERSION_V2,
                **request.as_dict(),
                "key_id": "test",
                "signature": "",
            },
        )
        ack_hash = sha256_hex(ack)
        expected_acks = (*self.ack_hashes, ack_hash)
        closure = None
        if request.release_number == self.count:
            fields = {
                "version": RUN_CLOSURE_VERSION_V2,
                **request.scope.as_dict(),
                "route_policy_digest": ROUTE,
                "key_set_digest": KEYS,
                "expected_release_count": self.count,
                "total_dispatched": self.count,
                "total_released": self.count,
                "ordered_receipt_manifest_digest": ordered_manifest_digest(
                    tuple(self.receipt_hashes)
                ),
                "ordered_release_manifest_digest": ordered_manifest_digest(
                    expected_acks
                ),
                "ledger_manifest_digest": D("ledger"),
                "ledger_root_digest": D("root"),
                "final_release_number": self.count,
                "final_receipt_hash": request.receipt_hash,
                "final_release_ack_hash": ack_hash,
                "terminal_status": "completed",
                "key_id": "test",
                "signature": "",
            }
            if self.tamper == "closure":
                fields["total_released"] = 0
            elif self.tamper == "missing-receipt":
                fields["ordered_receipt_manifest_digest"] = ordered_manifest_digest(())
            elif self.tamper == "extra-receipt":
                fields["ordered_receipt_manifest_digest"] = ordered_manifest_digest(
                    (*self.receipt_hashes, D("unexpected-receipt"))
                )
            elif self.tamper == "reordered-release":
                fields["ordered_release_manifest_digest"] = ordered_manifest_digest(
                    tuple(reversed(expected_acks))
                )
            elif self.tamper == "closure-extra":
                fields["unexpected"] = "field"
            elif self.tamper == "wrong-terminal":
                fields["terminal_status"] = "aborted"
            closure = self.signed(RUN_CLOSURE_SIGNATURE_DOMAIN_V2, fields)
        self.ack_hashes.append(ack_hash)
        return ReleaseResponseV2(
            ack, ack_hash, closure, sha256_hex(closure) if closure else None
        )

    async def abort(self, request: AbortRequestV2) -> AbortResponseV2:
        self.aborts.append(request)
        self.abort_active += 1
        self.abort_started.set()
        try:
            if self.abort_ack_gate is not None:
                try:
                    await self.abort_ack_gate.wait()
                except asyncio.CancelledError:
                    if not self.abort_ignores_cancellation:
                        raise
                    await self.abort_ack_gate.wait()
            # Abort acknowledgement is deliberately not trusted for release; durable
            # broker terminalization is invoked and provider remains poisoned regardless.
            acknowledgement = self.signed(
                ABORT_ACK_SIGNATURE_DOMAIN_V2,
                {
                    "version": ABORT_ACK_VERSION_V2,
                    **request.as_dict(),
                    "key_id": "test",
                    "signature": "",
                },
            )
            acknowledgement_hash = sha256_hex(acknowledgement)
            self.abort_ack_hashes.append(acknowledgement_hash)
            return AbortResponseV2(acknowledgement, acknowledgement_hash)
        finally:
            self.abort_active -= 1
            self.abort_finished.set()

    async def hard_abort(self, request: AbortRequestV2) -> None:
        """Emulate a transport close that terminates the matching abort operation."""
        self.hard_abort_requests.append(request)
        if self.hard_abort_error is not None:
            raise self.hard_abort_error
        if self.hard_abort_gate is not None:
            while True:
                try:
                    await self.hard_abort_gate.wait()
                    break
                except asyncio.CancelledError:
                    if not self.hard_abort_ignores_cancellation:
                        raise
        if self.hard_abort_sets_abort_gate and self.abort_ack_gate is not None:
            self.abort_ack_gate.set()


def setup(
    count: int = 1, *, timeout: float | None = None
) -> tuple[OpenAIProvider, StrictBroker, Coordinator]:
    private = Ed25519PrivateKey.generate()
    broker = StrictBroker(private, count)
    authority = create_custodian_authority_v2(
        evaluation_id="evaluation",
        root_session_id="root",
        evaluation_policy_digest=EVAL_POLICY,
        broker_channel_id="uds",
        broker_lease_id="opaque-lease",
        requested_model="requested-model",
        approved_served_models=("served-model",),
        route_policy_digest=ROUTE,
        key_set_digest=KEYS,
        deployment="deployment",
        public_keys={"test": private.public_key().public_bytes_raw()},
        client=broker,
        expected_release_count=count,
    )
    coordinator = Coordinator(authority)
    broker.hooks = coordinator.hooks
    return (
        OpenAIProvider(
            coordinator=coordinator,
            config={
                "receipt_mode": "required-v2",
                "use_streaming": False,
                "default_model": "requested-model",
                **({"timeout": timeout} if timeout is not None else {}),
            },
        ),
        broker,
        coordinator,
    )


def request() -> ChatRequest:
    return ChatRequest(messages=[Message(role="user", content="hello")])


def abort_request(
    reservation: Any,
    scope: Any,
    *,
    receipt_hash: str | None = None,
    broker_call_id: str | None = None,
    broker_span_id: str | None = None,
    broker_sequence: int | None = None,
) -> AbortRequestV2:
    return AbortRequestV2(
        scope=scope,
        release_number=reservation.release_number,
        receipt_hash=receipt_hash,
        broker_call_id=broker_call_id,
        broker_span_id=broker_span_id,
        broker_sequence=broker_sequence,
    )


def test_required_v2_missing_or_malformed_capability_fails_before_direct_configuration() -> (
    None
):
    missing = Coordinator(None)
    with pytest.raises(CustodianProtocolError, match="requires an exact"):
        OpenAIProvider(
            coordinator=missing,
            config={"receipt_mode": "required-v2", "api_key": "never-read"},
        )
    malformed = Coordinator(object())
    with pytest.raises(CustodianProtocolError, match="invalid trusted-policy"):
        OpenAIProvider(coordinator=malformed, config={"receipt_mode": "required-v2"})


def test_mount_required_v2_fails_when_authority_is_late() -> None:
    class Late(Coordinator):
        async def mount(self, *_: Any, **__: Any) -> None:
            raise AssertionError("must not mount")

    with pytest.raises(CustodianProtocolError):
        asyncio.run(provider_module.mount(Late(None), {"receipt_mode": "required-v2"}))  # type: ignore[arg-type]


def test_required_v2_snapshots_authority_and_never_reaches_direct_configuration() -> (
    None
):
    class DirectConfigurationTrap(dict[str, Any]):
        def get(self, key: str, default: Any = None) -> Any:
            if key in {"api_key", "base_url"}:
                raise AssertionError(f"required V2 read direct configuration {key}")
            return super().get(key, default)

    provider, broker, coordinator = setup()
    provider = OpenAIProvider(
        coordinator=coordinator,
        config=DirectConfigurationTrap(
            receipt_mode="required-v2",
            use_streaming=False,
        ),
    )
    _, replacement_broker, replacement_coordinator = setup()
    coordinator.authority = replacement_coordinator.authority

    with pytest.raises(CustodianProtocolError, match="direct OpenAI client"):
        _ = provider.client
    assert asyncio.run(provider.complete(request())).text == "ok"
    assert len(broker.creates) == 1
    assert not replacement_broker.creates


def test_route_lease_and_ordered_closure_are_verified_before_response_event() -> None:
    provider, broker, coordinator = setup()
    response = asyncio.run(provider.complete(request()))
    assert response.text == "ok"
    assert response.content_blocks is None
    assert response.metadata is not None
    assert response.metadata["receipt_hash"] == broker.receipt_hashes[0]
    assert "openai:response_id" not in response.metadata
    events = [
        (event, payload)
        for event, payload in coordinator.hooks.events
        if event in {"llm:request", "llm:response"}
    ]
    assert [event for event, _ in events] == ["llm:request", "llm:response"]
    assert events[0][1]["receipt_hash"] == broker.receipt_hashes[0]
    assert events[1][1]["run_closure_hash"]
    assert broker.events_before_create == 0
    assert [event for event, _ in coordinator.hooks.events] == [
        "llm:request",
        "llm:response",
    ]


def test_required_v2_remains_usable_without_an_optional_hook_registry() -> None:
    provider, broker, coordinator = setup()
    coordinator.hooks = None

    response = asyncio.run(provider.complete(request()))

    assert response.text == "ok"
    assert len(broker.creates) == 1
    assert len(broker.releases) == 1
    assert not broker.aborts


def test_requested_model_and_served_model_allowlist_fail_closed() -> None:
    provider, broker, coordinator = setup()
    broker.served_model = "outside"
    with pytest.raises(CustodianProtocolError):
        asyncio.run(provider.complete(request()))
    assert broker.aborts and not [
        p
        for n, p in coordinator.hooks.events
        if n == "llm:response" and p["status"] == "ok"
    ]
    assert not [
        payload for name, payload in coordinator.hooks.events if name == "llm:request"
    ]


def test_requested_model_must_match_the_pinned_route_before_dispatch() -> None:
    provider, broker, coordinator = setup()
    with pytest.raises(CustodianProtocolError, match="pinned route lease"):
        asyncio.run(provider.complete(request(), model="not-requested"))
    assert not broker.creates
    assert not coordinator.hooks.events


def test_signed_receipt_requested_model_mismatch_aborts_without_response() -> None:
    provider, broker, coordinator = setup()
    broker.tamper = "requested-model"
    with pytest.raises(CustodianProtocolError, match="route lease"):
        asyncio.run(provider.complete(request()))
    assert broker.aborts
    assert not [
        payload
        for name, payload in coordinator.hooks.events
        if name == "llm:response" and payload["status"] == "ok"
    ]


def test_bad_closure_and_release_no_output() -> None:
    provider, broker, coordinator = setup()
    broker.tamper = "closure"
    with pytest.raises(CustodianProtocolError):
        asyncio.run(provider.complete(request()))
    assert broker.aborts and not [
        p
        for n, p in coordinator.hooks.events
        if n == "llm:response" and p["status"] == "ok"
    ]


def test_response_hook_failure_after_release_does_not_abort_a_completed_call() -> None:
    provider, broker, coordinator = setup()
    emit = coordinator.hooks.emit

    async def fail_response_event(name: str, payload: dict[str, Any]) -> None:
        await emit(name, payload)
        if name == "llm:response":
            raise RuntimeError("observer unavailable")

    coordinator.hooks.emit = fail_response_event  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="observer unavailable"):
        asyncio.run(provider.complete(request()))

    assert len(broker.releases) == 1
    assert not broker.aborts


@pytest.mark.parametrize(
    "tamper",
    [
        "missing-receipt",
        "extra-receipt",
        "reordered-release",
        "closure-extra",
        "wrong-terminal",
    ],
)
def test_final_closure_rejects_missing_extra_or_reordered_prior_evidence(
    tamper: str,
) -> None:
    provider, broker, coordinator = setup(count=2)
    assert asyncio.run(provider.complete(request())).text == "ok"
    broker.tamper = tamper
    with pytest.raises(CustodianProtocolError):
        asyncio.run(provider.complete(request()))
    assert len(broker.releases) == 2
    assert broker.aborts
    assert [
        payload
        for name, payload in coordinator.hooks.events
        if name == "llm:response" and payload["status"] == "ok"
    ] == [
        next(
            payload
            for name, payload in coordinator.hooks.events
            if name == "llm:response"
        )
    ]


def test_evidence_manifests_are_calculated_only_for_the_final_release(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        provider, _, _ = setup(count=2)
        calls = 0
        original = protocol_v2.CustodianAuthorityV2.expected_manifests

        async def count_manifest_calculations(
            self: protocol_v2.CustodianAuthorityV2,
            *args: Any,
            **kwargs: Any,
        ) -> tuple[str, str]:
            nonlocal calls
            calls += 1
            return await original(self, *args, **kwargs)

        monkeypatch.setattr(
            protocol_v2.CustodianAuthorityV2,
            "expected_manifests",
            count_manifest_calculations,
        )

        assert (await provider.complete(request())).text == "ok"
        assert calls == 0
        assert (await provider.complete(request())).text == "ok"
        assert calls == 1

    asyncio.run(exercise())


@pytest.mark.parametrize("boundary", ["create", "verify", "convert", "release"])
def test_cancellation_at_broker_boundaries_aborts_and_releases_no_response(
    boundary: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider, broker, coordinator = setup()
    if boundary in {"create", "release"}:
        broker.cancel_at = boundary
    elif boundary == "verify":

        def cancel_verify(*_: Any) -> tuple[dict[str, Any], Any]:
            raise asyncio.CancelledError()

        assert provider._receipt_verifier_v2 is not None
        monkeypatch.setattr(
            provider._receipt_verifier_v2, "verify_receipt", cancel_verify
        )
    else:

        def cancel_convert(*_: Any, **__: Any) -> Any:
            raise asyncio.CancelledError()

        monkeypatch.setattr(provider, "_convert_to_chat_response", cancel_convert)

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(provider.complete(request()))
    assert broker.aborts
    abort = broker.aborts[0]
    assert abort.operation == RECEIPT_OPERATION_V2
    assert abort.scope.evaluation_policy_digest == EVAL_POLICY
    if boundary in {"convert", "release"}:
        assert abort.receipt_hash == broker.receipt_hashes[0]
    assert not [
        p
        for n, p in coordinator.hooks.events
        if n == "llm:response" and p["status"] == "ok"
    ]


def configure_boundary_cancellation(
    provider: OpenAIProvider,
    broker: StrictBroker,
    boundary: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if boundary == "create":
        broker.create_gate = asyncio.Event()
    elif boundary == "release":
        broker.release_gate = asyncio.Event()
    elif boundary == "verify":

        def cancel_verify(*_: Any) -> tuple[dict[str, Any], Any]:
            task = asyncio.current_task()
            assert task is not None and task.cancel("original")
            # Verification is synchronous, so self-cancel and raise immediately to
            # pin the original cancellation to this exact boundary. The pending
            # cancellation is then delivered at the first abort await.
            raise asyncio.CancelledError("original")

        assert provider._receipt_verifier_v2 is not None
        monkeypatch.setattr(
            provider._receipt_verifier_v2, "verify_receipt", cancel_verify
        )
    else:

        def cancel_convert(*_: Any, **__: Any) -> Any:
            task = asyncio.current_task()
            assert task is not None and task.cancel("original")
            # Conversion is also synchronous; raising immediately prevents execution
            # from advancing beyond the boundary before cancellation is observed.
            raise asyncio.CancelledError("original")

        monkeypatch.setattr(provider, "_convert_to_chat_response", cancel_convert)


async def trigger_original_boundary_cancellation(
    completion: asyncio.Task[Any], broker: StrictBroker, boundary: str
) -> None:
    if boundary == "create":
        await broker.create_entered.wait()
        assert completion.cancel("original")
    elif boundary == "release":
        await broker.release_entered.wait()
        assert completion.cancel("original")
    await broker.abort_started.wait()


@pytest.mark.parametrize("boundary", ["create", "verify", "convert", "release"])
def test_repeated_cancellation_waits_for_verified_durable_abort(
    boundary: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        provider, broker, coordinator = setup()
        authority = coordinator.authority
        broker.abort_ack_gate = asyncio.Event()
        configure_boundary_cancellation(provider, broker, boundary, monkeypatch)

        completion = asyncio.create_task(provider.complete(request()))
        await trigger_original_boundary_cancellation(completion, broker, boundary)
        assert completion.cancelling() == 1
        assert completion.cancel("repeated")
        await asyncio.sleep(0)

        assert completion.cancelling() == 2
        assert not completion.done()
        assert authority.verified_abort_ack_hash is None
        broker.abort_ack_gate.set()
        with pytest.raises(asyncio.CancelledError, match="original") as raised:
            await completion

        assert raised.value.args == ("original",)
        assert authority.verified_abort_ack_hash == broker.abort_ack_hashes[0]
        assert authority.abort_terminalization_failure is None
        assert not [
            payload
            for name, payload in coordinator.hooks.events
            if name == "llm:response"
        ]

    asyncio.run(exercise())


@pytest.mark.parametrize("boundary", ["create", "verify", "convert", "release"])
def test_repeated_cancellation_uses_one_terminalization_deadline(
    boundary: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        timeout = 0.2
        provider, broker, coordinator = setup(timeout=timeout)
        authority = coordinator.authority
        broker.abort_ack_gate = asyncio.Event()
        broker.abort_ignores_cancellation = True
        configure_boundary_cancellation(provider, broker, boundary, monkeypatch)

        completion = asyncio.create_task(provider.complete(request()))
        await trigger_original_boundary_cancellation(completion, broker, boundary)
        assert completion.cancelling() == 1
        started = asyncio.get_running_loop().time()
        await asyncio.sleep(0.12)
        assert completion.cancel("repeated")
        await asyncio.sleep(0)

        assert completion.cancelling() == 2
        assert not completion.done()
        with pytest.raises(
            CustodianProtocolError, match="abort terminalization timed out"
        ):
            await completion
        elapsed = asyncio.get_running_loop().time() - started

        assert elapsed < 0.28
        assert authority.verified_abort_ack_hash is None
        assert authority.abort_terminalization_failure == "terminalization-timeout"
        assert broker.hard_abort_requests == broker.aborts
        assert broker.abort_ack_hashes
        assert broker.abort_finished.is_set()
        assert broker.abort_active == 0
        await asyncio.sleep(0)
        assert authority.verified_abort_ack_hash is None
        assert authority.abort_terminalization_failure == "terminalization-timeout"
        assert not [
            payload
            for name, payload in coordinator.hooks.events
            if name == "llm:response"
        ]

    asyncio.run(exercise())


@pytest.mark.parametrize("outcome", ["acknowledged", "cleanup-failed"])
def test_concurrent_abort_callers_join_one_terminal_result(outcome: str) -> None:
    async def exercise() -> None:
        provider, broker, coordinator = setup(timeout=0.1)
        authority = coordinator.authority
        reservation = protocol_v2._private_dispatch_reservation(
            await authority.reserve_dispatch()
        )
        scope = provider._required_scope_v2()
        broker.abort_ack_gate = asyncio.Event()
        if outcome == "cleanup-failed":
            broker.hard_abort_error = RuntimeError("hard close failed")

        callers = [
            asyncio.create_task(
                authority.abort_dispatch(
                    reservation,
                    abort_request(reservation, scope),
                    timeout_seconds=0.1,
                )
            )
            for _ in range(3)
        ]
        await broker.abort_started.wait()
        await asyncio.sleep(0)

        assert len(broker.aborts) == 1
        assert all(not caller.done() for caller in callers)
        stable_result = reservation.abort_result
        assert stable_result is not None
        assert reservation.terminal_owner_task is not None
        if outcome == "acknowledged":
            broker.abort_ack_gate.set()
            assert await asyncio.gather(*callers) == [None, None, None]
            assert authority.verified_abort_ack_hash == broker.abort_ack_hashes[0]
            assert authority.abort_terminalization_failure is None
        else:
            results = await asyncio.gather(*callers, return_exceptions=True)
            assert all(isinstance(result, CustodianProtocolError) for result in results)
            assert all("cleanup failed" in str(result) for result in results)
            assert results[0] is results[1] is results[2]
            assert authority.verified_abort_ack_hash is None
            assert (
                authority.abort_terminalization_failure
                == "terminalization-cleanup-failed"
            )

        assert broker.abort_active == 0
        assert stable_result.done()
        assert reservation.terminal_owner_task.done()
        assert authority._release_state.active is None
        assert not [
            payload
            for name, payload in coordinator.hooks.events
            if name == "llm:response"
        ]

    asyncio.run(exercise())


def test_conflicting_abort_request_fails_locally_without_disturbing_owner() -> None:
    async def exercise() -> None:
        provider, broker, coordinator = setup()
        authority = coordinator.authority
        reservation = await authority.reserve_dispatch()
        scope = provider._required_scope_v2()
        broker.abort_ack_gate = asyncio.Event()

        owner = asyncio.create_task(
            authority.abort_dispatch(
                reservation, abort_request(reservation, scope), timeout_seconds=1
            )
        )
        await broker.abort_started.wait()
        with pytest.raises(CustodianProtocolError, match="conflicts with owner"):
            await authority.abort_dispatch(
                reservation,
                abort_request(
                    reservation,
                    scope,
                    receipt_hash=D("conflicting-abort-request"),
                    broker_call_id="conflicting-call",
                    broker_span_id="conflicting-span",
                    broker_sequence=2,
                ),
                timeout_seconds=1,
            )

        assert len(broker.aborts) == 1
        assert not owner.done()
        broker.abort_ack_gate.set()
        await owner
        assert len(broker.aborts) == 1
        assert authority.verified_abort_ack_hash == broker.abort_ack_hashes[0]

    asyncio.run(exercise())


def test_release_owner_excludes_ordinary_abort_and_transfers_failure_once() -> None:
    async def exercise() -> None:
        provider, broker, coordinator = setup()
        authority = coordinator.authority
        reservation = await authority.reserve_dispatch()
        scope = provider._required_scope_v2()
        receipt_hash = D("receipt")
        await authority.record_verified_receipt(reservation, receipt_hash)
        token = await authority.claim_release(reservation)

        with pytest.raises(CustodianProtocolError, match="cannot preempt"):
            await authority.abort_dispatch(
                reservation,
                abort_request(
                    reservation,
                    scope,
                    receipt_hash=receipt_hash,
                    broker_call_id="call",
                    broker_span_id="span",
                    broker_sequence=1,
                ),
                timeout_seconds=1,
            )
        assert not broker.aborts

        request = AbortRequestV2(
            scope,
            reservation.release_number,
            receipt_hash,
            "call",
            "span",
            1,
        )
        with pytest.raises(CustodianProtocolError, match="ownership is invalid"):
            await authority.fail_release_to_abort(
                reservation, object(), request, timeout_seconds=1
            )
        assert reservation.phase == "RELEASING"
        assert not broker.aborts

        await authority.fail_release_to_abort(
            reservation,
            token,
            request,
            timeout_seconds=1,
        )
        assert len(broker.aborts) == 1
        assert authority.verified_abort_ack_hash == broker.abort_ack_hashes[0]

    asyncio.run(exercise())


def test_failed_release_transfer_rejects_mismatched_request_number_locally() -> None:
    async def exercise() -> None:
        provider, broker, coordinator = setup()
        authority = coordinator.authority
        reservation = await authority.reserve_dispatch()
        receipt_hash = D("receipt")
        await authority.record_verified_receipt(reservation, receipt_hash)
        token = await authority.claim_release(reservation)
        mismatched_request = AbortRequestV2(
            provider._required_scope_v2(),
            reservation.release_number + 1,
            receipt_hash,
            "call",
            "span",
            1,
        )

        with pytest.raises(CustodianProtocolError, match="invalid release number"):
            await authority.fail_release_to_abort(
                reservation, token, mismatched_request, timeout_seconds=1
            )

        assert not broker.aborts
        assert reservation.phase == "RELEASING"
        assert authority._release_state.active is reservation

    asyncio.run(exercise())


def test_stale_release_completion_is_rejected_after_abort_transfer() -> None:
    async def exercise() -> None:
        provider, broker, coordinator = setup()
        authority = coordinator.authority
        reservation = await authority.reserve_dispatch()
        receipt_hash = D("receipt")
        await authority.record_verified_receipt(reservation, receipt_hash)
        token = await authority.claim_release(reservation)
        abort = AbortRequestV2(
            provider._required_scope_v2(),
            reservation.release_number,
            receipt_hash,
            "call",
            "span",
            1,
        )

        await authority.fail_release_to_abort(
            reservation, token, abort, timeout_seconds=1
        )

        with pytest.raises(
            CustodianProtocolError, match="reservation phase is invalid"
        ):
            await authority.complete_release(reservation, token, D("stale-ack"))
        assert authority._release_state.acks == []
        assert reservation.phase == "ABORTED"
        assert len(broker.aborts) == 1

    asyncio.run(exercise())


def test_abort_after_verified_release_is_a_noop_without_broker_io() -> None:
    async def exercise() -> None:
        provider, broker, coordinator = setup()
        authority = coordinator.authority
        reservation = await authority.reserve_dispatch()
        receipt_hash = D("receipt")
        await authority.record_verified_receipt(reservation, receipt_hash)
        token = await authority.claim_release(reservation)
        await authority.complete_release(reservation, token, D("release-ack"))

        await authority.abort_dispatch(
            reservation,
            AbortRequestV2(
                provider._required_scope_v2(),
                reservation.release_number,
                receipt_hash,
                "call",
                "span",
                1,
            ),
            timeout_seconds=1,
        )

        assert reservation.phase == "RELEASED"
        assert authority._release_state.active is None
        assert not broker.aborts
        assert not broker.hard_abort_requests

    asyncio.run(exercise())


def test_sequential_reservations_keep_independent_phase_state() -> None:
    async def exercise() -> None:
        _, _, coordinator = setup(count=2)
        authority = coordinator.authority
        first = protocol_v2._private_dispatch_reservation(
            await authority.reserve_dispatch()
        )
        await authority.record_verified_receipt(first, D("first-receipt"))
        first_token = await authority.claim_release(first)
        await authority.complete_release(first, first_token, D("first-ack"))

        second = protocol_v2._private_dispatch_reservation(
            await authority.reserve_dispatch()
        )
        assert first is not second
        assert first.phase == "RELEASED"
        assert second.phase == "RESERVED"

        # A stale dispatch object's terminal phase is not run-wide authority.
        first.phase = protocol_v2._DispatchPhase.TERMINALIZATION_FAILED
        await authority.record_verified_receipt(second, D("second-receipt"))
        assert second.phase == "RECEIPT_VERIFIED"
        assert authority._release_state.active is second

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("outcome", "error", "failure"),
    [
        (
            "timeout",
            "terminalization timed out",
            "terminalization-timeout",
        ),
        (
            "cleanup",
            "terminalization cleanup failed",
            "terminalization-cleanup-failed",
        ),
    ],
)
def test_abort_failure_overrides_caller_cancellation(
    outcome: str, error: str, failure: str
) -> None:
    async def exercise() -> None:
        provider, broker, coordinator = setup(timeout=0.05)
        authority = coordinator.authority
        reservation = await authority.reserve_dispatch()
        broker.abort_ack_gate = asyncio.Event()
        if outcome == "cleanup":
            broker.hard_abort_error = RuntimeError("hard close failed")

        caller = asyncio.create_task(
            authority.abort_dispatch(
                reservation,
                abort_request(reservation, provider._required_scope_v2()),
                timeout_seconds=0.05,
            )
        )
        await broker.abort_started.wait()
        assert caller.cancel("caller-cancelled")

        with pytest.raises(CustodianProtocolError, match=error):
            await caller
        assert authority.abort_terminalization_failure == failure
        assert authority._release_state.active is None
        assert broker.abort_active == 0

    asyncio.run(exercise())


def test_abort_clears_active_only_after_its_owned_children_terminate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        monkeypatch.setattr(protocol_v2, "ABORT_CLEANUP_TIMEOUT_SECONDS", 0.02)
        provider, broker, coordinator = setup()
        authority = coordinator.authority
        state = authority._release_state
        reservation = await authority.reserve_dispatch()
        broker.abort_ack_gate = asyncio.Event()
        broker.abort_ignores_cancellation = True
        broker.hard_abort_gate = asyncio.Event()
        broker.hard_abort_ignores_cancellation = True
        broker.hard_abort_sets_abort_gate = False
        finish_abort = state.finish_abort

        async def require_terminated_children(*args: Any, **kwargs: Any) -> None:
            assert (
                reservation.abort_worker is not None and reservation.abort_worker.done()
            )
            assert (
                reservation.hard_close_task is not None
                and reservation.hard_close_task.done()
            )
            await finish_abort(*args, **kwargs)

        monkeypatch.setattr(state, "finish_abort", require_terminated_children)
        caller = asyncio.create_task(
            authority.abort_dispatch(
                reservation,
                abort_request(reservation, provider._required_scope_v2()),
                timeout_seconds=0.01,
            )
        )
        await broker.abort_started.wait()
        while not broker.hard_abort_requests:
            await asyncio.sleep(0)
        await asyncio.sleep(0.05)

        assert state.active is reservation
        assert (
            reservation.abort_worker is not None and not reservation.abort_worker.done()
        )
        assert (
            reservation.hard_close_task is not None
            and not reservation.hard_close_task.done()
        )

        broker.hard_abort_gate.set()
        broker.abort_ack_gate.set()
        with pytest.raises(CustodianProtocolError, match="cleanup failed"):
            await caller
        assert state.active is None

    asyncio.run(exercise())


def test_terminal_owner_survives_repeated_direct_cancellation() -> None:
    async def exercise() -> None:
        provider, broker, coordinator = setup()
        authority = coordinator.authority
        reservation = await authority.reserve_dispatch()
        broker.abort_ack_gate = asyncio.Event()
        caller = asyncio.create_task(
            authority.abort_dispatch(
                reservation,
                abort_request(reservation, provider._required_scope_v2()),
                timeout_seconds=1,
            )
        )
        await broker.abort_started.wait()
        owner = reservation.terminal_owner_task
        assert owner is not None and owner.cancel()
        await asyncio.sleep(0)
        assert owner.cancel()
        broker.abort_ack_gate.set()

        await caller
        assert owner.done() and not owner.cancelled()
        assert broker.abort_active == 0
        assert authority.verified_abort_ack_hash == broker.abort_ack_hashes[0]

    asyncio.run(exercise())


def test_terminal_owner_immediate_cancellation_restarts_terminalization() -> None:
    async def exercise() -> None:
        provider, broker, coordinator = setup()
        authority = coordinator.authority
        reservation = protocol_v2._private_dispatch_reservation(
            await authority.reserve_dispatch()
        )
        broker.abort_ack_gate = asyncio.Event()

        result = await authority._begin_abort(
            reservation,
            abort_request(reservation, provider._required_scope_v2()),
            timeout_seconds=1,
        )
        assert result is not None
        owner = reservation.terminal_owner_task
        assert owner is not None and owner.cancel()

        await asyncio.wait_for(broker.abort_started.wait(), timeout=0.1)
        replacement = reservation.terminal_owner_task
        assert owner.cancelled()
        assert replacement is not None and replacement is not owner
        assert not result.done()
        assert reservation.phase == "ABORTING"
        assert authority._release_state.active is reservation

        broker.abort_ack_gate.set()
        await authority._join_abort(result)

        assert result.done()
        assert replacement.done() and not replacement.cancelled()
        assert reservation.abort_worker is not None and reservation.abort_worker.done()
        assert reservation.hard_close_task is None or reservation.hard_close_task.done()
        assert reservation.phase == "ABORTED"
        assert authority._release_state.active is None

    asyncio.run(exercise())


@pytest.mark.parametrize("boundary", ["hard-close", "worker-join"])
def test_terminal_owner_cancellation_is_safe_at_cleanup_boundaries(
    boundary: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        monkeypatch.setattr(protocol_v2, "ABORT_CLEANUP_TIMEOUT_SECONDS", 0.1)
        provider, broker, coordinator = setup()
        authority = coordinator.authority
        reservation = await authority.reserve_dispatch()
        broker.abort_ack_gate = asyncio.Event()
        broker.abort_ignores_cancellation = True
        broker.hard_abort_sets_abort_gate = False
        if boundary == "hard-close":
            broker.hard_abort_gate = asyncio.Event()

        caller = asyncio.create_task(
            authority.abort_dispatch(
                reservation,
                abort_request(reservation, provider._required_scope_v2()),
                timeout_seconds=0.01,
            )
        )
        await broker.abort_started.wait()
        while not broker.hard_abort_requests:
            await asyncio.sleep(0)
        if boundary == "worker-join":
            # The worker is now still pending because the hard close did not
            # acknowledge the fake transport's abort gate.
            await asyncio.sleep(0)

        owner = reservation.terminal_owner_task
        assert owner is not None and owner.cancel()
        await asyncio.sleep(0)
        assert owner.cancel()
        if broker.hard_abort_gate is not None:
            broker.hard_abort_gate.set()
        broker.abort_ack_gate.set()

        with pytest.raises(CustodianProtocolError):
            await caller
        assert owner.done() and not owner.cancelled()
        assert authority._release_state.active is None
        assert reservation.abort_worker is not None
        assert reservation.abort_worker.done()
        assert reservation.hard_close_task is not None
        assert reservation.hard_close_task.done()
        assert not [
            payload
            for name, payload in coordinator.hooks.events
            if name == "llm:response"
        ]

    asyncio.run(exercise())


def test_nonconforming_hard_close_keeps_reservation_active_until_supervised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        monkeypatch.setattr(protocol_v2, "ABORT_CLEANUP_TIMEOUT_SECONDS", 0.02)
        provider, broker, coordinator = setup()
        authority = coordinator.authority
        reservation = await authority.reserve_dispatch()
        broker.abort_ack_gate = asyncio.Event()
        broker.abort_ignores_cancellation = True
        broker.hard_abort_gate = asyncio.Event()
        broker.hard_abort_ignores_cancellation = True

        caller = asyncio.create_task(
            authority.abort_dispatch(
                reservation,
                abort_request(reservation, provider._required_scope_v2()),
                timeout_seconds=0.01,
            )
        )
        await broker.abort_started.wait()
        await asyncio.sleep(0.07)

        assert broker.hard_abort_requests
        assert not caller.done()
        assert authority._release_state.active is reservation
        assert reservation.phase == "ABORTING"
        assert not [
            payload
            for name, payload in coordinator.hooks.events
            if name == "llm:response"
        ]

        # This emulates the external supervisor finally restoring a broken
        # transport. The provider never detached either owned child.
        broker.hard_abort_gate.set()
        broker.abort_ack_gate.set()
        with pytest.raises(CustodianProtocolError, match="cleanup failed"):
            await caller
        assert authority._release_state.active is None
        assert (
            authority.abort_terminalization_failure == "terminalization-cleanup-failed"
        )

    asyncio.run(exercise())


def test_strict_release_envelope_is_deterministic_and_rejects_unknown_semantics() -> (
    None
):
    identity = ReleaseEnvelopeIdentityV2(
        receipt_id="receipt",
        receipt_hash=D("receipt"),
        broker_call_id="call",
        broker_span_id="span",
        broker_sequence=1,
        response_id="response",
        served_model="served-model",
        status="completed",
    )
    response = ChatResponse(
        content=[TextBlock(text="hello")],
        usage=Usage(input_tokens=1, output_tokens=2, total_tokens=3),
        finish_reason="stop",
    )
    assert canonical_release_envelope(response, identity) == canonical_release_envelope(
        response, identity
    )
    unsupported = ChatResponse.model_construct(
        content=[{"type": "image", "url": "x"}],
        usage=None,
        tool_calls=None,
        finish_reason=None,
        degradation=None,
        metadata=None,
    )
    with pytest.raises(CustodianProtocolError, match="unsupported"):
        canonical_release_envelope(unsupported, identity)
    extra = ChatResponse(
        content=[TextBlock(text="hello")],
        usage=Usage(input_tokens=1, output_tokens=2, total_tokens=3),
        injected_semantic="not in the V2 envelope",
    )
    with pytest.raises(CustodianProtocolError, match="unknown fields"):
        canonical_release_envelope(extra, identity)
    with pytest.raises(CustodianProtocolError, match="unsupported metadata"):
        canonical_release_envelope(
            ChatResponse(
                content=[TextBlock(text="hello")],
                metadata={"uncommitted": "semantic"},
            ),
            identity,
        )
    malformed_text = ChatResponse.model_construct(
        content=[TextBlock.model_construct(text=1, visibility=None)],
        tool_calls=None,
        usage=None,
        degradation=None,
        finish_reason=None,
        metadata=None,
    )
    with pytest.raises(CustodianProtocolError, match="text block is invalid"):
        canonical_release_envelope(malformed_text, identity)


def test_v2_scope_cannot_be_actor_overridden() -> None:
    provider, broker, _ = setup()
    assert asyncio.run(provider.complete(request())).text == "ok"
    scope = broker.creates[0].scope
    assert (
        scope.evaluation_id == "evaluation" and scope.broker_lease_id == "opaque-lease"
    )
