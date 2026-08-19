"""Behavioral tests for openai provider.

Inherits authoritative tests from amplifier-core.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from amplifier_core.validation.behavioral import ProviderBehaviorTests
from openai.types import Model


class TestOpenaiProviderBehavior(ProviderBehaviorTests):
    """Run standard provider behavioral tests for openai.

    All tests from ProviderBehaviorTests run automatically.
    Add module-specific tests below if needed.
    """

    @pytest.mark.asyncio
    async def test_list_models_returns_list(self, provider_module) -> None:
        """list_models() filters the SDK response without calling the network."""
        models_list = AsyncMock(
            return_value=SimpleNamespace(
                data=[
                    Model(
                        id="gpt-5.4",
                        created=0,
                        object="model",
                        owned_by="openai",
                    ),
                    Model(
                        id="gpt-4.1",
                        created=0,
                        object="model",
                        owned_by="openai",
                    ),
                ]
            )
        )
        provider_module.client.models.list = models_list

        models = await provider_module.list_models()

        assert [model.id for model in models] == ["gpt-5.4"]
        models_list.assert_awaited_once_with()
