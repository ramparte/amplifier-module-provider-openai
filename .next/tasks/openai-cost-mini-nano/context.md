# CONTEXT — openai-cost-mini-nano  (RECOMPILED FROM SCRATCH, rung 2 entry)

**Approx size: ~4,300 tokens** (cap 20,000). Compiled fresh from `contract.yaml` +
targeted reads of the repo at `/home/ramparte/dev/ANext/amplifier-module-provider-openai`.
Nothing carried over from the previous context.md.

> READ THIS FIRST — the working tree is **NOT clean**. A prior attempt's edits are
> already applied and unstaged (see §4). The contract's line numbers refer to the
> committed HEAD file (301 lines); the file on disk is now 343 lines. Every line
> number below is labelled either `[worktree]` or `[HEAD]`.

---

## 1. Contract summary

**Goal.** `amplifier_module_provider_openai/_cost.py` must price `gpt-5-mini`,
`gpt-5.4-mini`, `gpt-5-nano` so `compute_cost()` returns a real `Decimal` instead of
`None` (the `None` silently broke the program's event-log `cost_usd` accounting
mandate). Unknown models must still return `None` — never a fabricated `$0.00`. The
stale TODO listing `gpt-5-mini` as unpriced gets corrected. Tests pin exact per-model
arithmetic including the cached-token path. **Risk: medium.**

**Decisions (binding).**

| Model | input/1M | output/1M | cache_read/1M | provenance of cache_read |
|---|---|---|---|---|
| `gpt-5-mini`   | 0.25 | 2.00 | 0.025 | **owner-supplied** (Sam gave range "roughly $0.025 to $0.03 depending on platform"; take low end = exactly 0.1x input) |
| `gpt-5.4-mini` | 0.75 | 4.50 | 0.075 | **INFERRED**, not owner-supplied (0.1x family convention) |
| `gpt-5-nano`   | 0.05 | 0.40 | 0.005 | **INFERRED**, not owner-supplied (0.1x family convention) |

Input/output for all three are owner-supplied (Sam, 2026-08-04).

- Every new row **MUST** carry `cache_read_per_m` — `compute_cost` indexes it unguarded
  (§3.4); a cached call on a row missing it raises `KeyError`.
- **Do NOT** add `cache_write_per_m` to any of the three (GPT-5.6-only key; omitting it
  makes write tokens bill as ordinary input = correct pre-5.6 behaviour).
- **Do NOT** add `_LONG_RATES` entries (no long-context prices supplied; the gate at
  §3.3 already no-ops).
- Comment the two inferred rates **explicitly as inferred**, so provenance is legible.
- Update the TODO — remove only `gpt-5-mini`, keep the TODO and the other five ids.
- Change **nothing** outside `_cost.py` and `tests/test_cost.py`; do not touch
  `compute_cost`/`_find_rates` logic or other model rows.

**Acceptance.**
1. `hard` — `python3 -m pytest tests/test_cost.py -q` → exit 0, all pre-existing tests still present and passing.
2. `hard` — `python3 -c "…"` asserting `gpt-5-mini`/`gpt-5.4-mini`/`gpt-5-nano` at 1M in + 1M out == `2.25` / `5.25` / `0.45`, and `gpt-5-mini` 1M prompt w/ 400K cached == `0.16` → prints `rates-ok`.
3. `hard` — unknown model returns `None` → prints `unknown-still-none`.
4. `medium` — `grep -n 'TODO' _cost.py` → TODO still exists, no longer lists `gpt-5-mini`.
5. `medium` — `grep -n -A6 'gpt-5.4-mini\|gpt-5-nano' _cost.py | grep -i 'infer'` → inferred rates explicitly labelled.

**Budget.** max_attempts_per_rung 2 · max_steps 30 · max_context_tokens 20000 · on_exhaustion decompose.

Arithmetic check: 2.25 = 0.25+2.00 ✓ · 5.25 = 0.75+4.50 ✓ · 0.45 = 0.05+0.40 ✓ ·
0.16 = 600K×0.25/1M (=0.15) + 400K×0.025/1M (=0.01) ✓.

---

## 2. Target file — `amplifier_module_provider_openai/_cost.py` (343 lines worktree / 301 HEAD)

### 2.1 The rate-table contract + the stale TODO
`_cost.py:69-84` [worktree] (identical text at `:69-84` [HEAD] except the TODO line):
```python
# _RATES maps model-id → {
#   "input_per_m":       Decimal,  # fresh input tokens, per 1M
#   "output_per_m":      Decimal,  # output/completion tokens, per 1M
#   "cache_read_per_m":  Decimal,  # cached input tokens, per 1M (0.00 = no discount)
#   "cache_write_per_m": Decimal,  # OPTIONAL. cache-WRITE tokens, per 1M (GPT-5.6 only).
#                                  # Omit for models with no distinct write price -- write
#                                  # tokens are then billed as ordinary input.
# }
#
# Rates are in USD.
# Unknown models → return None (DO NOT default to $0.00).
# Dated snapshots are handled by _find_rates() — no duplicate entries needed here.
#
# TODO: gpt-5.3-codex, gpt-5.2, gpt-5.2-pro, gpt-5.1, gpt-5.1-codex
#       not yet on pricing page; these models return None until rates are added.
_RATES: dict[str, dict[str, Decimal]] = {
```
`[HEAD]` line 82 reads `# TODO: gpt-5.3-codex, gpt-5.2, gpt-5.2-pro, gpt-5.1, gpt-5.1-codex, gpt-5-mini`
— i.e. the trailing `, gpt-5-mini` is what must be removed. The worktree copy above
already has it removed.

### 2.2 The 0.1x-input family convention the inferred rates rest on
`_cost.py:96-151` [worktree] — every non-pro gpt-5.x row has `cache_read = 0.1 × input`:
```python
"gpt-5.6-sol":   input 5.00  / output 30.00  / cache_read 0.50  / cache_write 6.25
"gpt-5.6-terra": input 2.50  / output 15.00  / cache_read 0.25  / cache_write 3.125
"gpt-5.6-luna":  input 1.00  / output  6.00  / cache_read 0.10  / cache_write 1.25
"gpt-5.5":       input 5.00  / output 30.00  / cache_read 0.50   (no cache_write)
"gpt-5.5-pro":   input 30.00 / output 180.00 / cache_read 0.00   (pro: no caching)
"gpt-5.4":       input 2.50  / output 15.00  / cache_read 0.25   (no cache_write)
"gpt-5.4-pro":   input 30.00 / output 180.00 / cache_read 0.00
```
(shown condensed; each is a 4–5 line dict literal preceded by a `# ---` banner comment
naming the model and its `$in / $out, cache_read $x` — **match that house style**.)
Table ends with `o3-deep-research` (10.00/40.00/5.00) and `o4-mini-deep-research`
(2.00/8.00/0.275) at `_cost.py:194-210` [worktree], closing brace `}` at `:210`.

### 2.3 The three target rows — ALREADY PRESENT in the worktree
`_cost.py:152-193` [worktree] (absent at HEAD). Verbatim, including provenance comments:
```python
    # ------------------------------------------------------------------
    # GPT 5.4 mini  ($0.75 / $4.50, cache_read $0.075)
    # Input/output are owner-supplied (Sam, 2026-08-04).
    # cache_read_per_m $0.075 is INFERRED, NOT owner-supplied: no cached rate was
    # quoted for this model. It is derived from the GPT-5.x family convention that
    # cache_read = 0.1x input (5.6-sol 5.00/0.50, 5.6-terra 2.50/0.25,
    # 5.6-luna 1.00/0.10, 5.5 5.00/0.50, 5.4 2.50/0.25), corroborated by Sam's own
    # gpt-5-mini figure (0.025 = 0.1 x 0.25). Replace with a quoted rate when published.
    # ------------------------------------------------------------------
    "gpt-5.4-mini": {
        "input_per_m": Decimal("0.75"),
        "output_per_m": Decimal("4.50"),
        # INFERRED (0.1x input), not owner-supplied -- see note above.
        "cache_read_per_m": Decimal("0.075"),
    },
    # ------------------------------------------------------------------
    # GPT 5 mini  ($0.25 / $2.00, cache_read $0.025)
    # All three figures owner-supplied (Sam, 2026-08-04). Sam gave cache_read as a
    # RANGE -- "roughly $0.025 to $0.03 depending on platform"; we take the low end
    # ($0.025) because it is exactly 0.1x input, the GPT-5.x family convention used
    # by every non-pro gpt-5.x row (5.6-sol 5.00/0.50, 5.6-terra 2.50/0.25,
    # 5.6-luna 1.00/0.10, 5.5 5.00/0.50, 5.4 2.50/0.25).
    # ------------------------------------------------------------------
    "gpt-5-mini": {
        "input_per_m": Decimal("0.25"),
        "output_per_m": Decimal("2.00"),
        "cache_read_per_m": Decimal("0.025"),
    },
    # ------------------------------------------------------------------
    # GPT 5 nano  ($0.05 / $0.40, cache_read $0.005)
    # Input/output are owner-supplied (Sam, 2026-08-04).
    # cache_read_per_m $0.005 is INFERRED, NOT owner-supplied: no cached rate was
    # quoted for this model. Same 0.1x-input family convention as above,
    # corroborated by Sam's own gpt-5-mini figure (0.025 = 0.1 x 0.25).
    # Replace with a quoted rate when published.
    # ------------------------------------------------------------------
    "gpt-5-nano": {
        "input_per_m": Decimal("0.05"),
        "output_per_m": Decimal("0.40"),
        # INFERRED (0.1x input), not owner-supplied -- see note above.
        "cache_read_per_m": Decimal("0.005"),
    },
```
No `cache_write_per_m`, no `_LONG_RATES` rows added — matches the decisions.

---

## 3. Logic that constrains the rows (do not modify)

### 3.1 `_LONG_RATES` — `_cost.py:222-241` [worktree]
Only `gpt-5.6-{sol,terra,luna}`. Unchanged by this task.

### 3.2 `_find_rates()` — `_cost.py:244-272` [worktree]
Exact match first, then strips a `-YYYY-MM-DD` snapshot suffix
(`_SNAPSHOT_RE` at `:67`) and retries the family alias; returns `None` when neither
resolves — this is what keeps unknown models at `None` rather than `$0.00`.

### 3.3 Long-context gate — `_cost.py:319-323` [worktree]
```python
    threshold = get_capabilities(model).long_context_pricing_threshold
    if threshold is not None and prompt_tokens > threshold:
        long_rates = _find_rates(model, _LONG_RATES)
        if long_rates is not None:
            rates = long_rates
```
`get_capabilities(model)` is called **unconditionally** — it must not raise for the new
ids (it does not; see §5). The `if long_rates is not None` guard is why omitting
`_LONG_RATES` entries is safe.

### 3.4 The unguarded `cache_read_per_m` index — `_cost.py:325-343` [worktree]
```python
    cache_write_rate = rates.get("cache_write_per_m")
    if cache_write_rate is None:
        # Model has no distinct cache-write price: any write tokens are ordinary input
        fresh_input = max(0, prompt_tokens - cached_tokens)
        write_cost = Decimal(0)
    else:
        fresh_input = max(0, prompt_tokens - cached_tokens - cache_write_tokens)
        write_cost = Decimal(cache_write_tokens) * cache_write_rate / _PER_M

    cost = Decimal(fresh_input) * rates["input_per_m"] / _PER_M
    cost += write_cost
    cost += Decimal(completion_tokens) * rates["output_per_m"] / _PER_M
    if cached_tokens:
        cost += Decimal(cached_tokens) * rates["cache_read_per_m"] / _PER_M   # ← UNGUARDED [] index
    return cost
```
`cache_write_per_m` uses `.get()` (safe to omit); `input_per_m`, `output_per_m`,
`cache_read_per_m` use `[...]` — **all three keys are mandatory on every row.**

---

## 4. Test file — `tests/test_cost.py` (569 lines worktree / 475 HEAD)

Style: module docstring lists lettered coverage items `(a)…(j)`; each test is preceded
by a `# ---` banner `# (x) description`; plain `def test_*()` functions (no classes);
`@pytest.mark.parametrize` for table cases; asserts carry an f-string message showing
`{result!r}`. Imports at `:16-20`:
```python
from decimal import Decimal
import pytest
from amplifier_module_provider_openai._cost import _RATES, _find_rates, compute_cost
```

**Landmine — `test_unpriced_models_return_none`** at `tests/test_cost.py:98-112`
[worktree]: a parametrized list of ids that must return `None`. At HEAD it contains
`"gpt-5-mini"`, which becomes a guaranteed failure the moment the rate is added, so
that one entry must come out (worktree already dropped it; the other five stay):
```python
@pytest.mark.parametrize(
    "model",
    ["gpt-5.3-codex", "gpt-5.2", "gpt-5.2-pro", "gpt-5.1", "gpt-5.1-codex"],
)
def test_unpriced_models_return_none(model):
    result = compute_cost(model, prompt_tokens=1_000_000)
    assert result is None, f"Expected None for unpriced model {model!r}, got {result!r}"
```

Representative house-style test — `tests/test_cost.py:44-53`:
```python
def test_cached_request_does_not_double_charge():
    """gpt-5.4: 1M prompt_tokens, 1M cached_tokens → $0.25 (cache_read only)."""
    result = compute_cost("gpt-5.4", prompt_tokens=1_000_000, cached_tokens=1_000_000)
    assert result == Decimal("0.25"), (
        f"Expected Decimal('0.25') (cache_read only, no double-charge), got {result!r}"
    )
```

Pre-existing tests that must stay green (33 test functions, 62 collected cases):
`test_known_model_input_cost`, `test_known_model_output_cost`,
`test_cached_request_does_not_double_charge`, `test_unknown_model_returns_none`,
`test_unknown_distinct_from_zero`, `test_result_type_is_decimal`,
`test_cache_only_no_fresh_input`, `test_unpriced_models_return_none`,
`test_gpt_55_pricing`, `test_gpt_55_pro_no_cache_discount`,
`test_o3_deep_research_*` (4), `test_o4_mini_deep_research_unchanged`,
`test_dated_snapshot_resolves_via_fallback`, `test_unknown_family_snapshot_returns_none`,
`test_non_snapshot_garbage_returns_none`, `test_exact_match_wins_over_family_fallback`,
`test_dated_snapshot_matches_alias_pricing`, `test_gpt_56_family_rates`,
`test_gpt_56_no_triple_charge_mixed_turn`, `test_gpt_56_golden_from_real_usage`,
`test_gpt_56_alias_snapshot_resolves`, `test_long_context_rerate_requires_both_gates`,
`test_cache_write_ignored_for_models_without_write_rate`.

Worktree additions (`tests/test_cost.py:476-569`, block `# (r)`): seven tests —
`test_mini_nano_per_token_rates`, `test_mini_nano_combined_input_plus_output`,
`test_mini_nano_cached_path_does_not_double_charge`, `test_mini_nano_rate_table_shape`,
`test_mini_nano_snapshot_ids_resolve_to_family`, `test_mini_nano_no_long_context_rerate`,
`test_unknown_model_still_none_after_mini_nano_added`.

---

## 5. `amplifier_module_provider_openai/_capabilities.py` (454 lines) — no change needed

`get_capabilities()` family-detects and never raises on unknown ids, so no capabilities
entry is required for the new rows. Confirms the three spellings are real model ids:
- `:88` — `| NOT supported | gpt-5 (bare), gpt-5-mini, gpt-5-nano, gpt-5-codex, gpt-5-pro, gpt-5-chat-latest (all parse to gpt-5.0 generation, minor == 0) |`
- `:93` — `… INCLUDING mini/nano sizes: … gpt-5.4, gpt-5.4-mini, gpt-5.4-nano, gpt-5.4-pro, gpt-5.5 |`
- `:137` — `| SUPPORTED | gpt-5.4, gpt-5.4-mini, gpt-5.4-pro |`
- `:195-196` / `:281-283` — explicit `gpt-5-mini` family branch (`startswith("gpt-5-mini")` → family `"gpt-5-mini"`); `:301` — gpt-5.0 generation branch covers `gpt-5-nano`.

---

## 6. Environment facts (measured just now)

- Repo: `/home/ramparte/dev/ANext/amplifier-module-provider-openai`; git HEAD
  `2f44edc feat: add supports_native_computer_use to ModelCapabilities (#59)`.
- **Working tree is dirty** — `git status --porcelain`:
  `M amplifier_module_provider_openai/_cost.py` (+44/−1),
  `M tests/test_cost.py` (+94/−1), `?? .next/`.
  These are a prior attempt's edits, already applied. They are **not** committed.
- **All five acceptance checks currently pass as-is:**
  `python3 -m pytest tests/test_cost.py -q` → `62 passed in 0.17s`;
  check 2 → `rates-ok`; check 3 → `unknown-still-none`;
  `grep -n TODO _cost.py` → only `:82`, no `gpt-5-mini`;
  the `-A6 … | grep -i infer` check matches the INFERRED comments.
- Interpreters: `which python3` → `/usr/bin/python3`, **Python 3.12.3**, `VIRTUAL_ENV`
  unset (bare system python is what the acceptance commands use).
- `pytest 9.1.1` available to system `python3`.
- Project declares only `openai>=1.0.0` (`pyproject.toml:11-13`); `uv.lock` present;
  `uv` at `/home/ramparte/.local/bin/uv`; project `.venv/` exists and is complete
  (`.venv/bin/python` → openai 2.8.1 + pytest; `62 passed`).
- **Import-path caveat:** system `python3` resolves `openai` from the *user site*
  `~/.local/lib/python3.12/site-packages/openai` (2.8.1, dir mtime **Aug 4 14:49**),
  i.e. installed during attempt 2 — which `rejected_approaches.md` records as a
  **rejected** approach ("fixed the environment defect by installing the project's
  declared deps … into the user site"). The package itself imports from the repo tree
  (`amplifier_module_provider_openai/__init__.py`), not from site-packages.
- Task dir also contains `rejected_approaches.md` (2 entries), `feedback.md`,
  `audit_1.json`, `audit_2.json`, `ledger.jsonl`, `l0_1.txt`/`l0_2.txt`, `attempts/`,
  `children/` — read `rejected_approaches.md` + `feedback.md` before choosing an
  approach, since both prior approaches were rejected.
