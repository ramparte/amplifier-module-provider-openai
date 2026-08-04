# Attempt 1 — rung 1 — openai-cost-mini-nano

STATUS: DONE

## Approach

Followed the contract's binding decisions literally, touching only the two permitted files.
In `amplifier_module_provider_openai/_cost.py` I added exactly three `_RATES` rows —
`gpt-5.4-mini` (0.75 / 4.50 / cache_read 0.075), `gpt-5-mini` (0.25 / 2.00 / cache_read 0.025)
and `gpt-5-nano` (0.05 / 0.40 / cache_read 0.005) — each preceded by the house-style 78-dash
banner naming the model and its `$in / $out, cache_read $x` figures. Every row carries
`cache_read_per_m` because `compute_cost` L300 indexes that key unguarded; none carries
`cache_write_per_m` (GPT-5.6-only, so write tokens correctly bill as ordinary input), and no
`_LONG_RATES` entries were added. Provenance is recorded in the comments: `gpt-5-mini`'s
cache rate is owner-supplied with Sam's `$0.025–$0.03` range and the "low end = 0.1× input,
the GPT-5.x family convention" reasoning spelled out; the `gpt-5.4-mini` and `gpt-5-nano`
cache rates are labelled **INFERRED, NOT owner-supplied** both in the banner and on the value
line itself, so a later reader can tell quoted from derived. The stale TODO at L82 was edited
in place to drop `gpt-5-mini` while keeping the other five ids and the TODO itself. In
`tests/test_cost.py` I retired the now-invalid `"gpt-5-mini"` parametrization from
`test_unpriced_models_return_none` (the function and its other five params survive) and
appended a lettered `(r)` block of six tests pinning per-leg rates, combined input+output,
the cached path, table shape (cache_read present / cache_write absent), snapshot-alias
fallback, and unknown-model-still-None. Since `_cost.py` was not otherwise modified,
`compute_cost`/`_find_rates` logic and all other model rows are untouched.

## Evidence

### Files changed (only the two permitted)

```
$ git diff --stat
 amplifier_module_provider_openai/_cost.py | 44 +++++++++++++++-
 tests/test_cost.py                        | 92 +++++++++++++++++++++++++++++--
 2 files changed, 134 insertions(+), 2 deletions(-)
```

### Environment note

`/usr/bin/python3` could not import the `openai` dependency (`ModuleNotFoundError: No module
named 'openai'`), so the project venv was materialised once with `uv sync --frozen`; all
commands below then run under `source .venv/bin/activate`, where `python3` is the project
interpreter. No source change was needed for this.

### Acceptance #1 (HARD) — `python3 -m pytest tests/test_cost.py -q`

```
..............................................................           [100%]
62 passed in 0.15s          # exit 0
```

All pre-existing tests still present and passing; `test_unpriced_models_return_none` still
exists and now parametrizes the five genuinely-unpriced ids.

### Acceptance #2 (HARD) — arithmetic probe

```
$ python3 -c "...c('gpt-5-mini', 1M, 1M) == Decimal('2.25') ... c('gpt-5-mini', prompt_tokens=1_000_000, cached_tokens=400_000) == Decimal('0.16')..."
rates-ok
```

(gpt-5-mini 2.25, gpt-5.4-mini 5.25, gpt-5-nano 0.45, cached path 0.16 — all asserted, all held.)

### Acceptance #3 (HARD) — unknown model

```
$ python3 -c "assert c('definitely-not-a-model', prompt_tokens=1000, completion_tokens=10) is None; print('unknown-still-none')"
unknown-still-none
```

### Acceptance #4 (MEDIUM) — TODO corrected, not deleted

```
$ grep -n 'TODO' amplifier_module_provider_openai/_cost.py
82:# TODO: gpt-5.3-codex, gpt-5.2, gpt-5.2-pro, gpt-5.1, gpt-5.1-codex
```

TODO survives; `gpt-5-mini` removed; the other five ids retained.

### Acceptance #5 (MEDIUM) — inferred rates labelled

```
$ grep -n -A6 'gpt-5.4-mini\|gpt-5-nano' amplifier_module_provider_openai/_cost.py | grep -i 'infer'
164-        # INFERRED (0.1x input), not owner-supplied -- see note above.
191-        # INFERRED (0.1x input), not owner-supplied -- see note above.
```

Plus the fuller "is INFERRED, NOT owner-supplied: no cached rate was quoted for this model"
note in each of the two banners.

### Extra verification (not required by the contract)

```
$ python3 -m pytest tests -q
644 passed in 42.74s                      # full suite, no collateral damage

$ ruff check amplifier_module_provider_openai/_cost.py tests/test_cost.py
All checks passed!

$ ruff format --check amplifier_module_provider_openai/_cost.py tests/test_cost.py
2 files already formatted
```

`ruff format` initially wanted to rewrap three long assert lines — all inside my newly added
tests, none in pre-existing code (verified via `ruff format --diff` before applying) — so the
formatter was applied and the suite re-run green afterwards.
