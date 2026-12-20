"""The differential test: random rules and events, this evaluator against pySigma."""

from __future__ import annotations

import os

from dac import fuzz

RULES = int(os.environ.get("DAC_FUZZ_RULES", "300"))
SEED = int(os.environ.get("DAC_FUZZ_SEED", "1"))


def test_both_evaluators_agree_on_random_rules() -> None:
    r = fuzz.fuzz(RULES, 150, SEED)
    assert r.disagreements == 0, r.examples
    assert r.compared == RULES and r.refused_own == r.refused_reference == 0
    assert r.pairs == RULES * 150 and 0 < r.matches < r.pairs


def test_the_generator_is_reproducible() -> None:
    a = fuzz.fuzz(20, 20, 5)
    b = fuzz.fuzz(20, 20, 5)
    assert (a.pairs, a.matches) == (b.pairs, b.matches)
