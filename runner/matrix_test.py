from hypothesis import given, settings
from hypothesis import strategies as st

import matrix


def test_core_has_210_runs():
    assert len(matrix.enumerate_core(100)) == 210


def test_per_scenario_counts():
    runs = matrix.enumerate_core(100)
    for scenario, expected in (("s1", 16), ("s2a", 14), ("s3", 12)):
        for seed in matrix.SEEDS:
            n = sum(1 for r in runs if r.scenario == scenario and r.seed == seed)
            assert n == expected, (scenario, seed, n)


def test_seed_major_order():
    runs = matrix.enumerate_core(100)
    pairs = []
    for r in runs:
        pair = (r.seed, r.scenario)
        if not pairs or pairs[-1] != pair:
            pairs.append(pair)
    assert pairs == [(s, c) for s in matrix.SEEDS for c in matrix.SCENARIOS]


def test_c1_c2_unique_per_pair():
    runs = matrix.enumerate_core(100)
    for scenario in matrix.SCENARIOS:
        for seed in matrix.SEEDS:
            c1 = [r for r in runs if r.scenario == scenario and r.seed == seed and r.cond == "c1"]
            c2 = [r for r in runs if r.scenario == scenario and r.seed == seed and r.cond == "c2"]
            assert len(c1) == 1 and c1[0].key == matrix.NONE
            assert len(c2) == 1 and c2[0].key == matrix.NONE


def test_rate_sweep_matches_differential_keys():
    runs = matrix.enumerate_core(100)
    expected = {
        "s1": {"k1": {100, 200, 400}, "k3": {100, 200, 400}, "k2": {100}},
        "s2a": {"k1": {100}, "k2": {100, 200, 400}, "k3": {100}, "k3addr": {100}},
        "s3": {"k1": {100}, "k2": {100, 200, 400}, "k3": {100}},
    }
    for scenario, keys in expected.items():
        actual = {
            key: {r.rate for r in runs if r.scenario == scenario and r.key == key and r.cond in ("c3", "c4")}
            for key in {r.key for r in runs if r.scenario == scenario and r.cond in ("c3", "c4")}
        }
        assert actual == keys, (scenario, actual)


def test_burst_equals_rate():
    for r in matrix.enumerate_core(100):
        assert r.burst == r.rate


def test_all_core_nodelay():
    assert all(r.queue_mode == matrix.QUEUE_NODELAY for r in matrix.enumerate_core(100))


def test_cnames_unique():
    runs = matrix.enumerate_core(100)
    assert len({r.cname() for r in runs}) == len(runs)


def test_k3addr_render_key_and_emit():
    runs = matrix.enumerate_core(100)
    addr = [r for r in runs if r.key == matrix.K3ADDR]
    assert addr and all(r.render_key == matrix.K3 and r.emit_key == "addr" for r in addr)


def test_c1_c2_render_none():
    for r in matrix.enumerate_core(100):
        if r.cond in ("c1", "c2"):
            assert r.render_key == matrix.NONE


@given(st.sets(st.integers(min_value=0, max_value=209)))
@settings(max_examples=200)
def test_pending_partitions(idxs):
    runs = matrix.enumerate_core(100)
    done = [runs[i] for i in idxs]
    todo = set(matrix.pending(done, 100))
    assert todo | set(done) == set(runs)
    assert todo & set(done) == set()


def test_pending_accepts_cnames():
    runs = matrix.enumerate_core(100)
    done_names = {r.cname() for r in runs if r.seed == 1}
    todo = matrix.pending(done_names, 100)
    assert {r.cname() for r in todo} == {r.cname() for r in runs if r.seed != 1}
