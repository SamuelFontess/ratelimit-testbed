import hashlib

from hypothesis import given, settings, strategies as st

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


def test_core_names_remain_unchanged():
    names = [run.cname() for run in matrix.enumerate_core(100)]
    assert len(names) == 210
    assert hashlib.sha256(("\n".join(names) + "\n").encode()).hexdigest() == (
        "110b141e32f33e5a6a5ecd27a0f442f78f4046da582ff4977b51cebe421166af"
    )

def test_s2b_has_baselines_and_four_ipv6_configurations_per_seed():
    runs = matrix.enumerate_s2b(100)

    assert len(runs) == 50
    assert sum(run.cond in ("c1", "c2") for run in runs) == 10
    differential = [run for run in runs if run.cond in ("c3", "c4")]
    assert len(differential) == 40
    assert {(run.key, run.v6_prefix_len) for run in differential} == {
        (matrix.K2, 64), (matrix.K2, 56), (matrix.K3, 64), (matrix.K3, 56),
    }
    assert len({run.cname() for run in runs}) == 50


def test_sensitivity_blocks_total_110_and_do_not_overlap_core():
    core = matrix.enumerate_core(100)
    sens = matrix.enumerate_sens(100, 10)
    assert len(sens) == 110
    assert len({run.cname() for run in sens}) == 110
    assert not ({run.cname() for run in sens} & {run.cname() for run in core})
    assert all(run.cname().startswith("sens__") for run in sens)
    assert all(f"__{run.queue_mode}" in run.cname() for run in sens)

    n5 = [run for run in sens if run.clients == 5]
    e_runs = [run for run in sens if run.e is not None]
    n200_runs = [run for run in sens if run.clients == 200]
    addr_runs = [run for run in sens if run.key == matrix.K3ADDR]
    s3_baselines = [run for run in sens if run.scenario == "s3" and run.cond in ("c1", "c2")]

    assert len(n5) == 20
    assert len(e_runs) == 20
    assert len(n200_runs) == 50
    assert len(addr_runs) == 10
    assert len(s3_baselines) == 10
    assert sum(run.queue_mode == matrix.QUEUE_DELAY for run in sens) == 1

    assert all(run.colocate_fraction == 0.0 for run in n5)
    assert {(run.key, run.cond) for run in n5} == {
        (matrix.NONE, "c1"), (matrix.NONE, "c2"), (matrix.K3, "c3"), (matrix.K3, "c4"),
    }
    assert all(run.scenario == "s1" and run.key == matrix.K3 for run in e_runs)
    assert {(run.e, run.cond) for run in e_runs} == {
        (20, "c3"), (20, "c4"), (40, "c3"), (40, "c4"),
    }
    assert all(run.scenario == "s1" for run in n200_runs)
    assert {(run.key, run.cond) for run in n200_runs if run.cond in ("c1", "c2")} == {
        (matrix.NONE, "c1"), (matrix.NONE, "c2"),
    }
    n200_differential = [run for run in n200_runs if run.cond in ("c3", "c4")]
    assert sum(run.key == matrix.K3 for run in n200_differential) == 30
    assert sum(run.key == matrix.K1 for run in n200_differential) == 10
    assert {(run.key, run.cond) for run in addr_runs} == {
        (matrix.K3ADDR, "c3"), (matrix.K3ADDR, "c4"),
    }
    assert all(run.scenario == "s3" and run.colocate_fraction == 0.04 for run in addr_runs)
    assert all(run.scenario == "s3" and run.colocate_fraction == 0.04 for run in s3_baselines)

    assert not any(
        run.scenario == "s1" and run.colocate_fraction is not None and run.colocate_fraction > 0
        for run in sens
    )
    assert all(
        (run.scenario, run.emit_key) == ("s3", "addr")
        for run in sens if run.key == matrix.K3ADDR
    )
