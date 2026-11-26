from dataclasses import dataclass

SCENARIOS = ("s1", "s2a", "s3")
SEEDS = (1, 2, 3, 4, 5)
SEED_WAVES = ((1, 2, 3), (4, 5))

K1 = "k1"
K2 = "k2"
K3 = "k3"
K3ADDR = "k3addr"
NONE = "none"

QUEUE_NODELAY = "nodelay"
PHASE_CORE = "core"

RATE_MULTIPLIERS = (1, 2, 4)

LEGIT_CLIENTS = {"s1": 50, "s2a": 50, "s3": 50}
CONTROL_FRACTION = 0.1
COLOCATE_FRACTION = 0.0

SWEPT_KEYS = {"s1": (K1, K3), "s2a": (K2,), "s3": (K2,)}
SINGLE_KEYS = {"s1": (K2,), "s2a": (K1, K3, K3ADDR), "s3": (K1, K3)}


@dataclass(frozen=True)
class Run:
    scenario: str
    key: str
    cond: str
    rate: int
    burst: int
    seed: int
    queue_mode: str = QUEUE_NODELAY
    phase: str = PHASE_CORE

    @property
    def render_key(self) -> str:
        if self.cond in ("c1", "c2"):
            return NONE
        return K3 if self.key == K3ADDR else self.key

    @property
    def emit_key(self) -> str:
        return "addr" if self.key == K3ADDR else "prefix"

    def cname(self) -> str:
        return (
            f"{self.scenario}__{self.key}__{self.cond}__r{self.rate}"
            f"__burst{self.burst}__seed{self.seed}__{self.queue_mode}"
        )


def _key_rate_points(scenario: str, key: str):
    if key in SWEPT_KEYS[scenario]:
        return RATE_MULTIPLIERS
    return (1,)


def _keys_in_order(scenario: str):
    return (*SWEPT_KEYS[scenario], *SINGLE_KEYS[scenario])


def _scenario_runs(scenario: str, seed: int, limit_rate: int):
    runs = [
        Run(scenario, NONE, "c1", 1, 1, seed),
        Run(scenario, NONE, "c2", 1, 1, seed),
    ]
    for key in _keys_in_order(scenario):
        for mult in _key_rate_points(scenario, key):
            rate = limit_rate * mult
            for cond in ("c3", "c4"):
                runs.append(Run(scenario, key, cond, rate, rate, seed))
    return runs


def enumerate_core(limit_rate: int) -> list[Run]:
    runs = []
    for wave in SEED_WAVES:
        for seed in wave:
            for scenario in SCENARIOS:
                runs.extend(_scenario_runs(scenario, seed, limit_rate))
    return runs


def pending(done, limit_rate: int) -> list[Run]:
    finished = {d.cname() if isinstance(d, Run) else d for d in done}
    return [r for r in enumerate_core(limit_rate) if r.cname() not in finished]
