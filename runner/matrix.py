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
QUEUE_DELAY = "delay"
PHASE_CORE = "core"
PHASE_SENS = "sens"
PHASE_S2B = "s2b"

RATE_MULTIPLIERS = (1, 2, 4)
SENSITIVITY_E_MULTIPLIERS = (2, 4)
SENSITIVITY_F_S3 = 0.04

LEGIT_CLIENTS = {"s1": 50, "s2a": 50, "s2b": 50, "s3": 50}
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
    clients: int | None = None
    e: int | None = None
    colocate_fraction: float | None = None
    v6_prefix_len: int | None = None

    @property
    def render_key(self) -> str:
        if self.cond in ("c1", "c2"):
            return NONE
        return K3 if self.key == K3ADDR else self.key

    @property
    def emit_key(self) -> str:
        return "addr" if self.key == K3ADDR else "prefix"

    def cname(self) -> str:
        name = (
            f"{self.scenario}__{self.key}__{self.cond}__r{self.rate}"
            f"__burst{self.burst}__seed{self.seed}__{self.queue_mode}"
        )
        if self.phase == PHASE_SENS:
            extras = []
            if self.clients is not None:
                extras.append(f"n{self.clients}")
            if self.e is not None:
                extras.append(f"e{self.e}")
            if self.colocate_fraction is not None:
                extras.append(f"f{self.colocate_fraction:g}")
            return f"sens__{name}" + (f"__{'__'.join(extras)}" if extras else "")
        if self.v6_prefix_len is not None:
            name += f"__v6p{self.v6_prefix_len}"
        return name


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


def enumerate_sens(limit_rate: int, base_e: int = 1) -> list[Run]:
    runs = []
    for wave in SEED_WAVES:
        for seed in wave:
            for cond in ("c1", "c2", "c3", "c4"):
                key = NONE if cond in ("c1", "c2") else K3
                queue_mode = QUEUE_DELAY if seed == 1 and cond == "c4" else QUEUE_NODELAY
                rate = limit_rate if key != NONE else 1
                runs.append(Run(
                    "s1", key, cond, rate, rate, seed, queue_mode, PHASE_SENS,
                    5, None, 0.0,
                ))
    for seed in SEEDS:
        for extra_e in (base_e * multiplier for multiplier in SENSITIVITY_E_MULTIPLIERS):
            for cond in ("c3", "c4"):
                runs.append(Run(
                    "s1", K3, cond, limit_rate, limit_rate, seed,
                    phase=PHASE_SENS, e=extra_e,
                ))
    for seed in SEEDS:
        runs.extend((
            Run("s1", NONE, "c1", 1, 1, seed, phase=PHASE_SENS, clients=200),
            Run("s1", NONE, "c2", 1, 1, seed, phase=PHASE_SENS, clients=200),
        ))
        for key, multipliers in ((K3, RATE_MULTIPLIERS), (K1, (1,))):
            for mult in multipliers:
                for cond in ("c3", "c4"):
                    runs.append(Run(
                        "s1", key, cond, limit_rate * mult, limit_rate * mult, seed,
                        phase=PHASE_SENS, clients=200,
                    ))
    for seed in SEEDS:
        for cond in ("c1", "c2"):
            runs.append(Run(
                "s3", NONE, cond, 1, 1, seed, phase=PHASE_SENS, clients=50,
                colocate_fraction=SENSITIVITY_F_S3,
            ))
        for cond in ("c3", "c4"):
            runs.append(Run(
                "s3", K3ADDR, cond, limit_rate, limit_rate, seed,
                phase=PHASE_SENS, clients=50, colocate_fraction=SENSITIVITY_F_S3,
            ))
    return runs

def enumerate_s2b(limit_rate: int) -> list[Run]:
    runs = []
    for seed in SEEDS:
        runs.extend((
            Run("s2b", NONE, "c1", 1, 1, seed, phase=PHASE_S2B),
            Run("s2b", NONE, "c2", 1, 1, seed, phase=PHASE_S2B),
        ))
        for key in (K2, K3):
            for v6_prefix_len in (64, 56):
                for cond in ("c3", "c4"):
                    runs.append(Run(
                        "s2b", key, cond, limit_rate, limit_rate, seed,
                        phase=PHASE_S2B, v6_prefix_len=v6_prefix_len,
                    ))
    return runs


def pending(done, limit_rate: int) -> list[Run]:
    finished = {d.cname() if isinstance(d, Run) else d for d in done}
    return [r for r in enumerate_core(limit_rate) if r.cname() not in finished]
