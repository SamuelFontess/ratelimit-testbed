import csv
import shutil
import subprocess
from pathlib import Path

import matplotlib.pyplot as plt
import pytest

from outputs import (
    _c4_value,
    _ci,
    _fmt,
    _pareto_figure,
    base_rate,
    count_excluded,
    generate,
    key_seed_pft,
    mean_pft,
    pairwise,
    read_results,
)
from stats import paired_ci

COLUMNS = [
    "run",
    "scenario",
    "key",
    "cond",
    "rate",
    "burst",
    "seed",
    "queue_mode",
    "containment_rps_refused",
    "containment_rps_upstream",
    "pft",
    "pft_same_ip",
    "pft_same_prefix",
    "pft_control",
    "pft_threshold_1s",
    "pft_threshold_2s",
    "goodput",
    "p95",
    "p99",
    "cpu_pct",
    "zone_states",
    "late_events",
    "computable",
]

PFT = {
    "s1": {
        "k1": [0.10, 0.20, 0.30, 0.40, 0.50],
        "k2": [0.10, 0.20, 0.30, 0.40, 0.50],
        "k3": [0.02, 0.04, 0.06, 0.08, 0.10],
    },
    "s2a": {
        "k1": [0.60, 0.61, 0.62, 0.63, 0.64],
        "k2": [0.60, 0.61, 0.62, 0.63, 0.64],
        "k3": [0.30, 0.32, 0.34, 0.36, 0.38],
    },
    "s3": {
        "k1": [0.80, 0.81, 0.82, 0.83, 0.84],
        "k2": [0.80, 0.81, 0.82, 0.83, 0.84],
        "k3": [0.50, 0.52, 0.54, 0.56, 0.58],
    },
}

S1_SAME_IP = {
    "k1": [0.05, 0.06, 0.07, 0.08, 0.09],
    "k2": [0.05, 0.06, 0.07, 0.08, 0.09],
    "k3": [0.01, 0.02, 0.03, 0.04, 0.05],
}


def make_row(
    scenario,
    key,
    seed,
    pft,
    pft_same_ip="",
    rate=100,
    containment=50.0,
    cond="c4",
    computable="True",
    queue_mode="nodelay",
):
    return {
        "run": f"{scenario}__{key}__{cond}__r{int(rate)}__burst{int(rate)}__seed{seed}__{queue_mode}",
        "scenario": scenario,
        "key": key,
        "cond": cond,
        "rate": str(rate),
        "burst": str(rate),
        "seed": str(seed),
        "queue_mode": queue_mode,
        "containment_rps_refused": str(containment),
        "pft": str(pft),
        "pft_same_ip": str(pft_same_ip),
        "computable": computable,
    }


def write_csv(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            full = {column: "" for column in COLUMNS}
            full.update(row)
            writer.writerow(full)


def full_rows():
    rows = []
    for scenario in ("s1", "s2a", "s3"):
        for key in ("k1", "k2", "k3"):
            for seed, pft in enumerate(PFT[scenario][key], start=1):
                same_ip = S1_SAME_IP[key][seed - 1] if scenario == "s1" else ""
                rows.append(make_row(scenario, key, seed, pft, pft_same_ip=same_ip))
        for seed, pft in enumerate(PFT[scenario]["k1"], start=1):
            same_ip = S1_SAME_IP["k1"][seed - 1] if scenario == "s1" else ""
            rows.append(
                make_row(
                    scenario,
                    "k1",
                    seed,
                    pft,
                    pft_same_ip=same_ip,
                    rate=200,
                    containment=120.0,
                )
            )
        rows.append(make_row(scenario, "k1", 1, "", computable="False"))
    return rows


def test_fmt_uses_decimal_comma():
    assert _fmt(0.30) == "0,3"
    assert _fmt(0.06) == "0,06"
    assert _fmt(0.0) == "0,000"
    assert _fmt(None) == "—"
    assert _fmt(0.0004) == "0,0004"
    assert _ci((0.0, 0.0, 0.0)) == "[0,000; 0,000]"


def test_base_rate_is_the_common_rate_and_key_seed_pft_uses_it(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    rows = read_results(path)
    assert base_rate(rows, "s1") == 100
    assert key_seed_pft(rows, "s1", "k1") == {1: 0.10, 2: 0.20, 3: 0.30, 4: 0.40, 5: 0.50}
    assert mean_pft(rows, "s1", "k3") == pytest.approx(0.06)


def test_base_rate_requires_a_common_rate(tmp_path):
    rows = [
        make_row("s1", "k1", 1, 0.10, rate=100),
        make_row("s1", "k2", 1, 0.20, rate=200),
        make_row("s1", "k3", 1, 0.06, rate=200),
    ]
    path = tmp_path / "results.csv"
    write_csv(path, rows)
    with pytest.raises(ValueError, match="sem taxa comum"):
        base_rate(read_results(path), "s1")


def test_pairwise_is_paired_by_seed_and_matches_paired_ci(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    rows = read_results(path)
    pairs = pairwise(rows, "s1")
    ci, not_sig, n = pairs[("k1", "k2")]
    assert ci == paired_ci(PFT["s1"]["k1"], PFT["s1"]["k2"])
    assert (ci[1], ci[2]) == (0.0, 0.0)
    assert not_sig is True
    assert n == 5


def test_generate_writes_figure_tables_and_reproduce(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    out = tmp_path / "results"
    generate(path, out)
    figure = out / "fig_pareto_s1.pdf"
    assert figure.read_bytes()[:5] == b"%PDF-"
    assert (out / "tabela_pft_s1.tex").exists()
    assert (out / "criterios.tex").exists()
    assert (out / "limits.tex").exists()
    assert (out / "REPRODUCE.md").exists()


def test_no_cmd_sidecars_and_reproduce_has_quoted_out(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    out = tmp_path / "results"
    generate(path, out)
    assert not any(p.suffix == ".cmd" for p in out.iterdir())
    reproduce = (out / "REPRODUCE.md").read_text(encoding="utf-8")
    assert "analysis/outputs.py" in reproduce
    assert "--out \"" in reproduce
    assert f'"{path}"' in reproduce


def test_non_significant_pair_is_marked_in_the_table(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    out = tmp_path / "results"
    generate(path, out)
    text = (out / "tabela_pft_s1.tex").read_text(encoding="utf-8")
    assert "não significativa" in text
    assert "[0,000; 0,000]" in text
    assert "1 corrida(s) com computable=false em C4 nodelay" in text


def test_criteria_table_reports_measured_values_not_the_meta_word(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    out = tmp_path / "results"
    generate(path, out)
    lines = (out / "criterios.tex").read_text(encoding="utf-8").splitlines()
    c1 = next(line for line in lines if line.startswith("C1:"))
    c2 = next(line for line in lines if line.startswith("C2:"))
    c3 = next(line for line in lines if line.startswith("C3:"))
    c4 = next(line for line in lines if line.startswith("C4:"))
    joined = "\n".join(lines)
    assert "Sim" not in joined
    assert "refuta" not in joined
    assert "confirma" not in joined
    assert "pft\\_same\\_ip em S1" in c1
    assert "0,07" in c1 and "0,03" in c1
    assert "0,62 / 50" in c2 and "0,34 / 50" in c2
    assert "0,82 / 50" in c3 and "0,54 / 50" in c3
    assert "0,62" not in c1
    assert "0,3133" in c4
    assert c4.count("—") == 2


def test_criteria_c5_reports_paired_ic_with_significance(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    out = tmp_path / "results"
    generate(path, out)
    lines = (out / "criterios.tex").read_text(encoding="utf-8").splitlines()
    c5 = next(line for line in lines if line.startswith("C5:"))
    assert "K1 $-$ K2" in c5
    assert "K2 $-$ K3" in c5
    assert "K1 $-$ K3" in c5
    assert "(não significativa)" in c5
    assert "(significativa)" in c5


def test_empty_results_csv_is_a_clear_error(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, [])
    with pytest.raises(ValueError, match="vazio"):
        read_results(path)


def test_missing_scenario_data_is_a_clear_error_not_an_empty_figure(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, [make_row("s1", "k1", 1, 0.10), make_row("s1", "k2", 1, 0.20)])
    with pytest.raises(ValueError, match="sem taxa comum"):
        generate(path, tmp_path / "results")


def test_c4_value_is_none_when_a_scenario_lacks_k3(tmp_path):
    rows = []
    for scenario in ("s1", "s2a"):
        for key in ("k1", "k2", "k3"):
            for seed in (1, 2):
                rows.append(make_row(scenario, key, seed, 0.1))
    path = tmp_path / "results.csv"
    write_csv(path, rows)
    assert _c4_value(read_results(path)) is None


def test_computable_false_row_is_excluded_from_means(tmp_path):
    rows = [
        make_row("s1", "k1", 1, 0.10),
        make_row("s1", "k1", 2, 0.20),
        make_row("s1", "k1", 3, 0.99, computable="False"),
        make_row("s1", "k2", 1, 0.10),
        make_row("s1", "k2", 2, 0.20),
        make_row("s1", "k3", 1, 0.10),
        make_row("s1", "k3", 2, 0.20),
    ]
    path = tmp_path / "results.csv"
    write_csv(path, rows)
    assert mean_pft(read_results(path), "s1", "k1") == pytest.approx(0.15)


def test_excluded_runs_are_counted(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    rows = read_results(path)
    assert count_excluded(rows, "s1") == 1


def test_excluded_count_ignores_non_nodelay(tmp_path):
    rows = [make_row("s1", "k1", 1, "", computable="False", queue_mode="delay")]
    path = tmp_path / "results.csv"
    write_csv(path, rows)
    assert count_excluded(read_results(path), "s1") == 0


def test_read_results_rejects_nonfinite_pft(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(
        path,
        [
            make_row("s1", "k1", 1, "nan"),
            make_row("s1", "k2", 1, 0.20),
            make_row("s1", "k3", 1, 0.06),
        ],
    )
    with pytest.raises(ValueError, match="não é finito"):
        read_results(path)


def test_read_results_rejects_pft_out_of_range(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, [make_row("s1", "k1", 1, 1.5)])
    with pytest.raises(ValueError, match=r"fora de \[0, 1\]"):
        read_results(path)


def test_read_results_rejects_inf_containment(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, [make_row("s1", "k1", 1, 0.10, containment="inf")])
    with pytest.raises(ValueError, match="containment_rps_refused"):
        read_results(path)


def test_zero_pft_is_a_value_and_missing_same_ip_is_dash(tmp_path):
    rows = []
    for scenario in ("s1", "s2a", "s3"):
        for key in ("k1", "k2", "k3"):
            for seed in (1, 2):
                rows.append(make_row(scenario, key, seed, 0.0))
    path = tmp_path / "results.csv"
    write_csv(path, rows)
    out = tmp_path / "results"
    generate(path, out)
    pft_text = (out / "tabela_pft_s1.tex").read_text(encoding="utf-8")
    assert "K1 & 0,000" in pft_text
    crit = (out / "criterios.tex").read_text(encoding="utf-8")
    c1 = next(line for line in crit.splitlines() if line.startswith("C1:"))
    assert "—" in c1


def test_tables_list_keys_in_order(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    out = tmp_path / "results"
    generate(path, out)
    text = (out / "tabela_pft_s1.tex").read_text(encoding="utf-8")
    assert text.index("K1") < text.index("K2") < text.index("K3")


def test_pareto_figure_axis_labels_and_legend(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    rows = read_results(path)
    fig, ax = _pareto_figure(rows, "s1")
    try:
        assert ax.get_xlabel() == "contenção (req/s recusadas)"
        assert ax.get_ylabel() == "pft"
        labels = [text.get_text() for text in ax.get_legend().get_texts()]
        assert "K1" in labels and "K2" in labels and "K3" in labels
    finally:
        plt.close(fig)


def test_limits_escape_percent_underscore_and_cite_sources(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    out = tmp_path / "results"
    generate(path, out)
    text = (out / "limits.tex").read_text(encoding="utf-8")
    assert "\\%" in text
    assert "\\_" in text
    assert "Mirkovic 2009 \\S{}III-A" in text
    assert "stretch" in text
    assert "nenhuma execução é inferida" in text


def test_generate_is_deterministic(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    out1 = tmp_path / "r1"
    out2 = tmp_path / "r2"
    generate(path, out1)
    generate(path, out2)
    for name in (
        "tabela_pft_s1.tex",
        "tabela_pft_s2a.tex",
        "tabela_pft_s3.tex",
        "criterios.tex",
        "limits.tex",
    ):
        assert (out1 / name).read_bytes() == (out2 / name).read_bytes(), name


def test_generate_writes_only_inside_out_dir(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    out = tmp_path / "results"
    before = {p for p in tmp_path.rglob("*") if p.is_file()}
    generate(path, out)
    after = {p for p in tmp_path.rglob("*") if p.is_file()}
    created = after - before
    assert created, "nada foi criado"
    assert all(out in p.parents for p in created), sorted(p.name for p in created)


def _balanced_tex(text):
    depth = 0
    i = 0
    while i < len(text):
        char = text[i]
        if char == "\\":
            i += 2
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth < 0:
                return False
        i += 1
    return depth == 0


def test_generated_latex_is_balanced(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    out = tmp_path / "results"
    generate(path, out)
    for name in (
        "tabela_pft_s1.tex",
        "tabela_pft_s2a.tex",
        "tabela_pft_s3.tex",
        "criterios.tex",
        "limits.tex",
    ):
        text = (out / name).read_text(encoding="utf-8")
        assert _balanced_tex(text), name
        assert text.count("\\begin{") == text.count("\\end{"), name


def _latex_engine():
    return next(
        (shutil.which(name) for name in ("tectonic", "pdflatex") if shutil.which(name)), None
    )


@pytest.mark.skipif(_latex_engine() is None, reason="sem pdflatex/tectonic no PATH")
def test_generated_latex_compiles_a_page(tmp_path):
    path = tmp_path / "results.csv"
    write_csv(path, full_rows())
    out = tmp_path / "results"
    generate(path, out)
    engine = _latex_engine()
    wrapper = tmp_path / "wrapper.tex"
    includes = "\n".join(
        f"\\input{{{out / name}}}"
        for name in (
            "tabela_pft_s1.tex",
            "tabela_pft_s2a.tex",
            "tabela_pft_s3.tex",
            "criterios.tex",
            "limits.tex",
        )
    )
    wrapper.write_text(
        "\\documentclass{article}\n"
        "\\usepackage[utf8]{inputenc}\n"
        "\\usepackage[T1]{fontenc}\n"
        "\\begin{document}\n"
        f"{includes}\n"
        "\\end{document}\n",
        encoding="utf-8",
    )
    if engine.endswith("tectonic"):
        command = [engine, str(wrapper)]
    else:
        command = [engine, "-interaction=nonstopmode", "-halt-on-error", str(wrapper)]
    completed = subprocess.run(command, cwd=tmp_path, capture_output=True, timeout=180)
    assert completed.returncode == 0, completed.stdout.decode(errors="replace")
