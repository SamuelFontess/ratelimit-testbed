import argparse
import csv
import math
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

from stats import MIN_SEEDS, pareto_frontier, paired_ci, significant

SCENARIOS = ("s1", "s2a", "s3")
KEYS = ("k1", "k2", "k3")
ATTACK_COND = "c4"
NODELAY = "nodelay"
PFT_COLUMN = "pft"
SAME_IP_COLUMN = "pft_same_ip"
CONTAINMENT_COLUMN = "containment_rps_refused"
CONFIDENCE = 0.95
DEFAULT_OUT = Path("results")
REQUIRED_COLUMNS = (
    "scenario",
    "key",
    "cond",
    "rate",
    "seed",
    "queue_mode",
    PFT_COLUMN,
    SAME_IP_COLUMN,
    CONTAINMENT_COLUMN,
    "computable",
)
LIMITS = (
    "o gerador não reproduz TLS/JA4, CGNAT real, custo por GB, IPv6 residencial nem Rapid Reset;",
    "escala do laboratório: 2.000 conexões/s sustentadas na VM de 2 OCPU (o WSL sustenta cerca de 100/s);",
    "descarte do conntrack tolerado até 0,01\\% das conexões no G1 (\\textit{early\\_drop} e EADDRNOTAVAIL continuam zero);",
    "TIME\\_WAIT do conntrack em S1 reduzido a 2\\,s dentro do namespace \\texttt{gen} (o padrão de 120\\,s esgotaria os contextos);",
    "o 429 como falha de transação é extensão nossa; Mirkovic (2009) mede por requisitos de QoS;",
    "os limiares de 4\\,s e 60\\,s seguem Mirkovic 2009 \\S{}III-A (Web), que cita 3GPP/UMTS e HP Labs; são de navegação humana e não de API;",
    "a taxa por IP em S3 é derivada, sem fonte primária;",
    "ambiente único: VM Ubuntu 24.04 arm64 de 2 OCPU;",
    "testbed isolado: nada da internet real entra no núcleo; o resultado é comparativo entre chaves.",
    "o critério C6 (dados/tráfego reais da Internet) e a Fase B são \\textit{stretch}, fora do conjunto de resultados; nenhuma execução é inferida.",
)


def _float(value):
    if value == "" or value is None:
        return None
    return float(value)


def _validate_row(path, row, line_no):
    def number(field):
        raw = row.get(field, "")
        if raw in ("", None):
            return None
        try:
            return float(raw)
        except ValueError:
            raise ValueError(
                f"{path}:{line_no}: campo {field!r} não numérico: {raw!r}"
            ) from None

    for field in (PFT_COLUMN, SAME_IP_COLUMN):
        value = number(field)
        if value is None:
            continue
        if not math.isfinite(value):
            raise ValueError(f"{path}:{line_no}: campo {field!r} não é finito: {value!r}")
        if not 0.0 <= value <= 1.0:
            raise ValueError(f"{path}:{line_no}: campo {field!r} fora de [0, 1]: {value!r}")

    containment = number(CONTAINMENT_COLUMN)
    if containment is not None and (not math.isfinite(containment) or containment < 0):
        raise ValueError(
            f"{path}:{line_no}: campo {CONTAINMENT_COLUMN!r} inválido: {containment!r}"
        )

    rate = number("rate")
    if rate is not None and (not math.isfinite(rate) or rate <= 0):
        raise ValueError(f"{path}:{line_no}: campo 'rate' inválido: {rate!r}")

    raw_seed = row.get("seed", "")
    if raw_seed not in ("", None):
        try:
            int(raw_seed)
        except ValueError:
            raise ValueError(f"{path}:{line_no}: campo 'seed' não inteiro: {raw_seed!r}") from None


def read_results(path):
    path = Path(path)
    with open(path, encoding="utf-8", newline="") as lines:
        rows = list(csv.DictReader(lines))
    if not rows:
        raise ValueError(f"{path}: results.csv vazio")
    missing = [column for column in REQUIRED_COLUMNS if column not in rows[0]]
    if missing:
        raise ValueError(f"{path}: colunas ausentes no results.csv: {', '.join(missing)}")
    for index, row in enumerate(rows, start=2):
        _validate_row(path, row, index)
    return rows


def _usable(row):
    return (
        row["scenario"] in SCENARIOS
        and row["key"] in KEYS
        and row["cond"] == ATTACK_COND
        and row["queue_mode"] == NODELAY
        and row["computable"] == "True"
        and _float(row[PFT_COLUMN]) is not None
    )


def c4_rows(rows, scenario, key=None):
    return [
        row
        for row in rows
        if _usable(row)
        and row["scenario"] == scenario
        and (key is None or row["key"] == key)
    ]


def _key_rates(rows, scenario, key):
    rates = {_float(row["rate"]) for row in c4_rows(rows, scenario, key)}
    return {rate for rate in rates if rate is not None}


def _scenario_base_rate_or_none(rows, scenario):
    common = set.intersection(*(_key_rates(rows, scenario, key) for key in KEYS))
    if not common:
        return None
    return min(common)


def base_rate(rows, scenario):
    rate = _scenario_base_rate_or_none(rows, scenario)
    if rate is None:
        raise ValueError(f"cenario {scenario!r} sem taxa comum as tres chaves K1/K2/K3 em C4")
    return rate


def key_seed_values(rows, scenario, key, column, rate):
    per_seed = {}
    for row in c4_rows(rows, scenario, key):
        if _float(row["rate"]) != rate:
            continue
        seed = int(row["seed"])
        if seed in per_seed:
            raise ValueError(
                f"cenario {scenario!r} chave {key!r} taxa {rate} seed {seed}: mais de uma corrida"
            )
        per_seed[seed] = _float(row[column])
    return per_seed


def key_seed_pft(rows, scenario, key, rate=None):
    if rate is None:
        rate = base_rate(rows, scenario)
    return key_seed_values(rows, scenario, key, PFT_COLUMN, rate)


def mean_pft(rows, scenario, key, rate=None):
    values = list(key_seed_pft(rows, scenario, key, rate).values())
    if not values:
        return None
    return math.fsum(values) / len(values)


def _column_mean(rows, scenario, key, column, rate):
    values = list(key_seed_values(rows, scenario, key, column, rate).values())
    if not values or any(value is None for value in values):
        return None
    return math.fsum(values) / len(values)


def _pair_result(by_key, left, right):
    seeds = sorted(set(by_key[left]) & set(by_key[right]))
    if len(seeds) < MIN_SEEDS:
        return None
    series_left = [by_key[left][seed] for seed in seeds]
    series_right = [by_key[right][seed] for seed in seeds]
    ci = paired_ci(series_left, series_right, CONFIDENCE)
    return ci, not significant(ci), len(seeds)


def pairwise(rows, scenario, rate=None):
    if rate is None:
        rate = base_rate(rows, scenario)
    by_key = {key: key_seed_pft(rows, scenario, key, rate) for key in KEYS}
    pairs = {}
    for i, left in enumerate(KEYS):
        for right in KEYS[i + 1 :]:
            pairs[(left, right)] = _pair_result(by_key, left, right)
    return pairs


def pareto_points(rows, scenario):
    points = [
        (float(row[CONTAINMENT_COLUMN]), float(row[PFT_COLUMN]))
        for row in c4_rows(rows, scenario)
    ]
    return points, pareto_frontier(points)


def count_excluded(rows, scenario):
    return sum(
        1
        for row in rows
        if row["scenario"] == scenario
        and row["cond"] == ATTACK_COND
        and row["queue_mode"] == NODELAY
        and row["computable"] == "False"
    )


def _fmt(value):
    if value is None:
        return "—"
    if value == 0.0:
        return "0,000"
    return f"{value:.4g}".replace(".", ",")


def _ci(ci):
    _, lo, hi = ci
    return f"[{_fmt(lo)}; {_fmt(hi)}]"


def _criteria_value(rows, scenario, key, column):
    rate = _scenario_base_rate_or_none(rows, scenario)
    if rate is None:
        return None
    return _column_mean(rows, scenario, key, column, rate)


def _pft_cont(rows, scenario, key):
    rate = _scenario_base_rate_or_none(rows, scenario)
    if rate is None:
        return "—"
    pft = _column_mean(rows, scenario, key, PFT_COLUMN, rate)
    cont = _column_mean(rows, scenario, key, CONTAINMENT_COLUMN, rate)
    if pft is None or cont is None:
        return "—"
    return f"{_fmt(pft)} / {_fmt(cont)}"


def _c4_value(rows):
    values = []
    for scenario in SCENARIOS:
        rates = _key_rates(rows, scenario, "k3")
        if not rates:
            return None
        value = _column_mean(rows, scenario, "k3", PFT_COLUMN, min(rates))
        if value is None:
            return None
        values.append(value)
    return math.fsum(values) / len(values)


def _pair_cell(rows, scenario, left, right):
    rate = _scenario_base_rate_or_none(rows, scenario)
    if rate is None:
        return f"{left.upper()} $-$ {right.upper()}: sem seeds suficientes"
    by_key = {key: key_seed_pft(rows, scenario, key, rate) for key in KEYS}
    result = _pair_result(by_key, left, right)
    if result is None:
        return f"{left.upper()} $-$ {right.upper()}: sem seeds suficientes"
    ci, not_sig, _ = result
    word = "não significativa" if not_sig else "significativa"
    return f"{left.upper()} $-$ {right.upper()}: {_fmt(ci[0])} {_ci(ci)} ({word})"


def _pareto_figure(rows, scenario):
    points, frontier = pareto_points(rows, scenario)
    if not points:
        raise ValueError(f"cenario {scenario!r} sem corridas C4 computaveis")
    fig, ax = plt.subplots()
    for key in KEYS:
        key_points = [
            (float(row[CONTAINMENT_COLUMN]), float(row[PFT_COLUMN]))
            for row in c4_rows(rows, scenario, key)
        ]
        if key_points:
            ax.scatter(
                [point[0] for point in key_points],
                [point[1] for point in key_points],
                label=key.upper(),
            )
    if frontier:
        ax.plot(
            [point[0] for point in frontier],
            [point[1] for point in frontier],
            color="black",
            linestyle="--",
            marker="o",
            label="Pareto",
        )
    ax.set_xlabel("contenção (req/s recusadas)")
    ax.set_ylabel("pft")
    ax.set_title(f"Pareto contenção × pft — {scenario.upper()}")
    ax.legend()
    return fig, ax


def render_pareto_figure(rows, scenario, out_path):
    fig, _ = _pareto_figure(rows, scenario)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)


def render_pft_table(rows, scenario, out_path):
    rate = base_rate(rows, scenario)
    pairs = pairwise(rows, scenario, rate)
    lines = [
        "\\begin{table}[ht]",
        "\\centering",
        "\\footnotesize",
        f"\\caption{{pft por chave no cenário {scenario.upper()} na taxa base de {_fmt(rate)}, e diferença pareada por seed entre pares de chaves com IC de 95\\%. Ponto descritivo complementar; a conclusão está na fronteira de Pareto.}}",
        f"\\label{{tab:pft_{scenario}}}",
        "\\begin{tabular}{lccc}",
        "\\hline",
        "\\textbf{Chave ou par} & \\textbf{pft} & \\textbf{IC 95\\%} & \\textbf{Significativa?} \\\\",
        "\\hline",
    ]
    for key in KEYS:
        lines.append(f"{key.upper()} & {_fmt(mean_pft(rows, scenario, key, rate))} & — & — \\\\")
    lines.append("\\hline")
    lines.append("\\multicolumn{4}{l}{\\textbf{Diferença pareada por seed (95\\%):}} \\\\")
    for (left, right), result in pairs.items():
        if result is None:
            lines.append(
                f"{left.upper()} $-$ {right.upper()} & — & — & sem seeds suficientes \\\\"
            )
            continue
        ci, not_sig, _ = result
        conclusion = "não significativa" if not_sig else "significativa"
        lines.append(
            f"{left.upper()} $-$ {right.upper()} & {_fmt(ci[0])} & {_ci(ci)} & {conclusion} \\\\"
        )
    lines.append("\\hline")
    excluded = count_excluded(rows, scenario)
    lines.append(
        "\\multicolumn{4}{l}{\\footnotesize Excluídas "
        f"{excluded} corrida(s) com computable=false em C4 nodelay.}} \\\\"
    )
    lines.append("\\end{tabular}")
    lines.append("\\end{table}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def render_criteria(rows, out_path):
    c1 = [_criteria_value(rows, "s1", key, SAME_IP_COLUMN) for key in KEYS]
    c2 = [_pft_cont(rows, "s2a", key) for key in KEYS]
    c3 = [_pft_cont(rows, "s3", key) for key in KEYS]
    c4 = _c4_value(rows)
    c5_k1 = _pair_cell(rows, "s1", "k1", "k2")
    c5_k2 = _pair_cell(rows, "s1", "k2", "k3")
    c5_k3 = _pair_cell(rows, "s1", "k1", "k3")
    base_rates = {
        scenario: _scenario_base_rate_or_none(rows, scenario) for scenario in SCENARIOS
    }
    rate_note = "; ".join(
        f"{scenario.upper()} = {_fmt(base_rates[scenario])}" for scenario in SCENARIOS
    )
    lines = [
        "\\begin{table}[ht]",
        "\\centering",
        "\\footnotesize",
        "\\caption{Critérios C1 a C5 da Tabela 1 da Unidade II: valor medido por chave (--- = não medido). Ponto descritivo complementar; a conclusão está na fronteira de Pareto e nas comparações pareadas.}",
        "\\label{tab:criterios_medidos}",
        "\\begin{tabular}{|l|l|c|c|c|}",
        "\\hline",
        "\\textbf{Critério} & \\textbf{Medida (results.csv)} & \\textbf{K1} & \\textbf{K2} & \\textbf{K3} \\\\",
        "\\hline",
        f"C1: dano a quem divide o IP & pft\\_same\\_ip em S1, C4 & {_fmt(c1[0])} & {_fmt(c1[1])} & {_fmt(c1[2])} \\\\",
        f"C2: rotação de prefixos IPv6 & pft / contenção em S2a, C4 & {c2[0]} & {c2[1]} & {c2[2]} \\\\",
        f"C3: muitos IPs (proxy residencial) & pft / contenção em S3, C4 & {c3[0]} & {c3[1]} & {c3[2]} \\\\",
        f"C4: atacante com token válido & pft do K3 em C4 & — & — & {_fmt(c4)} \\\\",
        f"C5: compara chaves sob o mesmo atacante & $\\Delta$ pft pareado por seed (IC 95\\%), S1 & {c5_k1} & {c5_k2} & {c5_k3} \\\\",
        "\\hline",
        f"\\multicolumn{{5}}{{l}}{{\\footnotesize Taxa base (menor taxa comum às três chaves): {rate_note}.}} \\\\",
        "\\end{tabular}",
        "\\end{table}",
    ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def render_limits(out_path):
    lines = [
        "\\noindent\\textbf{Limitações de realismo.}\\par",
        "\\begin{itemize}",
    ]
    for item in LIMITS:
        lines.append(f"\\item {item}")
    lines.append("\\end{itemize}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _reproduce(results_csv, out_dir):
    return (
        "# Reproduzir results/\n\n"
        "Todo o diretório `results/` é gerado a partir de `results.csv` por um único comando:\n\n"
        "```bash\n"
        f'python analysis/outputs.py "{results_csv}" --out "{out_dir}"\n'
        "```\n\n"
        f"O CSV é produzido por `python analysis/consolidate.py <runs> --out \"{results_csv}\"`, "
        "onde `<runs>` é o diretório com um subdiretório por corrida (C-NAME).\n"
    )


def generate(results_csv, out_dir=DEFAULT_OUT):
    rows = read_results(results_csv)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for scenario in SCENARIOS:
        if not c4_rows(rows, scenario):
            raise ValueError(f"cenario {scenario!r} sem corridas C4 computaveis; nada a desenhar")
        render_pareto_figure(rows, scenario, out_dir / f"fig_pareto_{scenario}.pdf")
        render_pft_table(rows, scenario, out_dir / f"tabela_pft_{scenario}.tex")
    render_criteria(rows, out_dir / "criterios.tex")
    render_limits(out_dir / "limits.tex")
    (out_dir / "REPRODUCE.md").write_text(_reproduce(results_csv, out_dir), encoding="utf-8")


def main(argv):
    parser = argparse.ArgumentParser(
        description="Gera figuras e tabelas LaTeX do artigo a partir de results.csv"
    )
    parser.add_argument("results", type=Path, help="results.csv do consolidador")
    parser.add_argument(
        "--out", type=Path, default=DEFAULT_OUT, help=f"diretorio de saida (padrao: {DEFAULT_OUT})"
    )
    args = parser.parse_args(argv)
    generate(args.results, args.out)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (ValueError, OSError) as e:
        sys.exit(f"outputs.py: {e}")
