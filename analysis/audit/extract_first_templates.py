#!/usr/bin/env python3
import argparse, csv, json, os, sys
from pathlib import Path
import pandas as pd

csv.field_size_limit(2 ** 31 - 1)


def index_runs(root):
    idx = {}
    for dirpath, dirs, files in os.walk(root):
        if "iteration_001.json" in files:
            idx.setdefault(Path(dirpath).name, Path(dirpath))
            dirs[:] = []
    return idx


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--input", required=True)
    p.add_argument("--runs", default=os.environ.get("IACGOD_RUNS", "../runs"))
    p.add_argument("--output-csv", required=True)
    p.add_argument("--redact", nargs="*", default=[])
    a = p.parse_args()
    df = pd.read_csv(a.input, engine="python", usecols=lambda c: c in {"row_number", "run_id", "ground_truth_path"})
    idx = index_runs(a.runs)
    out = []
    for r in df.itertuples():
        d = idx.get(str(r.run_id))
        t = None
        if d is not None:
            t = json.loads((d / "iteration_001.json").read_text()).get("iac_template")
        if isinstance(t, str):
            for i in a.redact:
                t = t.replace(i, "000000000000")
        out.append(dict(row_number=r.row_number, run_id=r.run_id, ground_truth_path=r.ground_truth_path, final_template=t))
    pd.DataFrame(out).to_csv(a.output_csv, index=False)
    print(a.output_csv, len(out), "with template:", sum(1 for x in out if x["final_template"]))


if __name__ == "__main__":
    main()
