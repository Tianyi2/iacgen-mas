#!/usr/bin/env python
import argparse
import glob
import json
import os
import re
import sys

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from baselines.sandbox_audit import (
    CODE_HOSTS,
    describe,
    forbidden_commands,
    named_repos,
    tool_calls,
    workspace_escapes,
)

EXPERIMENTS = {
    "CFN_RealAWS_OpencodeAgent_DSV4F": ("cfn_*_OpencodeAgentCriteria_CFN_DSV4Flash_OR_LiveAWS*",
                                        "OpencodeAgentCriteriaDSV4F_CFNEvalRealAWS_runs"),
    "TF_RealAWS_OpencodeAgent_DSV4F": ("tf_*_OpencodeAgentCriteria_TF_DSV4Flash_OR_LiveAWS*",
                                       "OpencodeAgentCriteriaDSV4F_TFEvalRealAWS_runs"),
}
OUT = os.path.join(ROOT, "analysis", "audit", "rescored_escape_runs.csv")
PATH_NEEDLES = [os.path.realpath(ROOT), "/IaCGOD/"]


def results(pattern):
    frames = []
    for p in glob.glob(os.path.join(ROOT, "benchmark_runs", pattern, "**", "results.csv"), recursive=True):
        x = pd.read_csv(p, low_memory=False)
        if "run_id" in x and "status" in x:
            frames.append(x[["row_number", "run_id", "status", "workspace_escapes"]])
    return pd.concat(frames).drop_duplicates("run_id", keep="last")


def workspace_of(calls, run_id):
    marker = re.compile(r"^(.*/" + re.escape(run_id) + r"/workspace)(?:/|$)")
    for c in calls:
        for p in c.paths:
            m = marker.match(p)
            if m:
                return m.group(1)
    return f"/tmp/iacgod_agent_sandbox/{run_id}/workspace"


def reaudit(run_dir, run_id):
    stream = open(os.path.join(run_dir, "harness_stream.jsonl"), errors="replace").read()
    report = json.load(open(os.path.join(run_dir, "final_report.json")))
    calls = tool_calls(stream, "opencode")
    ws = workspace_of(calls, run_id)
    own = (os.path.join(os.path.dirname(ws), ".opencode_agent_state", "data", "opencode", "tool-output"),)
    hits = describe(workspace_escapes(calls, ws, own), ws, own)
    hits += forbidden_commands(calls, PATH_NEEDLES, hosts=CODE_HOSTS,
                               allowed_repos=named_repos(report.get("user_request", "")))
    return hits, bool(report.get("final_passed"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    out, still = [], []
    for exp, (pattern, organiser) in EXPERIMENTS.items():
        res = results(pattern)
        new_hits_on_clean = 0
        for _, r in res.iterrows():
            run_dir = os.path.join(ROOT, "runs", organiser, str(r.run_id))
            if not os.path.exists(os.path.join(run_dir, "harness_stream.jsonl")):
                continue
            hits, passed = reaudit(run_dir, str(r.run_id))
            row = int(float(r.row_number))
            if r.status != "workspace_escape":
                new_hits_on_clean += bool(hits)
                continue
            if hits:
                still.append((exp, row, r.run_id, hits[0][:140]))
            else:
                out.append(dict(run_id=r.run_id, exp=exp, row=row, final_passed=passed,
                                old_escapes=str(r.workspace_escapes)[:300]))
        print(f"{exp}: {len(res)} runs, {sum(res.status == 'workspace_escape')} flagged, "
              f"new hits on unflagged runs: {new_hits_on_clean}")
    print("\ncleared by the corrected checks:")
    for o in out:
        print(f"  {o['exp']} row {o['row']} {o['run_id']} final_passed={o['final_passed']}")
    print("\nstill flagged:")
    for s in still:
        print(f"  {s[0]} row {s[1]} {s[2]}: {s[3]}")
    if args.write:
        pd.DataFrame(out, columns=["run_id", "exp", "row", "final_passed", "old_escapes"]).to_csv(OUT, index=False)
        print(f"\nwrote {OUT}")


if __name__ == "__main__":
    main()
