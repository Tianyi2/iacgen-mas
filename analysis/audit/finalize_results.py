#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import glob
import json
import os
import re
import shutil
import sys
import tempfile

import pandas as pd

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BENCH = os.path.join(ROOT, "benchmark_runs")
RUNS = os.path.join(ROOT, "runs")
DATA = os.path.join(ROOT, "data")
OUT = os.path.join(ROOT, "results")
sys.path.insert(0, os.path.join(ROOT, "analysis", "audit"))
csv.field_size_limit(sys.maxsize)

CFN_REAL = "cfn_eval_benchmark_real_aws.csv"
CFN_REAL_345 = "cfn_eval_benchmark_real_aws_diff345.csv"
TF_REAL = "tf_eval_benchmark_real_aws.csv"
CFN_ABL = "cfn_eval_benchmark_ablation.csv"
TF_ABL = "tf_eval_benchmark_ablation.csv"
OC_CFN_CMD = """export OLLAMA_DUMMY_KEY=ollama
python -m baselines.harness_baseline --harness opencode --iac-type cloudformation \\
  --dataset data/{dataset} --rows "{rows}" --deploy-target aws --max-iterations 15 \\
  --model deepseek-v4-flash:cloud --base-url http://localhost:11434 --api-key-env OLLAMA_DUMMY_KEY \\
  --provider-name ollama --no-retry-proxy --scenario-timeout 14400 \\
  --runs-dir runs/OpencodeDSV4F_CFNEvalRealAWS_Full_runs \\
  --output-dir benchmark_runs/{out_dir} --keep-workspace"""

EXPERIMENTS = [
    dict(name="CFN_RealAWS_DSV4F", dirs=["cloudformation_20260917_170146_DSV4F_Full"], dataset=CFN_REAL,
         organizer="CFNEvalRealAWS_DeepseekV4Flash_sec_runs"),
    dict(name="CFN_RealAWS_GLM53F", dirs=["cloudformation_20260922_235243_GLM53Flash"], dataset=CFN_REAL,
         organizer="CFNEvalRealAWS_GLM53Flash_sec_runs"),
    dict(name="CFN_RealAWS_Gemini38F", dirs=["cloudformation_20260929_193317_Gemini38F"], dataset=CFN_REAL,
         organizer="CFNEvalRealAWS_Gemini38Flash_runs"),
    dict(name="CFN_RealAWS_OpenCode_DSV4F",
         dirs=["baseline_opencode_cloudformation_20260917_232736_DSV4F_Full",
               "baseline_opencode_cloudformation_20261002_212629", "baseline_opencode_cloudformation_20261002_213054",
               "baseline_opencode_cloudformation_20261005_222720", "baseline_opencode_cloudformation_20261006_112454",
               "baseline_opencode_cloudformation_20260912_125915_DSV4F/rerun_20261202_194929"],
         dataset=CFN_REAL, organizer="OpencodeDSV4F_CFNEvalRealAWS_Full_runs",
         rerun_cmd=OC_CFN_CMD, rerun_out="baseline_opencode_cloudformation_20260917_232736_DSV4F_Full/batch4"),
    dict(name="CFN_RealAWS_Opus55", dirs=["cloudformation_20260925_001704_Opus55", "cloudformation_20260925_202548"],
         dataset=CFN_REAL, organizer="CFNEvalRealAWS_Opus55_runs"),
    dict(name="CFN_RealAWS_Gemini36F_L345", dirs=["cloudformation_20260915_154934_Gemini36Flash"], dataset=CFN_REAL_345,
         organizer="Gemini36Flash_CFNEvalRealAWS_runs"),
    dict(name="CFN_RealAWS_DSV4F_DeployOnly_L345", dirs=["cloudformation_20260908_115729_DSV4F_Dep"], dataset=CFN_REAL_345,
         organizer="CFNEvalRealAWS_DeepseekV4Flash_deployability_runs"),
    dict(name="CFN_DPIaCEval_o3mini_DeployOnly", dirs=["cloudformation_20260922_232123_DPIaCEval_O3Mini"],
         dataset="iac_with_difficulty_levels.csv", organizer="DPIaCEval_O3Mini_deployability_runs"),
    dict(name="TF_RealAWS_DSV4F", dirs=["terraform_20260920_135237_DSV4_Full"], dataset=TF_REAL,
         organizer="TFEvalRealAWS_DeepseekV4Flash_sec_runs"),
    dict(name="TF_RealAWS_GLM53F", dirs=["terraform_20260925_102452_GLM53F", "terraform_20260927_143840", "terraform_20260928_120051"],
         dataset=TF_REAL, organizer="TFEvalRealAWS_GLM53Flash_sec_runs"),
    dict(name="TF_RealAWS_Gemini38F", dirs=["terraform_20260929_151853_Gemini38F", "terraform_20261007_215643_Gemini38F"], dataset=TF_REAL,
         organizer="TFEvalRealAWS_Gemini38Flash_runs"),
    dict(name="TF_RealAWS_OpenCode_DSV4F", dirs=sorted(os.path.basename(p) for p in glob.glob(os.path.join(BENCH, "baseline_opencode_terraform_2026*"))
                    if not p.endswith("_20261003_201836")),
         dataset=TF_REAL, organizer="TFEvalRealAWS_OpencodeDSV4F_runs"),
    dict(name="TF_RealAWS_Opus55", dirs=["terraform_20261002_115801", "terraform_20261002_115801_Opus55", "terraform_20261007_112936"], dataset=TF_REAL, organizer="TFEvalRealAWS_Opus55_runs"),
    dict(name="TF_IaCEval_DSV4F_LintOnly", dirs=["terraform_20260908_171434_IaCEval"], dataset="iac_eval_benchmark.csv",
         organizer="IaCEval_DeepseekV4Flash_lint_runs", expected_n=372),
    dict(name="TF_IaCEval_GLM53F_PlanOnly", dirs=["terraform_20261011_IaCEval_PlanOnly_GLM53F"], dataset="iac_eval_benchmark.csv",
         organizer="IaCEval_GLM53F_PlanOnly_runs", expected_n=458),
    dict(name="CFN_RealAWS_OneShot_DSV4F", dirs=["oneshot_cloudformation_20261003_220413_DeepseekV4Flash"], dataset=CFN_REAL,
         organizer="OneShot_DSV4F_CFNEvalRealAWS_runs"),
    dict(name="TF_RealAWS_OneShot_DSV4F", dirs=["oneshot_terraform_20261005_112650", "oneshot_terraform_20261005_122639"], dataset=TF_REAL,
         organizer="OneShot_DSV4F_TFEvalRealAWS_runs"),
    dict(name="CFN_RealAWS_OneShot_Gemini38F", dirs=["oneshot_cloudformation_20261006_172747"], dataset=CFN_REAL,
         organizer="OneShot_Gemini38F_CFNEvalRealAWS_runs"),
    dict(name="TF_RealAWS_OneShot_Gemini38F", dirs=["oneshot_terraform_20261007_142435"], dataset=TF_REAL,
         organizer="OneShot_Gemini38F_TFEvalRealAWS_runs"),
    dict(name="CFN_RealAWS_OneShot_GLM53F", dirs=["oneshot_cloudformation_20261007_203259"], dataset=CFN_REAL,
         organizer="OneShot_GLM53F_CFNEvalRealAWS_runs"),
    dict(name="TF_RealAWS_OneShot_GLM53F", dirs=["oneshot_terraform_20261008_121356"], dataset=TF_REAL,
         organizer="OneShot_GLM53F_TFEvalRealAWS_runs"),
    dict(name="CFN_RealAWS_ZeroShot_Opus55", dirs=["opus_mas1_cloudformation_20261008_182531"], dataset=CFN_REAL,
         organizer="ZeroShotMAS1_Opus55_CFNEvalRealAWS_runs"),
    dict(name="TF_RealAWS_ZeroShot_Opus55", dirs=["opus_mas1_terraform_20261009_105856"], dataset=TF_REAL,
         organizer="ZeroShotMAS1_Opus55_TFEvalRealAWS_runs"),
    dict(name="CFN_Ablation_IaCGOD", dirs=["cloudformation_20260921_132308_Ablation_DSV4F", "cloudformation_20260928_223453_Ablation_Normal"],
         dataset=CFN_ABL, organizer="Ablation_IaCGOD_CFN_runs"),
    dict(name="CFN_Ablation_NoDenseRAG", dirs=["cloudformation_20260926_150304_Ablation_NoDenseRAG_DSV4F", "cloudformation_20260928_213100_Ablation_NoDenseRAG"],
         dataset=CFN_ABL, organizer="Ablation_NoDenseRAG_CFN_runs"),
    dict(name="CFN_Ablation_OpenCodeRetriever", dirs=["baseline_opencode_retriever_cloudformation_20260919_173443_Ablation_HarnessAndRetriever",
                                                      "baseline_opencode_retriever_cloudformation_20260929_011151", "baseline_opencode_retriever_cloudformation_20260929_011116"],
         dataset=CFN_ABL, organizer="Ablation_OpenCodeRetriever_CFN_runs"),
    dict(name="CFN_Ablation_NoGraphRAG", dirs=["cloudformation_20260929_235232_Ablation_NoGraphRAG"], dataset=CFN_ABL,
         organizer="Ablation_NoGraphRAG_CFN_runs"),
    dict(name="CFN_Ablation_NoPlanner", dirs=["cloudformation_20260930_130454_Ablation_NoPlanner"], dataset=CFN_ABL,
         organizer="Ablation_NoPlanner_CFN_runs"),
    dict(name="CFN_Ablation_TrivyAllSeverities", dirs=["cloudformation_20261001_225307_Ablation_TrivyAllSeverities"], dataset=CFN_ABL,
         organizer="Ablation_TrivyAllSeverities_CFN_runs"),
    dict(name="TF_Ablation_IaCGOD", dirs=["terraform_20260920_044840_Ablation_DSV4F", "terraform_20260929_002056_Ablation_Normal"],
         dataset=TF_ABL, organizer="Ablation_IaCGOD_TF_runs"),
    dict(name="TF_Ablation_NoDenseRAG", dirs=["terraform_20260926_174102_Ablation_NoDenseRAG_DSV4F", "terraform_20260927_162437",
                                              "terraform_20260927_162437_Ablation_NoDenseRAG", "terraform_20260928_001624"],
         dataset=TF_ABL, organizer="Ablation_NoDenseRAG_TF_runs"),
    dict(name="TF_Ablation_OpenCodeRetriever", dirs=["baseline_opencode_retriever_terraform_20260919_211653_Ablation_HarnessAndRetriever",
                                                     "baseline_opencode_retriever_terraform_20260929_053600"],
         dataset=TF_ABL, organizer="Ablation_OpenCodeRetriever_TF_runs"),
    dict(name="TF_Ablation_NoGraphRAG", dirs=["terraform_20260929_142359_Ablation_NoGraphRAG"], dataset=TF_ABL,
         organizer="Ablation_NoGraphRAG_TF_runs"),
    dict(name="TF_Ablation_NoPlanner", dirs=["terraform_20260930_152800_Ablation_NoPlanner"], dataset=TF_ABL,
         organizer="Ablation_NoPlanner_TF_runs"),
    dict(name="TF_Ablation_TrivyAllSeverities", dirs=["terraform_20261002_103230_Ablation_TrivyAllSeverities"], dataset=TF_ABL,
         organizer="Ablation_TrivyAllSeverities_TF_runs"),
    dict(name="CFN_Ablation_NoRemediator", dirs=["cloudformation_20261003_005907_Ablation_NoRemediator"], dataset=CFN_ABL,
         organizer="Ablation_NoRemediator_CFN_runs"),
    dict(name="CFN_Ablation_NoQueryRewrite", dirs=["cloudformation_20261004_160128_Ablation_NoQueryRewrite"], dataset=CFN_ABL,
         organizer="Ablation_NoQueryRewrite_CFN_runs"),
    dict(name="TF_Ablation_NoRemediator", dirs=["terraform_20261003_124228_Ablation_NoRemediator"], dataset=TF_ABL,
         organizer="Ablation_NoRemediator_TF_runs"),
    dict(name="TF_Ablation_NoQueryRewrite", dirs=["terraform_20261004_192046_Ablation_NoQueryRewrite"], dataset=TF_ABL,
         organizer="Ablation_NoQueryRewrite_TF_runs"),
    dict(name="CFN_Ablation_NoPlanner_LiveAWS_GLM", dirs=["cloudformation_20261010_162044"], dataset=CFN_ABL,
         organizer="Ablation_NoPlanner_LiveAWS_GLM_CFN_runs"),
    dict(name="CFN_RealAWS_OpencodeAgent_DSV4F", dirs=sorted(os.path.basename(p) for p in glob.glob(os.path.join(BENCH, "cfn_*_OpencodeAgentCriteria_CFN_DSV4Flash_OR_LiveAWS*"))),
         dataset=CFN_REAL, organizer="OpencodeAgentCriteriaDSV4F_CFNEvalRealAWS_runs"),
    dict(name="TF_RealAWS_OpencodeAgent_DSV4F", dirs=sorted(os.path.basename(p) for p in glob.glob(os.path.join(BENCH, "tf_*_OpencodeAgentCriteria_TF_DSV4Flash_OR_LiveAWS*"))),
         dataset=TF_REAL, organizer="OpencodeAgentCriteriaDSV4F_TFEvalRealAWS_runs"),
    dict(name="CFN_RealAWS_NoRetrieval_DSV4Flash", dirs=["cloudformation_20261027_173554_NoRetrieval_CFN_DSV4Flash_OR_LiveAWS", "cloudformation_20261028_111719_NoRetrieval_CFN_DSV4Flash_OR_LiveAWS", "cloudformation_20261030_130339_NoRetrieval_CFN_DSV4Flash_OR_LiveAWS"], dataset=CFN_REAL,
         organizer="CFNEvalRealAWS_NoRetrieval_DSV4Flash_sec_runs"),
    dict(name="CFN_RealAWS_TrivyAll_DSFlash", dirs=["cloudformation_20261022_123543_TrivyAllSeverities_DSFlash_LiveAWS", "cloudformation_20261024_173134_TrivyAllSeverities_DSFlash_LiveAWS"], dataset=CFN_REAL,
         organizer="CFNEvalRealAWS_TrivyAll_DSFlash_sec_runs"),
    dict(name="CFN_RealAWS_NoRetrieval_Opus55", dirs=["cloudformation_20261108_123410_NoRetrieval_CFN_Opus55_Proxy_LiveAWS", "cloudformation_20261108_225100_NoRetrieval_CFN_Opus55_Proxy_LiveAWS", "cloudformation_20261110_004057_NoRetrieval_CFN_Opus55_Proxy_LiveAWS"], dataset=CFN_REAL,
         organizer="CFNEvalRealAWS_NoRetrieval_Opus55_runs"),
    dict(name="TF_RealAWS_NoRetrieval_Opus55", dirs=["terraform_20261203_021058_NoRetrieval_TF_Opus55_Proxy_LiveAWS", "terraform_20261204_091911_NoRetrieval_TF_Opus55_Proxy_LiveAWS", "terraform_20261205_001902_NoRetrieval_TF_Opus55_Proxy_LiveAWS",
                                                     "terraform_20261205_053853_NoRetrieval_TF_Opus55_Proxy_LiveAWS", "terraform_20261205_101446_NoRetrieval_TF_Opus55_Proxy_LiveAWS", "terraform_20261205_151200_NoRetrieval_TF_Opus55_Proxy_LiveAWS"],
         dataset=TF_REAL, organizer="TFEvalRealAWS_NoRetrieval_Opus55_runs"),
    dict(name="TF_RealAWS_NoRetrieval_DSV4Flash", dirs=["terraform_20261025_000158_NoRetrieval_TF_DSV4Flash_OR_LiveAWS", "terraform_20261027_144811_NoRetrieval_TF_DSV4Flash_OR_LiveAWS"], dataset=TF_REAL,
         organizer="TFEvalRealAWS_NoRetrieval_DSV4Flash_sec_runs"),
    dict(name="TF_RealAWS_TrivyAll_DSV4Flash", dirs=["terraform_20261026_000244_TrivyAll_TF_DSV4Flash_OR_LiveAWS", "terraform_20261026_113713_TrivyAll_TF_DSV4Flash_OR_LiveAWS", "terraform_20261028_113744_TrivyAll_TF_DSV4Flash_OR_LiveAWS", "terraform_20261030_130228_TrivyAll_TF_DSV4Flash_OR_LiveAWS"], dataset=TF_REAL,
         organizer="TFEvalRealAWS_TrivyAll_DSV4Flash_sec_runs"),
]

BAD_STATUS = {"harness_timeout": "harness timeout", "harness_error": "harness error", "harness_stalled": "harness stalled",
              "runtime_error": "pipeline runtime error"}
ENV_RE = re.compile("|".join([
    r"Failed to install provider", r"plugin-cache", r"text file busy", r"no space left on device",
    r"Could not connect to the endpoint", r"Connection was closed", r"already exists", r"AlreadyExists",
    r"Stalled in CREATE_IN_PROGRESS", r"HandlerErrorCode: InternalFailure", r"InternalError", r"Resource handler returned message: \"null\"",
    r"tflocal apply timed out", r"timed out after", r"Throttling", r"Rate exceeded", r"ServiceUnavailable",
    r"RequestLimitExceeded", r"LimitExceeded", r"No valid credential sources",
    r"VPC_QUOTA_EXHAUSTED",               # harness pre-deploy guard: the account's VPC quota is used up
    r"InvalidKMSKey\.InvalidState",       # the account's default EBS key is unusable (pending deletion or disabled)
]), re.I)
ERR_COLS = ["error_message", "deploy_error_message", "latest_error_terraform-validate", "latest_error_tflint",
            "latest_error_cfn-lint", "latest_error_yaml", "latest_error_trivy"]


def _txt(v) -> str:
    return "" if v is None or (isinstance(v, float) and pd.isna(v)) else str(v)


def _load_tainted() -> dict:
    path = os.path.join(ROOT, "analysis", "audit", "tainted_runs.csv")
    if not os.path.exists(path):
        return {}
    t = pd.read_csv(path)
    return dict(zip(t.run_id, t.cats))


TAINTED = _load_tainted()


def _load_superseded() -> dict:
    path = os.path.join(ROOT, "analysis", "audit", "superseded_runs.csv")
    if not os.path.exists(path):
        return {}
    t = pd.read_csv(path)
    return dict(zip(t.run_id.astype(str), t.reason))


SUPERSEDED = _load_superseded()


def _load_rescored() -> dict:
    path = os.path.join(ROOT, "analysis", "audit", "rescored_escape_runs.csv")
    if not os.path.exists(path):
        return {}
    t = pd.read_csv(path)
    return dict(zip(t.run_id.astype(str), t.final_passed.astype(bool)))


RESCORED = _load_rescored()


def classify(row) -> tuple[str, str]:
    status = _txt(row.get("status"))
    if _txt(row.get("run_id")) in SUPERSEDED:
        return "superseded", SUPERSEDED[_txt(row.get("run_id"))]
    if _txt(row.get("run_id")) in TAINTED:
        return "invalid_workspace_escape", "read/wrote outside its workspace: " + str(TAINTED[_txt(row.get("run_id"))])
    passed = str(row.get("final_validation_passed")).strip().lower() == "true"
    if passed:
        return "valid_pass", ""
    if status in BAD_STATUS:
        return "invalid_harness" if status.startswith("harness") else "invalid_runtime", BAD_STATUS[status]
    for col in ERR_COLS:
        m = ENV_RE.search(_txt(row.get(col)))
        if m:
            return "invalid_environment", f"{col}: {m.group(0)}"
    return "valid_fail", ""


RANK = {"valid_pass": 0, "valid_fail": 1, "invalid_environment": 2, "invalid_runtime": 3, "invalid_harness": 3, "invalid_workspace_escape": 4, "superseded": 5}


def read_csv_safe(path, **kw):
    return pd.read_csv(path, engine="python", **kw)


def load_attempts(exp) -> pd.DataFrame:
    frames, seen_files = [], set()
    for d in exp["dirs"]:
        base = os.path.join(BENCH, d)
        cands = glob.glob(os.path.join(base, "**", "results.csv"), recursive=True)
        cands += glob.glob(os.path.join(base, "results_merged.csv"))
        cands += [q for q in glob.glob(os.path.join(base, "*.csv"))
                  if os.path.basename(q) not in ("results.csv", "results_merged.csv")
                  and not re.search(r"diff345|without_runtime|retry_error|\.bak", os.path.basename(q))]
        if not os.path.exists(os.path.join(base, "results.csv")):
            cands += glob.glob(os.path.join(base, "results_without_runtime_error.csv"))
        for p in cands:
            if p in seen_files:
                continue
            seen_files.add(p)
            try:
                x = read_csv_safe(p)
            except Exception as e:
                continue
            if x.empty or "row_number" not in x:
                continue
            x["_batch"] = os.path.relpath(p, BENCH)
            frames.append(x)
    if not frames:
        return pd.DataFrame()
    a = pd.concat(frames, ignore_index=True)
    a["_exp"] = exp["name"]
    if "final_validation_passed" in a:
        _m = {"true": True, "1": True, "1.0": True, "false": False, "0": False, "0.0": False}
        a["final_validation_passed"] = a["final_validation_passed"].map(
            lambda v: _m.get(str(v).strip().lower(), float("nan")) if not (isinstance(v, float) and pd.isna(v)) else float("nan"))
    if RESCORED and "run_id" in a:
        hit = a["run_id"].astype(str).isin(RESCORED)
        if hit.any():
            a["final_validation_passed"] = a["final_validation_passed"].astype(object)
            a.loc[hit, "final_validation_passed"] = a.loc[hit, "run_id"].astype(str).map(RESCORED)
            a.loc[hit, "status"] = "ok"
            a.loc[hit, "error_message"] = "workspace_escape cleared by scripts/reaudit_agent_escapes.py"
    has_id = a["run_id"].notna()
    a = pd.concat([a[has_id].drop_duplicates("run_id", keep="last"), a[~has_id]], ignore_index=True)
    return a


def expected_rows(exp) -> list[int]:
    ds = read_csv_safe(os.path.join(DATA, exp["dataset"]))
    return sorted(int(r) for r in ds["row_number"].dropna().unique())


def build_enrichment(thin: pd.DataFrame) -> pd.DataFrame:
    import aggregate_benchmark_run_data as agg
    with tempfile.TemporaryDirectory() as tmp:
        src, dst = os.path.join(tmp, "thin.csv"), os.path.join(tmp, "enriched.csv")
        thin.drop_duplicates("run_id")[["run_id"]].dropna().to_csv(src, index=False)
        agg.merge_results_with_reports(input_csv=src, base_dir=RUNS, output_csv=dst)
        return read_csv_safe(dst)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true", help="really move complete flat run folders into organiser folders")
    ap.add_argument("--only", nargs="*", help="experiment names to process")
    ap.add_argument("--relabel-existing", action="store_true",
                    help="re-classify the final runs already in results/ (no benchmark_runs/ or runs/ needed); see relabel_existing()")
    args = ap.parse_args()

    exps = [e for e in EXPERIMENTS if not args.only or e["name"] in args.only]
    if args.relabel_existing:
        relabel_existing(exps)
        return
    attempts = {e["name"]: load_attempts(e) for e in exps}
    all_thin = pd.concat([a for a in attempts.values() if not a.empty], ignore_index=True)
    enrich = build_enrichment(all_thin)
    enrich_cols = [c for c in enrich.columns if c != "run_id"]
    os.makedirs(OUT, exist_ok=True)

    summary, move_plan = [], []
    for e in exps:
        a = attempts[e["name"]]
        out = os.path.join(OUT, e["name"])
        os.makedirs(out, exist_ok=True)
        exp_rows = expected_rows(e)
        if a.empty:
            a = pd.DataFrame(columns=["row_number", "run_id", "status", "final_validation_passed"])
        a = a.copy()
        report = enrich.set_index("run_id")
        extra = [c for c in report.columns if c not in a.columns]
        a = a.merge(report[extra], left_on="run_id", right_index=True, how="left") if extra else a
        for c in [c for c in report.columns if c in a.columns and c != "run_id"]:
            blank = a[c].isna() | (a[c].astype(str).str.strip() == "")
            if blank.any():
                a[c] = a[c].astype(object).where(~blank, a["run_id"].map(report[c]).astype(object))
        verdict = a.apply(classify, axis=1, result_type="expand") if len(a) else pd.DataFrame(columns=[0, 1])
        a["validity"], a["invalid_reason"] = (verdict[0], verdict[1]) if len(a) else ([], [])
        a["_rank"] = a["validity"].map(RANK)
        a["_ts"] = a["run_id"].fillna("").astype(str)
        best = (a.sort_values(["row_number", "_rank", "_ts"], ascending=[True, True, False])
                  .drop_duplicates("row_number", keep="first"))
        in_scope = best[best.row_number.isin(exp_rows)]
        valid = in_scope[in_scope.validity.isin(["valid_pass", "valid_fail"])]
        invalid = in_scope[~in_scope.validity.isin(["valid_pass", "valid_fail"])]
        missing = sorted(set(exp_rows) - set(in_scope.row_number.astype(int)))
        expected_n = e.get("expected_n", len(exp_rows))
        rerun = sorted(set(invalid.row_number.astype(int)) | set(missing))
        if "expected_n" in e:
            missing_report = []
            rerun = sorted(set(invalid.row_number.astype(int)))
        else:
            missing_report = missing
        fulfilled = (len(valid) >= expected_n) if "expected_n" in e else (not invalid.shape[0] and not missing)
        st = dict(experiment=e["name"], dataset=e["dataset"], expected=expected_n, rows_with_attempt=int(len(in_scope)),
                  valid=int(len(valid)), valid_pass=int((valid.validity == "valid_pass").sum()),
                  valid_fail=int((valid.validity == "valid_fail").sum()), invalid=int(len(invalid)),
                  missing=len(missing_report), fulfilled=bool(fulfilled),
                  pass_rate_over_valid=round(float((valid.validity == "valid_pass").mean()), 4) if len(valid) else None,
                  pass_rate_over_expected=round(float((valid.validity == "valid_pass").sum() / expected_n), 4) if expected_n else None,
                  invalid_rows={int(r.row_number): r.invalid_reason for r in invalid.itertuples()},
                  missing_rows=missing_report, rerun_rows=rerun, attempts=int(len(a)),
                  extra_rows_outside_dataset=int((~best.row_number.isin(exp_rows)).sum()) if len(best) else 0,
                  organizer=e["organizer"])
        keep = [c for c in best.columns if not c.startswith("_")]
        in_scope[keep].sort_values("row_number").to_csv(os.path.join(out, "results_final.csv"), index=False)
        a[[c for c in ["row_number", "run_id", "status", "final_validation_passed", "iterations_used", "validity",
                       "invalid_reason", "_batch"] if c in a.columns]].sort_values(["row_number", "run_id"]).to_csv(
            os.path.join(out, "attempts_all.csv"), index=False)
        json.dump(st, open(os.path.join(out, "status.json"), "w"), indent=1)
        open(os.path.join(out, "rerun_rows.txt"), "w").write(",".join(map(str, rerun)) + "\n")
        write_rerun(e, out, rerun)
        summary.append({k: v for k, v in st.items() if k not in ("invalid_rows", "missing_rows", "rerun_rows")})
        for rid in a["run_id"].dropna().unique():
            src = os.path.join(RUNS, str(rid))
            if os.path.isdir(src) and os.path.exists(os.path.join(src, "final_report.json")):
                move_plan.append((src, os.path.join(RUNS, e["organizer"], str(rid)), e["name"]))

    s = pd.DataFrame(summary)
    s.to_csv(os.path.join(OUT, "SUMMARY.csv"), index=False)
    with open(os.path.join(OUT, "SUMMARY.md"), "w") as f:
        f.write(s[["experiment", "expected", "valid", "valid_pass", "valid_fail", "invalid", "missing", "fulfilled",
                   "pass_rate_over_expected"]].to_markdown(index=False) + "\n")
    print(open(os.path.join(OUT, "SUMMARY.md")).read())

    todo = [(s_, d_, n) for s_, d_, n in move_plan if not os.path.exists(d_)]
    print(f"[group] {len(todo)} complete flat run folders to move into organiser folders "
          f"({'APPLYING' if args.apply else 'dry run, add --apply'})")
    by = pd.Series([n for *_, n in todo]).value_counts() if todo else pd.Series(dtype=int)
    print(by.to_string())
    if args.apply:
        for src, dst, _ in todo:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.move(src, dst)
        print("[group] moved", len(todo))


def write_rerun(e, out, rerun):
    path = os.path.join(out, "rerun.sh")
    rows = ",".join(map(str, rerun))
    if not rerun:
        open(path, "w").write("# nothing to rerun: benchmark fulfilled\n")
        return
    try:
        sj = json.load(open(glob.glob(os.path.join(BENCH, e["dirs"][0], "summary.json"))[0]))
    except Exception:
        sj = {}
    ds = f"data/{e['dataset']}"
    if e.get("rerun_cmd"):
        cmd = e["rerun_cmd"].format(dataset=e["dataset"], rows=rows, out_dir=e["rerun_out"])
    elif sj.get("provider") == "harness":
        cmd = ("# harness run: fill in the provider flags you used originally (see the experiment's Notion page)\n"
               f"python -m baselines.harness_baseline --harness {sj.get('harness')} --iac-type {sj.get('iac_type')} --dataset {ds} "
               f"--rows \"{rows}\" --deploy-target {sj.get('deploy_target')} --max-iterations {sj.get('max_iterations')} "
               f"--model {sj.get('model')} --no-retry-proxy --scenario-timeout 14400 --keep-workspace \\\n"
               f"  --output-dir benchmark_runs/{e['dirs'][0]}/rerun_$(date +%Y%m%d_%H%M%S)")
    else:
        oneshot = "OneShot" in e["name"]
        flags = [f"--iac-type {sj.get('iac_type')}", f"--dataset {ds}", f"--rows \"{rows}\"", f"--provider {sj.get('provider')}",
                 f"--model {sj.get('model')}", f"--deploy-target {sj.get('deploy_target')}"]
        if not oneshot:
            flags.append(f"--max-iterations {sj.get('max_iterations')}")
        for k, f in (("openrouter_provider_only", "--openrouter-provider-only"),
                     ("openrouter_reasoning_max_tokens", "--openrouter-reasoning-max-tokens"),
                     ("openrouter_reasoning_effort", "--openrouter-reasoning-effort"),
                     ("openrouter_min_quantization", "--openrouter-min-quantization")):
            if sj.get(k):
                flags.append(f"{f} \"{sj[k]}\"")
        if sj.get("no_max_tokens"):
            flags.append("--no-max-tokens")
        if sj.get("skip_security"):
            flags.append("--skip-security")
        cmd = ("# reconstructed from summary.json of the first run folder; check against how you launched it\n"
               + ("python -m baselines.oneshot_baseline " if oneshot else "python benchmark.py ") + " ".join(flags) +
               f" \\\n  --output-dir benchmark_runs/{e['dirs'][0]}/rerun_$(date +%Y%m%d_%H%M%S)")
    open(path, "w").write(cmd + "\n")


def relabel_existing(exps):
    """Re-apply classify() to the final runs stored in results/, for a machine without benchmark_runs/ and runs/.

    Use it after changing ENV_RE, TAINTED or SUPERSEDED. It updates validity and invalid_reason in results_final.csv
    and attempts_all.csv, and the counts in status.json, SUMMARY.csv and SUMMARY.md; it leaves rerun.sh untouched.
    Only the final run of each row is re-classified, because attempts_all.csv keeps no error text. A row whose new
    label would let another attempt outrank its final run is skipped: choosing that attempt needs the full finaliser.
    """
    summary_csv, summary_md = os.path.join(OUT, "SUMMARY.csv"), os.path.join(OUT, "SUMMARY.md")
    summary = pd.read_csv(summary_csv, dtype=str, keep_default_na=False) if os.path.exists(summary_csv) else None
    md = open(summary_md).read().splitlines() if os.path.exists(summary_md) else None
    n_changed = 0
    for e in exps:
        out = os.path.join(OUT, e["name"])
        paths = [os.path.join(out, f) for f in ("results_final.csv", "attempts_all.csv", "status.json")]
        if not all(os.path.exists(p) for p in paths):
            continue
        final = pd.read_csv(paths[0], dtype=str, keep_default_na=False)
        att = pd.read_csv(paths[1], dtype=str, keep_default_na=False)
        changes = []
        for i, row in final.iterrows():
            validity, reason = classify(row)
            if validity == row["validity"] and reason == row["invalid_reason"]:
                continue
            others = att[(att.row_number == row["row_number"]) & (att.run_id != row["run_id"])]
            rank = others.validity.map(RANK)
            if ((rank < RANK[validity]) | ((rank == RANK[validity]) & (others.run_id > row["run_id"]))).any():
                print(f"[relabel] {e['name']} row {row['row_number']}: SKIPPED, another attempt would become final; "
                      f"run the full finaliser")
                continue
            print(f"[relabel] {e['name']} row {row['row_number']} ({row['run_id']}): {row['validity']} -> {validity}  {reason}")
            final.loc[i, ["validity", "invalid_reason"]] = [validity, reason]
            att.loc[att.run_id == row["run_id"], ["validity", "invalid_reason"]] = [validity, reason]
            changes.append(row["row_number"])
        if not changes:
            continue
        n_changed += len(changes)
        final.to_csv(paths[0], index=False)
        att.to_csv(paths[1], index=False)
        # status.json: the same fields as main(), recomputed from the updated final runs (missing rows are unchanged)
        st = json.load(open(paths[2]))
        valid = final[final.validity.isin(["valid_pass", "valid_fail"])]
        invalid = final[~final.validity.isin(["valid_pass", "valid_fail"])]
        expected_n = st["expected"]
        n_pass = int((valid.validity == "valid_pass").sum())
        st.update(valid=int(len(valid)), valid_pass=n_pass, valid_fail=int(len(valid) - n_pass), invalid=int(len(invalid)),
                  fulfilled=bool(len(valid) >= expected_n) if "expected_n" in e else (not len(invalid) and not st["missing_rows"]),
                  pass_rate_over_valid=round(n_pass / len(valid), 4) if len(valid) else None,
                  pass_rate_over_expected=round(n_pass / expected_n, 4) if expected_n else None,
                  invalid_rows={int(r.row_number): r.invalid_reason for r in invalid.itertuples()},
                  rerun_rows=sorted({int(r) for r in invalid.row_number} | (set() if "expected_n" in e else set(st["missing_rows"]))))
        json.dump(st, open(paths[2], "w"), indent=1)
        cols = ["valid", "valid_pass", "valid_fail", "invalid", "fulfilled", "pass_rate_over_valid", "pass_rate_over_expected"]
        if summary is not None:
            for c in cols:
                summary.loc[summary.experiment == e["name"], c] = str(st[c])
        if md is not None:                                  # patch the table row in place (tabulate may be missing)
            head = [h.strip() for h in md[0].split("|")[1:-1]]
            for k, line in enumerate(md):
                cells = line.split("|")[1:-1]
                if cells and cells[0].strip() == e["name"]:
                    for c in ("valid", "valid_pass", "valid_fail", "invalid", "fulfilled"):
                        j, w = head.index(c), len(cells[head.index(c)])
                        v = str(st[c])
                        cells[j] = " " + (v.ljust(w - 2) if c == "fulfilled" else v.rjust(w - 2)) + " "
                    md[k] = "|" + "|".join(cells) + "|"
    if n_changed:
        if summary is not None:
            summary.to_csv(summary_csv, index=False)
        if md is not None:
            open(summary_md, "w").write("\n".join(md) + "\n")
    print(f"[relabel] {n_changed} final runs re-labelled")


if __name__ == "__main__":
    main()
