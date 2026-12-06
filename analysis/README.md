# Analysis

Notebooks and scripts used to build the Multi-DPIaC-Eval benchmark, select the ablation subset, audit the generated templates, and produce the tables and figures of the thesis. Run everything from this folder (`analysis/`); paths resolve against the repository root (`../results`, `../data`, `../runs`).

## Setup

```bash
pip install -r requirements.txt
```

`cfn_benchmark` and `iac_benchmark` are symlinks to `../benchmark/cloudformation/ground_truth` and `../benchmark/terraform/ground_truth`, so the `ground_truth_path` values in `../data/` resolve from this folder.

The audits also call `trivy`, `cfn-lint`, `tflint`, `terraform`, and `opa` (intent checks). Rebuilding the per-iteration tables needs the raw run folders under `../runs/`, which are not part of this repository; the parsed copies are in `../results/_analysis_cache/`. After cloning, run `touch ../results/_analysis_cache/*` so the cache is newer than the results and is reused.

## Benchmark construction

| File | Content |
|---|---|
| `CFN_Benchmark_Pipeline.ipynb` | CloudFormation benchmark: repository search, licence filter, collection, size and difficulty levels, deduplication, cfn-lint, Trivy gate, real-AWS deployment, assembly of the final 250 scenarios, analytics. |
| `TF_Benchmark_Pipeline.ipynb` | Terraform benchmark: the same stages over GitHub, IaC-Eval, Multi-IaC-Eval, and TerraDS, with TFLint and `terraform validate`. |
| `generate_cfn_prompts.py`, `generate_llm_prompts.py` | Draft the natural-language prompt of each CloudFormation / Terraform scenario. |
| `Benchmark_Security_Audit.ipynb` | Lint, Trivy, and deployment check of the IaC-Eval and Multi-IaC-Eval references. |
| `DPIaCEval_Security_Audit.ipynb` | cfn-lint and security check of the DPIaC-Eval references. |
| `Ablation_Benchmark_Selector.ipynb` | Selection of the 50 + 50 ablation scenarios (`ablation_selection/`). |

The pipelines read the cloned source repositories and external datasets, which are not included; the resulting benchmark is in `../benchmark/` and `../data/`.

## Result audits and analysis

| File | Content |
|---|---|
| `IaCGOD_Coverage_Audit_Result.ipynb` | CloudFormation: resource recall and precision, failures, and token usage per experiment. |
| `IaCGOD_TF_Coverage_Audit_Result.ipynb` | The same for Terraform. |
| `IaCGOD_Trivy_Audit_Result.ipynb` | Security audit of every final template at all severities. |
| `IaCGOD_Repair_Loop_Analysis.ipynb` | passItr@n, iterations, error categories and resolution, retrieved context, costs, ablation, baselines, and every system by difficulty level: pass rate with Wilson intervals and Cochran-Armitage trend tests, iterations and tokens, paired comparisons with Newcombe intervals and Holm correction, error categories by level (`M*_*.csv`). Writes `../results/repair_loop_tables/` and `../results/_figures/`. |
| `Ablation_Intent_Analysis.ipynb` | Intent-check scores of the ablation conditions. |
| `IaCGen_vs_MAS_GLM_Analysis.ipynb` | IaCGen against IaCGen-MAS with GLM-5.3-Flash. |
| `IaCGen_DSV4Flash_Analysis.ipynb` | IaCGen against IaCGen-MAS with DeepSeek-V4-Flash: pass rate by level, passItr@n, feedback levels, error history, paired McNemar tests, security and resource audits of the final templates. Writes `result/final/IaCGen_vs_MAS_DSV4F_numbers.csv`. |
| `IaCGen_Error_Analysis.ipynb` | Error categories of IaCGen and IaCGen-MAS with DeepSeek-V4-Flash: failing iterations, scenarios blocked per category, repair efficacy and recurrence, IaCGen failures, findings left in the final templates. Writes `result/final/IaCGen_vs_MAS_DSV4F_categories.csv` and `result/final/IaCGen_vs_MAS_DSV4F_error_summary.csv`. |
| `OpencodeAgent_Analysis.ipynb` | OpenCode with a shell and the AWS CLI (no validator tools) against IaCGen-MAS, OpenCode with the Validator, IaCGen and zero-shot with DeepSeek-V4-Flash on CloudFormation: pass rate by level, paired McNemar tests, effort and cost, failure categories, the agent's own deployments and checks parsed from its session logs, and Trivy and resource audits. Writes `result/final/OpencodeAgent_*.csv` and `plots/opencode_agent/`; reads `../results/_analysis_cache/agent_sessions_CFN_RealAWS_OpencodeAgent_DSV4F.csv` when `../runs/` is absent. |
| `OpencodeAgent_TF_Analysis.ipynb` | The same comparison on Terraform, against IaCGen-MAS, OpenCode with the Validator and zero-shot: pass rate by level, paired McNemar tests, effort and cost, failure categories, the agent's own `terraform apply`, variable values and checks parsed from its session logs, and Trivy and resource audits. Writes `result/final/OpencodeAgent_TF_*.csv` and `plots/opencode_agent_tf/`; reads `../results/_analysis_cache/agent_sessions_TF_RealAWS_OpencodeAgent_DSV4F.csv` when `../runs/` is absent. |
| `IaCGen_i19_Analysis.ipynb` | IaCGen with its default feedback schedule (two simple and four moderate feedbacks per stage, at most 19 iterations) against IaCGen with moderate feedback from the first repair (15 iterations), IaCGen-MAS and zero-shot with DeepSeek-V4-Flash on CloudFormation: pass rate under both criteria, passItr@n, paired McNemar tests, why runs stop, repair-turn fix rates by feedback level, failure categories, and Trivy and resource audits. Writes `result/final/IaCGen_i19_*.csv` and `plots/iacgen_i19/`. |
| `IaCGen_Gate_Analysis.ipynb` | IaCGen with a Trivy security gate against IaCGen, IaCGen-MAS, IaCGen-MAS without the Retriever, coding agents and zero-shot with DeepSeek-V4-Flash on CloudFormation: pass rate under both criteria and by level, passItr@n, paired McNemar tests with Newcombe intervals, the lead of IaCGen-MAS decomposed under one criterion with a bootstrap interval, what the gate changes per scenario, repair episodes by check, failure categories, the share of lint-stage failures that are warnings only, and Trivy and resource audits. Writes `result/final/IaCGen_Gate_*.csv` and `plots/iacgen_gate/`. |
| `NoRetrieval_Opus_Analysis.ipynb` | IaCGen-MAS without the Retriever with Claude-Opus-5.5 against IaCGen-MAS with the same model on CloudFormation, beside the DeepSeek-V4-Flash pair: pass rate by level, first attempt, iterations, paired McNemar test, passItr@n, effort, LLM calls per agent, failing checks, repair turns by check, rows that did not pass, and Trivy and resource audits. Writes `result/final/NoRetrieval_Opus_*.csv` and `plots/no_retrieval_opus/`; reads `../results/_analysis_cache/agent_calls_noretrieval_opus.csv` when `../runs/` is absent. |
| `NoRetrieval_Opus_TF_Analysis.ipynb` | The same comparison on Terraform: IaCGen-MAS without the Retriever with Claude-Opus-5.5 against IaCGen-MAS with the same model, beside the DeepSeek-V4-Flash pair, with runs ended by the environment in place of the App Runner refusals. Writes `result/final/NoRetrieval_Opus_TF_*.csv` and `plots/no_retrieval_opus_tf/`; reads `../results/_analysis_cache/agent_calls_noretrieval_opus_tf.csv` when `../runs/` is absent. |
| `Intent_Analysis.ipynb` | User intent of the final templates against the per-scenario Rego checks in `intent_checks/` for IaCGen-MAS (four models), zero-shot, IaCGen with and without the gate, OpenCode with and without the Validator, and the No-Retriever and all-severity variants: the checks and the reference templates, strict intent and scores per system and level, unscored rows, deployment against intent, failed check kinds, the first-iteration templates of IaCGen-MAS against its final templates and zero-shot, paired McNemar tests on strict intent and on deployable-and-meeting-intent, and agreement with resource recall. Reads `result/final/Intent_*.csv` from `audit/ablation_intent_audit.py`. Writes `result/final/Intent_Analysis_*.csv` and `plots/intent/`. |
| `NoRetrieval_TrivyAll_Analysis.ipynb` | IaCGen-MAS without the Retriever and with the all-severity Trivy gate against the DeepSeek-V4-Flash control on all 250 scenarios per language: pass rate, paired McNemar tests, repair effort, failing check classes, repair-turn fix rates, the comparison with IaCGen, and Trivy and resource audits of the final templates. Writes `result/final/NoRetrieval_TrivyAll_*.csv`, `result/final/NoRetrieval_repair_turn_fix_rate.csv`, and `plots/no_retrieval_trivy_all/`. |
| `Thesis_Supplementary_Numbers.ipynb` | Thesis numbers outside the notebooks above: benchmark sources and hand repairs, medium and low findings among Trivy-clean candidates, size and prompt length by level, services and resource types (with the figure coordinates), the prior-benchmark security comparison, the security knowledge-base counts, zero-shot pass rate by level, OpenCode refused submissions and LLM calls per iteration, intent checks per scenario, ablation failures and the live-AWS run on the same scenarios, Planner objectives, o3-mini findings, recall against strict intent, IaC-Eval version pins, the repair-turn figure with Wilson intervals, environment errors in passed runs, the size of the security context in repair turns, and the repair loop by difficulty level. Inputs that need the construction caches, the raw runs, or the Terraform Registry docs are read from the extracts `../results/_analysis_cache/thesis_*.csv`. |
| `IaCEval_PlanOnly_Repair_Analysis.ipynb` | IaC-Eval with GLM-5.3-Flash and `terraform plan` as the target: passItr@n, iterations, cost, first-attempt error categories, repair turns. Writes `../results/repair_loop_tables/iaceval_planonly_*.csv`; reads the parsed run logs in `../results/_analysis_cache/` when `../runs/` is absent. |
| `IaCEval_Intent_Audit_Result.ipynb` | IaC-Eval's Rego intent policies under the benchmark's own pass criterion: the reference ceiling, the IaCGen-MAS pass rate against it, label-dependent policies, planned resource types against the reference, iterations against intent. |
| `IaCGen_HumanAssisted_o3mini_Analysis.ipynb` | Human-assisted IaCGen from the conference run with o3-mini on DPIaC-Eval (`../results/CFN_DPIaCEval_IaCGen_o3mini_Human/`) against IaCGen-MAS with o3-mini: passItr@n with and without the expert's feedback, when the feedback entered, paired McNemar tests at 15, 20, and 25 iterations, and the scenarios passed only with the expert, with the kind of feedback each received. Reads the feedback turns from `../results/_analysis_cache/iacgen_o3mini_human_feedback.csv`. Writes `result/final/IaCGen_Human_o3mini_*.csv`. |
| `Agent_Token_Analysis.ipynb` | Tokens and LLM calls per agent (Planner, Engineer, Retriever, Remediator) for the eight IaCGen-MAS main runs, split into prompt and completion tokens and into passed and failed runs, checked against the run totals. Reads `../results/_analysis_cache/agent_tokens_main.csv` when `../runs/` is absent. Writes `result/final/Agent_Tokens_*.csv`. |
| `Benchmark_Unused_Parameters.ipynb` | Declared parameters of the 500 Multi-DPIaC-Eval references and those never used, by cfn-lint rule W2001 and TFLint rule `terraform_unused_declarations`. Set `CFN_LINT` to the cfn-lint executable if it is not on the path. Writes `result/final/Benchmark_unused_parameters.csv`. |
| `Case_Study_HardToFix.ipynb` | Iteration-by-iteration trace of a failed IaCGen-MAS run (GLM-5.3-Flash, CloudFormation row 123, EC2 Image Builder workflow): failing check, error, retrieved context, and whether the knowledge base holds the needed example. Reads `../results/_analysis_cache/case_study_imagebuilder_glm53f.csv` when `../runs/` is absent. Writes `result/final/Case_Study_ImageBuilder_GLM53F.csv`. |

### Scripts (`audit/`)

| Script | Output |
|---|---|
| `finalize_results.py`, `aggregate_benchmark_run_data.py` | Merge raw benchmark runs into `../results/<experiment>/` and label each attempt's validity. `superseded_runs.csv` and `tainted_runs.csv` list the attempts excluded by hand, and `rescored_escape_runs.csv` the OpenCode (AWS CLI) runs scored from their own report after `../scripts/reaudit_agent_escapes.py` cleared their escape flag. |
| `coverage_audit.py`, `tf_coverage_audit.py` | `result/final/Coverage_<experiment>.csv` |
| `trivy_audit.py`, `trivy_audit_cached.py` | `result/final/Trivy_<experiment>.csv` |
| `ablation_intent_audit.py` | `ablation_selection/intent_results/<condition>.csv`, or with `--scope all` the intent scores of every row, `result/final/Intent_<experiment>.csv` |
| `extract_first_templates.py` | First-iteration templates of a run, `../results/_analysis_cache/first_templates/<experiment>.csv`, scored with `ablation_intent_audit.py` into `result/final/Intent_First_<experiment>.csv` |
| `ablation_significance.py` | Paired McNemar tests of each ablation condition. |
| `extract_human_feedback.py` | Feedback turns of the conference IaCGen conversations, with the expert's turns marked, `../results/_analysis_cache/iacgen_o3mini_human_feedback.csv` |
| `repair_loop.py`, `error_categories.py`, `opencode_failures.py` | Helpers imported by the repair-loop notebook. |
| `hazard_check.py` | Independent recomputation of the repair hazard table. |
| `invalid_rows_review.py` | Per-iteration review of invalid rows. |
| `opencode_workspace_audit.py` | OpenCode runs that touched files outside their workspace. |
| `proxy_tool_use_audit.py` | Tool use in the Claude-Opus-5.5 runs. |
| `rego_intent_audit.py` | One IaC-Eval Rego audit: `tflocal plan` on LocalStack, then OPA; records IaC-Eval's own verdict (no `false` leaf in `data`) as `rego_passed_iaceval` and saves each plan with `--plan-dir`. |
| `run_iaceval_rego_audit.py` | Builds the audit inputs (the IaC-Eval references with `required_version` removed, or a run's final templates), runs parallel `rego_intent_audit.py` workers, and re-runs rows with registry or provider-download errors. Outputs in `result/final/rego_reference_ceiling/` and `result/final/rego_iaceval_glm_v2/`. |
| `classify_iac_eval_satisfiability.py` | Flags IaC-Eval policies that check the reference's own resource labels (`result/final/iac_eval_satisfiability_audit.csv`). |

Examples:

```bash
python audit/coverage_audit.py -i ../results/CFN_RealAWS_DSV4F/results_final.csv -b ../data/cfn_eval_benchmark_real_aws.csv -d cfn_benchmark -t cloudformation --output-csv result/final/Coverage_CFN_RealAWS_DSV4F.csv
python audit/trivy_audit_cached.py --input ../results/TF_RealAWS_DSV4F/results_final.csv --type terraform --output-csv result/final/Trivy_TF_RealAWS_DSV4F.csv
python audit/ablation_intent_audit.py --condition no-planner --input ../results/CFN_Ablation_NoPlanner/results_final.csv
```

## Intent checks (`intent_checks/`)

Per-scenario checks of whether a template does what its prompt asked, evaluated as Rego policies with Open Policy Agent on the parsed CloudFormation template or the Terraform plan.

| Path | Content |
|---|---|
| `specs/<lang>/row_NNN.json` | Hand-written checks of one scenario (`NNN` = benchmark `row_number`). |
| `policies/<lang>/row_NNN.rego` | Policy generated from the spec. |
| `lib/intent.rego` | Shared interpreter. |
| `fixtures/<lang>/` | Normalised reference templates. |
| `validation/<lang>/` | Validation report of each spec (positive, mutation, empty, and strictness checks). |
| `intent_core.py`, `build.py` | Adapters, policy generator, OPA runner, and CLI (`sync`, `add`, `pending`, `show`, `validate`, `status`, `explain`). |
| `tests/test_interpreter.py` | Regression tests. |
| `SPEC_BRIEF.md` | Spec format and authoring rules. |

Terraform scoring runs `tflocal plan` and needs LocalStack on port 4566.

```bash
python intent_checks/tests/test_interpreter.py
python intent_checks/build.py status
python intent_checks/build.py validate --lang tf --rows 79
python intent_checks/build.py explain tf 79 --result-csv ablation_selection/intent_results/no-planner.csv
```

`test_interpreter.py` checks the interpreter and the validation harness on synthetic inputs. `status` lists each scenario's spec and validation state. `validate` rebuilds a scenario's policy and runs the positive, mutation, empty, strictness, and cross checks. `audit/ablation_intent_audit.py` scores a run's final templates (example above) and caches the parsed templates in `intent_checks/cache/`. `explain` reads that cache and shows why a scored template failed checks.

The IaC-Eval audit uses the IaC-Eval dataset in `../data/iac_eval/train.parquet` (policies and reference outputs) and also needs LocalStack, `tflocal`, Terraform, and OPA (`--v0-compatible`).

## Data in this folder

| Path | Content |
|---|---|
| `result/final/` | Coverage, Trivy, and Rego audit outputs per experiment. |
| `result/final/rego_reference_ceiling/`, `result/final/rego_iaceval_glm_v2/` | IaC-Eval Rego audit of the references and of the IaCGen-MAS templates: inputs (`_in_*.csv`), worker outputs, re-runs (`rerun`, then `rrB`, each replacing the rows it covers), and the saved plans (`plans/row_<n>.json`). The notebook merges them into `*_v2_final.csv`. |
| `ablation_selection/` | Ablation scenario lists, selection tables, and intent scores (`intent_results/`). |
| `Data/trivy_enriched.csv` | Trivy check metadata used by the Trivy audit notebook. |
| `plots/` | Figures written by the notebooks. |
