# Independent CSEC experiments (Windows, candidate datasets)

This is the engineering path for PRs #9, #11 and #12. It does not merge them,
change the production configuration or select/compare models for the user.
The existing legacy collections, original JSONL and MVP baseline are untouched.

## What is and is not ready

- The finalizer produces manifest-pinned candidate datasets. Source annotation
  agreement is not necessarily a standalone-fragment label. Only explicit
  verified targets are scored; source evidence and expert evidence are reported
  separately. Empty or unresolved qrels are not zero retrieval scores.
- The corpus may contain source-annotation-backed references with fragment
  targets unconfirmed. This is exploratory; cannot claim validated search
  quality or fine-tuning labels from source annotations.
- Qdrant collections are model+revision+corpus+chunker+encoder-runtime-specific.
  Exact expected IDs/payloads, actual vector dimension and finiteness,
  cosine configuration and all actual points are checked before/after
  evaluation. The numerical source of an already stored vector cannot be
  established by inspecting payload/dimensions alone.
- Strict identity/full-code/chunk 5-token Jaccard checks at .80 or stricter
  must pass for BOTH complete held-out case files. No claim that this
  detects semantic clones. Full validation/test manifests are checked by hash;
  a mislabeled/renamed partial file cannot bypass this check.
- No new retrieval strategy, BM25, hybrid, fusion, thresholds, training,
  reranker comparison or chunking optimization. Candidate pool export only.
- The experimental index uses the existing BGE passage/query prefixes and
  CodeRankEmbed CLS/no-prefix recipe from PR #11, preserving 384/768 dimensions.

## 1. Activate the existing environment and run checks

```powershell
conda activate ml_env
python -m unittest tests.test_finalized_experiment tests.test_eval_retrieval tests.test_router_contract tests.test_ingest_ids -v
```

Generate finalizer artifacts following its own README, or unzip the matching
data bundle. The examples below assume the generated directory
`evals/local_finalized`. If it differs, change only `$D`.

No reinstall, CUDA change, WSL or Linux required.

## 2. Choose the already selected embedding profile and immutable revision

Public metadata checked 2026-12-25 (not real inference):
- [BGE-small-en-v1.5 config](https://huggingface.co/BAAI/bge-small-en-v1.5/blob/5c38ec7c405ec4b44b94cc5a9bb96e735b38267a/config.json):
  revision `5c38ec7c405ec4b44b94cc5a9bb96e735b38267a`, hidden size 384.
- [CodeRankEmbed config](https://huggingface.co/nomic-ai/CodeRankEmbed/blob/3c4b60807d71f79b43f3c4363786d9493691f8b1/config.json)
  `n_embd=768`; [CLS pooling config](https://huggingface.co/nomic-ai/CodeRankEmbed/blob/3c4b60807d71f79b43f3c4363786d9493691f8b1/1_Pooling/config.json):
  CLS=true, mean=false; revision `3c4b60807d71f79b43f3c4363786d9493691f8b1`.

Use the revision actually cached in your environment, or select a specific
immutable revision from model metadata. These example pins represent the public
snapshot checked, not a recommendation to change your cached version.

```powershell
$D = "evals/local_finalized"
$Model = "bge"  # or "coderank"
$Revision = "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a"
# CodeRankEmbed example:
# $Model = "coderank"
# $Revision = "3c4b60807d71f79b43f3c4363786d9493691f8b1"
$Common = @("--corpus", "$D/retrieval_corpus.jsonl", "--dataset-manifest", "$D/manifest.json", "--cases", "$D/validation_cases.jsonl", "--cases", "$D/test_cases.jsonl", "--profile", $Model, "--revision", $Revision, "--device", "cuda", "--batch-size", "32")
```

Model loading uses local cache only unless you explicitly add `--allow-download`
to `$Common`. CodeRankEmbed's official model card calls for
`trust_remote_code=True` because its configuration can refer to custom Python;
this path **does not execute model repository code by default**. If your
working environment requires it, review the code of the pinned revision and
explicitly add `--trust-model-code` to `$Common`. Loaded CLS-only pooling and
reported dimension are asserted, and every produced vector is checked. We
did not execute the real model or its repository code in this verification.
The two profiles can coexist; runtime package versions/device/batch/trust
settings are part of index identity, so use the same common args throughout.

## 3. Dry-run, build, and independently verify the index

```powershell
python -m csec.ingest.experiment_index @Common --dry-run --output "$D/index_plan_$Model.json"
python -m csec.ingest.experiment_index @Common --build --output "$D/index_build_$Model.json"
python -m csec.ingest.experiment_index @Common --check-only --output "$D/index_check_$Model.json"
```

Start the existing local Qdrant service before build/check. The default is
localhost:6333; use explicit --host/--port if needed. No collection is deleted,
re-created, or overwritten with another dataset. A crashed partial ingest can
resume exact missing points. Foreign/stale payloads, unexpected IDs or wrong
vector dimensions fail closed; investigate, do not delete the collection.
A changed corpus/revision/runtime gets a new collection name. Use a new --output path for each run; input/baseline files are protected. Dry-run only
checks files and plans chunks; it cannot claim a live index is verified.

## 4. Run independent retrieval, Router, or graph experiments

```powershell
# same $Common, same validation bytes, distinct run dirs
python -m evals.run_experiment @Common --eval-cases "$D/validation_cases.jsonl" --component retrieval --filter-mode none --cutoffs 1,3,5 --pool-size 20 --run-dir "$D/runs/${Model}_none_01"
python -m evals.run_experiment @Common --eval-cases "$D/validation_cases.jsonl" --component retrieval --filter-mode oracle --cutoffs 1,3,5 --pool-size 20 --run-dir "$D/runs/${Model}_oracle_01"
# Router uses the existing local Ollama model; optional declared digest is logged.
python -m evals.run_experiment @Common --eval-cases "$D/validation_cases.jsonl" --component router --run-dir "$D/runs/router_01"
python -m evals.run_experiment @Common --eval-cases "$D/validation_cases.jsonl" --component retrieval --filter-mode predicted --saved-router "$D/runs/router_01/experiment_record.json" --cutoffs 1,3,5 --pool-size 20 --run-dir "$D/runs/${Model}_predicted_01"
python -m evals.run_experiment @Common --eval-cases "$D/validation_cases.jsonl" --component graph --run-dir "$D/runs/${Model}_graph_01"
```

Predicted mode rejects mismatched case hashes or absent/malformed saved Router
responses rather than silently switching to none/oracle. Oracle is a
diagnostic upper-bound family filter, not an actual Router prediction.
The graph path keeps existing production nodes/limits/thresholds, with only
the two search functions bound to the verified experimental collection names
within the one-shot evaluation process. Router-only does not query Qdrant.

Run dirs are new/immutable by convention; use a different suffix for subsequent
runs. MLflow records dataset manifest and file hashes, model/revision/runtime,
collection IDs and parameters, numeric metrics including latency percentiles,
and artifacts plus query-level details. Local tracking URI defaults to
repository `mlruns`; tracking failures are explicit in the JSON record and
return nonzero. Use `--no-mlflow` only for intentional offline checks.
Launch your existing `mlflow ui --backend-store-uri ./mlruns` as desired.
Ollama digest is caller-declared (--router-revision/--synthesizer-revision)
or logged as unverified, never guessed.

Retrieval ranks are unique documents (first retrieved chunk representative),
Recall/MRR/nDCG computed at each requested K. Raw fetched chunk count, actual
document pool size, failures, explicitly unresolved qrels, empty-positive
qrels and unknown target counts are reported. Failed verified-query retrieval
stays in metric denominators. Evidence tracks remain distinct. Technical
decision accuracy excludes unconfirmed fragment targets. Timing includes query
embedding + search after explicit model warmup; graph latency includes configured
pipeline, including Router/Synthesizer. Missing quality labels produce null
metrics; no claim of model improvement from such output.

Each retrieval run also exports separate `scanner_queries.jsonl` /
`critic_queries.jsonl` (query and code-only candidate text, document IDs, ranks,
scores) and matching qrels JSONL with only evidence-backed positive document
IDs. They match the separate Cross-Encoder experiment's input contract.
Function-only or absent qrels are not fabricated. Failed retrievals cannot
be reranked and are counted in export metadata. You can perform your own
reranker experiments using these saved identical pools later.

Never use test for model selection. --allow-test is explicit opt-in, not
evidence of a frozen test; when the finalizer labels it candidate, it stays
candidate until independent confirmation. Record the manifest unchanged before
a final holdout evaluation.

## Checks performed during implementation

Linux CPU: local, in-memory Qdrant with both 384/768-dimensional synthetic
vectors, idempotency, actual payload/vector shape scan, wrong-dimension and
tampered-payload fail-closed, model-specific collection names, unchanged legacy
collection. Real temporary local MLflow tracking with nested metrics and
artifacts was tested; no actual user's MLflow database was accessed. The actual final corpus (803 reference documents, 273 held-out query candidates) was indexed and scanned locally with **synthetic unit vectors** at both dimensions: 1,681 bad and 105 good points in each pair of collections; strict .80 identity, full-code and chunk-level near checks passed. No model
weights, live user services, Windows, CUDA or production inference were run.
Synthetic fixtures cannot establish model quality.
