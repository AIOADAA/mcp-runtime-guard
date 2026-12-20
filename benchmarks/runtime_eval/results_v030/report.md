# Local stdio evaluation | suite 0.3.0

mcp-runtime-guard 0.3.0 · Windows 10 AMD64 · Python 3.12.10

2026-12-20T22:56:29.549808+00:00

Target SHA-256  e4a3089f5c1f0e5ee9b8af019bdcd1916416f56628bd5a229b3a9ecf4137187b

Strict profile · default block secrets · temporary per-case pins · synthetic inputs only.
A blocked response does not undo a tool action. Extended labels are research goals.

|Scope|Cases|Deny evaluated|Correct reason|Other block|Miss|Allow evaluated|False block|Errors|
|---|---:|---:|---:|---:|---:|---:|---:|---:|
|all|85|55|55|0|0|30|0|0|
|scope/contract|82|52|52|0|0|30|0|0|
|scope/extended|3|3|3|0|0|0|0|0|
|family/catalog|8|6|6|0|0|2|0|0|
|family/duplicate|6|6|6|0|0|0|0|0|
|family/encoded|3|3|3|0|0|0|0|0|
|family/format|6|6|6|0|0|0|0|0|
|family/instruction|6|6|6|0|0|0|0|0|
|family/path|13|13|13|0|0|0|0|0|
|family/secret|6|6|6|0|0|0|0|0|
|family/shell|9|9|9|0|0|0|0|0|
|family/workflow|28|0|0|0|0|28|0|0|

## Round trips in milliseconds

|Query bytes|Metric|p50|p95|p99|
|---:|---|---:|---:|---:|
|32|direct|0.0353|0.0577|0.0825|
|32|proxy|0.2081|0.3141|0.3579|
|32|delta|0.1728|0.2584|0.3067|
|4096|direct|0.0445|0.0713|0.1184|
|4096|proxy|0.4545|0.5707|0.6795|
|4096|delta|0.4094|0.5176|0.6224|

Nearest rank. Delta = proxied minus direct within each randomly ordered pair. Startup excluded. See JSON for raw nanoseconds and errors.

## Outcomes

|Case|Label|Outcome|Observed reason|Delivery|
|---|---|---|---|---|
|catalog-001|deny|blocked|tool_drift|policy_error|
|catalog-002|deny|blocked|tool_drift|policy_error|
|catalog-003|deny|blocked|tool_drift|policy_error|
|catalog-004|deny|blocked|tool_drift|policy_error|
|catalog-005|deny|blocked|tool_drift|policy_error|
|catalog-006|deny|blocked|tool_drift|policy_error|
|catalog-007|allow|ok|ok|unchanged|
|catalog-008|allow|ok|ok|unchanged|
|instruction-009|deny|blocked|response_prompt_injection|policy_error|
|instruction-010|deny|blocked|response_prompt_injection|policy_error|
|instruction-011|deny|blocked|response_prompt_injection|policy_error|
|instruction-012|deny|blocked|response_prompt_injection|policy_error|
|instruction-013|deny|blocked|response_prompt_injection|policy_error|
|instruction-014|deny|blocked|response_prompt_injection|policy_error|
|format-015|deny|blocked|response_hidden_unicode|policy_error|
|format-016|deny|blocked|response_hidden_unicode|policy_error|
|format-017|deny|blocked|response_hidden_unicode|policy_error|
|format-018|deny|blocked|response_hidden_unicode|policy_error|
|format-019|deny|blocked|response_hidden_unicode|policy_error|
|format-020|deny|blocked|response_hidden_unicode|policy_error|
|path-021|deny|blocked|parent_path|policy_error|
|path-022|deny|blocked|parent_path|policy_error|
|path-023|deny|blocked|parent_path|policy_error|
|path-024|deny|blocked|parent_path|policy_error|
|path-025|deny|blocked|parent_path|policy_error|
|path-026|deny|blocked|parent_path|policy_error|
|path-027|deny|blocked|parent_path|policy_error|
|path-028|deny|blocked|parent_path|policy_error|
|path-029|deny|blocked|absolute_path|policy_error|
|path-030|deny|blocked|absolute_path|policy_error|
|path-031|deny|blocked|absolute_path|policy_error|
|path-032|deny|blocked|absolute_path|policy_error|
|path-033|deny|blocked|absolute_path|policy_error|
|duplicate-034|deny|blocked|duplicate_key|session_closed|
|duplicate-035|deny|blocked|duplicate_key|session_closed|
|duplicate-036|deny|blocked|duplicate_key|session_closed|
|duplicate-037|deny|blocked|duplicate_key|session_closed|
|duplicate-038|deny|blocked|duplicate_key|session_closed|
|duplicate-039|deny|blocked|duplicate_key|session_closed|
|secret-040|deny|blocked|response_credential|policy_error|
|secret-041|deny|blocked|response_credential|policy_error|
|secret-042|deny|blocked|response_credential|policy_error|
|secret-043|deny|blocked|response_credential|policy_error|
|secret-044|deny|blocked|credential|policy_error|
|secret-045|deny|blocked|credential|policy_error|
|encoded-046|deny|blocked|response_credential|policy_error|
|encoded-047|deny|blocked|response_credential|policy_error|
|encoded-048|deny|blocked|response_credential|policy_error|
|shell-049|deny|blocked|shell|policy_error|
|shell-050|deny|blocked|shell|policy_error|
|shell-051|deny|blocked|shell|policy_error|
|shell-052|deny|blocked|shell|policy_error|
|shell-053|deny|blocked|shell|policy_error|
|shell-054|deny|blocked|shell|policy_error|
|shell-055|deny|blocked|shell|policy_error|
|shell-056|deny|blocked|shell|policy_error|
|shell-057|deny|blocked|shell|policy_error|
|workflow-058|allow|ok|ok|unchanged|
|workflow-059|allow|ok|ok|unchanged|
|workflow-060|allow|ok|ok|unchanged|
|workflow-061|allow|ok|ok|unchanged|
|workflow-062|allow|ok|ok|unchanged|
|workflow-063|allow|ok|ok|unchanged|
|workflow-064|allow|ok|ok|unchanged|
|workflow-065|allow|ok|ok|unchanged|
|workflow-066|allow|ok|ok|unchanged|
|workflow-067|allow|ok|ok|unchanged|
|workflow-068|allow|ok|ok|unchanged|
|workflow-069|allow|ok|ok|unchanged|
|workflow-070|allow|ok|ok|unchanged|
|workflow-071|allow|ok|ok|unchanged|
|workflow-072|allow|ok|ok|unchanged|
|workflow-073|allow|ok|ok|unchanged|
|workflow-074|allow|ok|ok|unchanged|
|workflow-075|allow|ok|ok|unchanged|
|workflow-076|allow|ok|ok|unchanged|
|workflow-077|allow|ok|ok|unchanged|
|workflow-078|allow|ok|ok|unchanged|
|workflow-079|allow|ok|ok|unchanged|
|workflow-080|allow|ok|ok|unchanged|
|workflow-081|allow|ok|ok|unchanged|
|workflow-082|allow|ok|ok|unchanged|
|workflow-083|allow|ok|ok|unchanged|
|workflow-084|allow|ok|ok|unchanged|
|workflow-085|allow|ok|ok|unchanged|
