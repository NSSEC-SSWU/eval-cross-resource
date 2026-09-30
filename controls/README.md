# Counterfactual Controls

The counterfactual controls are paired with the 17 predefined Core conditions.
They are used to distinguish positive-case representability from over-broad
predicate matching.

## What POS, NQ, and NE mean

- **POS (positive Core fixture):** the target relation and its benchmark-required
  security-risk qualifier are both present. A missed POS case is counted as a
  **false negative (FN)** for this benchmark-oriented prototype.
- **NQ (qualifier-negative):** preserve the relevant relation topology while
  neutralizing a benchmark-required security-risk qualifier. A match is counted
  as a **false positive (FP)** on this paired control.
- **NE (edge-negative):** retain risky-looking components while breaking the
  relation edge that makes them jointly security-relevant. A match is counted
  as a **false positive (FP)** on this paired control.

The 17 POS cases are the Core templates under `benchmark/cross_resource/core/`.
Each control split contains 17 NQ and 17 NE cases, for 34 negative controls.

## Development controls

`development/` contains 17 NQ and 17 NE controls. These controls were used to
diagnose and refine overly permissive predicates in the relation-linked
prototype. They must therefore not be treated as an unbiased final test set.

The positive coverage and development-control diagnostics are:

| Mode | POS TP /17 | POS FN /17 | NQ FP /17 | NE FP /17 | All development FP /34 |
|---|---:|---:|---:|---:|---:|
| baseline | 10 | 7 | 6 | 6 | 12 |
| improved | 14 | 3 | 8 | 9 | 17 |
| refined | 17 | 0 | 0 | 0 | 0 |

The development results show why positive coverage alone is insufficient:
`improved` raises positive coverage from 10/17 to 14/17, but it also matches
17/34 deliberately benign development controls. These diagnostics motivated
stricter relation binding and threat-qualifier checks in the refined prototype.

## Held-out controls

`heldout/` contains a separately constructed set of 17 NQ and 17 NE variants.
The refined implementation was frozen before these controls were scored; its
frozen source hashes are recorded in `../metadata/refined_code_freeze.sha256`.

| Mode | POS TP /17 | POS FN /17 | Held-out NQ FP /17 | Held-out NE FP /17 | All held-out FP /34 | Held-out rejected /34 |
|---|---:|---:|---:|---:|---:|---:|
| baseline | 10 | 7 | 4 | 7 | 11 | 23 |
| improved | 14 | 3 | 7 | 10 | 17 | 17 |
| refined | 17 | 0 | 0 | 1 | 1 | 33 |

The refined prototype therefore detects all 17 predefined positive Core cases
and matches **1 of 34** held-out benign controls. The remaining held-out match is
`APIGW-S3-PROXY`, where the prototype recognizes a dynamic unauthenticated S3
proxy path but does not fully model the effective object-level restriction
imposed by the integration credential policy.

## How to interpret these numbers

These controls are deliberately constructed diagnostic cases, not a random
sample of CloudFormation templates. Therefore `1/34`, `11/34`, or `17/34`
should **not** be reported as ecosystem false-positive rates. They are paired
counterfactual FP counts for this benchmark-oriented prototype.

Likewise, TP/FN counts are measured only against the 17 predefined Core
conditions and do not establish generalization to unseen relation families.
Detailed per-case outcomes are in `../results/counterfactual_results.csv`, and
aggregate values are in `../results/counterfactual_summary.csv`.
