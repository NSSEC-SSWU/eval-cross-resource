<div align="center">

# Can't See the Forest for the Resources: Evaluating Static CloudFormation Scanners on Cross-Resource Misconfigurations

**Junga Kim · Hyunwoo Choi · Seongmin Kim**

Sungshin Women's University

**ACM SAC 2027 · Computer Security Track**

[![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)

</div>

---

## Overview

This repository contains the research artifact accompanying our paper accepted at the ACM Symposium on Applied Computing (SAC 2027), Computer Security Track.

We evaluate how static CloudFormation scanners handle resource-level and cross-resource security conditions.

The artifact includes a controlled benchmark, public-corpus annotations, scanner-result summaries, and a benchmark-oriented relation-linked prototype.

The prototype examines whether the predefined Core conditions can be represented through explicit relation reasoning and is not intended as a general-purpose production scanner.

## Quick Start

Requirements:

- Python 3.10 or later
- PyYAML

Create an environment and install the dependency:

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

Check the artifact:

```bash
python bin/artifact.py doctor
```

Expected final line:

```text
DOCTOR_OK
```

Reproduce the relation-linked and counterfactual results:

```bash
python bin/artifact.py verify
```

Expected summary:

```text
Core positive coverage: baseline 10/17; improved 14/17; refined 17/17
Held-out controls: refined matched 1/34 and rejected 33/34
VERIFY_OK
```

For a compact result summary:

```bash
python bin/artifact.py summary
```

All verification is offline. These commands do not contact cloud services or deploy CloudFormation stacks.

## Artifact Structure

**`benchmark/` — Controlled Benchmark**

- `resource_level/` — 46 resource-level CloudFormation templates.
- `cross_resource/core/` — 17 independently defined Core conditions.
- `cross_resource/capability_probes/` — 15 scanner-derived capability probes.

**`metadata/` — Benchmark and Evaluation Metadata**

- `README.md` — Guide to the resource-level and cross-resource catalogs.
- `resource_level_conditions.csv` — Identifiers and definitions for all 46 resource-level conditions.
- `cross_resource_patterns.csv` — Machine-readable definitions for the 32 cross-resource cases.
- `pattern_id_aliases.csv` — Legacy-to-current identifiers used by controlled fixtures.
- `scanner_versions.txt` — Scanner versions used for the reported evaluation.
- `benchmark_checksums.csv` — SHA-256 checksums for the controlled benchmark.
- `refined_code_freeze.sha256` — Refined-prototype source hashes frozen before held-out scoring.

**`public_corpus/` — Public-Corpus Analysis**

- `template_manifest.csv` — Manifest for 111 relation-valid public templates.
- `relation_annotations.csv` — 134 manually adjudicated template-pattern relations.

**`results/` — Evaluation Results**

- `controlled_scanner_summary.csv` — Controlled-benchmark scanner summary.
- `public_pattern_summary.csv` — Public-corpus pattern summary.
- `public_scanner_summary.csv` — Public-corpus scanner summary.
- `relation_linked_summary.csv` — Core positive-case results for baseline, improved, and refined modes.
- `counterfactual_results.csv` — Per-control development and held-out results.
- `counterfactual_summary.csv` — Aggregate counterfactual results.

**Implementation and Reproduction**

- `relation_linked/` — Historical and refined benchmark-oriented relation predicates.
- `controls/` — Development and held-out paired counterfactual controls.
- `scripts/mine_public_candidates.py` — Public-corpus candidate-retrieval utility.
- `bin/artifact.py` — Entry point for artifact verification and reproduction.

## Evaluation

### Controlled benchmark

The controlled benchmark contains 78 templates:

- 46 resource-level templates
- 17 Core cross-resource templates
- 15 capability probes

The scanner union reports:

```text
resource-level DIRECT coverage:      46/46
Core DIRECT coverage:                 1/17
capability-probe DIRECT coverage:    14/15
full cross-resource DIRECT coverage: 15/32
```

Detailed per-tool values are in `results/controlled_scanner_summary.csv`.

### Public corpus

The public-corpus analysis contains:

```text
1,687 valid deduplicated templates before candidate selection
140 candidate templates
111 relation-valid templates
134 relation instances
60 RISK_QUALIFIED
71 RELATION_ONLY
3 UNRESOLVED
```

`RELATION_ONLY` does not imply that a template is safe, and `UNRESOLVED` does not imply that it is benign. 
Security-risk coverage claims should use the 60 `RISK_QUALIFIED` instances rather than treating all 134 relations as security misconfigurations.

Detailed summaries are in:

- `results/public_pattern_summary.csv`
- `results/public_scanner_summary.csv`

### Relation-Linked Feasibility and Counterfactual Evaluation

The historical positive-case modes reproduce:

```text
baseline: 10/17
improved: 14/17
```

Paired development controls then exposed over-broad matching:

```text
baseline: 12/34 development controls matched
improved: 17/34 development controls matched
```

Those 34 controls were used as a development/diagnostic set. 
The predicates were then refined to model the predefined Core relations and security qualifiers more explicitly. 
The refined source was frozen before a separate held-out control set was scored; see `metadata/refined_code_freeze.sha256`.

The refined benchmark-oriented prototype reports:

```text
Core positives:                  17/17 matched
Development controls:             0/34 matched
Held-out qualifier negatives:     0/17 matched
Held-out edge negatives:          1/17 matched
All held-out controls:             1/34 matched; 33/34 rejected
```

The remaining held-out match is `APIGW-S3-PROXY`, where the prototype recognizes a dynamic unauthenticated S3 proxy path but does not fully model the effective object-level restriction imposed by the integration credential policy.

These controls are deliberately constructed diagnostic cases. 
`1/34` is **not**  a general false-positive-rate estimate for CloudFormation templates.

### Scanner Versions

- Checkov 3.3.17
- cfn_nag 0.8.10
- Trivy 0.74.0
- KICS 2.1.21
- Snyk CLI 1.1307.2
- CFRipper 1.21.1

The same list is stored in `metadata/scanner_versions.txt`.

### Public-Corpus Candidate Mining

`scripts/mine_public_candidates.py` is a candidate-retrieval utility. 
Some patterns resolve explicit references, while others use conservative structural or configuration cues. 
Miner matches are candidates for subsequent manual validation and are not treated as automatic ground truth.

## Scope and Limitations

- The controlled benchmark is included in full.
- Curated aggregate scanner results are included, but raw scanner caches and machine-specific logs are not.
- Third-party public CloudFormation template payloads are not redistributed;
  the artifact contains retained metadata, hashes, and manual annotations.
- `baseline` and `improved` reproduce the historical positive-case feasibility analysis. 
  `refined` is a later benchmark-oriented prototype developed after counterfactual diagnostics.
- The refined prototype is specialized to the 17 predefined Core relations and does not establish generalization to unseen relation families.
- Development controls were used during refinement; 
  only the separately constructed held-out controls are used as the final counterfactual check.
- The held-out control set is diagnostic and is not a population sample.
- The public-corpus candidate miner is used for retrieval before manual validation; its matches are not treated as ground truth.
- No CloudFormation templates are deployed by the included verification commands.

## License and Attribution

Unless otherwise noted, project-authored material in this artifact is released under the Apache License 2.0. See `LICENSE`.

Third-party CloudFormation source templates used in the public-corpus analysis are not redistributed by this repository. 
See `ATTRIBUTION.md` for the scope of project-authored and external material.

## Citation

If you use this artifact in your research, please cite our paper:

> Junga Kim, Hyunwoo Choi, and Seongmin Kim.  
> **Can't See the Forest for the Resources: Evaluating Static CloudFormation Scanners on Cross-Resource Misconfigurations.**  
> ACM Symposium on Applied Computing (SAC 2027), Computer Security Track.

The official paper link and BibTeX citation will be added upon publication.
