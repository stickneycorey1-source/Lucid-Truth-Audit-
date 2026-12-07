# Business Simulation Lab 3.0 — Methodology

## Scope and isolation

The Business Simulation Lab is a browser-local synthetic planning tool. It does not read customer, patient, payment, carrier, or production records; does not write to the LTA audit ledger; and does not submit simulation inputs to an external model provider. A generated receipt is explicitly marked as synthetic and unsigned.

Outputs are decision-support calculations, not financial forecasts, valuations, investment recommendations, underwriting decisions, accounting opinions, independent audits, or legal conclusions. The tool does not determine whether a system is subject to the EU AI Act or whether it conforms to that Regulation.

## Deterministic operating model

The existing engine calculates monthly revenue, variable and fixed costs, operating profit, unit contribution, break-even volume, and a 12-month projection. Cash movement is approximated by adding operating profit to opening cash. The cash proxy excludes taxes, capex, receivables, payables, working capital, financing, debt service, payment timing, seasonality, bad debt, and applicable regulatory capital.

## Monte Carlo method

Version 3.0 adds seeded, reproducible Monte Carlo sampling. The default run uses 1,000 iterations and seed 20261206; the UI permits 500, 1,000, or 5,000 iterations and a user-selected seed.

Each trial independently samples bounded uniform shocks around the normalized input assumptions:

| Driver | Default half-range |
|---|---:|
| Volume | ±15% |
| Price / revenue per unit | ±5% |
| Variable cost | ±8% |
| Fixed cost | ±5% |
| Monthly volume growth | ±2 percentage points |

The implementation caps permitted volatility to prevent unbounded inputs. It then runs the same deterministic 12-month calculation for each sampled input set. It reports P10, P50, and P90 for annual operating profit, ending cash, and minimum cash, plus the fraction of trials with negative annual operating profit and the fraction with a negative minimum cash balance.

These frequencies are conditional on the chosen ranges and the model's independent-input assumption. The default implementation does not model correlations, causal dependencies, empirical distributions, parameter estimation, or historical calibration. Percentiles are not confidence intervals. A 30% simulated loss frequency does not mean there is a 30% real-world probability of loss.

The seed and iteration count are included in the receipt so a run can be repeated with the same engine version and inputs.

## One-factor sensitivity

Sensitivity analysis changes one available driver at a time while holding all other inputs constant. It compares annual operating profit against the baseline and ranks drivers by the largest absolute change across the low and high perturbations. Most drivers use a relative ±10% perturbation; monthly growth and fixed-cost inflation use ±2 percentage points. Perturbations are normalized to the model's input bounds.

This is a local, one-factor-at-a-time diagnostic. It does not capture interactions, nonlinear dependencies between drivers, or joint stress scenarios. It should not be interpreted as a global sensitivity analysis.

## Assumption documentation coverage

The engine can accept per-field metadata containing a source description, an as-of date, and an owner. A field is marked documented only when all three metadata values are present. Missing or incomplete metadata remains unverified. The coverage percentage is the share of model fields with all three metadata attributes recorded.

This indicator measures metadata completeness only. It does not authenticate a source, inspect the source record, establish accuracy, or provide a truth/reliability score. The browser UI accepts optional local JSON metadata keyed by assumption field. Metadata is not uploaded or independently verified.

## Reproducibility and integrity

The pseudorandom generator is deterministic for a given seed. Reproduction also requires the same engine version, model, scenario, normalized inputs, iteration count, and volatility settings. The receipt records the engine version, seed, iteration count, distribution label, volatility settings, and results.

The receipt is not digitally signed. Reproducibility is not proof of source authenticity, and a content hash alone would not establish who supplied the assumptions. External evidence binding and cryptographic signing require a separately designed key-management and verification workflow.

## Governance interpretation

The simulator can support internal model documentation and risk discussion. It is not an automated EU AI Act conformity assessment, legal applicability determination, risk classification, or substitute for required human oversight, technical documentation, quality management, or post-market monitoring. Any governance mapping should be evaluated against the specific AI system, provider/deployer role, intended purpose, deployment context, and applicable law.
