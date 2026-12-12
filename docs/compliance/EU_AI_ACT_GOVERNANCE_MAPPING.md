# EU AI Act Governance and Evidence Mapping

**Document status:** Initial product-control mapping; not a conformity assessment  
**Legal baseline reviewed:** 4 December 2026  
**Product baseline:** LTA `main` at `01531a5415d44da753fcdc6ad8876546e14d828e`  
**Purpose:** Identify where Lucid-Truth-Audit (LTA) can provide technical controls or evidence for organisations operating AI systems, and identify the product and organisational gaps that remain.

> **Important limitation:** This document is an engineering and product-governance mapping, not legal advice, a legal opinion, an EU AI Act conformity assessment, an EU declaration of conformity, or certification. A control being present in LTA does not establish that a customer, AI system, provider, or deployer complies with the Regulation. Applicability depends on the AI system's intended purpose, risk classification, operator role, deployment context, and applicable amended text.

## 1. Regulatory baseline and timing

The baseline is Regulation (EU) 2024/1689 as amended by Regulation (EU) 2026/1744 (the Digital Omnibus on AI), using the Commission AI Act Service Desk's consolidated text and implementation guidance as checked on 4 December 2026.

The current implementation timeline identifies these principal milestones:

- 2 February 2025: general provisions, definitions, the amended AI-literacy duty and most prohibited-practice rules began applying. The Digital Omnibus added specified Article 5 prohibitions that apply from 2 December 2026.
- 2 August 2025: governance provisions and obligations for providers of general-purpose AI (GPAI) models began applying.
- 2 August 2026: most remaining provisions, including applicable transparency rules, began applying.
- 2 December 2026: the amended prohibition concerning generation of non-consensual sexual/intimate content and child sexual abuse material applies, alongside the relevant transition for certain synthetic-content systems already on the market.
- 2 December 2027: amended application date for high-risk AI systems listed in Annex III.
- 2 August 2028: amended application date for high-risk AI systems embedded in regulated products covered by Annex I.

These dates do not create a blanket postponement. Provisions already applicable remain applicable. Always verify the latest Official Journal text and national implementation/enforcement guidance before relying on a date or legal interpretation.

## 2. LTA role and scope assumptions

LTA is currently documented as a FastAPI/Pydantic gateway that can sit in front of, or asynchronously alongside, client AI workloads. Its documented capabilities include tenant authentication/RBAC, request and output guardrails, prompt-injection/evasion detection, PII/secret redaction, policy packs, rate limiting, a SHA-256 audit chain, optional HMAC checkpoints, audit verification/export, health/readiness checks, and zero-raw-prompt-retention design.

LTA should be positioned initially as **AI governance, security and evidence infrastructure** that helps an organisation implement and demonstrate selected controls. LTA is not automatically the provider of every AI system it protects. Nor does placing LTA in a workflow transfer the provider's or deployer's legal obligations to LTA.

For each customer deployment, record at least:
1. the AI system and model(s) in scope;
2. intended purpose and reasonably foreseeable misuse;
3. whether the system is prohibited, high-risk, subject to transparency duties, a GPAI model, or outside those categories;
4. the provider, deployer, importer, distributor and other relevant operator roles;
5. the sector/product legislation and national law that also apply;
6. the relevant dates and transition provisions.

Classification must be performed per AI system and intended purpose. Sector labels such as banking, healthcare, education or government do not by themselves establish high-risk status. Annex III use cases and Article 6 rules must be assessed, including applicable exceptions and profiling rules.

## 3. Status vocabulary

- **Implemented evidence (documented):** The main-branch documentation describes an existing capability. This is not a claim that the capability alone satisfies the legal requirement.
- **Partial / configurable:** LTA has a relevant technical primitive, but required scope, workflow, evidence, governance or customer configuration is not established.
- **Gap:** The reviewed product documentation does not establish the required capability or organisational process.
- **Not an LTA-only control:** The duty principally belongs to an operator, human process, or conformity-assessment body. LTA may help record evidence but cannot discharge the duty by itself.
- **Pending / proposed:** Work on a separate, unmerged pull request is not part of the production baseline and must not be represented as a live capability.

## 4. Article-to-capability mapping

| AI Act provision | Core requirement (high-level) | LTA baseline contribution | Status and gap |
|---|---|---|---|
| Article 4 | Providers and deployers take measures to support the development of AI literacy for staff and other persons dealing with AI on their behalf, considering their knowledge, experience, training, context and affected persons. The amended text does not require guaranteeing a specific literacy level for any individual. | Audit records and policy documentation may support training governance evidence. | **Gap / not an LTA-only control.** No established training, competency, role-based curriculum, completion tracking or effectiveness assessment. Customer must own the literacy programme. |
| Article 5 | Prohibited AI practices must not be placed on the market, put into service or used, subject to the Regulation's scope and exceptions. | Prompt-injection and content policy controls can block some unsafe requests. | **Gap.** Existing security filters are not a complete prohibited-practice classifier. LTA needs a legally maintained prohibited-practice control catalogue, use-context assessment and validated tests. Blocking prompts does not establish compliance with Article 5. |
| Articles 6 and Annex III | Determine whether an AI system is high-risk based on product-safety route or listed use cases and applicable conditions/exceptions. | Tenant/policy metadata could hold customer-supplied classification data. | **Gap.** No verified system inventory, intended-purpose workflow, Annex III decision tree, Article 6 exception assessment, profiling flag, rationale or approval record is established. |
| Article 9 | Establish, implement, document and maintain a continuous lifecycle risk-management system for high-risk AI systems. | Evidence-chain concepts can associate claims, source data, rules, tests, counterexamples and conclusions; security tests can contribute technical risk evidence. | **Partial.** No complete lifecycle risk register, severity/likelihood methodology, residual-risk acceptance, risk-treatment ownership, periodic review or linkage to post-market signals is established. |
| Article 10 | Apply appropriate data governance and management practices to training, validation and testing data used by high-risk AI systems, including suitability and bias examination. | LTA can redact sensitive input/output content and record selected provenance metadata/digests. | **Gap / limited support.** Redaction is not dataset governance. No dataset lineage, representativeness, bias assessment, data suitability, annotation/cleaning history or training-data controls are established. Applicability depends on whether the system uses the relevant training techniques and data. |
| Article 11 and Annex IV | Prepare and maintain technical documentation for a high-risk AI system, with the required content and accessibility for authorities/notified bodies. | API, architecture, policy and security documents provide a partial technical record. Evidence hashes can help establish document integrity. | **Partial.** No complete Annex IV documentation generator, versioned system description, design/development record, validation summary, monitoring plan or controlled approval workflow is established. |
| Article 12 | High-risk AI systems must have logging capabilities sufficient to record relevant events and support traceability, monitoring and oversight. | LTA has a SHA-256 audit chain, optional HMAC checkpoints, audit verification/export, tenant attribution and a documented zero-raw-prompt-retention design. | **Partial.** The customer must map required event types, timestamps, system/version identity, retention, access, export, clock integrity and completeness to the intended use. Zero raw-prompt retention must be reconciled with applicable logging duties and other laws; it is not a universal legal safe harbour. |
| Article 13 | Provide deployers with sufficient transparency and instructions for use, including capabilities, limitations, accuracy, foreseeable risks and log handling as applicable. | LTA documentation describes gateway endpoints, controls and selected limitations. | **Partial.** No complete deployer-facing instructions package per protected AI system, validated performance statements, intended-purpose description, known limitations, residual risks or operator-specific guidance is established. |
| Article 14 | Design for effective human oversight, including understanding, interpretation, override/disregard and safe intervention where appropriate. | LTA can block requests and expose audit information. | **Gap.** No verified human-oversight console, named oversight roles, escalation/override workflow, stop mechanism for the underlying AI system, automation-bias controls or oversight competency evidence is established. A gateway block is not equivalent to human oversight. |
| Article 15 | High-risk systems must achieve appropriate accuracy, robustness and cybersecurity throughout the lifecycle. | LTA documents input normalization, injection/evasion blocking, redaction, body limits, rate limiting, tenant isolation, upstream isolation and security testing. | **Partial.** These are gateway security controls, not proof of the protected AI system's accuracy or robustness. Add system-specific performance metrics, adversarial evaluations, drift tests, vulnerability management, secure update evidence and lifecycle revalidation. |
| Articles 16–19 | Provider obligations include compliance, quality management, documentation, record retention and other operational duties; Article 17 specifies a quality-management system. | LTA's test suite, version control, security documentation and audit primitives can contribute evidence. | **Gap / partial support.** No complete provider QMS, controlled design/change process, supplier management, corrective-action process, conformity assessment, declaration of conformity, CE marking or registration workflow is established. Applicability depends on LTA's actual legal role and system classification. |
| Article 26 | Deployers of high-risk systems must use systems according to instructions, assign competent human oversight, monitor operation and meet other deployer duties. | LTA can enforce tenant policy and provide audit/export records that may support operational monitoring. | **Partial.** Customer-specific deployment controls, input representativeness checks, oversight assignments, monitoring procedures, incident escalation and documented use instructions are not established as a complete workflow. |
| Article 27 | Certain deployers must conduct a fundamental-rights impact assessment (FRIA) before putting specified high-risk systems into use, with required content and updates. | Evidence records could store assessment claims, sources, controls and approvals. | **Gap.** No FRIA questionnaire, affected-person/context analysis, foreseeable harm assessment, mitigation record, consultation or authority-notification workflow is established. Applicability is limited to the deployers and systems specified by Article 27. |
| Articles 43, 47–49 | Relevant conformity assessment, EU declaration of conformity, CE marking and registration obligations apply to providers of high-risk systems, as applicable. | LTA can package selected technical evidence and verification outputs. | **Not an LTA-only control / gap.** LTA does not perform or certify the required conformity assessment, issue a declaration, affix CE marking or complete registration on a provider's behalf. |
| Article 50 | Certain AI systems have transparency duties, including informing people when they interact with AI and marking/disclosing certain generated or manipulated content, subject to scope and exceptions. | Gateway integration may provide a point to apply metadata or policy checks. | **Gap.** No complete, tested disclosure/marking mechanism or provenance standard for generated content is established. Applicability must be assessed per Article 50 paragraph and system type. |
| Articles 72–73 | Providers of high-risk AI systems must operate post-market monitoring; serious-incident reporting duties apply to providers under the Regulation. | Audit events, SIEM export and operational telemetry can contribute signals. | **Partial.** No complete post-market monitoring plan, incident taxonomy, severity workflow, regulator/provider notification process, corrective-action tracking or reporting clock management is established. |
| Chapter V (GPAI), including Articles 53–55 | GPAI model providers have separate documentation, downstream information, copyright-policy and, for systemic-risk models, evaluation/mitigation obligations. | LTA can act as a downstream security gateway and preserve selected request/evaluation evidence. | **Not an LTA-only control / gap.** LTA is not thereby a GPAI model provider and cannot establish a model provider's compliance. Contractual information exchange and model documentation interfaces may support downstream customers. |

## 5. Product capabilities that are useful evidence—but not legal conclusions

The current repository documentation describes these useful technical foundations:

- **Security gateway:** fail-closed tenant authentication, RBAC, rate limiting, input normalization, prompt-injection/evasion controls, PII/secret redaction, output boundary checks and upstream isolation.
- **Audit integrity:** SHA-256 hash-chain verification, optional HMAC checkpoints, audit export and provenance binding.
- **Evidence engineering:** evidence records and offline verification concepts for claims, source provenance, rules, tests, counterexamples and conclusions.
- **Operational validation:** automated tests and a documented production smoke test. The README reports 9/9 smoke checks for the stated deployment and explicitly says this is not an AI Act conformity assessment.
- **Privacy-oriented design:** documented zero raw-prompt persistence. This needs customer-specific retention and legal analysis, not a blanket claim that all AI Act logging requirements are met.

The separate PR for Ed25519 signed evaluator execution receipts is **pending and unmerged** in the product baseline at the time of this mapping. If later merged, a valid signature would establish that an enrolled key signed a defined receipt; it would not by itself prove that the evaluator binary actually ran, that its host was uncompromised, that the evaluation was correct, or that a claim is true.

## 6. Priority product gaps and recommended delivery sequence

### P0 — Governance data model and system inventory
Create a tenant-scoped AI system register containing system identity, provider/deployer roles, intended purpose, model/provider dependencies, version, sector, geography, affected persons, Annex III use-case mapping, Article 6 classification rationale, applicable dates, owner and approval state. Preserve classification evidence and review history.

### P1 — Requirements and control registry
Create a versioned requirements registry keyed by Regulation, article, paragraph, annex, applicability condition, legal text version and effective date. Each requirement should link to one or more controls, accountable owner, implementation state, test, evidence artifacts, exceptions, review date and gap rationale. Do not collapse conditional legal duties into a single universal checklist.

### P2 — Lifecycle risk and impact workflows
Implement risk identification, likelihood/severity, affected groups, fundamental-rights and safety impacts, foreseeable misuse, mitigation, residual-risk approval, counterexamples and periodic reassessment. Add a distinct FRIA workflow for Article 27 cases; do not conflate FRIA with a general risk assessment.

### P3 — Technical documentation and evidence package
Generate a versioned evidence package for applicable Annex IV items, architecture, model/system versions, intended purpose, data governance evidence, evaluations, cybersecurity, known limitations, instructions for use, change history, monitoring plan and accountable approvals. Export verifiable evidence without overstating what a hash or signature proves.

### P4 — Human oversight and incident management
Add human reviewer assignment, competency/training references, review/override/disregard decisions, escalation, safe-stop integration where technically possible, serious-incident triage, provider/regulator notification support and corrective-action tracking.

### P5 — Continuous monitoring and change control
Add scheduled control re-evaluation, drift/performance signals, vulnerability and incident tracking, policy/model version change records, risk re-assessment triggers, evidence expiry and audit retention configuration. Ensure logs are complete enough for the intended legal purpose while minimizing personal data.

### P6 — Transparency and sector extensions
Implement configurable Article 50 disclosure/marking integration points and deployer instructions. Then add sector-specific mappings for finance, healthcare, education, employment, critical infrastructure and public services only where the relevant legal use cases and sector rules have been analysed.

## 7. Evidence quality rules

Every control claim displayed by LTA should include:

1. **Requirement:** exact legal provision and version, including paragraph/annex and applicability condition.
2. **Control:** the technical or organisational measure intended to address it.
3. **Owner and role:** provider, deployer, importer, distributor, customer, or LTA.
4. **Evidence:** source artifact, test, execution date, system/version, tenant and evidence digest.
5. **Result:** pass, fail, not tested, not applicable (with rationale), or inconclusive.
6. **Limitations:** what the evidence does not prove, known counterexamples and scope.
7. **Review:** approver, review date, next review/expiry and change trigger.

A cryptographic hash proves that the checked bytes match the bytes represented by the digest, subject to the integrity of the hash and verification process. A hash chain can make alteration detectable. A digital signature can bind a statement to a signing key. None of these mechanisms independently proves factual truth, legal applicability, completeness, system safety, fairness, accuracy, or conformity.

## 8. Release and assurance claims

Until the gaps above are addressed and independently assessed, use language such as:

- "Supports selected AI security, governance and evidence-management controls relevant to the EU AI Act."
- "Provides tamper-evident records and test evidence for configured controls."
- "Helps organisations assemble evidence for their own risk-management and compliance processes."

Do **not** use claims such as "EU AI Act compliant", "certified", "conformity assessed", "guarantees compliance", or "satisfies Articles 9–15" solely on the basis of LTA features, test results, or audit-chain verification.

## 9. Primary sources

The following official sources were consulted for this initial mapping. The consolidated text and implementation guidance can change; re-check them before each release and legal review.

- [Regulation (EU) 2024/1689 — consolidated text, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/1689)
- [Regulation (EU) 2026/1744 — Digital Omnibus on AI, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2026/1744/oj)
- [European Commission AI Act Service Desk — implementation timeline](https://ai-act-service-desk.ec.europa.eu/en/ai-act/timeline/timeline-implementation-eu-ai-act)
- [European Commission — Navigating the AI Act FAQs](https://digital-strategy.ec.europa.eu/en/faqs/navigating-ai-act)
- [European Commission — enforcement framework](https://digital-strategy.ec.europa.eu/en/policies/enforcement-ai-act)

---
**Review trigger:** Reassess this document when the Regulation or guidance changes, when LTA changes its intended purpose or deployment model, when a new policy/control is released, or when a customer deployment's classification or operator role changes.
