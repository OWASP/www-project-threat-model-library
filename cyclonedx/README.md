# CycloneDX 2.0 threat model profile

The CycloneDX 2.0 TM-BOM profile for OWASP Threat Model Library threat models: upstream CycloneDX
plus the minimum every good threat model needs. The legacy library format,
[`threat-model.schema.json`](../threat-model.schema.json), converts to it with no data loss. This
is a proposal. Examples: Husky AI, converted from the library, and LF AI & Data's code assistant
sub use cases 1a and 1b, from LF AI's own TM-BOMs.

| File | Purpose |
|------|---------|
| `cyclonedx-threat-model-2.0.schema.json` | Source schema. Edit this one. |
| `cyclonedx-threat-model-2.0-bundled.schema.json` | Generated, self-contained schema used for validation. |
| `build-schema.sh` | Regenerates the bundled schema from the pinned CycloneDX 2.0-dev commit. |
| `DECISIONS.md` | Why the profile looks the way it does, and the status of the work. |
| `husky-ai-threat-model-cyclonedx-2.0.json` | Example: [Husky AI](../threat-models/ai-ml-systems/husky-ai-threat-model.json), converted. |
| `lfai-code-assistant-1a-threat-model-cyclonedx-2.0.json`, `…-1b-…` | Examples: LF AI & Data's [code assistant](https://github.com/lfai/security-and-compliance/tree/main/subgroups/use-cases-and-threat-models/use_cases/code_assistant) sub use cases 1a (local agentic framework) and 1b (agentic SaaS), from LF AI's TM-BOMs of 19 November 2026 brought in line with this profile (decision 27). |
| [`../scripts/cyclonedx_convert.py`](../scripts/cyclonedx_convert.py) | Converts in both directions and checks round trips. |

## Source of the CycloneDX models

CycloneDX is the format of record: the profile is upstream CycloneDX 2.0 plus extra rules, and
library and LF AI & Data data are transformed into it, never the other way round. CycloneDX 2.0
is not released yet (`master` is 1.7), so the TM-BOM models come from the
[`2.0-dev`](https://github.com/CycloneDX/specification/tree/2.0-dev) branch, pinned at commit
`af522c0` (27 November 2026), which includes the library parity work (CycloneDX PR #1034). The
build uses CycloneDX's own bundler (`tools/src/main/js/bundler`). The SPDX, behaviour taxonomy and
cryptography definition schemas are bundled too, so no `$ref` points outside the file. To move to
a newer commit, change `SPEC_COMMIT` in `build-schema.sh` and run it; re-pin when 2.0 is released.

## Required elements

The profile is upstream CycloneDX 2.0 plus what every good threat model needs, and nothing else:

- exactly one blueprint with the system model: zones, actors, assets and flows;
- threats, each with a threat scenario that has an `event` (how it happens) and names its threat
  source, a `threatProfile` or an `actor`. The source need not be malicious: a careless insider, a
  supplier or a cloud provider are sources too;
- threats that name at least one modelled element they can affect (`affects`): see
  [Where a threat sits](#where-a-threat-sits);
- controls, each with a status, and each linked to at least one threat it addresses
  (`threat.mitigations`, or a `supports` relationship for a supporting control); a control in a
  risk's responses links to at least one of that risk's threats (decision 20).

Everything else is optional and follows upstream CycloneDX as is: refIds, scope, data stores and
data sets, flow encryption, weakness references, zone types, risks and damage scenarios. JSON
Schema can't check that a reference resolves or that each threat has exactly one scenario.
`scripts/validate_cyclonedx.py` also checks that each scenario's `affects` stays within its
threats' `affects`, and the control links above.

**refIds.** Any refId CycloneDX accepts is valid. We recommend the style of the CycloneDX 2.0
examples: lowercase `<kind>-<name>`, such as `zone-internal`, `asset-local-ide`, `threat-t01`.
Avoid colons, which read like URNs and package URLs.

**One file per threat model, with its own system model.** In CycloneDX a use case
(`definitions.useCases`) is a view inside one system model: the blueprint lists the assets and
flows each use case exercises. A threat model scoped to one use case still carries the system model
it needs. It may also link the system BOM it was sliced from, as provenance:
`externalReferences: [{"type": "bom", "url": "urn:cdx:<serial>/<version>"}]`.

**Legacy TML format.** `threat-model.schema.json` is legacy. Converting a TM-BOM back to it is best
effort: it needs the library's refId prefixes and every value the library format requires (scope
criticality, exposure and tier; threat profile attributes; control priority; a full risk rating),
and the converter stops with an error naming the first thing missing. The six library models
convert both ways unchanged.

## No data loss

`to_native(to_cyclonedx(doc)) == doc` holds for every native document, and CI checks it on every
library model. When a value has no lossless CycloneDX form, the converter stops with an error rather
than dropping it. The only such case is a trust boundary from a zone to itself, because CycloneDX
boundaries need two distinct zones.

```sh
python3 scripts/cyclonedx_convert.py check threat-models/*/*.json
python3 scripts/cyclonedx_convert.py to-cyclonedx threat-models/ai-ml-systems/husky-ai-threat-model.json
python3 scripts/cyclonedx_convert.py to-native cyclonedx/husky-ai-threat-model-cyclonedx-2.0.json
```

## Mapping

Native values go to a native CycloneDX field when one has the same meaning. When CycloneDX 2.0
has no equivalent, the value goes into a property named `org.owasp.threat-model-library.<name>`
on the closest owning object. "Property" in the table below means that fallback.

| Native | CycloneDX |
|--------|-----------|
| `$schema` | BOM property `source-schema` |
| `version` | `blueprints[0].metadata.ordinalVersion` |
| `scope.title`, `scope.description` | `blueprints[0].scope.name`, `.description` (title also used as blueprint `name`) |
| `scope.business_criticality`, `exposure`, `tier`, `data_sensitivity[]` | scope properties `business-criticality`, `exposure`, `tier`, one `data-sensitivity` per value |
| `description` | `blueprints[0].description` |
| `frozen` | `blueprints[0].metadata.frozen` |
| `reviewed_at` | `metadata.reviewDate` (a date becomes midnight UTC; the original is kept in property `reviewed-at`) |
| `released_at` | `metadata.validityPeriod.start` (a date becomes midnight UTC; the original is kept in property `released-at`) |
| `product_release_date` | blueprint property `product-release-date` |
| `repo_link`, `release_docs_link` | blueprint `externalReferences` of type `vcs`, `release-notes` |
| `diagrams[]` | `visualizations[]`: `title`→`name`, `link`→`url`, `source`→`attachment.content`, `type`→`attachment.mediaType` (`text/vnd.graphviz`, `text/vnd.mermaid`, `text/vnd.plantuml`, `image/svg+xml`) |
| `trust_zones[]` | `zones[]` of type `trust`, refId `zone-<name>` |
| `trust_boundaries[]` | `boundaries[]` of type `trust`, refId `bnd-<a>-<b>`; methods → `crossingRequirements`; token and logout flags → `sessionManagement` |
| `actors[]` | `actors[]`; `type` → `party` (persona archetype, or `system` for `system`); `title` → property `title`; `permissions` → `permissions[0]` |
| `components[]` | `assets[]` of type `component`; `repo_link` → `vcs` external reference; `parent_component` → `relationships[].contains` |
| `data_stores[]` | `dataStores[]`; `sql`→`relational`, `key_value`→`key-value`, `time_series`→`time-series` |
| `data_sets[]` | `dataSets[]`; `data_sensitivity` → a `data-sensitivity` data profile's `informationTypes`; `access_control_methods` → `authorization` |
| `data_flows[]` | `flows[]` of type `data`; `has_sensitive_data` → a `sensitive-data` data profile classified `confidential` |
| `assumptions[]` | `assumptions[]`; `confirmed`/`unconfirmed`/`rejected` → `verified`/`unverified`/`invalid`; one topic → `topic`, otherwise blueprint property `assumption-topics` |
| `threat_personas[]` | `profiles.threatProfiles[]`; `skill_level` → `skillSet[0]` (plus a derived `sophistication`); `is_person`, `access_level`, `malicious_intent`, `applicability_to_org` → properties |
| `threats[]` | `threats.threats[]` plus one `threats.threatScenarios[]` entry each, which holds `event` and `threat_persona` (`threatProfile`) |
| `threats[].sources` | `origin` (NIST SP 800-30: `adversarial`, `accidental`, `structural`, `environmental`); more or fewer than one source → property `sources` |
| `threats[].attack_mechanisms` | `threats.attackPatterns[]` (`capecId`, `name`), referenced by refId |
| `threats[].weaknesses` | `weaknesses[]`: `cwe_id` → `identifiers[{"scheme": "cwe", "value": "CWE-<id>"}]`, `cwe_title` → `name` |
| `threats[].components_affected` | `affects`: `asset-<name>` for a component, `store-<name>` for a data store |
| `controls[]` | `controls[]`; `trust_boundary` → `appliesTo`; `priority` → property; `threats` → a blueprint relationship `{"ref": "control-…", "custom": [{"type": "mitigates", "targets": ["threat-…"]}]}` in native order, mirrored as each threat's `mitigations` |
| `controls[].status` | `active`→`implemented`, `suggested`→`recommended`, `under_review`→`proposed`, `scheduled`→`planned`, `retired`→`decommissioned`, `wont_do`→`rejected`, `approved`→`approved`, `assumed`→custom `assumed` |
| `risks[]` | `risks.risks[]`; `description` → `statement`; `threats` → `relatedThreats`; likelihood, impact, `impact_description`, score and level → `inherentRisk` (one entry in `impacts`) with methodology `qualitative-matrix` |
| `risks[].level` | `riskScore.level`; `very_low` and `very_high` have no CycloneDX level of their own, so they are also kept in property `risk-level` |
| `extensions` | BOM `ext:<domain>:<path>` keys, or property `extension` for values CycloneDX extensions cannot hold |

CycloneDX lists must not contain duplicates. When a native list does, the CycloneDX field gets the
de-duplicated list and the exact original goes into a property named after the native field.

## Beyond the library format

The profile also accepts CycloneDX elements the library format has no field for, added so that LF
AI & Data's threat models fit without loss (decision 18 in [`DECISIONS.md`](DECISIONS.md)). All are
optional, and a document using them is CycloneDX only: the converter refuses to convert it back.

| Element | CycloneDX home |
|---|---|
| Use cases and sub use cases | `definitions.useCases`, referenced from `blueprint.useCases` |
| Control, process and other flow types | `flows[].type`, with `sequence`, `synchronous`, `protocols` |
| Agents, models, MCP servers, data assets | asset `type`, or `componentRef` to a component in `definitions.components` (zone always required) |
| Structural relationships | `relationships` (`aggregates`, `composes`, `contains`, …) |
| Controls placed on components; supporting controls | `control.appliesTo`; custom `supports` relationship |
| STRIDE, MAESTRO | `threat.categories` |
| MITRE ATLAS and ATT&CK | `ap-atlas-…` / `ap-attack-…` attack patterns with `techniques` |
| OWASP Top 10 family (Web, API, LLM, Agentic) | weakness categories with a custom taxonomy: see below |
| IBM AI Risk Atlas, DASF | `documentation` external references on the threat |
| NIST SP 800-53, CSA AICM | `definitions.standards`, linked by `control.satisfies` |
| Who, harm, NIST SP 800-30 | `threatScenario.actor`, `threatScenario.event`; harm as a damage scenario in `risks.damageScenarios`, linked from `threatScenario.damageScenarios` (optional); justifications as `annotations` |
| AI-specific flag, technology layer | threat properties `ai-specific`, `threat-layer` |
| Threat severity (OWASP Threat Severity Chart) | threat property `severity`: `critical`, `important`, `moderate`, `low` (at most one) |
| Attack paths, review notes | `threats.attackPaths`, `annotations` |
| Risk treatment | `risks.risks[].responses[]`: see below |

### Where a threat sits

A threat must name what it can affect. The other targets are optional (decision 29).

| What | CycloneDX field | Required |
|---|---|---|
| What the threat can affect, in any scenario | `threat.affects`: any modelled element; a threat to the whole system names its zones | Yes, at least one |
| What one scenario affects, when scenarios differ | `threatScenario.affects`, within its threats' `affects` | No |
| Where an attacker step lands | `attackPath.steps[].destination`, one per step | No |
| Who or what is harmed, parties included | `damageScenario.affects` | No |
| What a risk concerns | `risk.affects` | No |

There's one list, not one per kind of element, because the refId prefix (`asset-`, `store-`,
`flow-`, `zone-`) says what each entry is.

### OWASP Top 10 mappings

Record a Top 10 entry as a weakness on the threat, classified in a custom taxonomy, alongside the
threat's CWEs:

```json
{ "name": "Prompt Injection",
  "categories": [{ "taxonomy": { "name": "OWASP Top 10 for LLM Applications",
                                 "url": "https://genai.owasp.org/llm-top-10/" },
                   "category": "LLM01:2025" }] }
```

For these taxonomy names the schema checks that the category is the official ID, edition included:

| LF AI catalogue key | `taxonomy.name` | ID format |
|---|---|---|
| `owasp-top10-web` | OWASP Top 10 | `A01:2025` |
| `owasp-api-top10` | OWASP API Security Top 10 | `API1:2023` |
| `owasp-llm-top10` | OWASP Top 10 for LLM Applications | `LLM01:2025` |
| `owasp-agentic-top10` | OWASP Top 10 for Agentic Applications | `ASI01:2026` |

The OWASP MCP Top 10 is added once its licence is settled.

### Direct and supporting controls

Whether a control is a direct mitigation or a supporting control depends on the threat: MFA is
direct for a stolen password and supporting for insider misuse. So the tier is recorded per link:

- `threat.mitigations` lists the controls that directly mitigate the threat (upstream CycloneDX);
- a supporting control has a custom `supports` relationship to the threat:
  `{"ref": "control-mfa", "custom": [{"type": "supports", "targets": ["threat-t2"]}]}`,
  and is not listed in that threat's `mitigations`.

A control may be direct for one threat and supporting for another. `supports` is interim until
CycloneDX has a native way to qualify a mitigation (working group item 11).

### NIST SP 800-30

| NIST SP 800-30 | CycloneDX home |
|---|---|
| Threat source (e.g. "TS-ADV-01 Adversarial - Individual - Outsider") | the scenario's `threatProfile` or `actor`, named after the source, plus `threat.origin` (`adversarial`, `accidental`, `structural`, `environmental`) |
| Threat event | `threatScenario.event` |
| Adverse impact (e.g. "AI-AST-06 HARM TO ASSETS - Loss of intellectual property") | a custom impact category on the damage scenario: `impacts[].categories[{"name": "AI-AST-06 HARM TO ASSETS - Loss of intellectual property"}]` |
| Predisposing condition | a weakness classified in the predefined `nist-sp-800-30` taxonomy |

### Risk treatment

Record what was decided about a risk on the risk's responses, not on the threat. All optional.

| What | CycloneDX field |
|---|---|
| Treatment (mitigate, accept, transfer, avoid) | `responses[].strategy`: `reduce`, `accept`, `share`, `avoid` |
| Controls chosen for the risk | `responses[].controls` (refIds of controls); each must also link to at least one of the risk's `relatedThreats` (`mitigates` or `supports`), because a risk can aggregate several threats (decision 20) |
| Priority, owner, due date of the treatment | `responses[].priority`, `.owner`, `.targetDate` |
| Where the risk is in the process | `risks[].status`: `identified`, `assessed`, `treated`, `monitored`, `retired` (acceptance is a `strategy`, not a status) |
| Who owns the risk | `risks[].owner` |

The likelihood that a threat harms this organisation belongs to the risk, paired with impact for a
given business context (`inherentRisk`, `residualRisk`, `targetRisk`). A threat scenario may carry
an optional attack feasibility in `threatScenario.likelihood`: how hard the attack is, whatever
the business (decision 30). For a rating of the threat by its nature, use the `severity` property
(decision 21).

### Attack feasibility and C/I/A impact

Both are optional (decision 30).

| What | CycloneDX field | Required |
|---|---|---|
| Attack feasibility | `threatScenario.likelihood.level` (`very-low` … `certain`), with an optional `rationale` | No |
| Detail behind the feasibility | `threatScenario.exploitability`: `complexity`, `skillRequired`, `automatable` | No |
| Confidentiality, integrity or availability impact | `risks.damageScenarios[].impacts[]`: one entry per attribute, with `level` (`negligible` … `catastrophic`) and `riskAttributes` | No; any subset may be rated |
| The link from a scenario to its damage | `threatScenario.damageScenarios` | No |

```json
{
  "threats": {
    "threatScenarios": [{
      "refId": "ts-credential-stuffing",
      "name": "Credential stuffing",
      "event": "Automated login attempts with leaked credentials",
      "threats": ["threat-credential-stuffing"],
      "threatProfile": "tp-external-attacker",
      "likelihood": { "level": "high", "rationale": "Public login API; credential lists are freely available" },
      "damageScenarios": ["ds-account-takeover"]
    }]
  },
  "risks": {
    "damageScenarios": [{
      "refId": "ds-account-takeover",
      "name": "Customer accounts taken over",
      "impacts": [
        { "level": "major", "riskAttributes": ["confidentiality"] },
        { "level": "moderate", "riskAttributes": ["integrity"] },
        { "level": "low", "riskAttributes": ["availability"] }
      ]
    }]
  }
}
```

C/I/A are risk attributes in CycloneDX, not impact categories, so use `riskAttributes`, not
`categories`. `threatScenario.riskAttributes` may also record which attributes a scenario
compromises.

### Methods beyond STRIDE

Upstream CycloneDX has primitives that other threat modelling methods depend on. All are optional
and need no profile change; record them here so tools converge.

| Primitive | CycloneDX home | Used by |
|---|---|---|
| Business objectives | `definitions.businessObjectives`; `threat.relatedBusinessObjectives`, `risk.relatedBusinessObjectives` | PASTA (starts from objectives, measures impact against them), OCTAVE Allegro, Trike |
| Requirements and standards | `definitions.requirements`, `definitions.standards`; `blueprint.requirements`, `control.satisfies`, `risk.relatedRequirements` | MAESTRO security and compliance layer; NIST SP 800-53, CSA AICM |
| Behaviours | `blueprint.behaviors`; `threat.behaviors` | MAESTRO agent layers |
| Damage scenarios | `risks.damageScenarios`; `threatScenario.damageScenarios`, `risk.relatedDamageScenarios` | ISO/SAE 21434 TARA |

### Versions of a threat model

To record a threat model that is revisited over time (per release, per review):

- keep `serialNumber` the same for the life of the model;
- increment the top-level `version` for each revision; each version is complete, not a diff, and
  threats keep their `refId` across versions;
- link the previous version with a BOM-Link:
  `externalReferences: [{"type": "bom", "url": "urn:cdx:<serial>/<version - 1>"}]`;
- record who reviewed and approved each version, and when, in the blueprint's `metadata`:
  `reviewer`, `reviewDate`, `approver`, `approvalDate` (decision 31).

Library models have no serial number of their own; the converter derives one from the content, so
it changes when the content does. A tool that keeps versions supplies its own serial number.
