# CycloneDX profile decision log

Decisions taken while building the CycloneDX 2.0 profile for the OWASP Threat Model Library.
Newest status first, then decisions in the order they were made.

## Status (2026-11-29)

- **Controls link to threats (2026-12-13):** every control names a threat it addresses, and a
  risk's response controls link to that risk's threats (decision 20, revised).
- **Review sessions (2026-12-13):** no longer recorded as risk assessments; each version's review
  goes in the blueprint metadata (decision 31).
- **Attack feasibility and C/I/A impact (2026-12-13):** documented as optional (decision 30).
- **Threat targets required (2026-12-13):** `threat.affects` is required (decision 29). Husky AI
  and HashiCorp Vault had no targets on their 17 threats; targets were added for the model owners
  to review.
- **Moved to upstream (2026-11-29):** the profile is now built from upstream CycloneDX `2.0-dev`
  (decision 19). Both examples and all six library models validate against it, and the six still
  convert back unchanged.

- **For discussion:** the pull request that adds this profile is opened to discuss the schema, not
  to merge it as final. Nothing here is agreed yet.
- **Done:** two examples.
  - [Husky AI](husky-ai-threat-model-cyclonedx-2.0.json), converted from
    [`threat-models/ai-ml-systems/husky-ai-threat-model.json`](../threat-models/ai-ml-systems/husky-ai-threat-model.json).
    It validates against the profile and converts back to the original exactly.
  - LF AI & Data code assistant, sub use cases [1a](lfai-code-assistant-1a-threat-model-cyclonedx-2.0.json)
    and [1b](lfai-code-assistant-1b-threat-model-cyclonedx-2.0.json), from LF AI's own TM-BOMs
    (decision 27). They replace the October example built from LF AI's spreadsheet.
- **On hold:** the other library models. They will be converted once the schema is agreed.
  All six already convert without loss; CI checks this on every pull request.
- **Open:** CycloneDX gaps raised with the CycloneDX working group (see the end of this file).

## Decisions

### 1. Build from upstream CycloneDX 2.0-dev

The CycloneDX models come from
[`CycloneDX/specification`](https://github.com/CycloneDX/specification), branch `2.0-dev`, commit
`af522c0` (27 November 2026), pinned in `build-schema.sh`. CycloneDX 2.0 is not released and
`master` (1.7) has no TM-BOM, so `2.0-dev` is the current reference. It includes the library parity
work (PR #1034, approved by TC54). Until 2026-11-29 the profile was built from the fork
`P3tra-WP/specification` at `7973584` (16 September 2026); see decision 19.

### 2. Bundle with CycloneDX's own bundler, and make the bundle self-contained

The schema is bundled with CycloneDX's `tools/src/main/js/bundler`, so it matches how CycloneDX
builds its own schemas. The SPDX, behaviour taxonomy and cryptography definition schemas are
bundled in as well, and the build fails if any `$ref` is left external. The bundler targets
Node.js 24.2+; `build-schema.sh` calls its exported `main()` with a `RegExp.escape` polyfill so
Node.js 22 works too. Running `build-schema.sh` again gives a byte-identical file.

### 3. One schema, one folder

Everything lives in `cyclonedx/`: the source schema (the file to edit), one bundled schema, the
build script and the example. The earlier root-level bundle, both minified bundles and the old
`cyclonedx-threat-models/` folder were removed.

### 4. The profile is prescriptive

The profile is CycloneDX 2.0 plus rules that require everything `threat-model.schema.json`
requires. A document missing any library-required element is rejected. This was tested by
removing each required element from Husky AI in turn (24 cases), and all 24 were rejected.
Specifically:

- exactly one blueprint;
- enums limited to the values the mapping uses;
- `refId`s in the form `<prefix>-<symbolic-name>`, so references always convert back (see the
  refId naming entry under decision 18);
- required library properties enforced, with their allowed values.

JSON Schema cannot check that a reference resolves, or that each threat has exactly one scenario;
the converter checks those.

### 5. No data loss, and loud failure otherwise

Each library field goes to a native CycloneDX field when one has the same meaning. Otherwise it
goes to a property named `org.owasp.threat-model-library.<name>` on the closest owning object.
`scripts/cyclonedx_convert.py check` proves that converting to CycloneDX and back returns the
original document exactly. During development, fixtures covering every field and every enum value
of the library schema were also checked.

If a value cannot be represented without loss, the converter stops with an error rather than
dropping it. The only such case is a trust boundary from a zone to itself, because CycloneDX
boundaries need two distinct zones.

### 6. Stay valid CycloneDX; don't patch the models in the profile

Where CycloneDX has no field, we use a property rather than extend a CycloneDX model inside the
profile. Extending a model would make our documents invalid for every other CycloneDX tool. For
example, `scope.tier` would be neater, but `blueprint.scope` does not allow extra fields.

### 7. Duplicate list entries are kept exactly

CycloneDX lists must not contain duplicates. When a library list does, the CycloneDX field gets
the de-duplicated list and the exact original goes into a property. Husky AI has one such case: a
trust boundary that lists `password` twice.

### 8. CWE titles ride on a link to the CWE page (superseded by decision 19)

A CycloneDX `weakness` holds either a `cweId` or a `name`, never both, and CycloneDX 1.7 stored
CWEs as bare integers. Each CWE title therefore goes on the threat as a `documentation` external
reference to `https://cwe.mitre.org/data/definitions/<id>.html`, with the title in `comment`. This
also gives CycloneDX readers a working link. We decided not to change the `weakness` model in the
fork; the gap is raised with the CycloneDX working group instead.

### 9. Release and review dates use blueprint metadata

`reviewed_at` goes to `metadata.reviewDate`, and `released_at` to `metadata.validityPeriod.start`
("when the blueprint becomes valid"). CycloneDX needs a full date-time, so a plain date becomes
midnight UTC and the original date is kept in a property. `product_release_date` stays a property,
because release notes would need an invented `type`.

### 10. Controls link to threats with a `mitigates` relationship

A CycloneDX control has no field for the threats it mitigates. Each control's threats are recorded
as a blueprint relationship from the control:

```json
{ "ref": "control-<name>", "custom": [{ "type": "mitigates", "targets": ["threat-<name>"] }] }
```

This keeps the link readable from the control and in native order. Each threat also lists its
controls in `threat.mitigations`, the direction CycloneDX uses throughout its threat model.
Alternatives considered and rejected:

- **`control.appliesTo`:** defined as the elements a control protects, which a threat is not.
- **`riskResponse.addresses`:** responses only exist inside a risk, and library controls are not
  linked to risks.
- **A `bom-link` external reference:** meant for outside documents, with no fitting type.

### 11. Components are blueprint assets

Library components become blueprint `assets` of type `component`, not top-level CycloneDX
`components`. A top-level component requires a `type` (application, service, …) that the library
does not record, so we would have had to invent one. Parent components become `contains`
relationships.

### 12. Threats are split into a threat and a scenario

Following the parity commit, each library threat becomes a CycloneDX threat plus one threat scenario. The
scenario holds the triggering `event` and the threat persona (`threatProfile`). Threat sources map
one-to-one to `origin`, using the NIST SP 800-30 types.

### 13. Risks become inherent risk ratings

Likelihood, impact, impact description, score and level become `inherentRisk`, with methodology
`qualitative-matrix`. CycloneDX has five risk levels to the library's six, so `very_low` and
`very_high` are also kept in a property.

### 14. Values with no CycloneDX field are properties

| Library field | Why there is no CycloneDX field |
|---|---|
| Scope criticality, exposure, tier, data sensitivity | `blueprint.scope` allows no extra fields; criticality exists only per asset |
| Actor title | A persona-type party has no name |
| Persona `is_person`, `access_level`, `malicious_intent`, `applicability_to_org` | Threat profiles have no fields for these attacker attributes |
| Control priority | Priority only exists on risk responses |
| `product_release_date`, `$schema` | No equivalent |

### 15. A few values are added for CycloneDX readers

These are derived or required by CycloneDX, and they are ignored when converting back:

- an attacker `sophistication` derived from skill level;
- a scenario `accessLevel` derived from the persona;
- diagram type `architecture`;
- model types `architecture` and `data-flow`;
- zone and boundary type `trust`;
- the converter as the producing tool in `metadata.tools`.

### 16. Husky AI replaces the hand-made example

The earlier hand-made Husky AI CycloneDX file was removed. It was missing control priorities,
scenario events, actor names, risk ratings and the scope classification, and it fails the
prescriptive profile. The converted file replaces it.

### 17. Fixtures are not committed

The coverage fixtures were used during development but are not kept in the branch, to keep it
small while the schema is under discussion. CI runs the round-trip check on the six library
models.

### 18. The profile must also hold LF AI & Data threat models without loss

The LF AI & Data Use Cases and Threat Modeling subgroup models AI systems (first use case: the
code assistant) in CycloneDX, and plans to publish them in this library. Each LF AI element was
tested against the profile; gaps are being worked through one at a time.

- **Use cases:** already supported and optional (`definitions.useCases`, referenced from
  `blueprint.useCases`). No change.
- **Flows (2026-10-13):** flows may be any CycloneDX flow type (`control`, `process`, `event`, …),
  with `sequence`, `synchronous` and `protocols`. `encrypted` is required only on `data` flows,
  which are the library's data flows. Converting a non-data flow back to the library format stops
  with an error, because the library format only has data flows.
- **Relationships (2026-10-13):** every predefined CycloneDX relationship kind (`aggregates`,
  `associates`, `composes`, `contains`, `dependsOn`, `generalizes`, `realizes`, `serves`) is
  allowed between any modelled elements, referenced by refId. LF AI uses `aggregates` for
  zone membership and `composes` for an agentic framework's parts. The only custom kind is a
  control's `mitigates` link. Converting back keeps component-contains-component as
  `parent_component`; any other relationship stops with an error.
- **Assets (2026-10-13):** an asset may be of any CycloneDX asset type (`component`, `agent`,
  `model`, `tool`, `data`, …) with a name and description, or may reference a BOM component through
  `componentRef` (for example an ML model with its model card). **Every asset must name its trust
  zone**, in both forms. LF AI information assets (developer identity, session tokens, codebase
  clone) are `data` assets, placed in their component with a `contains` relationship. Library
  components have no type, so converting back stops with an error for any asset that isn't
  `type: component`; LF AI documents therefore live in CycloneDX only.
- **Where controls apply (2026-10-13):** `control.appliesTo` accepts any modelled element (assets,
  zones, flows, data stores, data sets, trust boundaries), and several of them, so LF AI controls
  can sit on the components they protect. A control without `appliesTo` applies to the whole system
  (LF AI's universal controls). Converting back only accepts a single trust boundary, which is all
  a library control can hold; anything else stops with an error. Before this change the converter
  skipped other targets without saying so; that is fixed.
- **Where threats sit (2026-10-13):** `threat.affects` (`affectedAssets` before decision 19) accepts any modelled element (assets
  of any type, flows, data stores, data sets, zones), so LF AI threats located on a flow ("between
  the assistant plugin and the backend") or a data asset fit. Converting back accepts components
  only, as the library's `components_affected` does; anything else stops with an error.
- **MITRE ATLAS and ATT&CK (2026-10-13):** an attack pattern is CAPEC (`ap-capec-<id>`, with a
  `capecId`), MITRE ATLAS (`ap-atlas-<id>`, e.g. `ap-atlas-aml-t0051-001`) or MITRE ATT&CK
  (`ap-attack-<id>`, e.g. `ap-attack-t1195-002`). ATLAS and ATT&CK patterns have no `capecId`, keep
  the exact MITRE ID (`AML.T0051.001`) in the fork's existing `techniques` field, each entry with
  an `id` or a `tactic` (tactic only covers mappings such as the clinician scribe's `TA0029`).
  Threats can reference all three. Converting back stops with an error for ATLAS and ATT&CK, as
  library attack mechanisms are CAPEC only.
- **Diagram formats (2026-10-13):** diagrams may also be draw.io (`application/vnd.jgraph.mxfile`)
  or PNG (`image/png`, which must be base64-encoded). **The diagram source stays required**: a
  diagram kept elsewhere, such as LF AI's Mural data flow diagram, must be exported and embedded; a
  link may sit alongside it. Converting back stops with an error for draw.io and PNG, which the
  library format does not list.
- **Actor zone and title (2026-10-13):** no change; **every actor must name its trust zone and
  have a title**, as library actors do. LF AI's agent actors (a `system` party of kind `agent`,
  already accepted) lack both in their JSON, but `definition.md` gives each actor a name and a
  location, so this is missing data for LF AI to add, not data loss.
- **Threat persona attributes (2026-10-13):** `skillSet` and `applicability-to-org` are
  **optional**; `is-person`, `access-level` and `malicious-intent` stay required. LF AI's attacker
  types (External Attacker, Malicious Insider, Careless Insider, Vendor Employee, Vendor) imply the
  three required ones but record no skill level or applicability. Library models keep both, so they
  still round-trip; a document without them cannot convert back, and the converter says so.
- **Scenario event (2026-10-13):** no change; **every scenario keeps a required `event`**. 24 of
  LF AI's 51 threats (T08, T10–T29, T44–T46) have a blank Action column, but each has a threat
  statement containing the action and a NIST SP 800-30 threat event, so LF AI fills `event` from
  those. Missing data to add, not data loss.
- **refId naming (2026-10-13):** refIds (`bom-ref`s before decision 19) follow the style of the CycloneDX examples in the fork
  (`zone-dmz`, `df-login`, `act-customer`): lowercase, `<prefix>-<symbolic-name>`. This replaces the
  earlier `<kind>:<name>` colon style. Prefixes: `zone`, `bnd` (trust boundary), `act` (actor),
  `asset`, `store` (data store), `dataset`, `flow`, `asm` (assumption), `tp` (threat persona),
  `threat`, `ts` (scenario), `ap-capec` / `ap-atlas` / `ap-attack` (attack patterns), `control`,
  `risk`, `uc` (use case). No prefix starts another, so a reference's kind can always be read back.
  IDs are lowercase: LF AI's `T01` becomes `threat-t01`, with "T01" kept in the threat's name if
  wanted. Sub use cases need no ID segment, because each use case already lists its flows; LF AI's
  `flow:1a:agent-authenticates` becomes `flow-1a-agent-authenticates`. Because zone names contain
  hyphens, a trust boundary's zones are read from the boundary itself, not its refId; a control
  naming an undeclared zone pair keeps that pair in a property.
- **Zone types (2026-10-13):** no change; zones stay `type: trust`. LF AI's Internal, External SaaS
  and External Cloud zones are trust zones.
- **NIST SP 800-30 (2026-10-13):** no new fields. LF AI's NIST threat events go in `scenario.event`
  (one string, so a threat with two NIST events writes both into it). The NIST threat source is
  covered by `threat.origin` (adversarial, accidental, structural, environmental) plus the threat
  persona's `is-person` (individual or organisation), `access-level` (outsider, insider, privileged)
  and `malicious-intent`; the exact NIST label, such as "Supplier", can go in the persona's name or
  description. The AI-generated source, event and impact justifications become `annotations` on the
  threat, with the AI tool as annotator. NIST adverse impacts are handled with scenario impact.
- **Scenario impact (2026-10-13, superseded by decision 19):** no schema change; use CycloneDX's native `scenario.impact`.
  LF AI's impact text goes in `impact.description` and each NIST adverse impact in
  `impact.categories` as a custom `{"name": "HARM TO ASSETS - Loss of intellectual property"}`.
  CycloneDX requires an impact `level` (negligible, low, moderate, major, catastrophic), so **LF AI
  rates each impact**. Optional, since library models have no scenario impact.
- **Converting back refuses what it cannot hold (2026-10-13):** converting a CycloneDX document back
  to the library format used to read only the fields the library has and ignore the rest, so use
  cases, annotations, scenario impact, STRIDE categories, attack paths and similar CycloneDX-only
  data were silently dropped. Now the converter rebuilds the CycloneDX document from its result and
  stops if anything differs, naming the first field that would be lost (for example
  `$.threats.scenarios[0].impact: missing after round trip`). Only `serialNumber` is ignored,
  because it is derived from the content. Library models still convert back unchanged.
- **AI framework mappings (2026-10-13):** no schema change. OWASP Top 10 for LLM Applications, IBM
  AI Risk Atlas and Databricks DASF 2.0 mappings go on the threat as `documentation` external
  references to the framework's page, the same pattern as CWE titles, with the comment written as
  `<framework> <id>: <name>`, for example `OWASP LLM01:2025 Prompt Injection`,
  `IBM AI Risk Atlas: Data poisoning`, `DASF 2.0: Data Poisoning`. `threat.categories` cannot be
  used because CycloneDX fixes its taxonomies to STRIDE, LINDDUN, MAESTRO and MITRE-ATTACK; and
  standards cannot be linked from a threat, only from a risk.
- **AI-specific flag (2026-10-13):** an optional threat property
  `org.owasp.threat-model-library.ai-specific`, at most one, valued `yes`, `no` or `partly`. LF AI
  uses it to decide whether a threat also gets a CSA AICM control mapping. Their mixed answers
  ("Y – some of it is agent autonomy, N – some is access control") are `partly`; the reasoning goes
  in an annotation on the threat; unsure or blank answers get no property. Deriving the flag from
  ATLAS, OWASP LLM or MAESTRO mappings was rejected, because it contradicts LF AI's own answers.
- **Control tier (2026-10-13):** a control's relationship to threats may use an **optional** second
  custom type, `supports`, alongside `mitigates`: `mitigates` is a direct mitigation (LF AI's
  "Tier 1 – Direct Mitigations") and `supports` a supporting control ("Tier 2 – Supporting
  Controls"). Each type at most once per control, both pointing only at threats. The tier belongs to
  the link, not the control: 14 of the 52 NIST controls LF AI maps are Tier 1 for one threat and
  Tier 2 for another. Nobody has to use `supports`; library models only use `mitigates`. A name
  mentioning risk was rejected because the library does not tie controls to risks. Converting back
  stops with an error for `supports`, as library controls have no tier.
- **Threat layer (2026-10-13):** two kinds of layer, two places.
  - AI system layers (clinician scribe: Model, DataOps, Agent, Deployment, Governance) use
    CycloneDX's native MAESTRO categories in `threat.categories`: `foundation-models`,
    `data-operations`, `agent-frameworks`, `deployment-and-infrastructure`,
    `security-and-compliance`. No schema change.
  - Technology layers (code assistant and chatbot: AI, Application, Platform, Network) use an
    optional, repeatable threat property `org.owasp.threat-model-library.threat-layer`, limited to
    LF AI's layer stack: `ai`, `application`, `platform`, `os-firmware`, `data`, `network`,
    `infrastructure`. A multi-layer threat ("AI / platform") gets one entry per layer. Mapping these
    to MAESTRO was rejected because four of them would merge into `deployment-and-infrastructure`
    and `application` has no MAESTRO equivalent. The layer stack is still a work in progress at
    LF AI, so this list is updated when they finalise it.
- **Attack path steps (2026-10-13):** a step's `source` and `destination` must be references to
  modelled elements (`<prefix>-<name>`), as CycloneDX defines them. LF AI's FromWhere / ToWhere
  values map here; a place that is not modelled (such as "a pastebin or forum post") either becomes
  an asset or actor, or goes in the step's `description`. Nothing is lost, but free text is no
  longer accepted where CycloneDX expects a reference.
- **Code assistant example (2026-10-13, replaced by decision 27):** `lfai-code-assistant-threat-model-cyclonedx-2.0.json`
  models LF AI's code assistant from their sources: 51 threats with scenarios, 36 flows, 3 use cases,
  35 assets (LF AI's components plus information assets A01–A14), 78 controls (52 NIST SP 800-53,
  linked by `mitigates`/`supports` from LF AI's tiers, satisfying NIST and CSA AICM requirements,
  plus C01–C26), STRIDE, CAPEC, CWE, ATLAS and OWASP LLM mappings. LF AI's working text (AI-generated
  CAPEC suggestions, mapping rationales, NIST justifications, notes) is kept verbatim as annotations.
  **Assumed, for LF AI to review** (each marked by an annotation):
  - scope: criticality `high`, data sensitivity intellectual property and credentials, exposure
    `internal`, tier `business_critical`; version `0.1`;
  - control status `recommended`; priority `high` for Tier 1 NIST controls, otherwise `medium`;
  - `encrypted` on the 12 data flows (in-workstation `false`, network `true`);
  - impact level on every scenario (`major` where operations are harmed, otherwise `moderate`);
  - attacker type attributes, and the attacker type of 9 threats whose Actor is blank (from their
    NIST threat source);
  - trust boundaries between Internal and each external zone;
  - the spreadsheet's and tables' "Located In" names, from an older diagram, mapped onto
    `definition.md`'s components.
  Not carried over: LF AI's three `actor:` entries in `components` (they duplicate the actors), and
  7 flows the top-level use case lists but `definition.md` never defines (recorded in an annotation).
  The second T33 becomes `threat-t33b`.
- **Review complete (2026-10-13):** every element of the LF AI code assistant use case (spreadsheet,
  `definition.md`, asset/control/threat tables) and of the chatbot and clinician scribe tables now
  has a home in the schema. The only LF AI data still needing their input is data they have not
  recorded yet: actor titles and zones, scenario events for 24 threats, and impact ratings.

### 19. Move to upstream CycloneDX 2.0-dev (2026-11-29)

CycloneDX is the format of record: library and LF AI data are transformed into upstream CycloneDX,
and the profile only adds rules on top. The fork snapshot predated two upstream changes: the
5 October alignment of the threat and risk models with ISO 31000, ISO/SAE 21434 and ISO 26262, and
the rename of `bom-ref` to `refId`. The profile, converter and examples now follow upstream:

| Fork snapshot | Upstream 2.0-dev |
|---|---|
| `bom-ref` | `refId` |
| `threats.scenarios` | `threats.threatScenarios` |
| `threat.affectedAssets` | `threat.affects` |
| top-level `components` | `inventories`; reusable declarations (targets of `componentRef`) in `definitions.components` |
| `inherentRisk.impact` | `inherentRisk.impacts[]` (library risks have exactly one) |
| `weakness.cweId`, title on a CWE link | `weakness.identifiers[{"scheme": "cwe", "value": "CWE-<id>"}]` and `weakness.name` |
| `scenario.impact` | a damage scenario in `risks.damageScenarios`, linked from `threatScenario.damageScenarios` |

- **Weaknesses:** a weakness now holds a CWE identifier and its title together, so decision 8's
  CWE documentation links are gone. Converting back needs exactly one CWE identifier per weakness.
- **Harm:** upstream splits a threat into a threat scenario (how, and how likely), a damage scenario
  (the harm) and a risk (the two paired and rated). A threat scenario may link to zero or more damage
  scenarios. LF AI's 51 scenario impacts became 51 damage scenarios (`ds-<name>`), each linked from
  its threat scenario, with level, text and NIST adverse impact categories unchanged. Library models
  have no scenario harm, so they are unaffected; their risk impact stays on the risk.
- **Risk data is optional:** the `risks` section may hold only damage scenarios; a risk, when
  present, still needs the full inherent rating.
- **Build:** see decisions 1 and 2.

### 20. Conventions for risk treatment and versions; no threat likelihood (2026-11-29, revised 2026-12-13)

From Sammy's review on PR #57. Upstream CycloneDX already has the fields (README, "Risk treatment"
and "Versions of a threat model"). The control links below are required; the rest is
documentation only.

- **Risk treatment:** a risk's `responses[]` carry the strategy, the controls, priority and owner.
  Risk `status` is the upstream lifecycle; acceptance is the `accept` strategy.
- **Controls link to threats (revised 2026-12-13):** every control names at least one threat it
  addresses, directly (`threat.mitigations`, the `mitigates` relationship) or as a supporting
  control (`supports`, decision 26). A control in a risk's `responses[].controls` must also link
  to at least one of that risk's `relatedThreats`. A risk can aggregate several threats, so the
  response alone doesn't say which one a control addresses; the threat link keeps that
  granularity. The library format already requires it (`control.threats`). JSON Schema can't
  follow these links, so `scripts/validate_cyclonedx.py` checks them. All three examples and all
  six library models pass. Like decision 29, this rejects valid CycloneDX. Until 2026-12-13 this
  decision said a control could be linked to a risk without a `mitigates` link to threats.
- **Versions:** stable `serialNumber`, incrementing `version`, a BOM-Link to the previous version,
  and one `risks.assessments[]` entry per revision.
- **No threat-level likelihood:** likelihood depends on business context (exposure, controls in
  place, who would attack this organisation and why), so it stays on the risk, in line with
  NIST's distinction between threat and risk. `threatScenario.likelihood` remains valid CycloneDX
  but the profile does not document it. A per-threat rating, where needed, is a severity from the
  OWASP Threat Modeling project's Threat Severity Chart.

### 21. Optional threat severity property (2026-11-29)

A threat may carry at most one property `org.owasp.threat-model-library.severity`, valued
`critical`, `important`, `moderate` or `low`, as defined by the OWASP Threat Modeling project's
Threat Severity Chart (adapted from the Microsoft SDL bug bar). It rates the threat by its nature
and the access needed to trigger it, independent of business context, unlike risk likelihood.
CycloneDX has no severity field on a threat, and `threat.categories` is limited to STRIDE, LINDDUN,
MAESTRO and MITRE-ATTACK, so a namespaced property is the CycloneDX-valid home. Raised with the
CycloneDX working group (item 9). Library threats have no severity, so converting back stops with
an error for a threat that has one.

### 22. Library-only values are required only to convert back (2026-11-29)

So that tools such as Sammy and the LF AI & Data skill can produce valid TM-BOMs without inventing
values the library format needs (the source of the "Assumed for this example" values in the LF AI
example), these are no longer required by the schema. The converter checks them before converting
back to the library format and stops with an error naming the first one missing:

- scope `business-criticality`, `exposure`, `tier` properties;
- threat profile `is-person`, `access-level`, `malicious-intent` properties;
- control `priority` property;
- a risk's `inherentRisk`, and within it likelihood, exactly one impact with a description, and a
  `qualitative-matrix` score.

Control status, risk likelihood, impact and score levels now accept the full upstream lists
(including `in-progress`, `verified`, custom statuses, `very-high`, `certain`, `negligible`);
values the library format has no equivalent for stop the conversion back. Control status stays
required. Library models are unaffected and still round-trip unchanged.

### 23. Document upstream primitives for other methods (2026-11-29)

Following Steve Springett's review on PR #57, the README maps business objectives, requirements,
behaviours, damage scenarios, risk appetites and assessments to the methods that use them (PASTA,
MAESTRO, OCTAVE Allegro, Trike, ISO/SAE 21434 TARA), so the profile is not limited to STRIDE-style
analysis. Upstream already allows all of them; documentation only, nothing becomes required.

### 24. A minimum profile; TML is legacy (2026-11-29)

CycloneDX is the format of record, so the profile must not reject valid CycloneDX for the sake of
converting back to the legacy library format. Validated against LF AI & Data's current code
assistant BOMs (system BOM and use-case TM-BOMs 1a and 1b, 19 November), the profile failed on
about 1,100 points, nearly all library-format rules rather than missing data. Agreed with the
project lead:

- **Required:** one blueprint with zones, actors, assets and flows; threats, each with a threat
  scenario that has an event and a threat source (`threatProfile` or `actor`, malicious or not);
  controls, each with a status. Everything else follows upstream CycloneDX.
- **refIds:** not enforced; the README recommends the CycloneDX example style `<kind>-<name>`.
  Upstream's 2.0 examples use it for 563 refIds; colons appear only in package URLs.
- **Use cases:** CycloneDX defines a use case as a view inside one system model, so each library
  file carries its own system model. A file may link the system BOM it was sliced from with a
  BOM-Link, as LF AI does. Linked-only TM-BOMs were considered (one source of truth, no drift) but
  need both files to verify, and few tools resolve BOM-Links yet.
- **TML is legacy:** converting back is best effort; the converter stops naming what is missing.
  This supersedes the prescriptive rules of decision 4 and the refId rules of decision 18.

LF AI's TM-BOMs 1a and 1b validate except 17 scenarios with no threat source (outages, tool
failures, over-granted permissions); LF AI adds a non-malicious source to each. Their system BOM
is not a threat model, so it is not a library file.

### 25. OWASP Top 10 mappings are weakness categories (2026-11-29)

Supersedes the OWASP LLM Top 10 part of decision 18's AI framework mappings. Tools need to filter
and import these mappings, so they must be structured and schema-checked; a documentation link
(ours) and a `lfai:catalogue-item` property (LF AI's) are neither. Upstream weaknesses can now be
classified in any taxonomy, including a custom one with a name and URL, and a Top 10 entry is a
class of weakness. Each mapping is a weakness on the threat whose category is the official ID;
for the four OWASP taxonomy names in the README the schema checks the ID format. LF AI's catalogue
keys map one-to-one, so their skill changes one output step. The 40 OWASP LLM links in the LF AI
example were converted. IBM AI Risk Atlas and DASF stay documentation links. Asked CycloneDX for
predefined OWASP taxonomies (item 10).

### 26. LF AI conventions: NIST SP 800-30, control tier, lifecycle (2026-11-29)

- **NIST SP 800-30:** threat source, threat event and adverse impact go in native fields (threat
  profile or actor plus `origin`, `threatScenario.event`, damage-scenario impact categories), not
  `lfai:nist-800-30:*` properties. Predisposing conditions use upstream's `nist-sp-800-30` weakness
  taxonomy.
- **Control tier is per link:** a control can be direct for one threat and supporting for another,
  and coverage checks need the tier per threat. `threat.mitigations` holds direct controls only;
  supporting controls use the custom `supports` relationship (decision 18). A per-control tier
  property (`lfai:control-tier`) was rejected because it makes coverage checks pass falsely.
  Blueprint relationships are meant to be structural, so `supports` is interim; a mitigation role
  was proposed to CycloneDX (item 11). The LF AI example listed supporting controls in
  `mitigations` too; 65 such entries were removed (they remain as `supports` links).
- **AI lifecycle (training, inference):** left out of the profile; LF AI's `lfai:lifecycle` scopes
  their own catalogue sweep.

### 27. LF AI examples come from LF AI's own TM-BOMs (2026-11-29)

The October code assistant example, built by hand from LF AI's spreadsheet with assumed values, is
replaced by LF AI's skill-generated TM-BOMs for sub use cases 1a and 1b
(`lfai/security-and-compliance`, 19 November 2026), brought in line with this profile by `scripts/lfai_to_profile.py`.
Nothing is assumed and nothing is dropped:

- refIds restyled from `<kind>:<name>` to `<kind>-<name>`, references in text included;
- `lfai:catalogue-item` OWASP Top 10 items become weakness categories (decision 25);
- NIST SP 800-30 (decision 26): each scenario without an actor or threat profile (8 in 1a, 9 in 1b:
  outages, tool failures, over-granted permissions) gets a threat profile named after its recorded
  NIST threat source, e.g. "TS-STR-11 Structural - Software - General-Purpose Application"; NIST
  threat events are appended to `threatScenario.event`; NIST adverse impacts become custom impact
  categories on the scenario's damage scenarios. Damage scenarios are shared between threats, so a
  damage scenario carries the adverse impacts of every threat that leads to it;
- control tiers (decision 26): links from threats to tier 2 controls move from `mitigations` to
  `supports` relationships;
- CAPEC IDs a control mitigates (`lfai:mitigates`) move to `attackPattern.mitigations` where the
  pattern is modelled; the rest stay as properties;
- other `lfai:` properties (AI-specific, AICM parent, techniques, rationales, use case lifecycle)
  stay as they are; they are valid CycloneDX. Each file keeps its BOM-Link to LF AI's system BOM.

When LF AI regenerates with these conventions (lfai/security-and-compliance#72), the files are
replaced with theirs.

### 28. Legacy format and naming (2026-11-29)

`threat-model.schema.json` is the legacy library format: supported until the six models are
migrated, then deprecated (agreed in #project-threat-model-library). The project README and the
specification page say so. The new format's name is still open (suggestions: "TML", "OWASP TM-BOM
profile", "OWASP TM Schema"); until it is chosen the docs say "CycloneDX 2.0 TM-BOM profile".

### 29. Threats must name what they affect; other targets are optional (2026-12-13)

Prompted by PR #61, which renames the legacy `components_affected` to `target_components` and adds
`target_data_stores`. In CycloneDX the equivalent is `threat.affects`, which takes any modelled
element.

- **Why:** a threat that can't be traced to the system model isn't actionable. The library
  validator already warns "cannot trace this threat to a specific architecture element".
- **Required:** `threat.affects`, with at least one entry: what the threat can affect, in any
  scenario. A threat to the whole system names its zones.
- **Optional:** upstream CycloneDX 2.0-dev has four other places for targets, documented in the
  README ("Where a threat sits"): `threatScenario.affects` (what one scenario affects, when
  scenarios differ), `attackPath.steps[].destination` (where an attacker step lands),
  `damageScenario.affects` (who or what is harmed, parties included) and `risk.affects` (what a
  risk concerns).
- **One list, not two:** #61 needs separate component and data store lists because library
  references are bare names. In CycloneDX the refId prefix (`asset-`, `store-`, `flow-`, `zone-`)
  already says what each entry points at.
- **Consistency check:** JSON Schema can't compare two lists, so `scripts/validate_cyclonedx.py`
  checks that each scenario's `affects` stays within the `affects` of the threats it lists. Both
  LF AI examples already pass.
- **Converter fix:** the library validator accepts components or data stores in
  `components_affected`, but the converter turned every entry into `asset-<name>`, so a data store
  became a reference to nothing. This happened in DevArmor Jira (`secrets-manager-store`) and
  Cryptocurrency Wallet (`store-wallet-file`). A data store now becomes `store-<name>`, and both
  prefixes convert back.
- **Husky AI and HashiCorp Vault:** neither had targets on any threat. Targets were chosen from
  each threat's description and controls and added to Husky AI's 9 threats and Vault's 8, for the
  model owners to review. The Husky AI example was regenerated. All six models still convert both
  ways unchanged.

This is the first rule since decision 24 that rejects valid CycloneDX. It is kept because
traceability to the system model is what makes a threat model a threat model.

### 30. Optional attack feasibility and C/I/A impact (2026-12-13)

Prompted by Dimitar's points 3 and 5 (Sammy by Codific) and Steve Springett's comment on PR #57.
Dimitar asked for a rating per threat and for separate confidentiality, integrity and availability
(C/I/A) impact. Steve noted that upstream puts likelihood on the threat scenario. Documentation
only; nothing becomes required.

- **Refines decision 20, doesn't reverse it:** the likelihood that a threat harms this
  organisation stays on the risk, paired with impact. Feasibility is a property of the attack,
  and upstream itself describes the scenario's likelihood as "in attack terms its feasibility". So
  `threatScenario.likelihood` is documented as optional attack feasibility: how hard the attack
  is, independent of business context. `threatScenario.exploitability` (complexity, skill
  required, automatable) may record the detail behind it.
- **Three ways to rate, side by side:**

  | Rating | What it says | Where |
  |---|---|---|
  | Severity | The threat by its nature (decision 21) | threat property `severity` |
  | Feasibility | How hard the attack is | `threatScenario.likelihood` |
  | Likelihood with impact | Harm to this organisation, in context | the risk |

- **C/I/A impact:** optional damage scenario impacts, one `impacts[]` entry per attribute, each
  with its own `level` and `riskAttributes` set to `["confidentiality"]`, `["integrity"]` or
  `["availability"]`. Any subset, or none. Not `categories`: upstream's `impactCategory` says the
  security attributes compromised are risk attributes, not impact categories. Not
  `impact.factors`: a factor has no `level`.
- **No schema change:** both validate against the current bundle.
- **Legacy format:** converting back to the library format still refuses these, as with any
  CycloneDX-only data (decision 24).

### 31. Review sessions are not risk assessments (2026-12-13)

Refines decisions 20 and 23. Decision 20 recorded each revision's session as a
`risks.assessments[]` entry, and decision 23 listed risk appetites and assessments among the
primitives other methods use. Both are removed from the README.

- **Why:** a threat model review is not a risk assessment. `risks.assessments` sits under risks,
  lists the risks it evaluated and cannot reference threats, and requires a `cadence`. A threat
  model may have no risks at all; library models often have none. Recording sessions there makes
  a threat model read as a risk assessment.
- **Instead:** each version is a complete file, so its blueprint `metadata` records who reviewed
  and approved it, and when: `reviewer`, `reviewDate`, `approver`, `approvalDate`. The other
  version conventions of decision 20 are unchanged.
- **Risk appetites and assessments** are no longer documented. They remain valid upstream
  CycloneDX; the profile does not forbid them.
- **No schema change.** No example or library model used either.

CycloneDX has no object for a threat model review session; raised with the working group
(item 13).

## Raised with the CycloneDX working group

1. Controls have no `priority`.
2. ~~A `weakness` cannot hold both a `cweId` and a name.~~ Resolved upstream (decision 19).
3. Threat profiles cannot record malicious intent, person or automated, access level or
   applicability.
4. Persona-type actors cannot have a name.
5. No criticality, exposure, tier or data sensitivity for the system as a whole; `blueprint.scope`
   is the natural place.
6. `riskScore.level` has five values; the library matrix has six bands.
7. ~~The fork's bundler skips its own validation on 2020-12 schemas, and its default bundle keeps
   relative external `$ref`s.~~ Resolved: built with upstream's bundler (decision 2).
8. A control cannot say which threats it mitigates; the link only exists as `threat.mitigations`.
9. Threats have no severity. Proposed: an optional `threat.severity` (critical, important,
   moderate, low), as in the OWASP Threat Severity Chart (decision 21).
10. Weakness taxonomies have no predefined OWASP Top 10 lists (Web, API, LLM, Agentic, MCP);
    the profile uses custom taxonomies (decision 25).
11. A threat's mitigations cannot say whether a control is direct or supporting; proposed a role
    on `threat.mitigations` entries (decision 26).
12. `threat.affects` is described as "the assets that this threat can affect", but threats also
    sit on flows, data stores, data sets and zones, which aren't assets. Proposed: describe it as
    any modelled element, as `control.appliesTo` does (decision 29).
13. There is no object for a threat model review session (date, facilitators, scope, status,
    outcome). `risks.assessments` assumes risks are being evaluated and cannot reference threats.
    Proposed: a `threats.assessments`, or letting an assessment reference threats (decision 31).
