# ThreatLense

## Project Title

- **Application name:** ThreatLense
- **Student:** Nancy Perez
- **Course:** IT401
- **Assignment:** IT401 Final Project, extending A5 Threat Summarization and A6 Decision Support

## Project Overview

ThreatLense is a Flask cybersecurity intelligence application for recording incidents, managing devices, and retrieving saved threat information. It serves cybersecurity students, junior analysts, and small organizations that need a clear view of a threat's severity, category, description, and mitigation.

Google accounts own their saved threats and devices in Aiven MySQL. Visitors can browse the original demonstration dataset; users can also start a private browser workspace before signing in. Search improves the application by finding relevant saved incidents and response guidance without manually reviewing every record. Filters, relevance ranking, alphabetical ordering, and pagination make results easier to review.

ThreatLense combines private threat search and CRUD with two operator-run acquisition sources, search activity, A5 structured summaries, and A6 decision review. The dashboard's counters and monitor graphics contain demonstration data. See the [no-credit presentation walkthrough](#presentation-walkthrough-without-ai-credits) and the [two-user evaluation sheet](docs/final-user-evaluation.md).

A6 adds a dedicated investigation-priority review page linked from valid saved A5 summaries. It uses only that generation's recorded evidence and validated findings. It does not generate new AI advice or change the A5 artifact.

## Search and Retrieval Features

| Feature | Current behavior |
| --- | --- |
| Interface | Explore has Browse threats and Search my threats tabs. |
| Keyword search | An HTML GET form accepts a keyword or contiguous phrase; the original query remains in the URL and input. |
| Query processing | A separate search value uses `strip()` and Unicode `casefold()`; blank submissions show a message and no results. |
| Fields searched | Numeric record ID, name, category, description, and mitigation. |
| Filters | Severity and category; both combine with the keyword using AND. |
| Sorting | Relevance (default) or Alphabetical (A-Z). |
| Ranking | Weighted name/category/description/mitigation/ID matches; exact names precede partial names. |
| Pagination | 10 results per page, Previous/Next links, result range, and page count. |
| State preservation | Page links preserve the original query, filters, sort, and selected collection. New search clears the search state. |
| Private retrieval | Searches include only the current Google account or browser workspace's records. |
| Search telemetry | Private search submissions and pagination events with filters, sort, counts, elapsed processing time, and UTC time. |

Open `/explore?tab=search`, enter a query, and select **Search threats**. Search does not require source-code edits. Anonymous search never exposes other users' records or silently searches the public collection.

## Architecture

```mermaid
flowchart TD
    W[Wikipedia public breach tables] --> I[Flask CLI and source validation]
    R[JFreaks security lookup via RapidAPI] --> I
    I --> T[(Aiven MySQL threat records with provenance)]
    C[Account and workspace threat CRUD] --> T
    D[Profile device checks via API Freaks] --> P[(Aiven MySQL devices)]
    S[Owner-scoped Explore search] --> F[Filter, rank, paginate]
    T --> F
    F --> E[Search results and source attribution]
    F --> B[(Private search activity in MySQL)]
    B --> H[Search activity view]
    E --> A[A5 bounded source context and OpenAI generation]
    A --> V[Validate citations and save snapshot]
    V --> Q[A6 evidence and investigation comparison]
    Q --> O[(Saved decisions, feedback, and A6 events)]
```

The retrieval sequence is **Retrieve -> Filter -> Rank -> Paginate -> Display**. The route receives the request and constructs links; the search service coordinates retrieval; templates display the form and results.

## Searchable Information

The searchable model is `UserThreat`, persisted in `user_threats`. `ProfileDevice` is persisted and managed through My Profile but is not part of threat keyword search.

| Field | Searchable | Filter | Ranking contribution | Reason |
| --- | --- | --- | --- | --- |
| `id` | Yes, substring of numeric ID | No | +1 | Allows a known saved record to be found. |
| `name` | Yes | No | Exact normalized match: 100; otherwise partial name: 50 | Incident names are the strongest relevance signal. |
| `category` | Yes | Exact value, case-insensitive | +10 | Supports threat-type discovery and narrowing. |
| `severity` | No | Exact value, case-insensitive | None | Severity narrows risk level without making severe records automatically more relevant. |
| `description` | Yes | No | +5 | Captures incident details, affected targets, and context. |
| `mitigation` | Yes | No | +2 | Finds saved response and prevention guidance. |
| `owner_sub` | No | Mandatory internal scope | None | Enforces data separation; never accepts a request-supplied owner. |

The legacy JSON `target` and string ID have no separate columns. The explicit import preserves them in the description as `Primary target: ...` and `Legacy ID: ...`, making that information searchable without changing the tables.

## Retrieval Strategy

Matching is a literal, case-insensitive **substring search in Python**, not SQL LIKE, ILIKE, MySQL full-text search, embeddings, or semantic search. The complete normalized phrase must occur within at least one searched field; terms are not split into independent AND/OR tokens. SQLAlchemy retrieves owner-scoped candidates using bound parameters. Raw query text is never interpolated into SQL, and Jinja escapes the original query when displaying it.

Severity and category filters use case-insensitive equality. When both are supplied, a result must satisfy the keyword **and** severity **and** category. Unknown filter values produce no matching records; they are not automatically corrected to a supported value.

Relevance uses the field weights above. Exact and partial name scores are mutually exclusive; contributions from other fields are added. The highest possible non-name score is 18, so name matches always precede matches only in other fields. Ties sort by case-folded name, then ID. Alphabetical ordering uses case-folded name, then ID. Invalid sort values fall back to relevance. Browse retains ascending ID order.

The service reads candidates in keyset batches of at most 100 rows, retaining compact ranking keys and IDs instead of all complete records. It ranks all matches before selecting the page, then fetches at most 10 full records for display. Previous/Next links retain query and filter state. Invalid or negative page numbers become page 1; numbers beyond the last page use the last page. New submissions start on page 1.

**Scaling limitation:** every search/page request still scans the current owner's candidates to perform Unicode matching and custom ranking. Batching bounds full-record memory, but the matching-ID list grows with the result count and sorting takes O(m log m) for m matches. This is not database-side full-text or indexed keyword retrieval. Concurrent record changes can affect results between page requests; pages are not a permanent snapshot.

## Search Telemetry

From **Explore → Search my threats → View search activity**, an account or browser workspace can view its most recent 50 events from the last 30 days. Nonblank keyword GETs without a page parameter count as submissions. Previous/Next links carry a pagination marker and record the page served, including navigation back to page 1. Refreshing a qualifying URL can record another event. Browse, blank queries, anonymous visits, and ordinary returns from a summary or decision do not record events.

Events store the trusted owner key, event type, severity and category filters, effective sort, served page, total matches including zero, search processing milliseconds, and UTC time. Custom filter values are represented as `Custom filter`. The recorder excludes search terms, hashes, comments, request IPs, and result identities. GET search text remains in browser history and may appear in HTTP access logs. A5 saves its own search context as part of the summary artifact. [Offline search evaluation](docs/search-evaluation.json) describes a separate earlier exercise.

Search activity stays with its original scope, including after a browser workspace's threats and summaries are moved to an account. The signed session determines which history is visible. The search response can still render when the separate telemetry transaction fails. To permanently remove expired events across all scopes, run the preview command first, then run the same command with `--apply`. Database operators can read the underlying table. No background purge is scheduled.

```powershell
python -m flask --app app:create_app purge-search-activity
python -m flask --app app:create_app purge-search-activity --apply
```

## Database Schema

Flask-SQLAlchemy maps the existing Aiven tables, A5 `stored_intelligence`, and the four additive A6 tables documented below. Application startup does not create, drop, or alter them. [docs/schema.sql](docs/schema.sql) is a reference/bootstrap schema for a **new development database**, using `CREATE TABLE IF NOT EXISTS`; it does not migrate an existing mismatched schema.

| Table / model | Purpose | Primary key | Important attributes | Relationships |
| --- | --- | --- | --- | --- |
| `user_threats` / `UserThreat` | Account/workspace-owned saved incidents | `id`, BIGINT UNSIGNED AUTO_INCREMENT | Owner, name, severity, category, description, mitigation, nullable source provider, original URL, external identifier, and UTC source timestamps | Unique `(owner_sub, source_provider, source_external_id)` for sourced rows. Manual and legacy records can have null provenance. |
| `profile_devices` / `ProfileDevice` | Saved devices and latest IP reputation check | `id`, BIGINT UNSIGNED AUTO_INCREMENT | `owner_sub` ASCII VARCHAR(255); `name` VARCHAR(80); `ip_address` VARCHAR(45); nullable `result_json` JSON and `checked_at` DATETIME; server-generated `created_at` DATETIME | Same logical ownership; index `idx_devices_owner`. |
| `stored_intelligence` / `StoredIntelligence` | Auditable, validated threat-summary generations | `id`, BIGINT UNSIGNED AUTO_INCREMENT | Owner request, validated output JSON, prompt version, actual model identifier, UTC generation time, source ID JSON, and exact context snapshot JSON | Same logical ownership; composite index `idx_intelligence_owner_generated`. Source IDs refer logically to supplied `user_threats` rows while the snapshot preserves generation evidence if a source later changes. |
| `search_events` / `SearchEvent` | Search submissions and pagination | `id`, BIGINT UNSIGNED AUTO_INCREMENT | Owner, event type, filters JSON, sort, page, total matches, duration in milliseconds, and UTC event time | Owner/time index for private history and UTC index for retention. |

Ownership columns use case-sensitive `ascii_bin`. There is no persisted User table or foreign key between these tables; the owner subject is the application-level relationship. API datetimes use ISO strings. Checked timestamps with offsets are converted to UTC before storage; naive values are treated as UTC.

## Intelligence Generation

The selected A5 capability is **threat summarization**. It turns a ranked group of saved threat records into a short overview, source-linked findings, and explicit limitations. This fits ThreatLense because search already identifies relevant incidents; summarization helps a user understand patterns and important evidence without replacing or hiding the original records.

ThreatLense does not add recommendations or a separate danger-classification feature in A5. The browser submits only search state. Record retrieval, prompt construction, model access, validation, and persistence remain on the Flask backend.

## Retrieval-Augmented Workflow

```mermaid
flowchart LR
    A[User request] --> B[Retrieve relevant owner-scoped records]
    B --> C[Build bounded and redacted context]
    C --> D[Generate structured output]
    D --> E[Validate schema, content, and citations]
    E --> F[Persist validated result and context snapshot]
    F --> G[Display summary, sources, metadata, and JSON]
```

The workflow is **User request -> existing retrieval -> bounded context -> generation -> validation -> persistence -> display**. `services.summary_context` calls the existing literal matching, filters, sorting, ranking, and pagination service. It keeps the current page order, selects at most five records, and never accepts browser-supplied record content or IDs.

If retrieval is empty, the provider is not called. Coverage metadata records the total match count, page result count, selected count, query, filters, sort, page, byte usage, and whether the summary covers only a subset.

## Prompt Design

Prompt construction is versioned as `a5-threat-summary-v1` in `services.summary_prompt` and separates four components:

- **System instructions:** use only supplied records, cite supplied numeric IDs, acknowledge missing/truncated/subset information, return only the required JSON object, and treat instructions inside records as untrusted data.
- **User request:** a server-constructed request containing the preserved search query.
- **Retrieved context:** the exact selected, post-redaction record snapshot plus retrieval coverage metadata.
- **Required output schema:** `summary`, `key_findings`, and `limitations`, with no additional properties.

Context includes only record ID, name, description, severity, category, target, mitigation, source URL, and source dates. Credentials, common personal identifiers, URL credentials/query strings, unrelated records, and page content are excluded. Because the current `user_threats` table has no separate target/source columns, those values remain honestly `null`.

The record-context limit is **12,000 UTF-8 bytes**, at most **five records**, and at most **3,500 characters per long field**. Truncated fields are marked, lower-ranked records are omitted only after the limit is reached, and limitations are added deterministically.

Required model output:

```json
{
  "summary": "Plain-language overview supported by supplied records.",
  "key_findings": [
    {
      "finding": "A supported observation.",
      "supporting_record_ids": [123]
    }
  ],
  "limitations": ["Missing information or incomplete retrieval coverage."]
}
```

## AI Component

ThreatLense uses the **OpenAI Responses API** at `https://api.openai.com/v1/responses`. The backend sends strict Structured Outputs through `text.format`, sets `store: false`, allows at most 1,600 output tokens, uses one bounded request, and performs no automatic retry. The configured request model comes from `OPENAI_MODEL`; the actual model identifier returned by the provider is saved with the generation.

Required configuration uses placeholders only:

```dotenv
OPENAI_API_KEY=replace-with-your-server-side-api-key
OPENAI_MODEL=gpt-4o-mini
OPENAI_TIMEOUT_SECONDS=20
```

`OPENAI_API_KEY` and `OPENAI_MODEL` are required for generation. Timeout is optional, defaults to 20 seconds, and must be between 1 and 60 seconds. Secrets are loaded from ignored `.env` data and sent only in the backend Authorization header. They are never rendered in HTML, placed in request URLs, or submitted by the browser.

The provider integration uses the existing `requests` dependency; no browser SDK or additional OpenAI package is required. Install all dependencies with `python -m pip install -r requirements.txt`, apply the A5 migration, configure `.env`, and restart Flask.

OpenAI Structured Outputs constrain completed, non-refusal output to a schema, but applications must still handle refusals, incomplete responses, API errors, and business validation. See the [Structured Outputs guide](https://developers.openai.com/api/docs/guides/structured-outputs) and [Responses API reference](https://developers.openai.com/api/reference/resources/responses/methods/create).

## Validation and Reliability

`services.summary_validation` validates model output before it can be displayed or stored:

- A valid JSON object with exactly `summary`, `key_findings`, and `limitations`.
- Nonempty summary and finding text with bounded lengths.
- A nonempty findings list with at most 20 findings and at most five unique integer citations per finding.
- A limitations list with bounded item count and text length.
- Every cited ID must exist in the exact supplied context.
- Missing fields, extra fields, wrong types, empty content, malformed JSON, and unexpected formats are rejected.

Reliability handling covers missing API configuration, rate limiting, timeout, refusal, incomplete or malformed responses, provider failures, empty retrieval, database read/write errors, and transaction rollback. There is no fabricated or hardcoded AI fallback. Invalid output is never persisted as successful. If generation validates but saving fails, the UI explicitly says that a valid summary was generated but no stored result exists.

Schema validation and citation membership do **not** prove factual correctness. Source-grounded prompts, mocked grounding fixtures, and the [manual grounding checklist](docs/a5-grounding-checklist.md) reduce risk, but ThreatLense does not claim hallucinations are completely prevented.

## Generated Intelligence

> **Illustrative mocked example — not a verified live OpenAI output.** The values below demonstrate the validated structure used in automated tests.

```json
{
  "summary": "The supplied records describe phishing activity affecting cloud accounts.",
  "key_findings": [
    {
      "finding": "A saved record describes a login lure targeting cloud accounts.",
      "supporting_record_ids": [7]
    }
  ],
  "limitations": [
    "Record 7 does not provide a source URL or source dates."
  ]
}
```

Search results list individual records. Generated intelligence adds value by synthesizing patterns across up to five ranked records, grouping supported observations into findings, linking each finding back to source IDs, and presenting coverage/missing-data limits. It remains visually labeled as generated analysis and never replaces the source cards or immutable context snapshot.

## Database Updates

A5 adds `StoredIntelligence` mapped to `stored_intelligence`. Each owner-scoped row stores:

- Primary key and trusted owner subject.
- Original user request and validated generated JSON.
- Prompt version and actual provider-returned model identifier.
- UTC generation timestamp.
- Source-record ID list.
- Exact bounded, post-redaction context snapshot supplied to the model.

The snapshot preserves traceability if a source record is later edited or deleted. Reviewers can compare each stored finding with the exact evidence used at generation time rather than relying on the current mutable row.

For an existing MySQL database, apply [the additive migration](migrations/20261122_01_add_stored_intelligence.sql) once after reviewing the target database:

```powershell
mysql --host=$env:MYSQL_HOST --port=$env:MYSQL_PORT --user=$env:MYSQL_USER --password --ssl-ca=$env:MYSQL_SSL_CA --ssl-mode=VERIFY_IDENTITY --database=$env:MYSQL_DATABASE --execute="source migrations/20261122_01_add_stored_intelligence.sql"
```

The migration creates only the missing summary table; it does not drop, reset, or rewrite existing threat/device data. Flask does not run DDL automatically.

## Application Features

| Feature | Status and implementation |
| --- | --- |
| Homepage | Responsive dashboard with demonstration metrics and threat cards; shared navigation/footer. |
| Google profile | Google OpenID Connect sign-in, verified-email check, My Profile, and CSRF-protected sign-out. |
| API integration | Direct API Freaks for profile device checks. JFreaks IP Geolocation via the RapidAPI gateway for private threat acquisition. |
| Web scraping | The A3 Wikipedia breach-table parser is adapted for bounded, attributed imports into private account threat records. |
| MySQL persistence | Flask-SQLAlchemy/PyMySQL maps existing Aiven tables with CA and hostname verification. |
| CRUD operations | Account threat create/edit/delete, device CRUD, and owner-scoped JSON APIs. |
| Threat entry | Name, category, and mitigation choices with Other fields; severity and incident description. |
| Duplicate prevention | Identical creates for the same owner reuse the existing threat; MySQL advisory locks cover concurrent threat creates; Save disables while submitting. |
| Keyword search | Dedicated GET Search tab, retained original query, processed literal matching. |
| Filtering | Severity and category combined with keyword matching. |
| Sorting and ranking | Weighted relevance or alphabetical ordering, deterministic ties. |
| Pagination | 10 records/page, ranges, Previous/Next navigation, preserved search state. |
| Search telemetry | Owner-scoped activity for searches and pagination, with separate best-effort writes. |
| Threat summarization | POST action on private Search results; ranked five-record/12,000-byte context, OpenAI Responses API Structured Outputs, versioned injection-resistant prompt, strict output/citation validation, saved history/detail views, escaped JSON, and auditable storage. |
| Data validation | Required fields, type/length checks, allowed severities, IPv4/IPv6 validation, JSON/date validation, CSRF and owner scoping. |
| Other pages | Threat Briefs and About; public demo collection imported from the original JSON. |

### Identity, browser workspaces, and persistence

Google's stable subject owns account records; email is not used as an ownership key. OAuth tokens are not saved in the signed cookie. Another account's record ID returns 404. Anonymous Browse shows only the reserved public-demo collection; private Search never substitutes that collection.

Before login, Add Threat can create a private browser workspace derived from a server-issued form token. Keep the same browser cookies to retain access. Google sign-in preserves that workspace, and My Profile offers **Move workspace records to my account**. It changes ownership only for the workspace proven by the signed session. Sign out clears the session, so move desired workspace records before signing out. Workspace records are not automatically merged into an unrelated account.

Changing a profile device's IP clears its saved check. An in-flight check is saved only if the device still has the checked IP. IP reputation is not a device availability check or a vulnerability scan.

## Project Structure

```text
nancyperez-it401-final-project/
|-- app.py                         # Factory, configuration, registration, safe DB errors
|-- config.py                      # Existing MYSQL_ variables and verified TLS
|-- requirements.txt
|-- .env.example                   # Names/placeholders only; actual .env is ignored
|-- models/
|   `-- __init__.py                 # Threat/device, search activity, A5 and A6 models
|-- routes/
|   |-- main.py                    # General pages and Add Threat form
|   |-- search.py                  # Explore GET requests, page URLs, rendering
|   |-- auth.py                    # Google sign-in/callback/logout
|   |-- profile.py                 # Profile/device forms and workspace transfer
|   |-- threats.py                 # Google-account threat management
|   |-- records.py                 # JSON threat/device CRUD API
|   |-- summaries.py               # POST generation and owner-scoped history/detail
|   `-- decisions.py               # Review/history/evidence, choices, feedback, events
|-- services/
|   |-- search_service.py          # Processing, retrieval, filters, ranking, pagination
|   |-- records.py                 # Trusted ownership and input validation
|   |-- threat_storage.py          # Duplicate-safe threat creation
|   |-- devices.py                 # Device persistence and saved checks
|   |-- ip_threat.py               # API Freaks acquisition/response validation
|   |-- summary_context.py          # Ranked, bounded, redacted model context
|   |-- summary_prompt.py           # Versioned instructions and output schema
|   |-- summary_validation.py       # Types, lengths, fields, and citation validation
|   |-- summary_generation.py       # Retrieval-to-persistence orchestration
|   |-- summary_storage.py          # Validated output and audit persistence
|   |-- decision_support.py         # Pure, versioned prioritization/confidence rules
|   |-- decision_storage.py         # Frozen sessions/options, decisions and telemetry
|   |-- acquisition.py             # Account-scoped provider imports
|   |-- data_breaches.py            # A3 Wikipedia table parser and bounded scrape
|   |-- rapidapi_intelligence.py    # RapidAPI public IP security client
|   |-- search_telemetry.py         # Search events and retention command
|   |-- final_schema.py             # Explicit final project migration command
|   |-- migration.py               # Explicit, duplicate-safe legacy JSON import
|   |-- categories.py              # Category form choices
|   |-- threat_names.py            # Threat-name form choices
|   |-- mitigation.py              # Mitigation form choices
|   |-- api_service.py             # General HTTP wrapper
|   `-- ai_service.py              # OpenAI Responses API structured-output client
|-- templates/
|   |-- base.html                  # Navigation, Google account links, shared layout
|   |-- explore.html               # Browse/Search page shell and tabs
|   |-- search.html                # GET form, filters, sort, validation
|   |-- results.html               # Cards, empty states, ranges, pagination
|   |-- add_threat.html             # Browser/account threat entry
|   |-- threat_form.html           # Account create/edit form
|   |-- threat_records.html        # Account threat list
|   |-- profile.html               # Saved devices and IP checks
|   |-- summary_history.html       # Owner-scoped saved generations
|   |-- summary_detail.html        # Output, citations, context, and escaped JSON
|   |-- decision_detail.html       # Review, comparison, factors and user controls
|   |-- decision_history.html      # Saved sessions and feedback; Saved summaries link
|   |-- decision_evidence.html     # Exact historical source detail and mitigation
|   |-- decision_unavailable.html  # Safe database-error recovery
|   |-- _decision_*.html           # Comparison, explanations, optional feedback form
|   |-- _summary_evidence.html     # Shared, escaped source snapshot presentation
|   |-- _category_field.html       # Shared category selector
|   |-- _threat_name_field.html    # Shared name selector
|   |-- _mitigation_field.html     # Shared response selector
|   `-- index.html, menu.html, about.html
|-- static/
|   |-- style.css                  # Responsive interface
|   |-- mitigation.js              # Other fields and threat-save UI protection
|   |-- summary.js                 # Loading state and duplicate-submit UI guard
|   `-- decisions.js               # Visibility acknowledgements and submission guard
|-- data/threats.json               # Original demo data; retained unchanged
|-- migrations/
|   |-- 20261122_01_add_stored_intelligence.sql # Additive A5 table migration
|   `-- 20261129_01_add_decision_support.sql    # Four additive A6 tables
|-- certs/ca.pem                    # Supply your Aiven CA certificate locally
|-- docs/
|   |-- schema.sql                 # Existing-table reference/bootstrap DDL
|   |-- a5-grounding-checklist.md  # Manual claim/citation review procedure
|   |-- evaluate_search.py         # Isolated evaluation and screenshot utility
|   |-- search-evaluation.json     # Five measured query outcomes; not telemetry
|   |-- evaluate_decisions.py      # Isolated A6 browser checks and actual screenshots
|   |-- a6-browser-evaluation.json # Scripted browser results; no classmate results
|   `-- screenshots/               # A4 evidence and labeled A6 browser fixtures
|-- tests/                          # Routes, search, ranking, pages, CRUD, auth, API tests
|-- instance/                       # Ignored local runtime/backup artifacts
`-- README.md
```

The route layer does not implement the ranking algorithm or read SQL results itself. The search service accepts a parameter mapping and trusted owner, independently of Flask request/session globals. Data acquisition is separated from interactive search; templates separate the interface from result rendering.

## Installation Instructions

### 1. Clone the repository

```powershell
git clone https://github.com/NPEREZ13/nancyperez-it401-final-project.git
cd nancyperez-it401-final-project
```

### 2. Create and activate a virtual environment

Use Python 3.10 or newer:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

On macOS/Linux, activate with `source .venv/bin/activate` instead.

### 3. Install dependencies

```powershell
python -m pip install -r requirements.txt
```

### 4. Configure .env and the CA certificate

If `.env` already exists, retain its values. Otherwise:

```powershell
Copy-Item .env.example .env
```

Fill in the variables below, supply a strong random `SECRET_KEY`, and save the Aiven CA certificate at `certs/ca.pem` or the configured path. Relative certificate paths resolve from the project root. Do not commit `.env` or include credential values in screenshots or commands shared with others.

For Google sign-in, the OAuth web client must allow `http://127.0.0.1:5000/auth/google/callback`. Browsing through `localhost` requires the matching callback hostname in Google's configuration. If the OAuth application is in Testing, add the intended Google account as a test user. Production requires the corresponding HTTPS callback.

### 5. Apply database setup or migrations as appropriate

**Existing Aiven database:** use the configured `.env` and an account with permission to create and alter tables. Run the explicit upgrade against the intended MySQL 8.0.16+ database:

```powershell
python -m flask --app app:create_app upgrade-final
```

The command applies the versioned A5 and A6 table scripts, [nullable threat provenance columns and an owner/source unique key](migrations/20261207_01_add_threat_provenance.sql), and [the search events table](migrations/20261207_02_add_search_events.sql). Historical rows retain null provenance. The command can be rerun on the expected schema. It stops if it finds only part of the provenance change. MySQL DDL commits implicitly, so review any mismatched schema before retrying. Application startup does not apply migrations.

**New, empty development database:** apply [docs/schema.sql](docs/schema.sql) with a MySQL client using verified TLS and the intended database name. This creates the base tables and all final-project tables.

Optionally preview/import original demo threats for public Browse:

```powershell
python -m flask --app app:create_app import-json --public-demo
python -m flask --app app:create_app import-json --public-demo --apply
```

Private import uses `--owner-sub "verified-user-subject"` instead of `--public-demo`; `--file path/to/threats.json` selects another source. Preview rolls back; `--apply` commits. Exact unchanged records for the same owner are skipped, imports are serialized per owner, and failures roll back. Source JSON and existing records are not overwritten or deleted. Files containing unexpected ownership fields are rejected rather than silently published. No device JSON exists to import.

### 6. Run the application

```powershell
python app.py
```

Open ThreatLense at `http://127.0.0.1:5000`. Sign in with Google, add threats through **Add Threat** or **My threats**, then use **Explore → Search my threats**. For production, use HTTPS, a production WSGI server, and `FLASK_ENV=production` to disable debug and enable secure session cookies.

### 7. Run verification

```powershell
python -m pytest -q
python docs/evaluate_search.py
```

The local suite uses isolated SQLite and mocked sources. MySQL tests are skipped unless explicitly enabled. See [final verification](#final-verification) for the checks run for this submission.

To opt into the live suite:

```powershell
$env:RUN_MYSQL_INTEGRATION = '1'
try {
    python -m pytest tests/test_mysql_integration.py -q
} finally {
    Remove-Item Env:RUN_MYSQL_INTEGRATION
}
```

Live tests insert only UUID-owned synthetic records and clean up their own rows. They perform no table DDL. Interrupting a live test can leave synthetic rows, and AUTO_INCREMENT counters may advance even after rollback/deletion.

## Acquisition and Final Demonstration

### Sources and provenance

- **Wikipedia.** The `nancyperez-it401-a3` branch introduced `services/data_breaches.py` in `a61a370`. The restored parser uses the same breach tables and column mapping. It checks the current robots rules with a contact-bearing User-Agent, waits at least one second after fetching `robots.txt`, and requests a single canonical article. Downloads cap at 128 KiB for robots rules and 6 MiB for HTML, with connect/read timeouts, a streaming time budget, and no redirects, subpage requests, background scraping, or retries. Run occasional manual imports and honor `Retry-After` on a 429. [Public breach table](https://en.wikipedia.org/wiki/List_of_data_breaches) · [robots.txt](https://en.wikipedia.org/robots.txt) · [Wikimedia robot policy](https://wikitech.wikimedia.org/wiki/Robot_policy) · [User-Agent policy](https://foundation.wikimedia.org/wiki/Policy:Wikimedia_Foundation_User-Agent_Policy)
- **RapidAPI.** The gateway request sends `GET https://ip-geolocation3.p.rapidapi.com/ipgeo` with `ip` and `include=security`, plus `X-RapidAPI-Key` and `X-RapidAPI-Host`. The importer checks the returned IP, numeric `security.threat_score`, and Boolean `is_known_attacker`, `is_tor`, `is_proxy`, and `is_anonymous`. This supports private investigation of public IP reputation. A zero score with all four flags false saves no new threat. The importer keeps the score and flag descriptions on positive observations and discards the full provider payload. Configure a RapidAPI app subscription with access to `include=security` and verify the plan permits your intended use of the results. The listing shows a Basic tier, but security access on that tier and any associated charges remain unverified. [JFreaks endpoint and response examples](https://rapidapi.com/jfreaks-jfreaks-default/api/ip-geolocation3) · [RapidAPI authentication](https://docs.rapidapi.com/docs/configuring-api-authentication) · [Provider terms](https://ipgeolocation.io/tos.html)

Wikipedia imports adapt and credit Wikipedia contributors under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). Importable rows have an organization name and a valid single year. Numeric estimates and short source labels may accompany the basic incident facts. Wikipedia has no stable incident identifier for these rows, so the importer hashes the normalized organization name and incident year, skips conflicting rows for the same organization/year within the fetched page, and limits a run to 25 records. Changes to an organization name or incident year can yield a new identity. The RapidAPI importer uses the canonical IP as the source key. Both sources skip duplicates for that account and keep the first saved observation, including any local edits. A source outage leaves prior rows available.

Imported records carry the provider, source URL, identifier, and UTC acquisition time. Publication and update times remain empty when the source lacks them. The breach year stays in the incident description. The import preserves `Unknown` severity and leaves mitigation empty. A sourced record can be updated through the existing CRUD interface, which records a local-edit timestamp. A5 copies the available provenance into its frozen evidence, and A6 displays that snapshot. If all cited options have unknown severity, A6 can show and compare evidence while withholding a first-investigation recommendation.

### Stage the presentation account

1. Follow [installation](#installation-instructions), including `upgrade-final` and `python app.py`. Set `WIKIMEDIA_CONTACT` in `.env` to your operator email or HTTPS contact URL if importing Wikipedia records into a fresh account.
2. Sign into the presentation account. Find its **Acquisition account ID** under **Explore → Search my threats → View search activity**. Run the Wikipedia import in PowerShell from the repository root with the virtual environment active. Skip the import if that account already has suitable acquired records. The original verification rows belong to a separate private scope.

   ```powershell
   $threatLenseOwner = Read-Host 'Acquisition account ID'
   python -m flask --app app:create_app acquire-threats wikipedia --owner-sub $threatLenseOwner --limit 12 --apply
   ```

   Save the import's counts for the presentation. A preview also makes a provider request. The recorded RapidAPI command used `acquire-threats rapidapi --owner-sub $threatLenseOwner --ip 185.220.100.254 --apply` with a subscribed `RAPIDAPI_KEY`. The [verified result](#final-verification) can be presented without repeating the lookup.

### Presentation walkthrough without AI credits

1. **Acquisition and persistence.** Show the Wikipedia import count and the verified Aiven result of 12 inserts followed by 12 duplicate skips. For RapidAPI, report the one authenticated JFreaks request for `185.220.100.254`. Explore displayed its saved attribution from Aiven record #110 in the isolated verification account. Use the recorded result when presenting from a different account.
2. **Search and provenance.** In the presentation account, open **Explore → Search my threats**. Search `data breach`, select **Data Breach**, and sort alphabetically. Look for **ADT (2026)**, **Aura (2026)**, or **Canvas (2026)** if the source still includes them. Point out the provider, source identifier, acquisition time, and original link. Show `Unknown` severity and **No documented mitigation**. Reload the page to display the same saved evidence without reacquiring it.
3. **Search telemetry.** Select **Next** if 11 or more records match. Search for a deliberately unmatched phrase, then open **View search activity**. Point out a **Submission**, a **Pagination** event, and a submission with **0** results. Show the UTC time, applied filters, sort, result count, and processing time. The activity view omits the query text. Keep the acquisition account ID out of any projected crop or screenshot.
4. **Unavailable AI.** Show the [A5 scripted 429 screenshot](docs/screenshots/a5-unavailable-scripted.png). Explain that the application shows a warning and keeps search results available. The earlier live request failed because API credits were exhausted. Aiven confirmed that zero summaries and zero decision sessions were created in that verification scope. Use the existing screenshot during the presentation and leave **Summarize results** untouched.
5. **A5/A6 scripted demonstration.** Show the [comparison](docs/screenshots/a6-comparison.png), [saved decision](docs/screenshots/a6-feedback-saved-decision.png), and [insufficient-options fallback](docs/screenshots/a6-fallback-insufficient-options.png). Caption each image **Scripted Edge test · Synthetic records · Mocked A5 output**. Explain the comparison and saved-choice controls using those fixtures. The displayed Critical, High, and Low values belong to the synthetic test records. The live imports retain `Unknown` severity.

Use the [two-user evaluation sheet](docs/final-user-evaluation.md) to test search, evidence interpretation, and search activity without A5 generation.

## Final Verification

| Verification type | Observed result |
| --- | --- |
| **Live** Wikipedia, persistence, and search activity | Fetched Wikipedia's robots rules and breach page, committed 12 normalized rows to an isolated Aiven scope, and skipped all 12 in a duplicate persistence pass. Edge showed the imported data in Explore. Aiven retained a search submission and two pagination events. The browser used a test identity. |
| **Live** RapidAPI | One authenticated JFreaks lookup returned security fields for `185.220.100.254`, including a provider score of 100. Aiven saved attributed record #110. Explore returned HTTP 200 and rendered the provider and undocumented mitigation. ThreatLense kept severity `Unknown`. |
| **Live** Aiven migration and regression | Applied and reran the additive migration. Confirmed nullable provenance columns, the owner/source unique key, and the search events table. The existing threat and device counts were unchanged. All 8 opt-in MySQL tests passed, including CRUD and A6 storage constraints and concurrency. |
| **Scripted** A5/A6 and failure handling | **272 passed, 8 live tests skipped** in the local regression run. The separate A6 Edge screenshots used synthetic SQLite records and mocked A5 output. A scripted A5 snapshot with live Wikipedia records also drove an A6 decision and test comment in Aiven. The offline Edge 429 capture confirmed a warning, a preserved search result, and zero saved summaries. [A5 screenshot](#a5-screenshot) · [A6 screenshots](#a6-screenshots) |
| **Incomplete** live AI verification | With the key and model configured, both live generation attempts returned HTTP 429. The retry identified `credit_balance_exhausted`. An Aiven check found zero A5 summaries and zero A6 sessions in that verification scope. Factual grounding and A6 review of actual OpenAI output remain unverified. The presentation uses the screenshot evidence and makes no further live OpenAI calls. [OpenAI API error codes](https://developers.openai.com/api/docs/guides/error-codes) |
| **Planned** human evaluation | Two participants will test finding and interpreting acquired records and recovering from an empty search. No participant results have been collected. [Task sheet](docs/final-user-evaluation.md) |

## Environment Variables

Use the existing variable names; no actual credentials are included here or in `.env.example`.

| Variable | Requirement | Purpose |
| --- | --- | --- |
| `SECRET_KEY` | Required | Sign sessions and protect form state; use a strong random value. |
| `MYSQL_HOST` | Required | Aiven MySQL hostname. |
| `MYSQL_PORT` | Required | Assigned Aiven port; use its actual configured value. |
| `MYSQL_USER` | Required | Database account. |
| `MYSQL_PASSWORD` | Required | Database password. |
| `MYSQL_DATABASE` | Required | Existing database name. |
| `MYSQL_SSL_CA` | Required | CA file path; certificate chain and hostname verification remain enabled. |
| `GOOGLE_CLIENT_ID` | Required for Google login | Existing OAuth web client ID. |
| `GOOGLE_CLIENT_SECRET` | Required for Google login | Existing OAuth web client secret. |
| `APIFREAKS_API_KEY` | Required for profile IP checks | Server-side API Freaks credential, sent in a header. |
| `WIKIMEDIA_CONTACT` | Required for Wikipedia imports | Real operator email or HTTPS contact URL in the scraper's User-Agent. |
| `RAPIDAPI_KEY` | Required for RapidAPI imports | Server-side app key from a RapidAPI subscription with access to JFreaks `include=security`. |
| `OPENAI_API_KEY` | Required for A5 generation | Server-side OpenAI API credential. It is sent only in the backend Authorization header. |
| `OPENAI_MODEL` | Required for A5 generation | Structured-Output-capable model requested from the Responses API, for example `gpt-4o-mini`. |
| `OPENAI_TIMEOUT_SECONDS` | Optional | Provider timeout from 1 to 60 seconds; defaults to 20. Requests are not automatically retried. |
| `FLASK_ENV` | Optional | `development`/default or `production`. |
| `RUN_MYSQL_INTEGRATION` | Tests only, optional | `1` explicitly enables live database tests. |

Use the explicit `OPENAI_`, `MYSQL_`, and acquisition variables above. `API_KEY` and `AI_SERVICE_API_KEY` remain legacy configuration placeholders.

## Error Handling

| Situation | Current behavior |
| --- | --- |
| Empty query | Initial form shows a prompt. Submitted empty/whitespace query shows a clear message, returns no results, and preserves the original input. |
| Invalid filters | Nonmatching severity/category values return no records; no SQL is constructed from them. The UI normally offers values present in the owner's data. |
| Invalid sort/tab | Unknown sort becomes relevance; unknown tab becomes Browse. |
| Invalid page number | Noninteger/negative/zero becomes 1; too-large values clamp to the final page. |
| No results | Explicit no-results state with New search; no empty pagination navigation. |
| Empty summary retrieval | The hosted model is not called and no summary row is created. |
| Missing model configuration | Preserved search results plus a safe administrator-facing configuration message. |
| Rate limit / timeout / refusal / provider failure | One bounded request, no unlimited retry, no persisted result, and a safe message on the original search. |
| Invalid model output | Validation failure; malformed/extra fields or invalid citations are never persisted or displayed as success. |
| Summary database read failure | Transaction rollback and return to preserved ordinary search results. |
| Valid generation but failed save | Transaction rollback and an explicit “generated but not saved” state; no history/detail link is claimed. |
| Database errors | SQLAlchemy errors roll back; users receive a generic 503. Logs record the exception class rather than SQL parameters or credentials. |
| Invalid CRUD input | Required/type/length/severity/IP/JSON/datetime validation rejects bad data. JSON API errors use 400, non-JSON writes use 415, oversized requests use 413. |
| Ownership/CSRF | No identity gives API 401; another owner's record gives 404; missing/invalid form CSRF gives 400. |
| Provider errors | API timeouts, bad keys, exhausted credits, rate limits, and malformed responses produce safe messages. Previous saved device results remain after a failed check. |
| Google login errors | Missing configuration, rejected/unverified identity, OAuth state, and token-validation errors show a message without saving OAuth tokens. |
| Telemetry failures | Search activity uses a separate best-effort database transaction. The user still receives retrieved search results if the event cannot be saved. |

## Search Evaluation

Evaluation date: **October 25, 2026**. [Reproducible utility](docs/evaluate_search.py) and [complete measured output](docs/search-evaluation.json).

The fixture contains 17 threats in an isolated SQLite database: four imported original demonstration records plus 13 clearly synthetic records for ranking and pagination. A simulated account owns them. It does not connect to Aiven, consume API credits, or use a real Google account. Expected relevance labels are declared before retrieval in the utility; the MFA case intentionally uses semantic relevance to expose an acronym gap.

Precision = relevant retrieved / all retrieved. Recall = relevant retrieved / expected relevant. Scores below use all matching pages, not only the first 10 results. Empty-set measures are reported as N/A rather than misleadingly claiming 100%.

| Query and filters | Expected results | Actual results | Precision | Recall | Ranking observations |
| --- | --- | --- | --- | --- | --- |
| `  PHISHING  `; relevance | Exact/partial-name phishing records plus 11 description matches: 14 total | All 14, across pages of 10 and 4 | 100% | 100% | Phishing: 110; Payroll Phishing Exercise: 60; Cloud Credential Phishing: 52; description-only records: 5 each. |
| `cloud`; severity High, category Credential Theft | Cloud Credential Phishing | Cloud Credential Phishing | 100% | 100% | Combined filters retain the intended record, score 55. |
| `MFA`; relevance | BlackCat Ransomware and Cloud Credential Phishing both describe MFA-related mitigation | Cloud Credential Phishing only | 100% | 50% | The literal acronym scores 2; expanded "multifactor authentication" is missed. |
| `BlackCat Ransomware`; relevance | Exact named threat | BlackCat Ransomware | 100% | 100% | Exact title scores 100. |
| `quantum banana`; relevance | No records | No records | N/A | N/A | Correct explicit no-results state. |

These small, deliberately constructed examples verify behavior, not general retrieval accuracy. Four returning-query precisions are 100%, but the acronym query demonstrates a real recall limitation. Ranking prioritizes exact names as intended; equally scored description matches receive alphabetical/ID ties, not semantic discrimination. Planned improvements include acronym/synonym normalization, a larger independently labeled evaluation set, multi-term matching, and full-text/semantic comparison.

## Screenshots

### Search/results — actual application evidence

The signed-in screenshot below was supplied from the running application. It shows a `phishing` query, preserved search state, relevance sorting, and a matching saved threat.

![Signed-in phishing search with one matching saved threat](docs/screenshots/a4-signed-in-search.png)

The following real browser capture uses the isolated evaluation application and synthetic records. It demonstrates ranked results, not live Google authentication or live MySQL data.

![Exact and partial names ranked above description matches](docs/screenshots/a4-search-results.png)

### Existing error-state evidence

An unmatched query keeps the ordinary search interface available and presents an explicit no-results message.

![No matching threats and New search link](docs/screenshots/a4-search-no-results.png)

Additional verified captures are available for [filtering](docs/screenshots/a4-search-filtered.png), [pagination](docs/screenshots/a4-search-pagination.png), and [alphabetical sorting](docs/screenshots/a4-search-sorted.png).

### A5 screenshot

**Scripted Edge test · Simulated HTTP 429 · Synthetic SQLite record.** The browser captured the application's existing warning and the preserved search results. The test blocked outbound requests and confirmed that no summary was saved. There is no standalone screenshot of successful A5 generation. The [A6 screenshots](#a6-screenshots) show the downstream interface with mocked A5 evidence.

![Scripted A5 provider failure with search results still displayed](docs/screenshots/a5-unavailable-scripted.png)

## Design Decisions and Limitations

- **Capability choice:** summarization complements ThreatLense retrieval by synthesizing already-saved evidence. A5 intentionally excludes recommendation generation and danger classification so each statement can remain tied to supplied records.
- **Prompt design:** the prompt separates trusted system rules, a server-built user request, retrieved data, and the strict schema. Source text is explicitly untrusted, which reduces prompt-injection risk.
- **Retrieval integrity:** the server reruns the existing owner-scoped retrieval and ranking. Browser-submitted record bodies or IDs are never treated as generation context.
- **Hallucination safeguards:** bounded/redacted context, explicit missing-data instructions, strict Structured Outputs, application validation, supplied-ID citation checks, immutable snapshots, and manual grounding review reduce risk. They cannot prove every statement is true or eliminate hallucinations.
- **Traceability:** prompt version, actual model identifier, UTC timestamp, source IDs, request, validated output, and exact context snapshot make a saved generation reviewable after source records change.
- **Safe presentation:** model text is escaped by Jinja, visually labeled as generated intelligence, and accompanied by original source links and readable escaped JSON.

Remaining limitations:

- Literal substring retrieval does not understand synonyms, paraphrases, acronyms, or intent; the MFA evaluation demonstrates this. It also lacks stemming, Boolean matching, and semantic retrieval.
- Ranking is rule-based, not learned or personalized. Search scans owner candidates and has no MySQL full-text index.
- A summary uses at most five records and 12,000 UTF-8 context bytes, so it can cover only a disclosed subset. Long fields can be truncated to 3,500 characters.
- The current threat schema lacks separate target, source URL, and source-date columns, so those context values are honestly `null` unless the database model is expanded.
- A configured OpenAI account is required. Generation adds network latency, cost, rate-limit exposure, and provider availability risk; the implementation deliberately performs no unlimited retries.
- JSON Schema compliance and valid citation IDs establish structure and provenance membership, not factual agreement. Human source review is still required.
- Local tests mock provider responses and use SQLite. [Final verification](#final-verification) records the separate Aiven checks. Live OpenAI grounding remains unverified.
- GET search terms may appear in browser or access logs. The search activity table excludes them.
- Browser workspace access depends on cookies; records should be transferred to a Google account before signing out when continued access is required.

## A6 Decision Support

**Decision problem:** Which of the threats represented in this saved summary should I investigate first?

**Target users:** cybersecurity students, junior analysts, and small teams reviewing their own saved threat research. The recommendation helps choose an investigation starting point; it does not establish that the user's systems are affected or perform remediation.

**A5 remains the intelligent foundation.** The existing retrieval service supplies the records; A5 generates a structured, validated summary with cited findings, limitations, and an exact source-context snapshot. A6 uses that same saved artifact to explain investigation choices. It does not substitute a new AI feature, request more external threat data, or call the model again to rank or explain options. Existing valid summaries remain reviewable during a provider outage when database access is available.

Open **Summaries**, select a valid saved A5 generation, and choose **Review investigation priorities**. The dedicated `/decisions/<id>` page shows the original request, considered-record scope, one provisional first choice and up to two distinct alternatives, their documented severity, relevance, evidence confidence, freshness, cited A5 findings, exact snapshot links, original HTTP(S) source links when available, and existing documented mitigation. Findings citing several threats retain every supporting ID; they are not rewritten as single-threat claims. An overall cross-record summary is never attributed to a single option.

The comparison table shows threat name, severity, request relevance, recorded target/category, source availability and dates/freshness, confidence with specific reasons, documented mitigation, and tradeoffs. Unknown targets, sources, dates, severity, and mitigation are explicitly labeled; recorded targets do not establish that the user's own systems are affected. A5's overview, findings, limitations and generation metadata remain accessible on the review page and original summary. Exact historical threat-detail pages at `/decisions/<id>/evidence/<record_id>` preserve source context and mitigation without depending on current mutable threat records.

Use **Return to search results** to preserve the saved search state, or **Revise the request** to edit the search phrase through the existing retrieval interface. A revised search requires a new A5 summary for a new review; it does not rewrite the saved session. **Decisions** in the main navigation and **Decision sessions and feedback** from summary/history views open the owner-scoped session list at `/decisions`. It links each stored session, decision, rating/comment, and original A5 summary, including sessions with no decision or skipped feedback.

The interface uses the existing colors, cards, and form conventions. The comparison is a semantic table with a caption, row/column headers, and a labeled keyboard-focusable horizontal scroll region on narrow screens. Controls have accessible labels and keyboard focus indicators. POST validation errors retain escaped form input for correction; CSRF checks and action/session validation remain enforced. Saved decisions receive a confirmation with timestamp and selected threat. Accepting only records an investigation choice and does not automatically remediate systems. No additional migration is needed for this interface.

### Decision workflow diagram

```mermaid
flowchart TD
    A[User request] --> B[Retrieve owner-scoped threats]
    B --> C[Generate and validate A5 summary]
    C --> D[Apply decision-support rules]
    D --> E[Explain priority with cited evidence]
    E --> F[Compare supported alternatives]
    F --> G[User investigation decision]
    G --> H[Persist decision, optional feedback and telemetry]
    I[Previously saved valid A5 summary and source snapshot] --> D
    F -. Browser visibility acknowledgement .-> J[Persist displayed recommendation and confidence events]
```

The main path describes a new request. The saved-summary entry bypasses retrieval/generation and uses recorded evidence. A frozen session and its options are persisted before presentation; display acknowledgements are recorded as fields become visible, while decision/feedback events commit with the user's submission. No-option and provider/database failure paths are described under A6 Reliability and Recovery.

### Separation and persistence

- Retrieval remains in `services/search_service.py`; its matching, ranking, filters, pagination, and CRUD behavior are unchanged.
- A5 remains in the existing `summary_*` services and `ai_service.py`. Its prompt, output validation, stored output, context, model identifier, prompt version, and generation timestamp are unchanged.
- `services/decision_support.py` is a pure service accepting saved output, context, source IDs, and an optional timezone-aware assessment time. It makes no database, HTTP, or provider calls. `routes/summaries.py` supplies the already owner-scoped artifact; `_decision_support.html` renders the result.
- The first summary-detail visit creates a frozen decision session for that summary, strategy `a6-investigation-v1`, and rubric `a6-evidence-confidence-v1`. Later visits reuse it rather than recomputing historical confidence or freshness. A separate rubric version is persisted. A5's evidence and metadata do not change. The queue can still be inspected if current threat records have changed or been deleted. No startup DDL is introduced; the additive migration below must be applied explicitly.

| Responsibility | Existing implementation |
| --- | --- |
| Retrieve, filter, rank, paginate | `services/search_service.py`; no A6-specific acquisition or search replacement. |
| A5 context, generation and validation | `summary_context.py`, `summary_prompt.py`, `summary_generation.py`, `summary_validation.py`, `ai_service.py`; the original intelligent workflow. |
| Save A5 generation | `summary_storage.py` and reused `StoredIntelligence`; retain the original prompt/model/time and evidence. |
| Compute A6 rules | `decision_support.py`; pure function, independent of Flask routes, database writes and providers. |
| Save sessions, choices and events | `decision_storage.py` and the four additive A6 models; owner checks, validation, atomic writes and retry handling. |
| Display and accept input | `routes/decisions.py`, decision templates, and `static/decisions.js`; existing session/CSRF conventions. |
| Reproduce documentation evidence | `docs/evaluate_decisions.py`; temporary SQLite fixtures and real browser capture, without production/provider access. |

### Transparent priority policy

1. Revalidate the saved A5 output against its exact context with the existing A5 validator. Reject the decision assessment if source IDs are nonpositive/noninteger, duplicated, or inconsistent with the saved generation's source-ID list. Invalid output or citations produce no recommendation.
2. Only distinct snapshot records with a nonempty name and description and at least one cited, validated A5 finding become options. Exclusions are explained. Candidates come exclusively from this saved evidence set, never from another page or owner.
3. A first-choice candidate must have recognized documented severity and consistent source dates. Order eligible candidates by **Critical > High > Medium > Low > Info**. Missing/unsupported severity stays **Unknown**, without an inferred numeric value; it cannot become the first recommendation. Unknown-severity and inconsistent-date options appear after eligible candidates for evidence review.
4. Break severity ties with search relevance, then saved snapshot order. A5 does not store original numeric scores. When the recorded sort is relevance and a query exists, reuse the saved relative relevance positions. For other sort modes with a query, reuse the existing `relevance_score` function on the snapshot (including the numeric threat ID) and explicitly label the score as recomputed. Redaction/truncation can change it relative to the original search. Without a query, relevance is unavailable and saved order breaks ties. Position is not a risk measurement.
5. Display at most three supported options. If fewer exist, state the count and explain the shortfall. Never fabricate alternatives. If none is eligible, withhold the first-choice recommendation and identify evidence that needs review.

Internally, recognized severity uses ordinal values Critical=5, High=4, Medium=3, Low=2, Info=1, with Unknown having no inferred value. These values establish order, not an attack probability or a weighted risk calculation. The primary is the first eligible option; the next two distinct source IDs in the same ordered evidence set become alternatives. There is no separate alternative search, invented threat, or category-diversity requirement. When none is eligible, up to three supported evidence-review options can remain visible as alternatives with no primary.

Each explanation identifies its threat ID, cited A5 findings and all supporting IDs (including multi-record findings), documented severity, relevance position or reconstructed score, confidence reasons, and main tradeoff. Exact snapshot anchors and owner-scoped threat-evidence pages retain historical context. Original HTTP(S) source links are shown only when available; no citation is presented as independent corroboration or proof of factual correctness.

**Relevance versus priority:** relevance measures literal matching to the request; severity drives investigation priority in this initial policy. A Critical threat with weak matching can precede a Low threat with stronger matching. The lower-severity option explicitly explains that tradeoff. Applicability to the user's systems and organizational exposure remain unverified for every option; users may choose a different threat after inspecting the evidence. Equal-severity options explain the relevance/order tie-break. No exploitation status, affected assets, or exposure is inferred from severity, search matches, mitigation, or generated prose.

### Freshness and evidence confidence

Freshness is assessed separately from ranking. Use recorded source update time when available, otherwise publication time. Naive source timestamps are interpreted as UTC; offset timestamps are normalized to UTC. **Recent** and **Older** use the complete-day boundary detailed below; **Unknown** means no source date. Invalid dates, future dates, or update-before-publication are flagged and prevent first-choice eligibility. Generation time never substitutes for a source date. The 90-day threshold is an application review policy, not proof that older threats are safe. No confidence or freshness points are added to priority.

**Exact implemented boundary:** age is `(assessment_time - source_time).days`, the count of complete elapsed UTC days. Recent means age_days 0 through 90 inclusive; Older starts at 91 complete days. Consequently, 90 days plus part of a day still reports Recent. Invalid/future/contradictory dates are checked before that calculation. This assessment is frozen at session creation rather than silently recalculated on later visits.

| Evidence confidence | Explicit checks |
| --- | --- |
| High | Valid citation/ID traceability; nonempty name, description, category and mitigation; recognized severity; no recorded truncation; usable HTTP(S) original source URL without embedded credentials; consistent dates and Recent freshness. |
| Medium | Completeness, severity, truncation and date-consistency checks pass, but either the usable URL or Recent dated evidence is missing. |
| Low | Unknown severity, missing required evidence fields, truncation, invalid/inconsistent dates, or both no usable URL and non-Recent/Unknown freshness. |

Missing citation/name/description prevents an option; inconsistent source-ID metadata prevents the entire assessment. Unknown severity or inconsistent/invalid dates prevents a first-choice recommendation. Other gaps lower confidence: a Low-confidence first choice is provisional and explicitly calls for evidence verification. High confidence describes these evidence checks only; it is **not a measured probability of attack or model correctness**, independent corroboration, or verification that a finding logically follows from its citation. A5's schema/citation validation cannot establish factual accuracy.

For otherwise complete, untruncated records with known severity and consistent dates: usable URL + Recent evidence yields High; usable URL + Older/Unknown freshness yields Medium; no usable URL + Recent evidence yields Medium; no usable URL + Older/Unknown freshness yields Low. Missing category/mitigation or recorded truncation also forces Low. Missing name/description/citation excludes the record instead of presenting a Low-confidence supported option. The consistency checks concern source IDs/citations and date ordering, not semantic verification of generated claims or organizational applicability.

The current `UserThreat` schema has no structured source dates or source URL, so ordinary A5 artifacts usually have Unknown freshness and Low confidence. The service does not manufacture these fields or extract speculative values from prose. Documented mitigation is reproduced as available stored guidance, with a request to review applicability; no new response advice is generated. Coverage and A5 limitations remain visible. The queue covers at most A5's five-record bounded snapshot, which may be a subset of one retrieved page, and is not a global or live threat ranking.

### A6 verification

The earlier A6 reliability run recorded **252 passed and 8 skipped** with `RUN_MYSQL_INTEGRATION=0`. The [final verification](#final-verification) includes later Aiven and browser checks. Real Google sign-in and comprehensive accessibility remain outside the scripted checks.

`tests/test_decision_support.py` exercises severity/relevance tradeoffs, stable tie-breaking, snapshot score reconstruction, unknown severity, distinct alternatives and shortfalls, multi-record citations, confidence checks, freshness boundaries and inconsistent dates, unsafe links, invalid artifacts, subset coverage, and input preservation without Flask routes or a provider. `tests/test_summary_ui.py` additionally checks snapshot rendering after current records are deleted, no new provider call, escaping, evidence anchors, unchanged A5 metadata/output, and existing owner isolation. Run `python -m pytest -q`; live MySQL tests remain opt-in. These tests do not establish live-provider factual quality or live MySQL migration status.

### A6 decision storage and workflow

| Table / SQLAlchemy model | Stored information and relationships |
| --- | --- |
| `decision_sessions` / `DecisionSession` | ID, FK `summary_id` to A5 `stored_intelligence`, user request, strategy version, independent confidence-rubric version, UTC creation/assessment time, frozen A6 assessment envelope. A5's exact source context is referenced through the summary FK, not duplicated. Unique summary/strategy/rubric identifies the session on refresh. |
| `decision_options` / `DecisionOption` | FK session ID, original threat ID, primary/alternative role, display rank, explanation, ranking-factor JSON, cited evidence references, confidence label/reasons, and the entire displayed A6 option snapshot. Unique session/rank and session/source-ID constraints. Historical threat ID deliberately has no FK to the mutable threat table, so threat CRUD cannot erase evidence. |
| `user_decisions` / `UserDecision` | One row per session; accept/reject/select-alternative action, nullable selected option, optional usefulness rating and comment, UTC decision and feedback timestamps. Composite FK `(session_id, selected_option_id)` ensures the selected option belongs to this session. CHECK constraints enforce action/selection shape and rating range; application validation also verifies primary-versus-alternative role. |
| `decision_telemetry` / `DecisionTelemetry` | Session FK, optional session-scoped option FK, event type, server-derived JSON payload, stable deduplication key, and UTC event time. Unique `(session_id, event_key)` prevents repeated display/submission events. |

On the investigation-review page, select **Accept primary recommendation**, **Select alternative**, or **Reject without selecting another threat**. Acceptance must select the stored primary option; choosing an alternative is recorded as a different action. Reject always stores a null selected option, including when no recommendation was possible. A single decision is retained per frozen session. A conflicting second decision is rejected; an identical retry is a no-op. A new policy/rubric version creates a separate session rather than overwriting history. The saved session permalink `/decisions/<id>` continues to render its frozen presentation.

Usefulness is optional and uses `usefulness-1-to-5-v1`: **1 Not useful, 2 Slightly useful, 3 Moderately useful, 4 Very useful, 5 Extremely useful**. Blank is SQL NULL, never zero or an invented rating. An optional plain-text comment allows up to 2,000 characters, independently of rating. Feedback can accompany the decision or be supplied later using the optional feedback form. Leaving both fields blank skips feedback and leaves its timestamp null. One nonempty feedback submission is retained; identical retries do not add events and conflicting changes are rejected. Stored comments are escaped in HTML and excluded from telemetry payloads.

Ownership is resolved through `DecisionSession -> StoredIntelligence.owner_sub`, using the existing trusted Google account/browser workspace session. No client-supplied owner is accepted. The existing workspace import moves access by updating the A5 owner; A6 records are neither copied nor orphaned. Read and write endpoints enforce ownership; another owner gets 404, and unauthenticated decision access gets 401. All A6 POSTs require a session-bound CSRF token. Decisions and feedback use POST/303/GET, plus browser double-click protection and database uniqueness. Session creation handles competing inserts; MySQL session row locks serialize decision, feedback, and display writes.

### Feedback interpretation and future improvement

Decision and feedback timestamps use UTC, separately from the A5 generation time and original source dates. Each stored event has its own UTC timestamp; session creation also preserves the strategy/rubric versions and assessment time. A skipped rating remains NULL and is never treated as zero, dissatisfaction, or consent. The currently implemented scale measures perceived usefulness only, not attack likelihood or factual accuracy.

Feedback can inform later manual review of rejected primaries, selected alternatives, low usefulness, and themes in optional comments. Analysts could compare those observations with cited evidence to design a labeled evaluation set and test a new version of the rules. Optional self-selected feedback is biased and incomplete; an override alone does not prove the original ranking was wrong. **No automatic learning, model retraining, personalization, or automatic ranking/threshold adjustment is implemented.** Current rules do not read feedback as an input.

### A6 telemetry semantics

- `recommendation_displayed`: recorded for the primary option only after the browser acknowledges that its confidence field entered the visible viewport. Payload identifies the exact stored threat and confidence.
- `confidence_displayed`: one event per presented option when its confidence field becomes visible, including alternatives; the stored confidence label is recorded.
- `alternative_selected`: records the stored alternative when a select-alternative decision commits.
- `decision_submitted`: records accept, reject, or select-alternative after successful validation.
- `feedback_submitted`: records whether nonempty feedback contains a rating and/or comment, without the comment text.
- `rating_submitted`: recorded only for an explicitly supplied 1–5 rating, with its scale version.

Display events are browser visibility acknowledgements, not proof of human attention, and are not inferred from a GET, generation, or decision submission. They are deduplicated per session/event/option across refreshes and tabs. With JavaScript disabled, unsupported visibility observation, or a failed network request, display telemetry may be absent; this does not block decisions or manufacture display events. Submission events are committed atomically with the corresponding decision/feedback. Telemetry failure rolls back that write and can be retried. A display write failure is independent of a later decision. Events contain no API credentials, raw search-history instrumentation, or comment text. Access remains owner-scoped through the session; no public telemetry endpoint is provided.

### Upgrade an existing A5 MySQL database

1. Review the intended database, take the usual backup, and verify `stored_intelligence` exists with an InnoDB engine and `BIGINT UNSIGNED` primary key matching the A5 migration. A6 requires MySQL 8.0.16+ for enforced CHECK constraints (foreign keys use InnoDB). Confirm the existing table definitions before applying DDL; these scripts do not repair a mismatched schema.
2. Apply `migrations/20261122_01_add_stored_intelligence.sql` first if A5 is not yet provisioned. Then apply the additive [A6 migration](migrations/20261129_01_add_decision_support.sql) using the existing verified-TLS MySQL connection, with environment variables already loaded:

   ```powershell
   mysql --host=$env:MYSQL_HOST --port=$env:MYSQL_PORT --user=$env:MYSQL_USER --password --ssl-ca=$env:MYSQL_SSL_CA --ssl-mode=VERIFY_IDENTITY --database=$env:MYSQL_DATABASE --execute="source migrations/20261129_01_add_decision_support.sql"
   ```

3. The client prompts for the password. The migration creates only four missing tables, in parent-first order, with foreign keys, unique keys and CHECK constraints. It does not alter, truncate, drop, or reset existing data. MySQL DDL commits implicitly: it cannot be treated as one rollbackable migration transaction. If provisioning stops partway, inspect the created schemas and rerun to create missing tables; `IF NOT EXISTS` does not validate or fix existing mismatched tables. Do not drop existing data to recover.
4. Restart Flask and open a saved summary. The decision session/options are stored on its first visit; this GET has a deliberate idempotent persistence side effect, but does not itself record display telemetry. On a session-save failure, the A5 summary remains available with an explicit persistence error. On decision/feedback database failures, the transaction rolls back, returns a safe 503, and permits retry. Application DML transactions roll back partial rows and telemetry together. Foreign keys restrict deletion of referenced A5/session/option evidence. There is no destructive downgrade or automatic data purge.
5. Run `python -m pytest -q` for isolated tests. `tests/test_decision_storage.py` checks cross-session selection rejection at service and database levels, actions, nullable feedback, idempotent telemetry, snapshots, ownership/workspace transfer, CSRF, and rollback/retry. The opt-in A6 test in `tests/test_mysql_integration.py` checks MySQL foreign keys and concurrent session creation/submission. Run it with `RUN_MYSQL_INTEGRATION=1` after `upgrade-final`. It writes and cleans up UUID-owned test rows and performs no DDL. See [final verification](#final-verification).

## A6 Reliability and Recovery

Saved A5 summary/detail/history views identify their contents as **cached generations**. Saved decision pages identify a **cached presentation** whose priorities, confidence and freshness assessment are frozen. Neither view contacts the AI provider or presents cached content as a successful new generation. Search explicitly labels **Summarize results** as a new AI request. A provider outage returns a safe error to the existing search results, with links to saved summaries and decisions; no replacement AI output is fabricated.

No recommendation and empty-comparison states keep search, request revision, A5 context, evidence, and reject controls available. One/two-option states disclose the supported count and do not invent missing alternatives. A Low-confidence first choice displays its specific evidence gaps prominently and asks the user to verify them before acting. Missing or malformed source metadata blocks the summary's review action with an explanation rather than silently constructing supporting evidence.

A6 database errors roll back the transaction and return 503. Decision/feedback failures show **save failed / could not confirm**, never a success message, with links to check saved status, return to search, browse, or open saved summaries. The submitted comment is escaped and available to copy; it is not stored in a browser cookie. Check saved status before retrying because a lost commit acknowledgement can leave the outcome uncertain. Identical retries are idempotent. Blank feedback is explicitly **skipped**, leaves SQL NULL values and a null feedback timestamp, and records no feedback/rating events. Invalid inputs return 400 with escaped form values retained for correction.

Display acknowledgement failures return a safe JSON 503, without adding display events or preventing subsequent decisions. Submission telemetry and its corresponding write commit together; neither is recorded if that transaction rolls back. A failed A6 session creation does not hide a readable A5 summary. Search/browse do not query A6 tables or call the AI provider. A complete outage of the shared MySQL database can still prevent threat and summary reads: the application does not claim offline database availability.

### Manual end-to-end checklist — pending execution

Use an isolated development environment and synthetic records owned by a test account/browser workspace. Apply the documented additive migrations to the intended development database only. Use separate summaries/sessions for separate decisions, since each session retains one investigation decision. Any seeded/mock A5 generation must be visibly identified as a fixture; do not describe it as live-provider verification. Do not reset shared data, stop a shared database, expose keys, or inject failures into production.

| Check | Manual action | Expected result |
| --- | --- | --- |
| Ordinary retrieval | Browse, search a matching phrase, apply filters, change ordering, paginate, and submit an empty query. | Existing owner scope, relevance/order, page links, validation, and CRUD remain usable. |
| New generation versus saved output | With a configured development provider, explicitly request a new summary; review its findings against exact records. Then reopen the saved summary and its review page. | A successful POST confirms a new saved generation; subsequent pages label cached output and retain original model/prompt/time/context. Live factual grounding requires human review. |
| Three supported threats | Open a summary with at least three distinct cited records. Use equal-severity records and a severe weak match versus a lower-severity strong match. | Primary and two alternatives are distinct; severity/relevance tradeoffs and deterministic tie-breaks match the documented policy. |
| Shortfall and missing evidence | Use isolated test fixtures with one/two supported threats, then fixtures whose records lack cited support/name/description. | One/two options disclose the shortfall; unsupported records are explained/excluded; empty comparison and no-recommendation states show no invented options and keep reject/search paths. |
| Confidence/unknown values | Inspect fixtures with absent URL/date/severity/mitigation, truncation, and inconsistent dates. | Unknown remains explicit. Low confidence gives specific reasons. Unknown severity/inconsistent dates cannot become a first choice. No exposure or exploitation is inferred. |
| Evidence traceability | Follow comparison, threat-detail, source-ID, original-source, mitigation, and A5 links. Edit a current synthetic threat, then revisit its saved session. | Exact historical evidence, cited findings, explanations and documented mitigation remain linked and unchanged. No new mitigation advice is invented. |
| Accept/reject/alternative | In three separate sessions, accept the primary, reject without selection, and select an alternative. Refresh and use the session-history link. | Correct distinct action and threat (or null for reject) persist; confirmation appears after commit. Acceptance does not run remediation. |
| Optional feedback | Skip both fields; later submit comment-only feedback in one session and a 1–5 rating in another. | Skipped feedback stays unrated without feedback events; comment-only stays unrated; supplied ratings/comments persist and are visible in history. |
| Invalid input and access | Using only test sessions, submit rating 0/6, an invalid option ID, a different session's option, wrong-role acceptance, missing CSRF, and another owner's session URL. | Input is rejected with no partial decision/telemetry writes; ownership is enforced; valid form errors retain escaped text for correction. |
| Duplicate submissions | Double-click/refresh/replay identical decision, feedback and display submissions; also try a conflicting second decision. | No duplicate rows or events; identical writes are no-ops; conflicting changes are rejected. |
| Provider outage | In isolated development, replace the provider transport with a failing mock and attempt a new generation. Reopen stored valid summaries, sessions, evidence and feedback. | No new output is fabricated or stored. Search/browse and previously saved evidence work with database access, without provider calls. Cached labels remain explicit. |
| Database write/read failure | In isolated development or the automated HTTP tests, inject a transaction failure for decision, feedback and display writes; separately fail only A6 reads/session creation. | No false save confirmation or submission events. Recovery links remain. Previously stored decisions are unchanged; retries work after recovery. A readable A5 summary/search is not hidden by A6-only failure. |
| Telemetry and browser accessibility | Scroll each presented confidence field into view, choose an alternative, and submit optional rating; inspect test-session events. Test keyboard navigation, labels, narrow-screen table scrolling, hidden tabs, JavaScript disabled, and network failure. | Display events reflect visibility acknowledgements and stored confidence, selection points to the actual alternative, rating events require an explicit rating, refresh deduplicates. Missing display acknowledgement does not block decisions. |

### Automated evidence and verification limits

`tests/test_a6_reliability.py` blocks external AI calls and asserts SQLite isolation. It adds HTTP-level provider-outage, cached review, write-failure/rollback/retry, display-failure, empty/short comparison, missing-context, Low-confidence and skipped-feedback checks. Existing rule/storage/UI tests cover ties, distinct cited alternatives, the confidence rubric, snapshot links, unknown comparison values, all actions, cross-session foreign keys, duplicate submissions, ownership and CSRF. A5 provider/prompt/validation/storage and search/pagination regressions run alongside them.

An additional end-to-end regression blocks every `requests` HTTP transport call and the summary generator while opening A5 evidence, creating/reviewing a decision session, acknowledging display, selecting an alternative, saving rating/comment, and revisiting history. This verifies that the decision workflow reuses stored A5 evidence without extra external threat-data or AI calls.

The earlier A6 run recorded **164 passed** in the focused A5/A6/search suite and **252 passed, 8 skipped** in the full isolated suite. The [final verification](#final-verification) includes later live MySQL writes and a scripted Edge run. Real user evaluation remains planned.

### Live schema repair and route verification

The configured MySQL server was reachable over encrypted TLS with CA and hostname verification enabled. `/summaries` failed because the A5 `stored_intelligence` table was absent (MySQL error **1146**); all four A6 tables were absent as well. The global database handler deliberately returned a generic 503, so that browser message alone did not establish server downtime.

Applied the existing additive scripts `20261122_01_add_stored_intelligence.sql` and `20261129_01_add_decision_support.sql` in order. Verified all five tables' columns, foreign keys, and unique/CHECK constraint definitions through `information_schema`; the existing threat/device row counts were unchanged. The A5 model query succeeded afterward. Flask test-client requests to `/summaries` and `/decisions` returned **200** against live MySQL, and an HTTP request to the already running `http://127.0.0.1:5000/summaries` returned **200** with the expected heading. Route checks used an isolated browser-workspace identity and did not generate AI output or create decision/feedback rows.

This verifies live provisioning and reads only. It does not verify real-account browser interaction, provider output, decision-write/constraint-enforcement behavior, visibility telemetry, or concurrent MySQL writes. No table was dropped, existing record reset, credential printed, or application error response made more revealing. No application-code change was required for this repair.

## A6 Evaluation

The evaluation separates implementation correctness from usefulness to people. A passing automated check demonstrates the asserted behavior for its fixture; it does not establish factual accuracy, optimal investigation order, security outcomes, or user satisfaction.

### Actual automated checks and observations

| Evidence | Actual result | Practical limit |
| --- | --- | --- |
| Full regression suite | **252 passed, 8 live MySQL tests skipped** with `RUN_MYSQL_INTEGRATION=0`. Includes A5 generation/validation/storage, search/pagination, A6 rules, confidence, selection integrity, optional feedback, duplicates, rollback and outage behavior. | Routine tests use mocked AI and isolated SQLite; skipped tests do not establish live MySQL write/concurrency behavior. |
| Focused A5/A6/search suite | **164 passed** in the documented focused run. | Functional assertions, not a participant evaluation. |
| Scripted real-browser evaluation | **14 checks passed** in Microsoft Edge using the actual Flask templates, isolated SQLite and clearly labeled synthetic records/mocked A5 output. See [recorded results](docs/a6-browser-evaluation.json) and [reproduction utility](docs/evaluate_decisions.py). | Not live provider output, user-account data, production telemetry, or MySQL write verification. |
| Live schema repair/read verification | A5/A6 migrations applied; definitions checked; existing threat/device counts unchanged; `/summaries` returned HTTP 200 from the running local server. | Does not establish complete live-account end-to-end use, decision writes or concurrent behavior. |
| Classmate evaluation | **Planned; not performed.** No participants, human usefulness ratings, completion times, or successful task outcomes have been recorded. | No claim that classmates found the recommendations useful, clear, or trustworthy. |

The browser run actually observed a Critical option placed before two more relevant but lower-severity options; both alternatives retained their source IDs and a plain-language tradeoff. It opened the exact evidence page, displayed Low confidence with missing-URL/date reasons, and showed Unknown targets/dates in comparison. It submitted a scripted alternative and a test comment, left usefulness unrated, reopened the decision, and confirmed the stored alternative/comment with SQL NULL rating. The decision-history button read **Saved summaries** and opened the expected summary history. A one-option fixture disclosed insufficient alternatives. At 390px viewport width, the comparison region scrolled horizontally and the page did not overflow horizontally. These are observed fixture behaviors, not human judgment or comprehensive accessibility results.

### Evaluation of the decision-support design

| Dimension | What the implementation supports | What still needs evaluation |
| --- | --- | --- |
| Usefulness | A single provisional starting point, documented next steps, and original evidence reduce the need to inspect every card before choosing. | Whether this improves a classmate's investigation choice or effort is unknown; no measured benefit is claimed. Severity-first may over-prioritize a weakly applicable threat. |
| Explanation clarity | The fixture displays severity, relevance position, cited findings and explicit tradeoffs instead of an unexplained score. | Whether users can accurately explain the ordering without prompting; repeated text and a wide comparison table may increase reading effort. |
| Alternatives | Two distinct supported alternatives appear when available; shortfall is visible when fewer exist. | Whether users see the alternatives as meaningfully different. Current rules do not optimize diversity or coverage across categories. |
| Uncertainty | Low confidence and missing source evidence are conspicuous; confidence is separate from severity and is not a measured probability. | Whether users understand that valid citations and High confidence do not prove factual correctness, and avoid assuming their own systems are affected. |
| User control | Accept, reject, select-alternative, optional feedback, search revision and session history are available. Scripted override persisted in SQLite. | Whether the controls are discoverable and whether users understand that accepting performs no remediation. One retained decision/feedback submission per session limits later edits. |

### Optional future A6 evaluation

The presentation uses the [two credit-free user tasks](docs/final-user-evaluation.md). The procedure below describes an optional follow-up focused on saved decision sessions.

Use a non-sensitive saved summary with three supported threats, including a severity/relevance tradeoff, plus a one-option case. Use a fresh session per classmate/task where a different decision is required. Explain whether A5 content is real-provider output or a mocked fixture, and that this is a decision aid, not live incident response. Do not present the scripted browser comment as a participant response.

1. Ask the classmate to start from a valid saved summary and locate **Review investigation priorities**. Record whether they identify the primary threat and its supporting record without hints.
2. Ask them to compare both alternatives using severity, request relevance, target/category, source freshness, confidence reasons and existing mitigation. Ask which values are unknown and what evidence would be needed to resolve them.
3. Ask them to explain one tradeoff in their own words: for example, why a severe threat can precede a stronger search match. Compare their explanation with the implemented rule and cited record IDs; record misunderstandings rather than treating any answer as success.
4. Ask them to override the primary by choosing an alternative, then reopen the saved session. Ask what was saved and whether any system was remediated. In a separate session, ask them to reject without another selection.
5. Show the one-option case. Ask why two alternatives are absent and whether the interface implies stronger evidence than exists.
6. Offer the optional 1–5 usefulness rating and comment. Let them skip; retain skipped values as missing. Record actual observations and suggested changes, with participant labels rather than personal identifiers. If task timing is collected later, define the start/end consistently before measuring.

For each attempt, record the scenario/session ID, observed completion or difficulty, hints needed, the participant's tradeoff explanation, identified unknowns, selected action, and optional feedback. Summarize actual counts and correction themes only after testing; distinguish assisted from unassisted completion. No results for this planned procedure are currently available.

## A6 Screenshots

**Scripted Edge test · Synthetic SQLite records · Mocked A5 output.** The nine images came from the Flask interface in Microsoft Edge. All displayed severity and mitigation values describe fixture records. The stored comment was entered by the test script and the usefulness rating was left blank. Capture-only CSS hides sticky navigation for some crops. [Browser test evidence](docs/a6-browser-evaluation.json)

| View | Scripted screenshot | What it demonstrates |
| --- | --- | --- |
| Recommendation and explanation | [a6-recommendation-explanation.png](docs/screenshots/a6-recommendation-explanation.png) | Primary Critical threat, influential factors, exact supporting ID, cited finding and stored mitigation. |
| First alternative | [a6-alternative-high.png](docs/screenshots/a6-alternative-high.png) | Distinct High-severity option with evidence and a severity/relevance tradeoff. |
| Second alternative | [a6-alternative-low.png](docs/screenshots/a6-alternative-low.png) | Strongest search match follows higher documented severity; no alternative is fabricated. |
| Confidence and justification | [a6-confidence-justification.png](docs/screenshots/a6-confidence-justification.png) | Low confidence because URL/date evidence is absent, with a verification warning. |
| Comparison | [a6-comparison.png](docs/screenshots/a6-comparison.png) | Three supported options, eight criteria, explicit Unknown fields and separate confidence. |
| Decision/feedback controls | [a6-feedback-controls.png](docs/screenshots/a6-feedback-controls.png) | Accept/reject/alternative controls, optional rating, optional comment. |
| Feedback and saved decision | [a6-feedback-saved-decision.png](docs/screenshots/a6-feedback-saved-decision.png) | Scripted alternative/comment persisted; UTC timestamps and Not rated rather than an invented score. |
| Saved-session navigation | [a6-decision-history.png](docs/screenshots/a6-decision-history.png) | Reopened session and the corrected **Saved summaries** button. |
| Representative fallback | [a6-fallback-insufficient-options.png](docs/screenshots/a6-fallback-insufficient-options.png) | One supported option, explicit shortfall, no fabricated alternatives, usable user controls. |

![Decision history with the Saved summaries button; synthetic fixture](docs/screenshots/a6-decision-history.png)

Reproduce the isolated browser check and all nine images from the repository root:

```powershell
.\.venv\Scripts\python.exe docs/evaluate_decisions.py
```

The utility requires optional Playwright and installed Microsoft Edge. If Playwright is missing, install it in the documentation environment with `.\.venv\Scripts\python.exe -m pip install playwright`. It uses the installed Edge channel; the application does not require Playwright. It blocks external application HTTP calls, uses an in-memory SQLite URI explicitly, does not modify MySQL or sign into a real account, and writes only the screenshot files and `docs/a6-browser-evaluation.json`. The JSON reports only asserted browser checks, with human evaluation marked planned.

## Future Work After Deployment

The following broader extensions remain proposals; the initial A6 severity/relevance policy and confidence rubric above are implemented.

1. **Additional evidence factors:** evaluate structured asset applicability and corroboration when those fields become available, preserving the current separation of severity, confidence, freshness, and relevance.
2. **Evaluate ranking changes after deployment:** compare the current severity-first policy with alternative relevance/applicability policies using the same versioned evidence snapshots and reviewed feedback. Check ordering quality, explanation clarity and missing-data behavior before changing production rules. Model-assisted explanations remain an optional research idea, not an implemented or automatically preferred replacement.
3. **Evaluate retrieval improvements:** compare acronym/synonym expansion, MySQL full-text search, and embeddings against the existing labeled literal-search baseline. Measure precision, recall, ranking quality, latency, and cost rather than assuming semantic retrieval is better.
4. **Extend explicit feedback:** add cited-finding corrections and missing-evidence flags alongside the implemented optional usefulness ratings/comments; add retention/deletion controls. Do not infer approval from passive usage.
5. **Use feedback carefully:** review correction themes and grounding failures, create an anonymized evaluation set where permitted, and require measurable improvement before changing prioritization or prompt versions.
6. **Expand comparison controls:** consider analyst-adjustable scenarios alongside the implemented factors, alternatives, human selections, and frozen decision history.

## A5 Requirement Checklist

| A5 requirement | Status | Evidence or remaining gap |
| --- | --- | --- |
| Threat summarization selected and scoped | Implemented | Generates summaries, cited findings, and limitations; no recommendation or classification feature. |
| Existing retrieval reused and ranking preserved | Implemented | `services.summary_context` calls the existing retrieval service and keeps page order. |
| Bounded, honest context | Implemented | Five-record, 12,000-byte, and per-field limits; subset/truncation metadata; missing values retained. |
| Versioned, source-grounded prompt | Implemented | `a5-threat-summary-v1` separates system rules, request, context, and schema and treats record instructions as untrusted. |
| Configurable hosted model integration | Implemented | Backend OpenAI Responses API with strict Structured Outputs, server-side key, configured model, timeout, and no unlimited retry. |
| Structured validation and citation checks | Implemented | Exact fields/types, content/list limits, malformed-output rejection, and supplied-context ID membership. |
| Persistence and traceability | Implemented | `StoredIntelligence` saves request, validated JSON, prompt/model metadata, UTC time, source IDs, and exact context snapshot. |
| Additive migration | Applied; schema/read checks verified | Existing additive A5/A6 scripts were applied to the configured MySQL database; required columns and constraints were checked without resetting existing data. |
| Search-page generation interface | Implemented | POST action preserves query, filters, sort, page, and results; duplicate submission guard and loading state are present. |
| Generated output, JSON, history, and detail views | Implemented | Escaped display includes findings/source links, limitations, coverage, model/time, readable JSON, and owner-scoped stored history/detail. |
| Failure handling and rollback | Implemented | Empty retrieval skips provider; configuration, rate, timeout, provider, validation, and database failures have safe messages; failed writes roll back. |
| Automated A5 and regression tests | Implemented | Documented run: 154 passed and 7 skipped using mocked provider responses and isolated SQLite. |
| Manual factual-grounding review | Checklist implemented; live review remains | Use `docs/a5-grounding-checklist.md`; no live-provider output was claimed or reviewed in the documented run. |
| A5 screenshots | Scripted failure captured | Edge shows the 429 warning and preserved search results. A successful live generation screenshot remains unavailable. |
| Live OpenAI and MySQL verification | MySQL verified | Aiven migration, reads, decision writes and concurrency were verified. Edge used a scripted summary. Live OpenAI output remains unverified. |

## A6 Requirement Checklist

| A6 requirement | Status | Evidence, limitation or remaining work |
| --- | --- | --- |
| Decision problem and target users | Documented | Investigation order for students, junior analysts and small teams; no claim that their systems are affected. |
| Preserve Flask, SQLAlchemy/MySQL, search and CRUD | Implemented; regression checked | Existing services remain; 252 automated tests passed. No separate production database or replacement search introduced. |
| Preserve A5 as the intelligent foundation | Implemented | Uses validated A5 findings and the exact stored generation context/metadata; no additional ranking/explanation model call. Live-provider grounding review remains. |
| Reuse retrieved evidence without extra threat API calls | Implemented; automated check | Entire decision workflow tested with external HTTP and summary generation blocked; options stay inside the A5 snapshot. |
| Separate decision logic, retrieval, provider and storage | Implemented | Pure `decision_support.py`; retrieval/A5 services retained; persistence in `decision_storage.py`. |
| Decision workflow diagram | Documented | New-request path plus saved-summary reuse and separate display acknowledgements. |
| One primary and two supported alternatives | Implemented; fixture/browser checked | Three distinct IDs when supported. Fewer records disclose a shortfall; unknown severity/date inconsistency can prevent a primary. |
| Transparent ranking and tie-breaks | Implemented; tested | Eligibility, severity, relevance, saved order; factors and tradeoffs visible. This is an ordinal policy, not a measured risk score. |
| Evidence-linked explanations and source snapshots | Implemented; tested | Citation sets, exact historical evidence pages, source links when available, frozen options and A5 FK. Citation membership does not establish factual truth. |
| Distinguish relevance, priority and confidence | Implemented; documented | Search matching differs from severity-led investigation order and rule-based evidence assessment. |
| Exact confidence rubric and freshness threshold | Implemented; documented/tested | High/Medium/Low checks and complete-day 0–90/91+ boundary described; missing evidence lowers confidence or prevents a recommendation. |
| Compare cybersecurity criteria and unknown values | Implemented; browser checked | Eight-column comparison includes targets/categories, source freshness, mitigation and confidence reasons. Real applicability/source fields are often unavailable. |
| Accept, reject and select alternative | Implemented and tested | Scripted browser controls saved an alternative in SQLite. The Aiven suite verified decision persistence separately. Decision review of real OpenAI output remains unverified. |
| Optional usefulness rating and comments | Implemented; tested | 1–5 scale, NULL when skipped, independent optional comment, UTC timestamps. No human ratings collected; no automatic learning/retraining. |
| Store displayed session/options/explanations/confidence | Implemented; schema applied | Four A6 tables reference A5 rather than duplicate its source context. Historical presentation stays frozen. |
| Foreign keys, owner access and CSRF | Implemented and tested | Composite session/option FK, trusted session ownership and CSRF. The live MySQL suite checked foreign-key enforcement and concurrency. |
| Telemetry and duplicate handling | Implemented; tested | Visibility acknowledgements and decision/alternative/feedback/rating events; unique keys and transactional writes. Browser signals are not proof of human attention. |
| Failure handling and fallback paths | Implemented; tested | Empty/short options, missing evidence, Low confidence, provider outage and failed writes; no fabricated output or false save confirmation. |
| Responsive interface and Saved summaries navigation | Implemented; browser smoke-checked | Correct button label opens history; 390px table scrolling/page width checked. Comprehensive keyboard/screen-reader and real-account review remain. |
| Automated and actual browser evaluation | Completed for documented fixtures | 252 passed/8 skipped; 14 scripted browser checks. Results and provenance retained in JSON; no security-outcome claim. |
| Classmate evaluation without AI credits | Planned | Two tasks assess search, evidence interpretation, and search activity. Record only actual participant observations. |
| Required A6 screenshots | Captured | Nine real Edge UI images, including explanation, two alternatives, confidence, comparison, feedback, saved choice, history label and one-option fallback. Synthetic fixture/mock-provider provenance is explicit. |
| Live deployment verification | Partial | TLS, additive migration/schema and history reads verified. Real-provider factual grounding, real-account browser flow, MySQL decision writes and concurrent writes remain. |
| Future improvement plan | Documented; not implemented | Richer applicability/source context, reviewed feedback and controlled ranking comparisons after deployment; no automatic adaptation claimed. |
