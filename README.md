# Exhume Agent

Exhume Agent is currently a playground not usable and prone to major changes.

## Execution policy

An instruction starts bounded internal evidence analysis automatically. Read-only
SQLite queries, SQLite specialist delegation, scoped file specialists, native
comparisons and attachment hashing do not need per-step approval. The runtime
records `PolicyAuthorized` decisions separately from investigator approvals and
saves a checkpoint after each step. The current instruction defines the turn's
objective; previous requests provide context. A completed answer ends the turn,
even when the checkpoint proposes optional future paths. Unfinished objectives
can continue along the recommended internal path for at most four steps per
turn, within the existing session deadline and each step's call, retry, time and
output limits. Send Continue or explicitly select a step to resume a saved path.
When a path mixes internal and external work, independent internal operations can
run first; dependencies on deferred external operations remain blocked.

External host tools, shell commands and unknown integrations require an
investigator decision. Shell capability and the case external-tool policy must
also permit execution. Document specialists request approval before launching
configured PDF/OCR programs on a specific extracted file; denial, cancellation or
absence of an approval interface starts no document process. Native text and DOCX
decoding require no such prompt. Background/headless PDF tasks fail explicitly
when they cannot obtain machine-tool approval.

Autonomy does not change selected evidence, the read-only SQLite authorizer,
source identity checks, configured provider/account restrictions or provisional
finding reviews. New tools default to requiring approval; model descriptions and
processing-destination declarations cannot mark a tool safe for automatic use.

## Configurable investigation teams

`ExhumeAgent::with_team(TeamConfig, secrets)` pins one lead model, a designated SQLite index specialist, and any number
of named image, audio and document specialists for a session. Connections have
independent provider endpoints and credentials; model selections refer to those
connections. The original `AgentConfig` constructors remain available.

For connected-account authentication, each resolved provider/endpoint/model is
bound to one account across the lead and enabled specialists. Multiple roles can
reuse that model on the same account; different models can select different
accounts. Conflicting drafts remain editable but cannot be saved or executed.
Use explicit OpenAI-compatible connections for custom inference servers;
unsupported saved provider IDs are rejected without automatic fallback.

The lead proposes steps using `delegate_task` and `follow_up_task`. Each operation
requires scoped `specialist_id`, `file_id` and `partition_id` source selectors.
The host retains execution authority. A new task starts with only its explicit
objective and source passages for file tasks; index tasks additionally receive relevant case context. Follow-ups retain that task's
conversation, original source hash and cumulative time budget. Following up in a
later step additionally requires explicit `task_id` selection in that step's source
selectors. Tasks run sequentially within the existing session execution loop.

Results contain provisional interpretations with quotes validated against their
source passages. This checks citation membership, not interpretation accuracy.
Transcripts and provenance persist in `agent_specialist_tasks`; remote requests
may continue after local cancellation. Model interpretations are not automatically
cross-verified; native case correlation is described below.

Documents support DOCX body paragraphs, UTF-8 text lines, and PDFs with page
citations. PDFs require explicitly configured Poppler (`pdfinfo`, `pdftotext`,
`pdftoppm`) and Tesseract executables. Every processed PDF page is rendered and
OCRed so mixed text/scanned documents are included. Processing is bounded to
20 MiB per source, 20 PDF pages and 128 KiB of extracted text; sampled coverage
is reported. Headers, annotations, embedded objects and document attachments
are outside this decoder's coverage. PDF engines are not bundled or installed
automatically. Audio profiles select both a transcription model and a reasoning
model; timestamps are included when the transcription service supplies segments.

Native Ollama transcription profiles use an explicitly selected installed audio
model and the configured server’s `/v1/audio/transcriptions` endpoint. Root,
`/api` and `/v1` connection URLs are normalized without changing the server
origin. Current Ollama audio input requires WAV; converting other formats needs
a separate derived-copy operation. Returned timestamps describe chunks rather
than word alignment. Native Ollama reasoning alone does not enable transcription.

The CLI accepts `--team-config <team.json>` (or `AGENT_TEAM_CONFIG`). The file
uses the public `TeamConfig` JSON schema and never includes API keys. Supply keys
using `AGENT_KEY_<CONNECTION_ID_IN_UPPERCASE>` environment variables. `/team`
prints the configuration and destinations for the case processing policy;
`/tasks` lists tasks, and `/task <id>` displays a task transcript. CLI case policy
continues to require explicit destination approval.

Thanatology provides the editor under Settings → Investigation models. Saved
settings affect new sessions; existing sessions retain their configuration.
Existing background category switches select the configured category defaults
when a team is saved. Batch tasks use the same runner, retain an investigation
record, and stop on errors rather than reporting complete analysis. Credentials
are stored separately, bound to connection ID, provider and normalized endpoint.

### SQLite index specialist and file isolation

Team configuration schema 2 requires an enabled default `index_sqlite` profile.
It has its own connection/model and bounded task conversation. Schema-1 teams
migrate in memory by adding this role using the selected lead connection/model;
review and save its independent model selection in Settings. Missing/disabled
schema-2 index defaults fail validation; there is no direct-SQL fallback.
The CLI also creates this role from its selected model when no team file is given.
Existing library constructors retain legacy behavior until `with_team` is used.

The lead calls `delegate_index_task` with `specialist_id`, `evidence_id`, an explicit
`partition_ids` array (empty means the selected whole evidence), `objective`, and
optional relevant `context`. `follow_up_index_task` additionally takes `task_id`.
An optional typed `retrieval` request selects native search, record fetch,
aggregate or bounded relationship traversal. These operations return a cited
evidence packet without a specialist reasoning request. Objective-only tasks
retain the schema-aware model-planned SQL path. Task records expose the execution
engine, phase timings and packet provenance; native operations still consume the
parent step's work/time/output budgets.

New model-facing index calls explicitly select `strategy: "native"` or `"sql"`.
Counts and inventories use a native aggregate; canonical message counts filter
`kind = mobile.communication.message` and group by parser or partition. SQL
fallback requires a justification describing a native capability the requested
analysis lacks. Existing objective-only requests remain readable/executable.
Native packets include indexing-run coverage limitations so a count of retained
records is not mistaken for complete original-evidence coverage.
Index source selectors constrain those three identity fields. SQLite gets the
scoped schema and selected case facts/allegations, not the lead conversation.
Its queries run through read-only, scoped TEMP views with a native SQLite
read authorizer: base-table bypasses, credentials, agent history, writes and unsafe
functions are denied. Queries, failures and provider provenance are persisted;
nested SQL consumes the same authorized step call/time/output bounds. Schema and
index-run changes invalidate the task. Absent/incomplete inventory is reported
as partial coverage. Binary and overlong results are bounded explicitly.

Scoped readers are retained through exclusive bounded leases. Source replacement,
canonical publication/schema changes and unexpected commits invalidate admission;
connections retain fixed scope/authorizer rules. Query cancellation is operation
scoped, and no read transaction is held across model requests.

Thanatology's Evidence search tab builds the optional sidecar and upgrades tracking
metadata in legacy derived indexes without re-extracting artifacts. Ordinary
status/search calls remain read-only. Configure optional `embedding_model` in
Investigation models → Indexing options for Ollama semantic/hybrid search.
Embeddings use the selected server's `/api/embed`, enforce source destination
policy, and bind profiles to installed model digests. Building/resuming embeddings
is explicit; keyword search and the relationship graph require no embedding model.

SQLite returns cited records and host-resolved candidate references. Index row IDs
and filesystem identifiers are separate. Candidate discovery does not authorize
file dispatch: the lead must propose a separately scoped examination step.
`delegate_task` / `follow_up_task` accept only the selected file identity and narrow
objective; nonempty `context` is rejected. Models receive the file's derived
passages/OCR/transcript as appropriate, never an inherited case conversation.

Task records now include an `index` or `file` target; legacy top-level `file_id`
and `partition_id` are nullable for index tasks. Existing file records remain
readable. Consumers must handle both target types. The native SQLite authorizer
adapter uses SQLx's locked handle and the already-resolved `libsqlite3-sys` ABI;
its callback retains no Rust userdata and its invariants are exercised by tests.

## Case investigations and correlations

`CaseWorkspace` owns a separate derived SQLite store, sessions, task transcripts,
source catalog history, observations, correlations and investigator decisions.
Each selected evidence index opens read-only; local evidence/partition/file IDs
may overlap between indexes. Every case task therefore requires `source_id`.
References retain that source, the case evidence ID, local record and filesystem
IDs, original path, and index generation. `CaseSourceInput::evidence_id` is the
host's case/catalog ID; `index_evidence_id` is the ID inside that source index.
Credentials are supplied separately through `BodyOpenOptions`, never the catalog.

The native first version collects bounded `chat.v1` messages, exact namespaced
participant identifiers and attachment references already produced by the indexer.
Rules in `exhume_indexer::correlation` compare exact message bodies and sender
namespaces inside a configured UTC window, exact identifiers, attachment names
(weak candidates), and explicitly computed SHA-256 file digests. Cross-application
identity resolution, fuzzy matches, automatic contradiction detection and
arbitrary artifact adapters are outside this first version. Missing timestamps,
unknown precision, incomplete indexing, shared origins and unavailable sources
remain explicit limitations. Different exhibits never establish independence by
themselves. Matching does not establish a person's identity or transfer direction.

`AgentSession::run_case_comparison` records an explicit human decision and executes
native collection/comparison using the ordinary step permissions, execution log,
limits and cancellation. It contacts no model. Attachment byte checks require a
separate exact selection: `run_case_hashes` selects 1–10 stored attachment
observation IDs, reads at most 20 MiB per file through the normal evidence access
path, and recomputes relationships. File specialists still receive one file and
narrow instructions. Their scoped `source_target` is the complete
`{source_id,file_id,partition_id}` tuple, preventing independent ID lists from
combining targets across sources.

A case source declares permitted processing destinations. Derived data inherits
those restrictions; a lead or index task receiving case-wide context needs a
destination permitted by every source in that context. Lead-generated file-task
instructions inherit that case-wide restriction too, although only the selected
file and narrow instructions are sent. Empty permissions permit
native comparison only. Model agreement is not automatically accepted as
corroboration. Links start provisional; acceptance, rejection and requests for
corroboration retain append-only decision history. Index-run/schema changes,
index replacement and detectable source metadata changes make links stale without
erasing earlier observations or decisions. These generation checks are not a
replacement for acquisition hashes or immutable evidence storage.

Thanatology opens this workflow from **Case details → Investigate selected
evidence**. Choose sources, allowed model connections and optional shared-origin
groups. The case window retains Investigation/Conversation and adds correlation,
evidence graph and UTC timeline views, raw record inspection, review decisions
and a correlation report. Disk images, logical images and folders are supported;
other evidence types remain visible coverage gaps. Native original-file navigation
requires the index's evidence ID to match the application's evidence ID and all
viewer identifiers to fit JavaScript's safe integer range; otherwise exact raw
references remain available. Previews extract at most 20 MiB through the selected
source reader, verify indexed size and any recorded digest, and retain the original
logical path separately from the cached bytes. They never use a global desktop
filesystem or an unconfined index-supplied host path.

For the CLI:

```sh
exhume-agent --case-manifest ./case.json --team-config ./team.json
```

See [examples/case.json](examples/case.json). Paths resolve relative to the manifest.
Do not put the case store inside an original evidence directory. Supply endpoint
keys through the same `AGENT_KEY_<CONNECTION_ID>` environment variables used by
team configuration. The CLI manifest currently does not load encrypted-image
credentials; library and Thanatology hosts can supply them separately.

- `/brief` displays the case template; `/brief <JSON>` saves its objective/policy.
- `/compare {"source_ids":["phone","laptop"],"max_records":100,"window_ms":300000}`
  runs a bounded native comparison without approval.
- `/case` displays sources, coverage, observations, links and their validity.
- `/hash-attachments {"source_ids":["phone","laptop"],"observation_ids":["<left>","<right>"],"window_ms":300000}`
  selects those native byte checks without approval.
- `/correlation-review <id> accepted|rejected|needs_corroboration <reason>` records a
  review and refreshes `correlations.md` in the case directory.

Native collection is currently capped at 200 messages and 200 attachment references
per source, with bounded query cells/work, 16 sources, at most 10,000 observations
or 16 MiB per collection, 10,000 displayed observations
or 16 MiB, 2,000 displayed links, and 250,000 candidate comparisons. Coverage and
truncation are recorded; a bounded empty search does not establish absence.
