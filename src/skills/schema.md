## Database Schema

### system_files — indexed filesystem entries
Columns: `id`, `evidence_id`, `partition_id`, `identifier`, `absolute_path`, `name`, `ftype`, `size`, `created`, `modified`, `accessed`, `permissions`, `owner`, `group`, `display`, `path_key`, `parent_path_key`, `depth`, `is_dir`, `sig_name`, `sig_mime`, `sig_exts`, `anomaly_flag`, `host_path`, `metadata`

Key semantics:
- `identifier` — the `file_id` consumed by `extract_file`, `query_sqlite_file`, `describe_image`, and `transcribe_audio`. Use this, not the index row `id`.
- `ftype` — `'File'` or `'Directory'`; `is_dir` is 1/0 equivalent.
- `absolute_path` — logical forensic path inside the evidence (e.g. `/Windows/System32/cmd.exe`). Use for pattern matching and artifact path lookups. **Not** a valid host path.
- `host_path` — a host filesystem path, which may refer to original evidence. It does not grant shell access. Approved external-tool commands must operate on verified extracted copies, using the returned `dump_path`.
- `sig_name` / `sig_mime` / `sig_exts` — magic-byte file type, populated after identification runs. May be NULL — fall back to filename heuristics (`LOWER(name) LIKE '%.exe'`).
- `anomaly_flag = 1` — an indexed extension/signature mismatch. Treat it as an observation to assess against the objective, not proof of malicious activity.
- `created` / `modified` / `accessed` — Unix epoch seconds. Use the `timeline` view for cross-event temporal queries.
- `metadata` — JSON blob with filesystem-specific extended attributes (MFT attributes, APFS xattrs, Linux xattrs, etc.).

### artifacts — recognized forensic artifact matches
Columns: `id`, `evidence_id`, `file_id`, `partition_id`, `name`, `description`, `parser`, `tag`, `category`

- `category` values: `system`, `network`, `users`, `application`, `media`
- `tag` values: `logs`, `persistence`, `registry`, `execution`, `history`, `browser`, `security`, `filesystem`, `memory`, `user_activity`, `network`, `media`, `communications`, `packages`, `device`, `accounts`, `jobs`, `config`
- Query by category/tag to find artifact classes: `SELECT * FROM artifacts WHERE tag = 'persistence'`

### artifact_objects — parsed artifact content
Columns: `id`, `evidence_id`, `partition_id`, `artifact_id`, `file_id`, `parser`, `kind`, `text`, `json`, `created_at`

- `parser` — producer of the record (e.g. `windows_evtx`, `windows_pe`, `mobile_ios_imessage`, `mobile_ios_whatsapp`, `ai_specialist`)
- `kind` — record type within parser output (e.g. `event`, `module`, `message`, `record`, `entry`)
- `text` — human-readable summary; `json` — full structured data
- Historical model analyses may be cached under `parser = 'ai_specialist'`:
  `SELECT file_id, kind, text FROM artifact_objects WHERE parser = 'ai_specialist' AND file_id = ?`
- Such records are prior interpretations, not newly verified source observations. Check their provenance and corroborate when relevant. Configured team sessions use isolated specialist tasks; legacy sessions use bounded media tools. Task transcripts, source passages and provenance are stored in agent_specialist_tasks and are inspectable through the task APIs.
- Inventory parsed data: `SELECT parser, kind, COUNT(*) FROM artifact_objects GROUP BY parser, kind`

### partitions
Columns: `id`, `evidence_id`, `kind`, `first_byte_addr`, `size_sectors`, `sector_size`, `size_bytes`, `fvek`, `description`
- `kind`: `mbr`, `gpt`, `logical`, `folder`
- `fvek` — BitLocker Full Volume Encryption Key (hex) if unlocked. Omit this credential column from inventory queries and model inputs.

### investigation_notes — legacy notepad
Columns: `id`, `file_id`, `path`, `note`, `significance`, `created_at`
- Historical notes can be queried within approved scope. New findings are saved by `finish_investigation_step` with execution references, exact excerpts and automatically generated reproduction instructions. Legacy significance values are not path-confidence scores.

### artifact_attachment_refs — messaging app media cross-references
Key columns: `parser`, `app`, `local_path`, `remote_url`, `kind`, `mime`, `file_name`, `file_size`, `resolved_file_id`, `resolved_host_path`, `preview_base64`
- Populated by messaging parsers (iMessage, WhatsApp, Signal, Telegram, Messenger).
- `resolved_file_id` is the index row ID (`system_files.id`). It is NOT the filesystem identifier used by file tools.
- `resolved_fs_identifier` is the filesystem identifier (`system_files.identifier`). Resolve the correct evidence and partition as well.
- `resolved_host_path` is legacy host metadata and is not exposed to the index specialist. File extraction belongs to the runtime; never construct or pass a host path.
- Likewise, `artifacts.file_id`, `artifact_objects.file_id`, and `timeline_events.file_id` refer to index rows; join them to `system_files.id` to obtain the extraction identifier.

### Index coverage

- `index_inventory(evidence_id, partition_id, run_id)` identifies the retained inventory generation.
- `index_runs(id, evidence_id, partition_id, status, started_at, finished_at, report_json, error)` records coverage and phases. `complete` is distinct from partial, failed or running work.
- `index_issues(id, run_id, evidence_id, partition_id, phase, path, record_id, code, action, message, details_json, created_at)` records gaps and parser failures.
- A query returning zero rows is a successful query, not proof that the original evidence contains no matching material. Missing coverage, parser support and incomplete runs must remain explicit.
- `timeline_events` contains parsed event timestamps (`ts`), source, event_type, description, file_id, artifact_object_id and actor. The `timeline` view below covers filesystem timestamps; they are different sources.

### Index-specialist query contract

The host supplies live scoped schema columns. Only those columns/tables are available; credential fields, host paths and agent/session tables are denied by SQLite. Direct `main.*` reads are denied. Use the unqualified scoped views. SQL parameters are scalar values, separate from the query string.
To recommend file examination, join to `system_files` and select `system_files.id AS index_row_id`. The runtime returns validated candidate references with both index row and filesystem identifiers. Return those reference IDs; never invent references. Candidate discovery does not authorize file extraction or sending evidence to another model.

### Views

**timeline** — unified filesystem timestamps across all files
Columns: `evidence_id`, `partition_id`, `row_id`, `identifier`, `absolute_path`, `host_path`, `name`, `sig_name`, `anomaly_flag`, `event_type` (`'created'`|`'modified'`|`'accessed'`), `event_time` (ISO string), `ts_unix` (integer)
Temporal correlation: `SELECT * FROM timeline WHERE ts_unix BETWEEN 1700000000 AND 1710000000 ORDER BY ts_unix`

### Full-text search
Configured teams use typed native retrieval through `delegate_index_task` for indexed full-text search. This accesses a separate, source-scoped FTS sidecar and verifies passages against canonical records. A current sidecar must be built first; arbitrary virtual-table SQL remains denied. Objective-only SQL specialist sessions expose standard views only. Legacy direct-query sessions may use `system_files_fts` if present. Legacy example:
`SELECT * FROM system_files_fts WHERE system_files_fts MATCH 'password'`
