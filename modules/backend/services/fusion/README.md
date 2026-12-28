# Entity-Fusion layer (`services/fusion`)

Cross-module + cross-host DFIR correlation. Each host-centric module's raw output
maps into ONE shared typed entity graph, is correlated **deterministically in code**
(no LLM), then narrated into a 3-altitude case report + interactive chat. Cost scales
with *signal*, not raw data; the LLM only narrates a distilled, in-window graph.

Strictly additive — a **Case is a workflow row** (`automation_type='case'`); no existing
pipeline is modified, no new database.

## Modules
| file | role |
|---|---|
| `schema.py` | `Asset/Entity/Relationship/Finding/FusionGraph` + forensic-integrity merge (conflicting facts kept with provenance) |
| `keys.py` | natural keys — `asset:endpoint:{client_id}` anchor, `process:{asset}:{pid}:{createtime-bucket}` (PID-reuse guard), **global** IOC/domain-account/hash (→ cross-host) |
| `severity.py` | one 5-level scale across memory(numeric)/SIGMA(str)/CVE(CVSS) |
| `native.py` | the only door to `fusion_rs.abi3.so`, the engine in Rust (`modules/backend/rust/fusion_rs`; the image build makes it, `rust/fusion_rs/build.sh` makes it in a checkout). There is no copy in Python: without the library a fuse stops with an error that says so |
| `mappers/__init__.py` | raw module output → entities+relationships, over the library (agentic splits N clients by `_client_id`; **cloud bridges UPN/source-IP to endpoint accounts** for cross-domain correlation) |
| `external_logs.py`, `file_readers.py` | External data: reads an uploaded file, and the case's model for a file with no known structure. Columns, rules (`config/sigma-*`, `config/external_log_rules.yaml`) and behaviour run in the library |
| `rust/fusion_rs/src/details.rs` | parses the Hayabusa `Details` KV string → links each SIGMA detection to the **process/account/IOC** it names + reconstructs short-lived processes Pstree missed |
| `correlate.py` | `assemble` (in the library: PID-reuse, cross-host/lateral movement, derived findings, severity rollup), and the views of a finished graph: scope, time window, names |
| `render.py` | 3 altitudes: macro / **infrastructural attack timeline** / per-asset; + IOC table + MITRE |
| `llm_sim.py` | **LLM engine — flag-gated** (`agentic.fusion_llm_mode`). `generate_report` (narrate: one call per phase via `_phase_sections` + a synthesis pass when the case is segmented, otherwise a single focused call) + `generate_disposition_checklist` + `chat` (+ `detect_disposition` FP-triage). Any failure → deterministic fallback. |
| `budget.py` | tokenizer-free `chars/4` budget guard + per-altitude caps (report/chat); `distilled()` step-down |
| `calibrate.py` | finding-level precision/recall/F1 scorer + `build_baseline` + threshold `sweep` over the labeled fixtures |
| `kb.py` | cross-case knowledge base on the running ES — index case entities, enrich new cases with prior sightings (**enrichment-only**, degrades silently without ES) |
| `store.py` | Case CRUD + `fuse_case` (map → assemble w/ baseline+window → narrate → token A/B → KB) + `load_baseline` + `watch_and_fuse` |

## API (`routes/case_routes.py`)
```
POST /api/cases                 create {name, time_window, initial_access, min_severity}
POST /api/cases/quick           0->1: create + attach + fuse + report in one call
POST /api/cases/<id>/attach     {run_ids, fuse|watch}
POST /api/cases/<id>/fuse       (re)build graph + report
POST /api/cases/<id>/chat       {question, thread?} -> grounded answer (thread: a colleague's, owner/Admin+ only)
GET  /api/cases/<id>/chat       every analyst's thread {user,label,messages,asking,can_write}, me, version, here
GET  /api/cases/<id>/version    case_version {v,by,at}, edit_versions, me, here (the open page's live poll)
GET  /api/cases[/<id>]          list / detail
GET  /api/cases/runs            attachable module runs (UI picker)
GET  /api/cases/<id>/report|graph|timeline
```
**UI:** `/<host>/cases.html` — pick runs, fuse, view report (chips/IOC/MITRE), chat.

## Use a real LLM
Set `agentic.fusion_llm_mode = "real"` in `frontend_config` (with an API key in
`agentic.online_llm`, or an offline Ollama). `generate_report`/`chat` then narrate the
**distilled graph** via `call_llm(run_id=case_id)` — real token/cost land on the case's
`llm_metrics`, and the deterministic **fact tables (IOC/MITRE/per-host) are appended
verbatim, never sent to the model** (so they can't be hallucinated and cost no tokens).

### Chat host/identity resolution (`resolve.py`)
Chat resolves the host/account named in a question (case-insensitive, partial — `desktop-566`
→ `DESKTOP-566AT85`) and pins its full context. Ambiguous name → it asks which (offers all,
accepts "both"); likely typo → "did you mean…?"; partial hash/IP → ignored (exact only). A
name that matches nothing just answers normally — **the user is never blocked.**

> ⚠️ **`chat_send_full_context` is LOCKED ON per case — COST NOTE.** Chat bypasses
> resolution/clarify and sends the **full distilled graph on every chat message**: no question
> is ever gated, at a higher per-message token cost than the ~20-entity question-scoped
> subgraph. It used to be an opt-in (`agentic.chat_send_full_context`, default `false`);
> host-resolution mode made chat robotic, so `store.set_analysis_config` now writes it `True`
> on every Configuration save, with `llm_use_full_context=True`, `report_detail="explicit"`
> and `llm_max_output_tokens=None` (the model's max). That is why a first Refusion logs
> "Configuration saved — N setting(s)" with these four among them, and why
> `POST /api/cases/<id>/config` with one key answers with them too: they are the locked
> values, not settings the request changed.
Any LLM failure → deterministic fallback. Default `simulated` (airgap-safe, no key).

## Cross-module / cross-host "combining" (the join points)
Independent observations fuse through **global natural keys**, so correlation spans modules
and hosts in one graph:
- **Detection→entity linking** — Hayabusa `Details` (PID/Proc/User/ParentPID/Hashes/TgtIP)
  attaches every SIGMA detection to the process/account/IOC it's about (no more orphan
  events) and reconstructs short-lived attack processes that exited before Pstree ran.
- **Cross-host indicators** — same `ip`/`domain`/`hash`/domain-`account`/`yarahit` on ≥2
  hosts → a lateral-movement / shared-C2 finding. Benign anomaly-0 telemetry IPs are gated
  out so cloud noise on many hosts never false-alarms.
- **Hash-identity bridge** — the same binary keyed by SHA1 (Amcache), SHA256 (Pslist), or
  MD5+SHA256 (Hayabusa) collapses to ONE node (`bridge_hashes` in `corr_a/hosts.rs`), so cross-host
  binary tracking works regardless of which algo each source reported.
- **Auth / Kerberos** — `LogonSessions`/`CondensedAccountUsage` enrich the
  `account→authenticated→asset` edge (src_ip, auth_package, logon_process); domain accounts
  are global-keyed → cross-host lateral movement; `Kerberos.GoldenTicketTriage` `Suspicious`
  → a Golden/Silver-Ticket finding (T1558).

## The layered detection architecture (signatures + ontology + LLM)
Three paradigms combined, not competing:
- **Signatures** (Hayabusa SIGMA + DetectRaptor) = high-precision sensors for known
  techniques. Detection-linking (`rust/fusion_rs/src/details.rs`) makes them self-contextualizing; the
  blind-spot detections (LolDrivers→BYOVD T1068, HijackLibs→DLL-hijack T1574, Bootloaders)
  are typed to driver/dll/firmware entities + findings.
- **Ontology** (`correlate`) = deterministic cross-host/cross-module correlation. The
  precision core; produces detections signatures can't (cross-host campaigns, coordinated
  activity). **Never mutated by the LLM.**
- **Segmented LLM narration** (`llm_sim.generate_report`) = the incident-grouping the
  rules+ontology can't do, done where it is actually visible. `render._resolve_altitude`
  decides `macro` (the case splits into phases worth triaging BETWEEN) or `focused` (one
  explicit theory); a macro run makes one model call per phase in parallel plus a synthesis
  pass, and each phase is sized to the configured model's context independently. Stored as
  `details["report_md"]` — the report IS the analysis.

  A second whole-case "advisory" pass (`analyze`, incident_groups + grounded hypotheses)
  used to sit here. Removed: its groups duplicated the report, its renderer was never wired
  to a tab, and its output was empty or unparseable on every live run but one.

## Interactive FP-triage (the human-in-the-loop)
Most domain detections are benign IT/employee activity. The chat is the disposition loop:
the analyst says "that PsExec on DC01 was our IT admin" → `detect_disposition` grounds it to
a real finding/entity → `store.set_disposition` records it + re-fuses → `correlate.
_apply_dispositions` down-ranks it to informational + annotates the attribution (never
silently for ≥critical). `scope=environment` folds it into the baseline → suppresses across
future cases. One correction → durable fleet-wide noise reduction.

## Accuracy: baseline-subtraction (the FP fix)
Provisioning/automation produces attack-like SIGMA bursts. A known-clean baseline
(an `automation_type='fusion_baseline'` row keyed by host, grown from operator
dispositions scoped to the environment); `fuse_case` then **subtracts** baseline SIGMA titles before emitting
findings (never suppresses ≥critical), and the window-scoped **coordinated-activity**
finding counts only *non-baseline* detections. On the committed purple-team fixtures this
takes macro-F1 from 0.143 → **1.0** (clean silent, simulated attack fully recognized).

## Test
```
bash modules/backend/rust/fusion_rs/build.sh          # once, and after each change under rust/fusion_rs
python3 -m pytest tests/test_fusion_<area>.py -q     # one process per file; tests/_engine.py gives single steps of the library
# calibration only (precision/recall on the real clean/attack fixtures) + threshold sweep:
docker exec -w /app intact_backend python3 -m services.fusion.calibrate --sweep
```
Suites: `test_fusion` (correlation), `test_budget` (token caps + facts-not-sent),
`test_llm_contract` (mocked real-LLM seam), `test_baseline_fp` + `test_baseline_subtraction`
(the FP regression gate), `test_chat_retrieval`, `test_kb_enrichment`, `test_fuzz_mappers`.
Fixtures `fixtures/{clean,attack}.json` are real Velociraptor purple-team data.
Validated end-to-end on real VolWeb evidence-6 (isolates the MsMpEng + powershell_ise
RWX injections) and on a multi-host fixture (cross-module process merge, cross-host
C2 IP + admin account → lateral movement, cross-host file hash, injected-process-with-C2).

## Workflow fit (staged triage → escalation)
Real flow: **Phase 1** = Velociraptor + AWS/Azure across everything → the report's
**Escalation** section ranks hosts and flags which look extremely malicious. **Phase 2** =
run memory + Timesketch only on those hosts → attach to the same Case → re-fuse enriches
them. The Case is a living workspace (`attach {watch:true}` auto-fuses on completion).

## Roadmap
- **Done:** memory/agentic/cve/timesketch/cloud(AWS+Azure) mappers; cross-module +
  cross-host + cross-domain (cloud↔endpoint) correlation; triage/escalation; report+chat+UI.
- Phase 3: `engagement/builder.py` consumes the case graph (retires the regex fusion).
- Wire the real LLM (one line in `llm_sim.py`); validate mappers on a live hunt.
- Cross-case ELK knowledge base (threat-intel / baseline over all cases); launch-runs-
  from-a-case (the `watch_and_fuse` plumbing is already in place).
