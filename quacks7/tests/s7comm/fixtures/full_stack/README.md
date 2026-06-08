# S7comm Full-stack Fixtures

This directory indexes fixture sources for full-stack classic S7comm validation.
Do not store raw packet captures, credentials, block payloads, protection
traffic, hostnames/IPs, plant-specific addresses, or vendor/customer-derived
content here unless the material has completed redaction review and local
retention approval.

Raw captures, credentials, protection traffic, plant-specific addresses,
hostnames/IPs, block payloads, and customer/vendor-derived material are
local-only by default. Commit only redacted summaries, structural metadata,
hashes, or generated fixtures that have been reviewed for redistribution.

## Fixture Categories

- Session fixtures cover EV-001: TCP port 102 session setup, TPKT/COTP
  framing, TSAP route metadata, S7-400H route status, Setup Communication,
  negotiated PDU limits, acknowledgement queue limits, and concurrent JOB
  correlation behavior.
- Variable access fixtures cover EV-002: read/write item ordering, supported
  memory areas, Any-Type and DB-Type addressing, padding, PDU-size handling,
  per-item status, and guarded write paths.
- Block transfer fixtures cover EV-003: upload and controlled download
  transaction summaries, filenames or normalized identifiers, fragment counts,
  reported lengths, statuses, and completion state.
- Diagnostics/control fixtures cover EV-004 and EV-005: default-deny guard
  behavior for writes, downloads, PI services, PLC Stop, activation, deletion,
  compression, and RAM-to-ROM copy, plus Userdata, SZL, protection metadata,
  and explicit opt-in legacy password-authentication reporting.
- Protocol failure fixtures cover EV-006: malformed, truncated, oversized,
  mismatched, duplicate, unknown-reference, queue-overflow, PLC-error, access
  denial, unsupported data type, disabled-context, and unsupported-capability
  cases.
- Interoperability fixtures cover EV-007: reviewed summaries that distinguish
  retained capture, compatible peer, approved hardware, and harness-only proof
  for each required capability group.
- Redaction fixtures cover EV-008: local-only retention notes and redaction
  decisions for captures, block payloads, credentials, protection traffic,
  plant-specific addresses, hostnames/IPs, and vendor/customer-derived content.

## Fixture Index Template

| source type | expected redaction status | evidence id | owning test file/scenario |
|---|---|---|---|
| generated integration fixture | redacted; no host, plant, credential, or raw packet data | EV-001 | `test_session_setup_full_stack.py`; `session_setup` scenario |
| generated integration fixture or reviewed local summary | redacted; addresses and payloads normalized | EV-002 | `test_read_var.py`, `test_write_var.py`; `variable_access` scenario |
| controlled harness summary | local-only until block payload and MC7 derivative review passes | EV-003 | `test_block_upload.py`, `test_block_download.py`; `block_transfer` scenario |
| guard-decision summary | redacted; dangerous request context normalized | EV-004 | `test_guard_policy.py`, `test_write_var.py`, `test_block_download.py`, `test_plc_control.py`; guard scenarios |
| diagnostics/protection summary | local-only until credential, protection, and diagnostic metadata review passes | EV-005 | `test_userdata.py`, `test_read_szl.py`, `test_legacy_protection.py`; `diagnostics_control` scenario |
| malformed-frame or error fixture | redacted; no raw restricted bytes or peer identifiers | EV-006 | `test_session_replay.py`, `test_protocol_failures.py`, `test_unsupported_capability.py`; `protocol_failures` scenario |
| interoperability evidence summary | local-only unless retained-capture, peer, hardware, and source-origin review passes | EV-007 | evidence matrix rows and `protocol_failures` comparison scenarios |
| redaction review note | local-only unless reviewer explicitly approves redistribution | EV-008 | evidence matrix redaction row and release evidence review |

## Commit Rules

- Do not commit raw packet bytes, credentials, plant-specific details, customer
  text, vendor text, or unreviewed block content.
- Prefer generated fixtures and minimal summaries that describe protocol shape,
  classifications, item counts, result codes, and hashes.
- Keep classic S7comm password and protection material described only as
  interoperability evidence, not as secure authentication evidence.
