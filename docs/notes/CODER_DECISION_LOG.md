# CODER Decision Log

## CODER-0045 - EV-003 Phase 8 fixture evidence for ADR-0077

- **Date:** 2026-05-14
- **Scope:** `T-EV003-PHASE8-FIXTURE`
- **Decision:** Implement ADR-0077 Option S for Phase 8 fixture evidence: standalone/default RUN code activation remains STOP-required, while an explicit scan-cycle safe-boundary controller may activate new or known equal-interface staged targets in RUN.
- **Activation path:** Both paths are covered. Default RUN rejects with `0x83/0x04`; the safe-boundary fixture activates OB1, FC1, FB1, UDT1, a global DB, and an instance DB through `_INSE` over the TPKT/COTP S7comm server path and observes OB1 execution of the downloaded FC/FB plus downloaded DB data.
- **Safety notes:** `allow_live_block_download is True` remains required for `0x1A` staging and `_INSE`; `_INSE` still consumes strict same-session staged identities; parser, chunk, STOP-required, and rollback failures clear pending download, pending activations, and queued outbound state.
- **Cross-references:** CONTRACT-0074; CONTRACT-0075 / ADR-0076; CONTRACT-0076 / ADR-0077; CONTRACT-0068; Gate MC7 / EV-002; EV-003 Phase 8 fixture evidence.
- **Evidence:** targeted unit and integration suites passed under `AWLSIM_CYTHON=0` and `AWLSIM_CYTHON=2`.
