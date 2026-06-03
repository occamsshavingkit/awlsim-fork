#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# serve_live.py — Start the QuackS7 S7comm server byte-identical to PLCSIM.
#
# Customer ruling 2026-06-03: identity must match PLCSIM exactly.
# SZL 0x0011/0x001C/0x0111 return verbatim PLCSIM capture bytes (see
# identification.py).  The _LiveConfig fields below are kept for logging
# and the allow_live_block_download gate; they no longer drive SZL content.
#
# Usage (localhost high-port, no root needed):
#   python3 serve_live.py --port 11102
#
# Usage (port 102, requires CAP_NET_BIND_SERVICE or root):
#   sudo python3 serve_live.py --port 102
#
import argparse
import logging
import os
import sys

sys.path.insert(0, "/home/quackdcs/awlsim-phase7-s1")

from awlsim.core.main import AwlSim  # noqa: E402

from quacks7.s7comm.functions.plc_control import PlcRunController
from quacks7.s7comm.server import S7commServer

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
LOG = logging.getLogger("serve_live")


class _LiveConfig:
    """Config bag for the block-download gate and logging.

    Identity SZLs (0x0011/0x001C/0x0111) now return static PLCSIM-verbatim
    bytes from identification.py and do NOT read these fields.
    The fields here are kept for log output and the download gate only.
    """
    # PLCSIM identity (for log output only — SZL handlers use static bytes)
    order_number = "6ES7 841-0CC05-0YA5"
    firmware_version = "V5.6"
    plc_name = ""            # PLCSIM returns empty for 0x001C idx 0x0001
    module_name = ""         # PLCSIM returns empty for 0x001C idx 0x0002
    module_type = ""         # PLCSIM returns empty for 0x001C idx 0x0007
    plant_designation = ""
    copyright = "Original Siemens Equipment"
    serial_number = ""

    # Block download gate — must be True for SIMATIC Manager download to
    # proceed (without it server returns 0x81/0x04).
    # Lab/dev only — not for exposed or production networks.
    allow_live_block_download = True


def _build_initial_sim():
    """Build an AwlSim instance with an EMPTY CPU (no pre-loaded blocks).

    PLCSIM starts with no user blocks — every block-info query returns D209
    (absent) pre-download.  Loading a bootstrap OB1 caused block-info to
    report "OB1 present, MC7 length 0x0008" which diverges from PLCSIM and
    confused STEP 7's pre-download inventory check.

    After reset() the CPU has a built-in OB1 stub; we remove it so the
    block list is empty, exactly matching PLCSIM's initial state.
    """
    sim = AwlSim()
    sim.reset()
    cpu = sim.getCPU()
    # Remove every pre-loaded block (reset() inserts a stub OB1 and DB--).
    for ob in list(cpu.allOBs()):
        cpu.removeBlock(ob.getBlockInfo(), sanityChecks=False)
    return sim


def main():
    ap = argparse.ArgumentParser(description="QuackS7 live S7comm server")
    ap.add_argument("--host", default="127.0.0.1",
                    help="Bind address (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=11102,
                    help="Bind port (default: 11102; use 102 for real SIMATIC Manager)")
    args = ap.parse_args()

    config = _LiveConfig()

    # Wire a real AwlSim CPU so block downloads have a target.
    # The CPU starts in STOP so STEP 7 will permit the download
    # (error 0294:6 = "CPU in RUN, copy not permitted").
    sim = _build_initial_sim()
    cpu = sim.getCPU()
    run_controller = PlcRunController(
        state=PlcRunController.STATE_STOP,
        cpu=cpu,
    )
    server = S7commServer(
        cpu=cpu,
        config=config,
        run_controller=run_controller,
    )
    addr = server.listen(host=args.host, port=args.port)
    LOG.info("QuackS7 listening on %s:%d", addr[0], addr[1])
    LOG.info("Identity : PLCSIM-verbatim (6ES7 841-0CC05-0YA5, V5.6)")
    LOG.info("allow_live_block_download: %s", config.allow_live_block_download)
    LOG.info("CPU state: %s", run_controller.state)
    LOG.info("Pre-loaded blocks: %d OB, %d DB, %d FC, %d FB",
             len(list(cpu.allOBs())), len(list(cpu.allDBs())),
             len(list(cpu.allFCs())), len(list(cpu.allFBs())))
    if os.environ.get("AWLSIM_DOWNLOAD_CAPTURE_MODE", "0") == "1":
        LOG.warning(
            "*** CAPTURE MODE ACTIVE (AWLSIM_DOWNLOAD_CAPTURE_MODE=1) ***  "
            "ALL non-disasm-gap hard-rejects will be STUBBED as NOP blocks "
            "instead of returning D4/0A.  "
            "Full reject records (stage + exception + bytes) are written to "
            "the reject-log for triage.  "
            "DO NOT use in production — blocks with framing/semantic errors "
            "will appear to load but execute nothing."
        )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOG.info("Shutting down.")
    finally:
        server.close()


if __name__ == "__main__":
    main()
