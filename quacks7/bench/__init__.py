# -*- coding: utf-8 -*-
#
# QuackS7 performance benchmark suite.
#
# See /home/abe/QuackS7/docs/architecture/PERFORMANCE_BENCHMARKS.md for the
# authoritative spec. Layout mirrors quacks7/modbus/ and quacks7/dp/.
#
# Entry point:   python -m quacks7.bench.runner
# CI subset:     python -m quacks7.bench.runner --ci
# Summarize:     python -m quacks7.bench.summarize <dir>
#
# Wheel packaging: this module is NOT installed by awlsim's setup.py
# and does not ship in any wheel. The upstream setup.py packages
# list (awlsim/setup.py) intentionally omits every quacks7/* path
# — bench, modbus, dp, mc7, s7comm, intctrl, core, config, tests —
# per CONTRACT-0016 upstream-hygiene. Tools and developers import
# quacks7.bench directly from a source checkout. Modifying
# awlsim/setup.py to reference anything in quacks7/ would violate
# CONTRACT-0016 and CONTRACT-0060.
#
