# PHASE8 AC-T2-10 Build And Full-Suite Evidence

Date: 2026-05-14 UTC
Checkout: `/home/quackdcs/awlsim-phase7-s1`
Scope: EV-003 AC-T2-10 clean Cython rebuild and full upstream awlsim suite evidence.

## Project-Standard Commands Identified

- Clean Cython rebuild: `./maintenance/build.sh -r`
  - Source: `README-awlsim.md` documents `./setup.py build` and helper `./maintenance/build.sh`; `maintenance/build.sh` documents `-r|--rebuild` as tree cleanup before build.
  - CI equivalent uses `./maintenance/build.sh` with `AWLSIM_CYTHON_PARALLEL=0`.
- Full upstream awlsim suite: `./tests/run.sh`
  - Source: `.github/workflows/test.yml` runs `xvfb-run -a ./tests/run.sh`; `tests/run.sh --help` documents interpreter selection with `-i|--interpreter`.
  - Mode commands used here: `./tests/run.sh -i python3` for pure Python, `./tests/run.sh -i cython3` for Cython.

## Results

| Check | Mode | Command | Result | Duration |
|---|---|---|---|---|
| Clean Cython rebuild | Cython build | `/usr/bin/time -p sh -c 'AWLSIM_CYTHON_PARALLEL=0 ./maintenance/build.sh -r'` | PASS | 2015.46s |
| Full upstream awlsim suite | pure Python | `/usr/bin/time -p env -u AWLSIM_CYTHON QT_QPA_PLATFORM=offscreen xvfb-run -a ./tests/run.sh -i python3` | PASS | 20.65s |
| Full upstream awlsim suite | Cython | `/usr/bin/time -p env QT_QPA_PLATFORM=offscreen xvfb-run -a ./tests/run.sh -i cython3` | PASS | 32.70s |

## Evidence Tails

### Clean Cython Rebuild

```text
Cleaning tree...
Running Cython3 build...
./build/cython_patched.linux-x86_64-3.12/awlsim_cython/core/systemblocks/system_sfc_24.c: In function '__pyx_f_13awlsim_cython_4core_12systemblocks_13system_sfc_24_5SFC24_run':
./build/cython_patched.linux-x86_64-3.12/awlsim_cython/core/systemblocks/system_sfc_24.c:9118:45: warning: comparison of integer expressions of different signedness: 'int32_t' {aka 'int'} and 'uint32_t' {aka 'unsigned int'} [-Wsign-compare]
 9118 |   __pyx_t_9 = (__pyx_v_db->__pyx_base.index != __pyx_v_dbNr);
      |                                             ^~
./build/cython_patched.linux-x86_64-3.12/awlsim_cython/core/systemblocks/system_sfc_22.c: In function '__pyx_f_13awlsim_cython_4core_12systemblocks_13system_sfc_22_5SFC22_run':
./build/cython_patched.linux-x86_64-3.12/awlsim_cython/core/systemblocks/system_sfc_22.c:9326:53: warning: comparison of integer expressions of different signedness: 'int32_t' {aka 'int'} and 'uint32_t' {aka 'unsigned int'} [-Wsign-compare]
 9326 |     __pyx_t_9 = (__pyx_v_existing->__pyx_base.index != __pyx_v_i);
      |                                                     ^~
./build/cython_patched.linux-x86_64-3.12/awlsim_cython/core/systemblocks/system_sfc_23.c: In function '__pyx_f_13awlsim_cython_4core_12systemblocks_13system_sfc_23_5SFC23_run':
./build/cython_patched.linux-x86_64-3.12/awlsim_cython/core/systemblocks/system_sfc_23.c:9043:45: warning: comparison of integer expressions of different signedness: 'int32_t' {aka 'int'} and 'uint32_t' {aka 'unsigned int'} [-Wsign-compare]
 9043 |   __pyx_t_9 = (__pyx_v_db->__pyx_base.index != __pyx_v_dbNr);
      |                                             ^~

build done.
real 2015.46
user 1878.23
sys 124.68
```

### Full Upstream Suite - Pure Python

```text
All tests succeeded (with interpreter 'python3')
real 20.65
user 90.84
sys 33.83
```

### Full Upstream Suite - Cython

```text
=== Building awlsim cython3 modules with python3
=== Building awlsim cython3 test cases with python3
...
All tests succeeded (with interpreter 'cython3')
real 32.70
user 107.72
sys 46.43
```

## Notes

- `tests/run.sh` treats any non-empty `AWLSIM_CYTHON` value with `python3` as a request for Cython and then exports `AWLSIM_CYTHON=2`, so the pure-Python run explicitly unsets `AWLSIM_CYTHON`.
- The clean rebuild produced compiler warnings only; no build errors were observed.
