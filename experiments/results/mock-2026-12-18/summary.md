# Overhead summary: mock-2026-12-18

| prover | MPC setting | rounds | runs | setup ms | ms / round | total ms | round overhead vs direct |
|---|---|---:|---:|---:|---:|---:|---:|
| Direct | - | 4 | 6 | 11 | 13 | 66 | - |
| TlsPerMessage | bandwidth | 1 | 3 | 311 | 121 | 432 | +808% |
| TlsPerMessage | bandwidth | 2 | 3 | 474 | 122 | 720 | +822% |
| TlsPerMessage | bandwidth | 4 | 3 | 442 | 109 | 879 | +718% |
| TlsPerMessage | latency | 1 | 3 | 208 | 76 | 285 | +469% |
| TlsPerMessage | latency | 2 | 3 | 373 | 87 | 549 | +553% |
| TlsPerMessage | latency | 4 | 3 | 381 | 87 | 730 | +553% |
| TlsSingleShot | bandwidth | 1 | 3 | 310 | 127 | 437 | +855% |
| TlsSingleShot | bandwidth | 2 | 3 | 866 | 120 | 1108 | +807% |
| TlsSingleShot | bandwidth | 4 | 3 | 2065 | 111 | 2513 | +738% |
| TlsSingleShot | latency | 1 | 3 | 200 | 88 | 288 | +565% |
| TlsSingleShot | latency | 2 | 3 | 526 | 97 | 722 | +632% |
| TlsSingleShot | latency | 4 | 3 | 1994 | 102 | 2402 | +666% |
