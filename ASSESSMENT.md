# Security assessment • X-Aegis AR-02 remediation

**Keep deployment blocked.** This separate build addresses the preliminary load and compatibility failures under test. No production activation or compliance determination was performed. The results cannot establish exactly-once execution, multi-host failover, comprehensive mediation or complete AR-02 conformance.

## Final benchmark results

| Seven-stage run | Timed requests | Delivered | Expected blocks | Wrong results | Missing, duplicate, unexpected or mismatched observations |
|---|---:|---:|---:|---:|---:|
| [Cluster including separate crash controls](evidence/cluster/summary.json) | 5,663 | 2,960 | 2,703 | 0 | 0 |
| [Standalone](evidence/load/summary.json) | 5,635 | 2,946 | 2,689 | 0 | 0 |
| Combined | 11,298 | 5,906 | 5,392 | 0 | 0 |

The [recurrence check](evidence/recurrence.log) matched all 91 previously failed workload positions by message ID, task, expected outcome and gateway in **each** run. Each had one acknowledgment and one backend observation. These were newly authorized operations with fresh identities. No historical credentials were reused. The 128-client and single-task p99 values were 18.64 and 15.93 seconds in the cluster, and 20.34 and 13.24 seconds standalone. In the standalone 128-client stage, 32 requests took longer than 20 seconds end to end. The slowest recorded gateway admission wait across the standalone run was 16.39 seconds. Total latency includes broker, network, ledger, catalog and receiver work.

[Standalone verification](evidence/verify-load.log) matched 17,647 HMAC records and witness entries over 36 tasks. It verified 29,492 authority records, 2,978 completed operations including 32 setup reads, and no pending tasks. [Cluster verification](evidence/verify-cluster.log) matched 17,771 pairs, with only the intentional hold. [Negative controls](evidence/negative.log) rejected lost acknowledgments, duplicate writes in the export, inconsistent summary counts, omitted or repeated issuance, and changed signed receipt material. All tests used local services and synthetic data.

## What the timing evidence shows

The [preliminary benchmark](prior/evidence/protected-load/summary.json) had 91 unexpected 503s in 5,273 calls. Seven came from the 128-client stage after 20,030–20,066 ms. Eighty-four came from 64 clients targeting one task after 20,013–22,777 ms. All 91 were intended sends with no observed delivery. [The preceding wheel](prior/evidence/wheel-load/summary.json) also recorded a clean run, so a clean benchmark alone would be weak evidence. The historical responses lacked per-request exception traces. Attribution of all 91 to the same line is an inference.

The original per-task gateway lock inherited the 20-second ledger queue deadline. The gateway returned a generic 503 even though the queued call had not begun its own signed activation. A real delayed approval reproduced that boundary on the old wheel. With an unrelated read queued behind a 22-second review, [the old gateway](evidence/queue-before.log) returned 503 after 20.013 seconds and charged only the first call. [The new gateway](evidence/admission-final.log) returned the expected public result after 23.882 seconds. The 41-second hold still produced a 503 near 40 seconds with no extra charge. [A further run](evidence/admission-disconnect.log) exercised an abandoned queued read and an independent task while three human approvals were pending. It checked exact task counts and receiver observations.

### What changed

* In `X/aegis.py`, `X/mesh.py` and `X/gateway/core/limits.py`, a gateway waits at most two ledger queue intervals for its per-task lock. The enclosing HTTP budget accounts for that wait. The gateway checks monotonic elapsed time even if scheduling delayed cancellation. The timeout has a specific 503 reason. Slow waits are logged without arguments or identity material. This adds up to 20 seconds of queue residence. A visible HTTP disconnect prevents entry after the queue. It cannot recall action after dispatch.
* Three concurrent signed exchanges per distributed gateway process limit contention across tasks. Each local router uses one. A slot is acquired **after** approval and **before** the ledger intent. Slot waiting has its own 20-second limit within the existing transaction. The gateway checks liveness and approval freshness and rechecks the catalog after material waiting. The existing signed 15-second exchange, receipt safety margin, backend deadline, human approval expiry, policy checks and ledger lease remain in force. A semaphore is transient scheduling state. It grants no permission. The single writer and online authority continue to decide every protected dispatch. There is no retry of a consumed receipt.
* In `X/services.py`, the task writer sends an allowlisted abort over the existing authenticated channel before attempting diagnostic output. The gateway propagates only the three audit errors and avoids a second append to an aborted stream. Under the zero-file-size test, the original print could fail before the writer reported the error. Four T7-audit failures in [the intermediate run](evidence/local2.log) led to this correction. Failure to persist still prohibits execution.

## Compatibility boundary

The prior [eight command failures](prior/evidence/regressions.log) comprised four harnesses without enrolled roles and four verifiers without their input files. The new harnesses provision disposable signed manifests, policy, task owners, independent broker assertions, receiver peers, real reviewer signatures and the protected transports. The CLI cases exercise installation and generation changes. The final local suite runs the actual owner review and gateway install commands for each case, validates saved state and uses unmodified `check_evidence.py`. Tests preserve expiry, recipient and argument binding, approval replay rejection, drift detection, audit failure, tamper, restart and isolation checks.

One old recovery expectation is intentionally incompatible. The legacy cluster test expected a single operator with a copied head to clear an ambiguous write. AR-02 forbids that shortcut. The adapted case requires refusal, one observed in-flight write, an unchanged charged pending head on task `fence`, and no repeat. The load check requires exactly that one pending task in the cluster control and none in the standalone benchmark. The old harnesses remain intact in [the prior tree](prior/X/tests). There is no fallback for an unprovisioned deployment.

## Failed iterations retained

| Trial | Observation | Interpretation |
|---|---|---|
| [Initial local](evidence/local.log) and [CLI](evidence/extra.log) | Fixture provisioning failed or the drift marker was invisible to the actual child | Corrected the replica map and child working directory. |
| [r2.1 standalone](evidence/stress-load.log) | 395 wrong results in 5,008 calls, 250 missing, 3 unacknowledged observations | 14,386 keyed event and witness pairs. Task lane22 was pending. |
| [r2.1 with cluster controls](evidence/stress-cluster.log) | 395 wrong results in 5,208 calls, 135 missing, 222 unacknowledged observations | 15,689 keyed pairs. Task lane14 was pending in addition to the intentional fence. |
| [Full enrollment rerun](evidence/local-enrolled.log) | 67 of 68 passed. One stdio T6 returned `ar.expired` with a durable dispatch marker | The two-second approval was consumed by review startup and processing under load. The final harness starts the reviewer before opening the request, then supplies the validated request ID. Expiry is unchanged. [Failed trace](evidence/initial/t6-expiry/trace.jsonl). |

Both intermediate load runs overlapped other work on a host limited to four CPUs. Neither recorded a duplicate or an unexpected target delivery. Acknowledgment gaps make blind retries unsafe. Public [profile A](evidence/profile-before.log) and [profile B](evidence/profile-stress-cluster.log) show up to 12 simultaneous prepared operations per gateway on r2.1. The two affected lanes took 9,827 ms and 9,472 ms respectively between ARMED and CONSUMED. Each had an OUTCOME without COMPLETE. Those observations motivated bounding concurrent work before starting the signed exchange. The stress totals include later failures on held tasks and failures during identity acquisition. They are not counts of failed signature checks. The full overlapping workload was not repeated on the final wheel. It remains a capacity risk.

## Security status and remaining risks

| Finding | Status | Boundary |
|---|---|---|
| Early lock timeout on an otherwise admissible request | FIXED within the tested interval | Two deadline controls and an abandoned client test. Additional queuing can increase user-visible latency and memory use. |
| Capacity and acknowledgment loss under contention | PARTIALLY FIXED | The bound is per gateway process. Increasing gateway count can again overload the same authority or receiver. No overload SLA, cross-host quota, distribution of time sync error or certified maximum throughput. |
| Missing role bootstrap and absent evidence inputs | FIXED for the adapted harnesses | The original package and unprovisioned workflows remain unchanged. The old unilateral recovery expectation is intentionally rejected. |
| Failure to propagate journal errors during log failure | FIXED for the exercised authenticated streams | Four real file-size failures, edit and truncate controls. A broken channel may still yield only a dependency failure. |
| Signed permissions, binding, replay and accounting | FIXED for the exercised lab cases | Tested one writer, two gateway processes and enrolled receivers. A compromised administrator on the host can access multiple roles. |
| In-doubt recovery and durable audit completeness | PARTIALLY FIXED | Pending records persist and can block forever. There is no automated safe retry, independent proof of nonexecution, joint custodian resolution or tested restoration of all authorities. Early malformed requests, some admission failures and disconnects lack durable individual audit records. A kill can leave spool files until cleanup. |
| Alternate paths and backend confinement | UNFIXED for production | Receiver and executor share backend privileges. The Unix bridge lacks separately confined supervisor launch binding. No independent IAM, route, privileged process or egress inventory proves complete mediation. |
| Review lifecycle, clocks, rotation and restoration | PARTIALLY FIXED | The lab shares a UID, host and clock. Signed policy is loaded on startup. No coordinated live generation rollout, independent binary measurement, external time floor, dual-root custody, external epoch fencing or protection against restoring every copy together. |

The [preceding assessment](prior/ASSESSMENT.md) describes the retained protocol differences, including precursor references, receipt ID allocation and witness trust. Revocation cannot recall a delivered start permit. HTTP fixture body IDs link observations to the benchmark. They cannot prove that arbitrary downstream applications enforce native operation IDs. Signed logs demonstrate observations for these services only. The installed daemon treats command-line arguments as irrelevant and requires a private working directory. A help-only invocation in a configured directory could start that role. This existing operational hazard remains open.

## Before and after the eight failures

All eight commands below exited 1 in the [prior regression transcript](prior/evidence/regressions.log). Their adapted counterparts exited 0 on the r2.3 wheel. This measures enrolled lab compatibility. It does not imply that old configuration files can start new roles.

| Entry point under `X/tests/` | Recorded rerun |
|---|---|
| `run.py` | [68/68 across four combinations](evidence/local-recheck.log) |
| `check_evidence.py` | [68/68 traces and receipts](evidence/local-recheck-verify.log) |
| `extra.py` | [8 installed CLI and restart checks](evidence/extra-recheck.log) |
| `cluster_security.py` | [15 controls plus signed bootstrap](evidence/controls-recheck.log) |
| `cluster.py … benchmark` | [5,663 timed requests and control sequence](evidence/cluster-final.log) |
| `check_load.py` | [2,960 observed deliveries, 2,703 policy blocks](evidence/verify-cluster.log) |
| `check_chain.py` | [17,771 keyed records and paired witness entries](evidence/verify-cluster.log) |
| `check_state.py` | [36 task states, 2,998 dispatches including setup and crash controls](evidence/verify-cluster.log) |

The separate signature replay for the cluster covered 29,697 registry records. Exactly one dispatch lacked COMPLETE, the intentionally interrupted control. The charge, operation ID and receipt were preserved. The measured peak was three live PREPARED-to-COMPLETE lane operations per gateway. Maximum duration across completed lane exchanges was 3,737 ms, measured on the authority clock. This duration excludes pre-activation queuing and broker work.

[Unit and binding checks](evidence/release-units.log) passed 20 and 3 cases respectively. The [race replay](evidence/verify-race.log) observed 300 issues, consumptions, starts and completions, 19,500 rejection events and no pending race tasks. [The coverage matrix](COVERAGE.md) lists each additional phase, receiver and storage experiment with its limitations. The [build log](evidence/build.log) records dependency checks, wheel validation and byte comparison of 34 modules.
