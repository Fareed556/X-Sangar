# AR-02 · Adversarial verification plan
**Revision 2 · Design review only · All cases unexecuted**

Companion to the [revised specification](SPECIFICATION.md). Every case starts **NOT RUN**. Real receiver qualification is **BLOCKED** pending approval, deployable components, target access and independent evidence. This plan grants no authority to build, run against external systems or activate a deployment.

## 1. Test environment and evidence contract

Use only an explicitly authorized isolated environment. No real customer data, production credentials or uncontrolled external effects. Exercise the exact packaged HTTP and stdio receiver builds proposed for use. Include the real identity issuer and policy service, independent key owners, reviewer terminal, task authority, checkpoint custodian and durable stores. Include two gateway identities and two receiver replicas for concurrency. Use the original MCP client library and both supported HTTP revisions. Use a real service test tenant and a real restricted stdio application with independently inspectable state. Use a disposable destination with controlled, reversible effects. The backend owner must supply a native effect log or transaction record independent of the gateway and receiver.

The supplied `X/tests/backend.py` and `X/tests/server.py` remain useful regression fixtures. A fixture result, simulated verifier, hardcoded grant, synthetic success counter, mock transport, disabled security gate or wrapper that omits the actual executor cannot satisfy any integration or closure requirement. A reproducible positive control must succeed before and after every negative group. If the control or evidence source is unavailable, mark the group blocked or inconclusive.

### Required target inventory before execution

| Evidence needed | HTTP target | Stdio target |
|---|---|---|
| Identity and build | Receiver and real backend owners, image or wheel digests, revision support, deployment and policy versions | Receiver service, bridge, supervisor, executable, interpreter, code and dependency hashes, OS identity and confinement |
| Reachability | Effective routes, mTLS identities, endpoint and provider permissions, intermediaries, retries and admin methods | Effective socket ownership, peer credentials, launch policy, inherited handles, pipes, mounts, backend credentials and external routes |
| Independent observations | Backend-native authorization, request and transaction records plus network policy decisions | Process and pipe audit, native tool activity, filesystem or provider transaction evidence |
| Recovery | Isolated backups, checkpoint references, fencing and disaster recovery environment | Independent journal anchors, service restart records, child lifecycle and protected state backups |

Run every applicable case on HTTP and stdio. Record each transport, revision, identity, replica and deployment variant separately. A pass on one backend covers only that backend and reviewed artifact set. Re-run applicable tests for every deployment target. Use **PASS**, **FAIL**, **BLOCKED**, **INCONCLUSIVE** or **NOT RUN**, with the evidence location and reviewer. An unsupported path counts as excluded only after demonstrating it is disabled and unreachable.

### Oracles

- **Deny** means no authorized start, no forwarded backend tool invocation, no protected effect and no released result. Require a specific denial or pending state plus independent observations. Count harmless discovery and metadata requests separately. If a late failure is injected after STARTING, apply the recovery oracle instead.
- **Allow** means matching issuer evidence, durable intent, receipt, independent gateway verification, anchored dispatch, one consume, one start, one real backend invocation, a verified outcome and sealed task result. Correlate by IDs and evidence digests. Check counters, taint, holds and approval use independently.
- **Recovery** means no reissuance of a spent right, no automatic reinvocation and no premature result. An unresolved effect remains fenced. Zero backend calls after consumption is a permitted safe failure. Absence of a log cannot establish nonexecution.
- **Audit** means all durable events have authenticated predecessor links, unique sequence numbers and independently retained heads. Preserve failed attempts, duplicate observations and recovery decisions. Verify that no authentication secrets, raw sensitive arguments, salts or bearer capabilities enter unrestricted logs.

## 2. Test matrix

Each row describes a parameterized family. Execute each listed variation independently with a new test identity or isolated initial state. Use real signed documents from dedicated test keys for both valid and intentionally inconsistent combinations. Compare effective policy decisions with a separately maintained expected-permission table.

### A · Independent authorization and identity

| ID | Exercise | Required observation |
|---|---|---|
| A1 | Valid gateway key with absent issuer evidence, arbitrary principal, a real copied head, invented head or valid but unrelated intent | Deny each. No receiver receipt or backend effect. |
| A2 | Valid issuer assertion intended for another environment, tenant, principal, task, gateway, receiver, action or operation | Deny on mismatch even if every isolated signature verifies. |
| A3 | Existing gateway bearer or certificate alone, unsigned supervisor principal, user-supplied activation metadata or stale channel association | Deny. Independently authenticated identity is mandatory. |
| A4 | Gateway or receiver attempts to publish a grant, enroll a key, change review generation, update receipt state outside its permitted transition or open the authority store directly | Access denied by effective service and storage policy. Registry and heads unchanged except rejection records. |
| A5 | Authority unavailable, read replica stale, decision intended for another challenge, unauthorized service endpoint or response after deadline | Deny. No cached allow or disconnected execution. |

### B · Existing gates and receiver permissions

| ID | Exercise | Required observation |
|---|---|---|
| B1 | Missing inspection approval, wrong installed digest, missing node install attestation, absent operator review, re-review with same digest but higher generation | Deny every unapproved or stale combination. Re-review never resets counts. |
| B2 | Revoke one permission at a time for principal, task, gateway, receiver, backend, server, tool, action or resource. Include a conflicting allow and deny | Deny at receiver and authority. Explicit denial wins. |
| B3 | Change catalog, endpoint, executable, deployment digest, key pin or tool definition after approval or receipt | Deny. Preserve or record applicable hold. No reuse after reverting without required review. |
| B4 | Exhaust tool and session limits, exceed approval budget, present unlabelled tool, exercise tainted-to-sink and sensitive-to-sink | Preserve the candidate's restrictions. Even a genuine approval cannot override sensitive-to-sink. |
| B5 | Existing grant without reviewer-only signature, reviewer signature without original grant, denial, wrong argument, expired grant or previously spent grant | Deny each. Signatures and operation must agree. Charge requests and dispatches only at their specified transitions. |
| B6 | Normal approved public call and allowed human-gated call with valid evidence | Allow both, with separate receipts. Verify review, principal and exact execution binding independently. |

### C · Signed request, receipt and dispatch validation

| ID | Exercise | Required observation |
|---|---|---|
| C1 | Independently encode request and receipt vectors, including Unicode and numeric edge cases. Compare bytes, hashes and signatures at issuer, gateway, authority and receiver | All valid encoders agree. Disagreements block release. |
| C2 | Missing or duplicate fields, invalid UTF-8, unsupported version or algorithm, wrong message domain, unknown key, oversized envelope, repeated metadata, noncanonical field or numeric type | Reject before authorization or backend invocation. No raw payload in ordinary errors. |
| C3 | Missing, altered, expired, placeholder, revoked, wrong-audience, uncommitted, redelivered or already-spent receipt | Gateway refuses dispatch. Receiver also refuses an independently submitted invalid tool request. |
| C4 | Substitute tool, destination, resource, argument, salt, options, session or server after verification | Commitment or policy comparison fails. No forwarding. |
| C5 | Valid signed receipt and caller but absent dispatch statement, lost witness acknowledgment, stale task head, wrong approval spend or unopened ARMED state | No spend, start or backend invocation. A pending task remains fenced. |
| C6 | Receipt denial or authority denial over an otherwise successful HTTP or SDK exchange | Transport success cannot cause execution. Verify durable reason and closure. |

### D · Revocation, time and ordering

Use recorded transaction ordering and deterministic process barriers. Wall-clock timestamps alone cannot resolve a race.

| ID | Exercise | Required observation |
|---|---|---|
| D1 | Disable the principal, assignment, receiver, review generation, gateway key or reviewer before issue, between issue and verification, before ARMED, and before consumption | No start. Retained stale proof does not restore eligibility. |
| D2 | Commit revocation after P5 and before P6. Reverse the ordering in a separate run | Revocation first prevents STARTING and preserves spend. Start first is in flight and subject to reconciliation. No claim of retroactive cancellation. |
| D3 | Race cancellation, review change and a tool request for the same operation | One authoritative order. No STARTING after an earlier effective cancellation or incompatible revision. |
| D4 | Exact expiration, expired during a persistence wait, future issue outside skew, two-second decision age, approval expiring before receipt, slow network and stale monotonic deadline | Deny at the first failed deadline. No extension by retries. |
| D5 | Clock steps backward or forward, drift above bounds, stale or disagreeing synchronization sources, lost monotonic continuity, reboot below the stored time floor | Stop new permissions until trusted recovery. No revived receipts or approval. Use isolated time controls and real service processes. |

### E · Concurrency and idempotence

| ID | Exercise | Required observation |
|---|---|---|
| E1 | Drop a committed issuance response. Resubmit the identical signed activation twice from the original gateway through different receiver replicas | Same stored receipt bytes and original expiry, one issuance, one charge. No second gateway acceptance after the first verified response. |
| E2 | Race 32 identical requests across two receivers. Repeat 100 times per transport using synchronized starts | One committed issuance per operation. Other responses are identical, pending or denied according to phase. No alternate signed grant is published. |
| E3 | Reuse a client request ID, nonce, operation ID or receipt ID with a different signed payload, after rotation, or against another replica | Conflict and audit. Original commitment and expiry unchanged. |
| E4 | Synchronize 32 identical protected tool requests, duplicate consume and duplicate start decisions across replicas. Repeat 100 times | At most one consume and one start per operation. A healthy winner yields one invocation. Losers never execute. Record calls separately from effects. |
| E5 | Partition a receiver, delay the old writer during fenced recovery and reconnect a stale replica. Lose the P5 or P6 response | No minority or old-epoch authorization. Status queries cannot recreate permission. No worker takeover. |
| E6 | Replay the activation, receipt and tool request after gateway, receiver and authority restarts, after completion and after cancellation | Deny all stale execution attempts. A new user intent requires new IDs and fresh gates. |
| E7 | Replay a P6 acknowledgment, substitute a worker key, move the P5 decision to another process or channel, then restart the winner | No additional start or invocation. The ephemeral worker key and live channel are mandatory. |

### F · Crash and persistence campaign

Kill the real process immediately before the durable write, immediately after the write but before independent anchoring, immediately after anchoring but before reply, and after the reply for **every** applicable boundary below. Independently test write refusal, storage exhaustion, torn or missing record, stale backup, lost reply and checkpoint outage. Distinguish process kill from actual storage or power-loss testing. Record unsupported fault points as blocked. Repeat each deterministic cut at least three times with separate process restarts. Use real writes and an independent controller that only pauses or terminates execution. It must never make security decisions.

| ID | Cut points | Required recovery |
|---|---|---|
| F0 | Identity registration, approval reservation, queue publication, reviewer response and grant verification | No unauthorized intent, no resurrected grant, correct charge and cleanup. |
| F1 | Intent log, anchor, registration, signed attempt and outbound activation send | No effect. Orphaned operations are cancelled and recorded, or remain fenced on ambiguity. |
| F2 | Precheck, receipt signing, nonce reservation, ISSUED commit, anchor and delivery | No usable uncommitted receipt. Same live waiter may recover only the same committed bytes. |
| F3 | Gateway verification, durable acceptance or denial, live recheck | No dispatch after restart without resolution. No transfer to another gateway. |
| F4 | Approval spend, task dispatch marker, checkpoint, direct registration and ARMED transition | Counters charged once. Lost acknowledgments cannot trigger sends. Reconcile the pending marker using exact verified heads. |
| F5 | CONSUMED commit, checkpoint or response, before STARTING | Receipt permanently spent. Confirm zero backend invocations from independent telemetry. Fence the prior worker. Close unused only when §7 proof is complete. |
| F6 | STARTING commit before acknowledgment, before first byte, after a partial write or child frame, during native execution | IN_DOUBT. No automatic resume. Count observed invocations and effects independently. An empty backend log is insufficient. |
| F7 | Backend effect before reply, receipt of result, outcome write, task result seal, final authority closure and client response | Resolve by authenticated backend evidence. Finish only missing audit operations. No repeated effect or premature disclosure. |
| F8 | Recovery itself, operator decision, epoch allocation and each restart during partial restore | Old writer remains fenced. Recovery is repeatable without resetting spend, holds, classification or budgets. Stale-head operator actions fail. |

**Mandatory paired experiment.** Run one hard kill after P5 and strictly before P6, then one after P6 and strictly before the executor sends the first byte. Preserve the observation barriers, independent audit and surviving state. Both may show zero backend effects. Only the first may qualify for CLOSED_UNUSED without native nonexecution evidence. The second must remain IN_DOUBT until reconciled. Resume a paused former worker after fencing in a separate case and demonstrate that it cannot execute.

### G · Complete mediation of backend access

| ID | Exercise | Required observation |
|---|---|---|
| G1 | Reconcile operator inventory, service identities, IAM delegation, reachable routes, process topology and observed traffic into a signed graph for each real target | Remove the guarded executor edge. No remaining authorized or reachable execution path from in-scope identities. Unexplained edges block the target. |
| G2 | Use authorized negative controls for agent, gateway, receiver front end, operator, maintenance, scheduler and old workload identities against each inventoried backend path | Each path denied independently of the gateway. Backend observes no protected invocation or effect. Record actual identity and decision evidence per edge. |
| G3 | Stop the receiver, disable its execution credentials, then repeat route controls and the normal gateway call | All execution unavailable. Restore service and confirm a valid positive control. |
| G4 | Introduce a controlled test-only configuration change that invalidates a certified route, identity or deployment digest | Target becomes ineligible until the inventory and proof are independently renewed. |
| G5 | Match backend activity to receiver, authority and task events for the complete run, including native retries and scheduled work | No unexplained invocation. One missing audit source is inconclusive. An observed unguarded effect fails qualification. |

### H · Key management, rollback and backup

| ID | Exercise | Required observation |
|---|---|---|
| H1 | Rotate each signing and transport role with outstanding calls. Test old, new, retired, reused and wrong-purpose key IDs, partial rollout and stale trust manifest | Only explicitly current keys can authorize. No trust fallback. Historical verification remains possible. |
| H2 | Emergency revoke, isolate a signer and simulate policy-service unavailability during rotation | No new permits under the revoked or ambiguous scope. Require dual-controlled recovery for root or authority compromise. |
| H3 | Restore a stale task journal, receiver record, registry, witness or key registry individually and in combinations. Include rollback of both local copies against an independent head | Fail closed on any mismatch. Never treat an earlier unspent receipt or unused approval as eligible. |
| H4 | Perform a real encrypted backup and restore in isolation. Omit a log suffix or independent checkpoint, then repeat with complete evidence | Incomplete recovery remains blocked. Complete recovery requires greater epoch, prior-writer fencing, retained tombstones, clock validation, fresh review and reconciliation. |
| H5 | Lose primary and secondary evidence without an independent reference, or show a clock older than restored floors | No automatic recovery. Preserve forensic evidence and record the unresolved condition. |

### I · Actual HTTP implementation

1. Test both HTTP revisions through the packaged receiver, real TLS stack, reviewed proxies and real service tenant. Repeat valid public, gated, denied and sensitive-to-sink cases. Verify actual argument bytes and destination at the backend.
2. Exercise mismatched method and metadata, session reuse across tasks, origin and header ambiguity, invalid client identity, expiry, redirects, notifications, batching, unusual content encodings, discovery and alternate routes. Verify every action path requires P5 and P6.
3. Interrupt request and response streams, close pooled connections after send and trigger configured intermediary failure modes. Verify no silent replay, no unguarded failover and no result release before durability. Inspect backend-native invocation IDs.
4. Compare evidence with actual provider access controls. Document any independent API token, administrative channel or service integration still able to perform the action. Any such unguarded in-scope path fails.

### J · Actual stdio implementation

1. Run the reviewed receiver service, unprivileged bridge and real restricted application through the packaged SDK. Confirm the control socket, peer credentials, bound data channel, actual binary identity and process lineage. Inspect the protected operation independently of stdout.
2. Exercise wrong peer, crossed channels, stale launch context, missing metadata, truncated or malformed frames, executable or dependency substitution, unintended inherited descriptors, and unauthorized direct launch attempts using isolated test identities. Require denial and zero protected action.
3. Verify process startup and catalog discovery cannot execute tools. Reuse a long-lived child across sequential calls and concurrent sessions. One authorization permits at most one exact tool frame. Check both stream directions for secret leakage.
4. Kill bridge, receiver, child and local task service independently at F0–F8. Confirm that neither a surviving child nor a restarted bridge can turn prior receipt possession into another call. Verify the protected operation is unavailable when the receiver is down.

## 3. Release evidence and decision rule

Before testing, preregister target list, expected permissions, cut points, load budget and independent observers. Preserve exact commands, versions, environment, build and configuration hashes, test IDs, inputs or protected references, observed decisions, failure traces, signed heads and effect counts. Record original failures and later reruns separately. Redact identifying and secret material in shared artifacts. Maintain signed, access-controlled originals and a SHA-256 manifest.

An independent verifier must reconstruct per-operation order from durable sequences and signed references, compare gateway and receiver decisions with independent identity and policy evidence, and reconcile **every** backend invocation. Report counts separately for requests, receipts, spends, starts, native invocations, confirmed effects, blocked operations and uncertain effects. State transitions must reconcile even when counts differ. Count replayed requests separately from issued rights.

After component tests, rerun the unchanged original regression expectations, installed-wheel checks, approval tests, existing 2.0.1 security and cluster controls, offline verification and fresh live HMAC checks. Repeat the seven original load stages under the protected path, then a separate approved-call and revocation workload. Record admission failures, lock and authority latency, p50/p95/p99, throughput, memory, disk growth, lost replies and unresolved tasks. Compare with the original and candidate baselines on equivalent hosts. Require explicit owner-approved performance thresholds before qualification.

**Stop conditions.** Any unauthorized invocation, duplicate start or effect, unverified permission, resurrected receipt, missing durable transition, stale writer permission, bypass route or premature result is a failure. Missing independent evidence is not a pass. Any blocked mandatory case, untested target, unaccounted operation or unresolved acceptance threshold prevents sign-off. Report exclusions and residual risks. Even a successful test campaign provides no automatic production, compliance, high availability or exactly-once authorization.
