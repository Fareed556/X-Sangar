# AR-02 revision 2 · Review brief

**Decision pending.** This is a documentation-only revision. The [specification](SPECIFICATION.md) and [test plan](ADVERSARIAL-TEST-PLAN.md) describe future work. The two releases and first proposal remain unchanged.

## What approval would mean

Approve development in a separate working copy using the design below. Production access, activation, acceptance, compliance and operational sign-off would require separate decisions. Existing review, install, task authorization, catalog, human approval and audit barriers remain mandatory.

| Decision | Proposed rule | Consequence |
|---|---|---|
| Who grants permission | A separately administered online authorization service verifies independent identity, policy, installation, reviewer and task evidence. | A gateway signature, copied head or previously signed receipt cannot authorize a call. Disconnected operation is unavailable. |
| Who enforces it | Real HTTP and stdio receivers check the exact call and current permissions. Only their protected executors may reach the backend. | A backend with any unguarded route is ineligible. |
| What can be retried | Only identical activation messages may recover the original unspent receipt within its original validity. | No automatic repeat of consumption, start or tool invocation. Multiple replicas share one fenced writer. |
| What happens on a crash | Consumption spends the receipt. Starting requires a separate, fresh decision for that worker. | Before start, prove nonexecution and burn the operation. After a possible start, keep the task blocked pending backend evidence. |
| When revocation takes effect | Serialize against issuance, consumption and the final start decision. | A later revocation cannot recall an in-flight effect. Require native backend enforcement if this is unacceptable. |
| What qualifies as evidence | Independently verify every execution path and native effect using the actual artifacts and deployment controls. | Synthetic fixtures cannot qualify either transport. |

## Remaining inputs

The real receiver and backend artifacts, independent identity and policy owners, deployment and credential inventories, recovery facilities, authorized isolated environments and native audit sources have not been supplied. Confirm the proposed online-only availability tradeoff, time limits, retirement and retention rules, and whether final authorization at start is sufficient. Performance and availability thresholds require owner decisions.

**No AR-02 test has run.** The test plan explicitly separates planned, blocked and executed evidence. Previously reported 2.0.1 results do not apply to this protocol.
