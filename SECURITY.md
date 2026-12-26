# Security and limitations

## Standalone utilities

Use TLS and a strong bearer token outside loopback. An origin allowlist controls browser access. It does not replace authentication. Never mount a gateway directory in a utility deployment. Only the protected gateway enforces task authorization.

## Protected gateway

Use a disposable, isolated Linux lab. Never enroll production identities, configure customer targets or commit generated credentials. The lab label in a signed manifest cannot enforce host isolation.

## Operational boundaries

- The gateway, broker, task writer, authorization service and receiver use distinct roles. The local administrator can access multiple roles. Independent key custody and operating system isolation remain unverified.
- A single authorization writer controls receipt consumption. Replicated test receivers do not establish multi-host failover. Several gateway processes can still overload the same service.
- A timeout can occur after a backend effect. Preserve the journal, signed evidence and witness records. Isolate the task and investigate before taking further action. Never retry an uncertain write, erase a pending marker or reset a witness. This build lacks a complete recovery procedure.
- Direct backend access controls, joint backup rollback, clock independence and coordinated key rotation require further work. Production use and compliance claims are outside this lab.
- The role daemon reads the working directory configuration on startup. Use `x-sangar-ar02 --help` to display usage without starting a role.

## Reporting an issue

Use a private channel agreed with the repository owner. Include the version, operating system, test case and sanitized failure. Keep live credentials, salts, task data and raw lab directories private.
