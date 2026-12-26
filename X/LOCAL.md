# Local mode in the AR-02 lab

The local task owner uses `gateway/authority/local.py` with a private journal, approval verification key and task signer. A gateway connects as a separate TLS client. It cannot open an audit journal through the serve entry point. `mesh.py inspect` obtains the live snapshot through protected receivers. The journal operator imports the inspection file and validates the signed review, task and generation before recording review. The gateway still needs installed approved files and a broker-issued identity. A reviewer works in a separate signing directory.

The lab exercises this path with `python X/tests/activation.py /tmp/xa-new local` from the archive root after wheel installation. Supply a new absolute directory. See the enclosing [lab guide](../README.md). This path retains local journal anchors. Its rollback experiment covers replacing the anchor independently of the log. Joint restoration, isolated custody and OS confinement are unresolved.

The underlying gateway includes adaptations of [mcp-security-gateway](https://github.com/jaivilras/mcp-security-gateway/tree/7cd95fa731606b383b7135949a79b5f9fc1794a8). See LICENSE.upstream.
