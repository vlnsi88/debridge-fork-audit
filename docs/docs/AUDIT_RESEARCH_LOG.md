deBridge Protocol — Security Research Log & Architectural Threat Analysis

This document captures the step-by-step security research methodology, historical exploit mapping, and multi-chain deployment anomalies identified during the review of deBridge Messaging Protocol (DMP) and dePort.

1. Historical Bridge Exploit Mapping

Before writing Foundry fuzz tests, the protocol architecture was benchmarked against major historical cross-chain bridge failure modes:
• Wormhole (Deprecated Signature Verification & Spoofed Guardians):
	• Risk: Accepting forged or outdated guardian sets.
	• deBridge Mitigation: SignatureVerifier validates active threshold consensus (at least 2/3) directly against live OraclesManager state.
• Nomad Bridge (Zero-Hash / Empty Signature Acceptance):
	• Risk: Treating uninitialized or empty signature payloads as valid.
	• deBridge Mitigation: Enforces strict non-zero threshold checks and marks isSubmissionUsed[submissionId] = true prior to external execution.
• Qubit Finance (Unvalidated Zero-Address / Non-Existent Assets):
	• Risk: Minting synthetic assets against zero-address or non-existent collateral deposits.
	• deBridge Mitigation: DeBridgeGate verifies debridgeId registration and measures actual token balance deltas (balanceAfter - balanceBefore).
• Poly Network (Privileged Execution Escalation):
	• Risk: Arbitrary external payloads invoking privileged bridge functions or draining vault reserves.
	• deBridge Mitigation: External execution is sandboxed inside CallProxy, which holds zero custody over DeBridgeGate reserves or admin roles.

2. Multi-Chain Deployment & Documentation Anomalies

A cross-reference between official deployment tables and on-chain contract configurations revealed several subtle architectural edge cases critical for multi-chain integrations:
• Deterministic CREATE2 Address Exception on Base:
	• Across most EVM networks, DeBridgeGate (0x43dE...98aA) and CallProxy (0x8a0C...a824) share identical CREATE2 addresses.
	• On Base, however, DeBridgeGate is deployed at 0xc1656B...5bCBF (which coincides with the DeBridgeToken address on newer networks such as Monad). Integrators must never hardcode gateway addresses across chains.
• Conditional WethGate Routing Across L2s:
	• Legacy EVM deployments (Ethereum, BNB Chain, Polygon, Avalanche) route native gas tokens through an immutable WethGate wrapper to avoid 2300-gas .transfer() limits.
	• Newer L2 networks (Arbitrum, Optimism, Base) omit WethGate, executing native asset logic directly inside DeBridgeGate. Both execution branches require independent fuzz coverage.
• Internal chainId vs. EVM block.chainid Mapping:
	• While Ethereum and Arbitrum share matching EVM and internal IDs, newer networks (such as Cronos, Monad, and Story) diverge between block.chainid and deBridge's internal chain identifier. Digest generation (submissionId) must strictly enforce internal chain IDs to prevent cross-chain replay or locked funds.
• Zero-Fee & Non-Native Fee Edge Cases:
	• Certain chains configure globalFixedNativeFee == 0 (such as Tempo) or custom fee structures. Edge-case testing ensures flatFee == 0 causes neither division-by-zero reverts nor trapped msg.value refunds.

3. Execution & State Synchronization Hypotheses

• TOCTOU & Flash Loan Resistance: Because dePort locks collateral atomically inside DeBridgeGate before emitting the Sent event, cross-chain minting cannot be desynchronized via single-block balance manipulation.
• Execution Failure Fallback (CallProxy): When _autoParams.data reverts or runs out of gas without REVERT_IF_EXTERNAL_FAIL, CallProxy safely routes bridged tokens to fallbackAddress rather than trapping liquidity inside the proxy.
