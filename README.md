deBridge Protocol — Mainnet Fork Fuzzing & Invariant Audit Suite

A security research and stateful/stateless fuzzing test suite built with Foundry against the live Ethereum Mainnet deployment of deBridge (DeBridgeGate v4.2.1).
This repository evaluates core cross-chain bridge invariants, solvency guarantees under non-standard ERC-20 tokens, and reentrancy resilience during arbitrary external execution via CallProxy.

🎯 Target Architecture & Scope

• Network: Ethereum Mainnet (Live Fork)
• Target Contract: DeBridgeGate (0x43dE2d77BF8027e25dBD179B491e8d64f38398aA)
• Interacting Components: CallProxy (v4.2.4), SignatureVerifier (v2.0.2), WethGate
• Framework: Foundry (forge / solc 0.8.24)

🔍 Key Architectural Findings & Threat Model

During manual source code review of DeBridgeGate.sol and CallProxy.sol, several critical attack surfaces were identified and modeled into automated fuzzing campaigns:
1. Absence of nonReentrant on DeBridgeGate.claim():
	• While send() and sendMessage() are guarded by OpenZeppelin's nonReentrant modifier, claim() lacks it (containing an unused state variable uint256 public lockedClaim).
	• Replay of the exact same submission is prevented by setting isSubmissionUsed[submissionId] = true prior to external calls (CEI pattern), while CallProxy enforces its own lock modifier. However, claim() remains exposed to cross-function reentrancy attempts during token callbacks or payload execution.
2. Non-Standard ERC-20 Mechanics & Dust Normalization:
	• DeBridgeGate._send() measures actual received tokens (balanceAfter - balanceBefore) to safely handle Fee-on-Transfer tokens.
	• Amounts are rounded down to 8 decimals via _normalizeTokenAmount(). Discarded dust remains on the contract balance without being credited to debridge.balance or collectedFees, requiring a strict solvency inequality (actualBalance >= liabilities) rather than strict equality.
3. External Execution & Flag Permutations (CallProxy):
	• When _autoParams.data is present, claim() routes funds and execution through CallProxy.call() or CallProxy.callERC20(), supporting bitmask flags (UNWRAP_ETH, REVERT_IF_EXTERNAL_FAIL, PROXY_WITH_SENDER, SEND_HASHED_DATA, MULTI_SEND).

🛡️ Verified Invariants & Fuzzing Suite


Test Case	Attack Vector Simulated	Target Invariant	Fuzz Runs	Status
testFuzz_MaliciousHookToken_Reentrancy
	ERC-777 / ERC-1363 onTokenHook callback attempting reentrant claim() during token payout	Strict Accounting Equality: token.balanceOf(gate) == debridge.balance + collectedFees	256	✅ PASS
testFuzz_CallProxyCrossReentrancy_And_FeeTokenSolvency
	Real mainnet CallProxy executing malicious calldata (executePayload) to attempt cross-function reentrancy alongside a 2% Fee-on-Transfer token	Protocol Solvency: token.balanceOf(gate) >= debridge.balance + collectedFees	256	✅ PASS


🚀 Quickstart & Reproduction


1. Prerequisites

Install Foundry:
bash
curl -L https://foundry.paradigm.xyz | bash
foundryup

2. Configuration

Ensure foundry.toml defines the mainnet RPC endpoint:
toml
[profile.default]
src = "src"
out = "out"
libs = ["lib"]
solc = "0.8.24"

[rpc_endpoints]
mainnet = "https://ethereum-rpc.publicnode.com"

3. Run the Fork Fuzz Suite

bash
forge test --match-path test/DeBridgeFork.t.sol -vvv

Expected Output

text
Running 2 tests for test/DeBridgeFork.t.sol:DeBridgeForkTest
[PASS] testFuzz_CallProxyCrossReentrancy_And_FeeTokenSolvency(uint256,uint256,uint256,uint256) (runs: 256, μ: 2234854, ~: 2235560)
[PASS] testFuzz_MaliciousHookToken_Reentrancy(uint256,uint256) (runs: 256, μ: 2007772, ~: 2009229)
Suite result: ok. 2 passed; 0 failed; 0 skipped

![Screen of my test](<../../test Debridge vlnsi_88.png>)

⚠️ Disclaimer

This test suite was created strictly for educational purposes, defensive security research, and smart contract auditing demonstrations on a local EVM fork.
