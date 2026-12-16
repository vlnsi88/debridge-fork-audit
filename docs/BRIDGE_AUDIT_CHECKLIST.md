Cross-Chain Bridge Security Audit Checklist & Invariant Specification(by vlnsi_88)

A structured security review framework and invariant specification derived from a manual code audit and mainnet fork fuzzing campaign of deBridge Protocol (DeBridgeGate, CallProxy, SignatureVerifier, OraclesManager).

1. External Execution & Reentrancy Protection (CallProxy & Callbacks)

• [ ] Cross-Function Reentrancy Isolation: External calls (e.g., via CallProxy or ERC-777/ERC-1363 token hooks) cannot reenter state-modifying functions (send, claim, withdrawFee, deployNewAsset) to manipulate reserves or double-spend.
• [ ] CEI Pattern Enforcement: Replay protection flags (isSubmissionUsed[submissionId] = true) are updated before transferring tokens or executing arbitrary external calldata.
• [ ] Execution Sandboxing: The executor contract (CallProxy) holds zero custody over main vault reserves (DeBridgeGate) and cannot escalate privileges even if external calldata reverts or runs out of gas.
• [ ] Bitmask Flag Integrity (Flags.sol): Bitwise flags (UNWRAP_ETH, REVERT_IF_EXTERNAL_FAIL, PROXY_WITH_SENDER, SEND_HASHED_DATA, MULTI_SEND) maintain immutable bit positions and cannot be combined to bypass recipient or hash checks.
• [ ] Graceful Failure Handling: If an external execution call fails or runs out of gas (without REVERT_IF_EXTERNAL_FAIL), funds safely fallback to fallbackAddress without locking liquidity or marking a failed delivery as lost.

2. Cryptographic Verification & Replay Protection (SignatureVerifier)

• [ ] Submission Uniqueness (submissionId): Every cross-chain message binds debridgeId, amount, receiver, nonce, chainIdFrom, chainIdTo, and autoParams into a unique digest that cannot be replayed.
• [ ] Cross-Chain Domain Separation: block.chainid and contract address are strictly enforced inside digest calculation, preventing cross-chain replay attacks across EVM networks.
• [ ] Signature Malleability & Duplicates: ecrecover checks reject zero addresses (address(0)), duplicate oracle signers in a single claim() batch, and mathematical signature twins (s-value malleability).
• [ ] Threshold Integrity: Minimum required oracle confirmations (minConfirmations / excess confirmations) cannot be bypassed or reduced to zero.
• [ ] Active Oracle Validation: Signatures are only accepted from currently active, non-slashed oracles registered in OraclesManager.

3. Token Accounting, Solvency & Precision Math

• [ ] Global Solvency Invariant: For every supported asset, actual tokens held by the gateway must always satisfy:
\(\text{token.balanceOf(Gate)}\ge \text{debridge.balance}+\text{collectedFees}-\text{withdrawnFees}\)
• [ ] Fee-on-Transfer & Rebasing Tokens: Inbound transfers measure actual received balance (balanceAfter - balanceBefore) rather than trusting the user-supplied _amount argument.
• [ ] Decimal Normalization & Dust Handling: Downscaling tokens with decimals > 8 to 8-decimal bridge precision rounds down strictly in favor of protocol solvency; discarded dust never creates unbacked liabilities on the destination chain.
• [ ] Zero-Amount & Zero-Address Guards: Transfers of 0 amount (post-fee) and interactions with uninitialized debridgeId entries revert immediately.
• [ ] Native vs. Wrapped Asset Parity (1:1):
	• Locking native tokens on Chain A mints an exact 1:1 equivalent of wrapped tokens (deAsset) on Chain B.
	• Bridging back to Chain A burns wrapped tokens on Chain B before unlocking native reserves on Chain A.
	• Secondary-to-tertiary chain transfers preserve original nativeChainId and nativeTokenAddress metadata.

4. Access Control, Governance & Staking Economics

• [ ] Initializer Lock: All upgradeable implementation and proxy contracts have initialize() disabled or restricted so attackers cannot claim ownership.
• [ ] Privilege Separation: Administrative roles (DEFAULT_ADMIN_ROLE, FeeContractUpdater) are isolated; compromising fee-updating logic cannot drain user bridge reserves.
• [ ] Safe Type Casting: Downcasting integers (e.g., uint256 to uint128 / uint16) uses safe bounds checks to prevent silent truncation overflows.
• [ ] Validator Staking & Slashing Invariants (OraclesManager):
	• Unbonding cooldown periods (e.g., 14 days for withdrawal, 2 days for stake delegation transfer) cannot be bypassed to evade slashing.
	• Fee distribution between validators and delegators is proportional to staked collateral and resistant to first-depositor / share-inflation attacks.
	• Fee percentage updates cannot be front-run immediately prior to reward distribution.