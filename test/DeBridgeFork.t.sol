// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";

interface IERC20 {
    function balanceOf(address account) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
}

interface IDeBridgeGate {
    struct DebridgeInfo {
        uint256 chainId;
        uint256 maxAmount;
        uint256 balance;
        uint256 lockedInStrategies;
        address tokenAddress;
        uint16 minReservesBps;
        bool exist;
    }

    function signatureVerifier() external view returns (address);
    function callProxy() external view returns (address);
    function globalFixedNativeFee() external view returns (uint256);
    function getDebridgeId(uint256 _chainId, address _tokenAddress) external pure returns (bytes32);
    function getDebridge(bytes32 _debridgeId) external view returns (DebridgeInfo memory);
    function getDebridgeFeeInfo(bytes32 _debridgeId) external view returns (uint256 collectedFees, uint256 withdrawnFees);

    function send(
        address _tokenAddress,
        uint256 _amount,
        uint256 _chainIdTo,
        bytes memory _receiver,
        bytes memory _permitEnvelope,
        bool _useAssetFee,
        uint32 _referralCode,
        bytes memory _autoParams
    ) external payable;

    function claim(
        bytes32 _debridgeId,
        uint256 _amount,
        uint256 _chainIdFrom,
        address _receiver,
        uint256 _nonce,
        bytes calldata _signatures,
        bytes calldata _autoParams
    ) external;
}

/// @dev Mock ERC-777 / ERC-1363 style token triggering a recipient hook on transfer
contract HookToken {
    string public name = "HookToken";
    string public symbol = "HOOK";
    uint8 public decimals = 18;
    uint256 public totalSupply = 1_000_000 ether;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        return transferFrom(msg.sender, to, amount);
    }

    function transferFrom(address from, address to, uint256 amount) public returns (bool) {
        if (from != msg.sender) {
            allowance[from][msg.sender] -= amount;
        }
        balanceOf[from] -= amount;
        balanceOf[to] += amount;

        // Invoke recipient hook prior to completing transferFrom
        if (to.code.length > 0) {
            (bool ok, ) = to.call(abi.encodeWithSignature("onTokenHook(address,uint256)", from, amount));
            if (ok) {} // Silence unused local variable compiler warning
        }
        return true;
    }
}

/// @dev Malicious receiver attempting reentrant claim() inside the ERC-777 token callback
contract HookAttacker {
    IDeBridgeGate public gate;
    bytes32 public targetDebridgeId;
    bool public reentered;

    constructor(address _gate) {
        gate = IDeBridgeGate(_gate);
    }

    function setTarget(bytes32 _id) external {
        targetDebridgeId = _id;
    }

    function onTokenHook(address, uint256) external {
        if (!reentered) {
            reentered = true;
            // Attempt to reenter claim() with a secondary nonce during token payout
            try gate.claim(targetDebridgeId, 1 ether, 42161, address(this), 999999, "", "") {} catch {}
        }
    }
}

/// @dev Mock ERC-20 token charging a 2% fee on every transfer (Fee-on-Transfer)
contract FeeOnTransferToken {
    string public name = "FeeToken";
    string public symbol = "FEE";
    uint8 public decimals = 18;
    uint256 public totalSupply = 1_000_000 ether;
    uint256 public feeBps = 200; // 2% transfer fee

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        return transferFrom(msg.sender, to, amount);
    }

    function transferFrom(address from, address to, uint256 amount) public returns (bool) {
        if (from != msg.sender) {
            allowance[from][msg.sender] -= amount;
        }
        uint256 fee = (amount * feeBps) / 10000;
        uint256 netAmount = amount - fee;

        balanceOf[from] -= amount;
        balanceOf[to] += netAmount;
        return true;
    }
}

/// @dev Malicious CallProxy target testing cross-function reentrancy inside DeBridgeGate.claim()
contract CallProxyReentrancyAttacker {
    IDeBridgeGate public gate;
    bytes32 public secondDebridgeId;
    uint256 public secondNonce;
    bool public attackTriggered;
    bool public crossClaimSucceeded;

    constructor(address _gate) {
        gate = IDeBridgeGate(_gate);
    }

    function configureAttack(bytes32 _debridgeId, uint256 _nonce) external {
        secondDebridgeId = _debridgeId;
        secondNonce = _nonce;
    }

    /// @dev Invoked externally by CallProxy during claim() execution
    function executePayload() external {
        attackTriggered = true;
        // Attempt cross-function / secondary claim reentrancy while primary claim is still active
        try gate.claim(
            secondDebridgeId,
            1 ether,
            42161,
            address(this),
            secondNonce,
            "",
            ""
        ) {
            crossClaimSucceeded = true;
        } catch {}
    }
}

contract DeBridgeForkTest is Test {
    address constant DEBRIDGE_GATE = 0x43dE2d77BF8027e25dBD179B491e8d64f38398aA;
    uint256 constant ARBITRUM_CHAIN_ID = 42161;

    IDeBridgeGate gate = IDeBridgeGate(DEBRIDGE_GATE);
    address attacker = makeAddr("attacker");

    function setUp() public {
        // Fork live Ethereum Mainnet state
        vm.createSelectFork("mainnet");
    }

    /// @dev TEST 1: ERC-777 callback reentrancy stress test & strict reserve accounting check
    function testFuzz_MaliciousHookToken_Reentrancy(uint256 rawAmount, uint256 rawNonce) public {
        uint256 amount = bound(rawAmount, 1 ether, 100 ether);
        uint256 fixedFee = gate.globalFixedNativeFee();

        HookToken token = new HookToken();
        HookAttacker evilReceiver = new HookAttacker(DEBRIDGE_GATE);

        bytes32 hookDebridgeId = gate.getDebridgeId(1, address(token));
        evilReceiver.setTarget(hookDebridgeId);

        // 1. Seed initial liquidity into DeBridgeGate via send()
        token.mint(attacker, amount * 2);
        vm.deal(attacker, fixedFee);

        vm.startPrank(attacker);
        token.approve(DEBRIDGE_GATE, amount * 2);
        gate.send{value: fixedFee}(
            address(token),
            amount * 2,
            ARBITRUM_CHAIN_ID,
            abi.encodePacked(attacker),
            "",
            false,
            0,
            ""
        );
        vm.stopPrank();

        // 2. Mock validator threshold signatures and execute claim() to trigger the token hook
        vm.mockCall(
            gate.signatureVerifier(),
            abi.encodeWithSelector(bytes4(keccak256("submit(bytes32,bytes,uint8)"))),
            new bytes(0)
        );

        vm.prank(attacker);
        gate.claim(hookDebridgeId, amount, ARBITRUM_CHAIN_ID, address(evilReceiver), rawNonce, "", "");

        // Verify that the malicious callback executed
        assertTrue(evilReceiver.reentered(), "Hook did not trigger");

        // INVARIANT: Token balance held by gate must strictly equal reserve + collected fees
        uint256 reserveAfter = gate.getDebridge(hookDebridgeId).balance;
        uint256 actualGateTokens = token.balanceOf(DEBRIDGE_GATE);
        (uint256 fees, ) = gate.getDebridgeFeeInfo(hookDebridgeId);

        assertEq(actualGateTokens, reserveAfter + fees, "Hook token reentrancy broke accounting!");
    }

    /// @dev TEST 2: CallProxy cross-function reentrancy & solvency invariant for Fee-on-Transfer tokens
    function testFuzz_CallProxyCrossReentrancy_And_FeeTokenSolvency(
        uint256 rawAmount1,
        uint256 rawAmount2,
        uint256 nonce1,
        uint256 nonce2
    ) public {
        vm.assume(nonce1 != nonce2);
        uint256 amount1 = bound(rawAmount1, 5 ether, 50 ether);
        uint256 amount2 = bound(rawAmount2, 5 ether, 50 ether);
        uint256 fixedFee = gate.globalFixedNativeFee();

        FeeOnTransferToken feeToken = new FeeOnTransferToken();
        CallProxyReentrancyAttacker evilTarget = new CallProxyReentrancyAttacker(DEBRIDGE_GATE);

        bytes32 debridgeId = gate.getDebridgeId(1, address(feeToken));
        evilTarget.configureAttack(debridgeId, nonce2);

        // 1. Deposit two batches using a 2% fee-on-transfer token
        feeToken.mint(attacker, amount1 + amount2);
        vm.deal(attacker, fixedFee * 2);

        vm.startPrank(attacker);
        feeToken.approve(DEBRIDGE_GATE, amount1 + amount2);
        gate.send{value: fixedFee}(address(feeToken), amount1, ARBITRUM_CHAIN_ID, abi.encodePacked(attacker), "", false, 0, "");
        gate.send{value: fixedFee}(address(feeToken), amount2, ARBITRUM_CHAIN_ID, abi.encodePacked(attacker), "", false, 0, "");
        vm.stopPrank();

        // 2. Mock validator signature verification
        vm.mockCall(
            gate.signatureVerifier(),
            abi.encodeWithSelector(bytes4(keccak256("submit(bytes32,bytes,uint8)"))),
            new bytes(0)
        );

               // 3. Encode SubmissionAutoParamsFrom to route external call through live mainnet CallProxy
        bytes memory autoParams = abi.encode(
            uint256(0), // executionFee
            uint256(0), // flags
            attacker,   // fallbackAddress
            abi.encodeWithSelector(CallProxyReentrancyAttacker.executePayload.selector), // calldata
            abi.encodePacked(attacker) // nativeSender
        );

        vm.prank(attacker);
        gate.claim(debridgeId, 1 ether, ARBITRUM_CHAIN_ID, address(evilTarget), nonce1, "", autoParams);

        // Ensure CallProxy executed the target contract payload
        assertTrue(evilTarget.attackTriggered(), "CallProxy did not execute target payload");

        // SOLVENCY INVARIANT: Actual token balance must never fall below accounted reserves + fees
        uint256 reserveAfter = gate.getDebridge(debridgeId).balance;
        uint256 actualGateTokens = feeToken.balanceOf(DEBRIDGE_GATE);
        (uint256 fees, ) = gate.getDebridgeFeeInfo(debridgeId);

        assertGe(
            actualGateTokens,
            reserveAfter + fees,
            "CRITICAL: Insolvency! Gate holds fewer tokens than liabilities!"
        );
    }
    }