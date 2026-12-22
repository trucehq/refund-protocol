// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../src/RefundProtocol.sol";
import {MockERC20} from "./RefundProtocol.t.sol";

/// Runs vectors/arbiter-brief.json, which vectors/generate.py builds without using the contract.
contract ArbiterBriefVectorsTest is Test {
    RefundProtocol internal protocol;
    MockERC20 internal usdc;
    string internal json;
    address internal arbiter;
    address internal payer;
    address internal recipient;
    address internal refundTo;
    uint256 internal recipientKey;

    function setUp() public {
        json = vm.readFile("vectors/arbiter-brief.json");
        arbiter = vm.parseJsonAddress(json, ".setup.addresses.arbiter");
        payer = vm.parseJsonAddress(json, ".setup.addresses.payer");
        recipient = vm.parseJsonAddress(json, ".setup.addresses.recipient");
        refundTo = vm.parseJsonAddress(json, ".setup.addresses.refundTo");
        recipientKey = vm.parseJsonUint(json, ".setup.testPrivateKeys.recipient");
        assertEq(vm.addr(recipientKey), recipient);
        vm.chainId(vm.parseJsonUint(json, ".domain.chainId"));
        vm.warp(vm.parseJsonUint(json, ".setup.timestamp"));

        usdc = new MockERC20("USD Coin", "USDC");
        address at = vm.parseJsonAddress(json, ".domain.verifyingContract");
        deployCodeTo(
            "RefundProtocol.sol:RefundProtocol", abi.encode(arbiter, address(usdc), "Refund Protocol", "1.0"), at
        );
        protocol = RefundProtocol(at);
        usdc.mint(payer, 1000);
        vm.prank(payer);
        usdc.approve(at, 1000);
    }

    function testDomainAndTypehash() public view {
        assertEq(protocol.ARBITER_BRIEF_TYPEHASH(), vm.parseJsonBytes32(json, ".typehash"));
        assertEq(protocol.DOMAIN_SEPARATOR(), vm.parseJsonBytes32(json, ".domainSeparator"));
        assertEq(vm.parseJsonUint(json, ".vectorCount"), 12);
        assertTrue(vm.keyExistsJson(json, ".vectors[11]") && !vm.keyExistsJson(json, ".vectors[12]"));
    }

    // One test per vector, so a failure names its vector.
    function testVector01aUnknownPayment() public {
        _run(0, "01a");
    }

    function testVector01bBriefMovedToAnotherPayment() public {
        _run(1, "01b");
    }

    function testVector02Expired() public {
        _run(2, "02");
    }

    function testVector03ReplayedSalt() public {
        _run(3, "03");
    }

    function testVector04CapDigestMismatch() public {
        _run(4, "04");
    }

    function testVector05aAboveCap() public {
        _run(5, "05a");
    }

    function testVector05bTogetherAboveCap() public {
        _run(6, "05b");
    }

    function testVector06AboveRemainderAfterPartialWithdrawal() public {
        _run(7, "06");
    }

    function testVector07TogetherAboveRemainder() public {
        _run(8, "07");
    }

    function testVector08PartialRefundThenWithdrawal() public {
        _run(9, "08");
    }

    function testVector09WrongSigner() public {
        _run(10, "09");
    }

    function testVector10SameRulingSameDigest() public {
        _run(11, "10");
    }

    /// Whatever the amounts, refunds and withdrawals of one payment never exceed it,
    /// and another payment to the same recipient stays whole.
    function testFuzzOnePaymentNeverOverpays(uint256 early, uint256 first, uint256 second) public {
        early = bound(early, 0, 100);
        first = bound(first, 1, 150);
        second = bound(second, 1, 150);
        _pay(false, 0, bytes32(0));
        if (early > 0) _earlyWithdraw(early);
        _tryRefund(first, 1);
        _tryRefund(second, 2);
        assertLe(usdc.balanceOf(refundTo) + early, 100);
        RefundProtocol.Payment memory p = protocol.getPayment(0);
        assertEq(p.refundedAmount, usdc.balanceOf(refundTo));

        uint256[] memory ids = new uint256[](1);
        ids[0] = 1;
        vm.prank(recipient);
        protocol.withdraw(ids);
        assertEq(usdc.balanceOf(recipient), early + 100);
    }

    /// A later change to a brief field breaks the signature.
    function testEveryFieldIsSigned() public {
        _pay(false, 0, bytes32(0));
        for (uint256 i = 0; i < 8; ++i) {
            (RefundProtocol.ArbiterBrief memory b, bytes memory sig) = _sign(40, 1);
            if (i == 0) b.paymentID = bytes32(uint256(1));
            if (i == 1) b.authorizedAmount++;
            if (i == 2) b.rulingDigest = keccak256("x");
            if (i == 3) b.evidenceDigest = keccak256("x");
            if (i == 4) b.capDigest = keccak256("x");
            if (i == 5) b.issuedAt--;
            if (i == 6) b.expiry++;
            if (i == 7) b.salt = keccak256("x");
            vm.expectRevert(RefundProtocol.InvalidSignature.selector);
            protocol.refundByArbiter(b, sig);
        }
    }

    function testNotYetValid() public {
        _pay(false, 0, bytes32(0));
        (RefundProtocol.ArbiterBrief memory b, bytes memory sig) = _sign(40, 1);
        vm.warp(block.timestamp - 1);
        vm.expectRevert(RefundProtocol.BriefNotYetValid.selector);
        protocol.refundByArbiter(b, sig);
    }

    function testRecipientMayRefundAboveTheCap() public {
        _pay(true, 60, keccak256("cap"));
        vm.prank(recipient);
        protocol.refundByRecipient(0);
        assertEq(usdc.balanceOf(refundTo), 100);
    }

    function _run(uint256 index, string memory id) internal {
        string memory at = string.concat(".vectors[", vm.toString(index), "]");
        assertEq(vm.parseJsonString(json, string.concat(at, ".id")), id);
        _checkDigest(".evidence");
        bool capped = vm.parseJsonBool(json, string.concat(at, ".capped"));
        if (capped) _checkDigest(string.concat(at, ".cap"));
        _pay(capped, _uint(at, ".refundCap"), vm.parseJsonBytes32(json, string.concat(at, ".cap.digest")));
        uint256 early = _uint(at, ".earlyWithdrawn");
        if (early > 0) _earlyWithdraw(early);

        for (uint256 i = 0; vm.keyExistsJson(json, string.concat(at, ".steps[", vm.toString(i), "]")); ++i) {
            string memory step = string.concat(at, ".steps[", vm.toString(i), "]");
            if (_eq(vm.parseJsonString(json, string.concat(step, ".action")), "recipientWithdraws")) {
                uint256[] memory ids = new uint256[](1);
                vm.prank(recipient);
                protocol.withdraw(ids);
            } else {
                _submit(step);
            }
        }
        assertEq(usdc.balanceOf(refundTo), _uint(at, ".final.refundTo"), "refundTo");
        assertEq(usdc.balanceOf(recipient), _uint(at, ".final.recipient"), "recipient");
        assertEq(usdc.balanceOf(address(protocol)), _uint(at, ".final.contract"), "contract");
    }

    function _submit(string memory step) internal {
        _checkDigest(string.concat(step, ".ruling"));
        RefundProtocol.ArbiterBrief memory b;
        string memory f = string.concat(step, ".brief");
        b.paymentID = _b32(f, ".paymentID");
        b.authorizedAmount = _uint(f, ".authorizedAmount");
        b.rulingDigest = _b32(f, ".rulingDigest");
        b.evidenceDigest = _b32(f, ".evidenceDigest");
        b.capDigest = _b32(f, ".capDigest");
        b.issuedAt = uint64(_uint(f, ".issuedAt"));
        b.expiry = uint64(_uint(f, ".expiry"));
        b.salt = _b32(f, ".salt");
        assertEq(b.rulingDigest, _b32(step, ".ruling.digest"), "rulingDigest");
        assertEq(protocol.hashArbiterBrief(b), _b32(step, ".briefHash"), "briefHash");

        bytes memory sig = vm.parseJsonBytes(json, string.concat(step, ".signature"));
        if (!_eq(vm.parseJsonString(json, string.concat(step, ".expect")), "ok")) {
            vm.expectRevert(vm.parseJsonBytes(json, string.concat(step, ".revertData")));
        }
        protocol.refundByArbiter(b, sig);
    }

    function _pay(bool capped, uint256 cap, bytes32 capDigest) internal {
        vm.startPrank(payer);
        if (capped) protocol.payWithCap(recipient, 100, refundTo, cap, capDigest);
        else protocol.pay(recipient, 100, refundTo);
        protocol.pay(recipient, 100, refundTo);
        vm.stopPrank();
    }

    function _earlyWithdraw(uint256 amount) internal {
        uint256[] memory ids = new uint256[](1);
        uint256[] memory amounts = new uint256[](1);
        amounts[0] = amount;
        bytes32 h = protocol.hashEarlyWithdrawalInfo(ids, amounts, 0, block.timestamp, 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(recipientKey, h);
        vm.prank(arbiter);
        protocol.earlyWithdrawByArbiter(ids, amounts, 0, block.timestamp, 0, recipient, v, r, s);
    }

    function _sign(uint256 amount, uint256 salt)
        internal
        view
        returns (RefundProtocol.ArbiterBrief memory b, bytes memory)
    {
        b.authorizedAmount = amount;
        b.issuedAt = uint64(block.timestamp);
        b.expiry = uint64(block.timestamp + 1);
        b.salt = bytes32(salt);
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(vm.parseJsonUint(json, ".setup.testPrivateKeys.arbiter"), protocol.hashArbiterBrief(b));
        return (b, abi.encodePacked(r, s, v));
    }

    function _tryRefund(uint256 amount, uint256 salt) internal {
        (RefundProtocol.ArbiterBrief memory b, bytes memory sig) = _sign(amount, salt);
        RefundProtocol.Payment memory p = protocol.getPayment(0);
        uint256 left = p.amount - p.withdrawnAmount - p.refundedAmount;
        if (amount > left) {
            vm.expectRevert(abi.encodeWithSelector(RefundProtocol.AmountAboveRemainder.selector, amount, left));
        }
        protocol.refundByArbiter(b, sig);
    }

    function _checkDigest(string memory at) internal view {
        assertEq(keccak256(vm.parseJsonBytes(json, string.concat(at, ".canonicalHex"))), _b32(at, ".digest"), at);
    }

    function _uint(string memory at, string memory key) internal view returns (uint256) {
        return vm.parseJsonUint(json, string.concat(at, key));
    }

    function _b32(string memory at, string memory key) internal view returns (bytes32) {
        return vm.parseJsonBytes32(json, string.concat(at, key));
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
