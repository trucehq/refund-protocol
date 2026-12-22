// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright 2025 Circle Internet Group, Inc. All rights reserved.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *     http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Modified by TruceHQ, December 2026: refunds by the arbiter need a signed ArbiterBrief. Unaudited.
 */

pragma solidity ^0.8.24;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

contract RefundProtocol is EIP712 {
    struct Payment {
        address to;
        uint256 amount;
        uint256 releaseTimestamp;
        address refundTo;
        uint256 withdrawnAmount;
        uint256 refundedAmount;
        address payer;
        address arbiter; // arbiter of record when the payment was made
        bytes32 capDigest; // digest of the payer's refund cap, zero if there is none
        uint256 refundCap; // most that arbiter briefs may refund in total, used only if capDigest is set
    }

    /// paymnts-arbiter-brief/1. Signed by the payment's arbiter of record.
    struct ArbiterBrief {
        bytes32 paymentID; // plain payment ID: the EIP-712 domain binds chain and protocol
        uint256 authorizedAmount; // amount to refund
        bytes32 rulingDigest; // keccak256 of the ruling's canonical JSON (RFC 8785, UTF-8, no trailing newline)
        bytes32 evidenceDigest; // same encoding, over the evidence manifest
        bytes32 capDigest; // must equal the payment's capDigest
        uint64 issuedAt;
        uint64 expiry;
        bytes32 salt; // single use per arbiter
    }

    uint256 public constant MAX_LOCKUP_SECONDS = 60 * 60 * 24 * 180; // 180 days
    bytes32 public constant EARLY_WITHDRAWAL_TYPEHASH = keccak256(
        "EarlyWithdrawalByArbiter(uint256[] paymentIDs,uint256[] withdrawalAmounts,uint256 feeAmount,uint256 expiry,uint256 salt)"
    );

    bytes32 public constant ARBITER_BRIEF_TYPEHASH = keccak256(
        "ArbiterBrief(bytes32 paymentID,uint256 authorizedAmount,bytes32 rulingDigest,bytes32 evidenceDigest,bytes32 capDigest,uint64 issuedAt,uint64 expiry,bytes32 salt)"
    );

    IERC20 public fiatToken;
    uint256 public nonce;
    address public arbiter;
    mapping(address => uint256) public lockupSeconds;
    mapping(uint256 => Payment) public payments;
    mapping(address => uint256) public balances;
    mapping(address => uint256) public debts;
    mapping(bytes32 => bool) public withdrawalHashes;
    mapping(address => mapping(bytes32 => bool)) public usedBriefSalts;

    event PaymentCreated(
        uint256 indexed paymentID,
        address indexed to,
        uint256 amount,
        uint256 releaseTimestamp,
        address indexed refundTo
    );
    event Refund(uint256 indexed paymentID, address indexed refundTo, uint256 amount);
    event ArbiterBriefExecuted(
        uint256 indexed paymentID,
        bytes32 indexed rulingDigest,
        bytes32 indexed evidenceDigest,
        uint256 authorizedAmount,
        bytes32 briefHash
    );
    event RefundToUpdated(uint256 indexed paymentID, address indexed oldRefundTo, address indexed newRefundTo);
    event Withdrawal(address indexed to, uint256 amount);
    event WithdrawalFeePaid(address indexed recipient, uint256 amount);

    error CallerNotAllowed();
    error PaymentIsStillLocked(uint256 paymentID);
    error PaymentDoesNotBelongToRecipient();
    error RefundToIsZeroAddress();
    error InsufficientFunds();
    error InvalidWithdrawalAmount(uint256 paymentID, uint256 withdrawalAmount);
    error InvalidFeeAmount();
    error InvalidSignature();
    error WithdrawalHashAlreadyUsed();
    error WithdrawalHashExpired();
    error PaymentRefunded(uint256 paymentID);
    error LockupSecondsExceedsMax();
    error MismatchedEarlyWithdrawalArrays();
    error CapDigestRequired();
    error UnknownPayment(uint256 paymentID);
    error BriefNotYetValid();
    error BriefExpired();
    error BriefSaltAlreadyUsed();
    error CapDigestMismatch();
    error AmountAboveCap(uint256 authorizedAmount, uint256 capRemaining);
    error AmountAboveRemainder(uint256 authorizedAmount, uint256 remainder);
    error NothingToRefund();

    constructor(address _arbiter, address _usdc, string memory eip712Name, string memory eip712version)
        EIP712(eip712Name, eip712version)
    {
        arbiter = _arbiter;
        fiatToken = IERC20(_usdc);
        nonce = 0;
    }

    modifier onlyArbiter() {
        if (msg.sender != arbiter) {
            revert CallerNotAllowed();
        }
        _;
    }

    /**
     * Returns the domain separator for the contract.
     */
    // solhint-disable-next-line func-name-mixedcase
    function DOMAIN_SEPARATOR() external view virtual returns (bytes32) {
        return _domainSeparatorV4();
    }

    /**
     * Initiates a payment to a recipient with a lockup period and a refund address.
     * @param to - recipient of the payment
     * @param amount - amount of USDC to send
     * @param refundTo - address to refund to if triggered
     */
    function pay(address to, uint256 amount, address refundTo) external {
        _pay(to, amount, refundTo, 0, bytes32(0));
    }

    /**
     * As pay, with a limit set by the payer on what arbiter briefs may refund in total.
     * The contract enforces refundCap. It cannot open capDigest, so anyone checking the
     * payment offline must confirm that the cap object behind the digest states the same amount.
     * @param refundCap - most that arbiter briefs may refund in total
     * @param capDigest - digest of the payer's cap object
     */
    function payWithCap(address to, uint256 amount, address refundTo, uint256 refundCap, bytes32 capDigest) external {
        if (capDigest == bytes32(0)) {
            revert CapDigestRequired();
        }
        _pay(to, amount, refundTo, refundCap, capDigest);
    }

    function _pay(address to, uint256 amount, address refundTo, uint256 refundCap, bytes32 capDigest) internal {
        if (refundTo == address(0)) {
            revert RefundToIsZeroAddress();
        }

        uint256 recipientlockupSeconds = lockupSeconds[to];

        fiatToken.transferFrom(msg.sender, address(this), amount);
        payments[nonce] = Payment({
            to: to,
            amount: amount,
            releaseTimestamp: block.timestamp + recipientlockupSeconds,
            refundTo: refundTo,
            withdrawnAmount: 0,
            refundedAmount: 0,
            payer: msg.sender,
            arbiter: arbiter,
            capDigest: capDigest,
            refundCap: refundCap
        });
        balances[to] += amount;

        emit PaymentCreated(nonce, to, amount, block.timestamp + recipientlockupSeconds, refundTo);
        nonce += 1;
    }

    /**
     * A function that returns a payment to the refundTo address to cover a refund or a chargeback.
     * This function is callable only by the recipient of the payment, and can only be payed by the recipient.
     * It refunds what is left of the payment: the part not yet withdrawn or refunded.
     * @param paymentID payment to refund
     */
    function refundByRecipient(uint256 paymentID) external {
        Payment memory payment = payments[paymentID];
        if (msg.sender != payment.to) {
            revert CallerNotAllowed();
        }

        uint256 amount = _remainder(payment);
        if (payment.refundedAmount > 0 && amount == 0) {
            revert PaymentRefunded(paymentID);
        }
        if (amount == 0) {
            revert NothingToRefund();
        }

        uint256 recipientBalance = balances[payment.to];

        if (amount > recipientBalance) {
            revert InsufficientFunds();
        }

        balances[payment.to] = recipientBalance - amount;

        _executeRefund(paymentID, payment, amount);
    }

    /**
     * Refunds part or all of a payment on a brief signed by the payment's arbiter of record.
     * The signature is the authorisation, so anyone may submit the brief.
     * It fails unless the brief names an existing payment, is in date, has an unused salt, carries the
     * payment's capDigest, and its amount fits both the payer's cap and what is left of the payment.
     * It will first attempt to draw funds from the recipient's balance, and if that is insufficient,
     * it will draw from the arbiter's balance.
     * @param brief the arbiter's brief
     * @param signature the arbiter's EIP-712 signature (65 bytes, low s)
     */
    function refundByArbiter(ArbiterBrief calldata brief, bytes calldata signature) external {
        uint256 paymentID = uint256(brief.paymentID);
        Payment memory payment = payments[paymentID];

        if (payment.arbiter == address(0)) {
            revert UnknownPayment(paymentID);
        }

        bytes32 briefHash = _hashArbiterBrief(brief);
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(briefHash, signature);
        if (err != ECDSA.RecoverError.NoError || signer != payment.arbiter) {
            revert InvalidSignature();
        }
        if (block.timestamp < brief.issuedAt) {
            revert BriefNotYetValid();
        }
        if (block.timestamp > brief.expiry) {
            revert BriefExpired();
        }
        if (usedBriefSalts[signer][brief.salt]) {
            revert BriefSaltAlreadyUsed();
        }
        if (brief.capDigest != payment.capDigest) {
            revert CapDigestMismatch();
        }

        uint256 amount = brief.authorizedAmount;
        if (amount == 0) {
            revert NothingToRefund();
        }
        uint256 remainder = _remainder(payment);
        if (amount > remainder) {
            revert AmountAboveRemainder(amount, remainder);
        }
        if (payment.capDigest != bytes32(0)) {
            uint256 capRemaining =
                payment.refundCap > payment.refundedAmount ? payment.refundCap - payment.refundedAmount : 0;
            if (amount > capRemaining) {
                revert AmountAboveCap(amount, capRemaining);
            }
        }

        usedBriefSalts[signer][brief.salt] = true;

        uint256 recipientBalance = balances[payment.to];
        if (amount <= recipientBalance) {
            balances[payment.to] = recipientBalance - amount;
        } else {
            uint256 arbiterBalance = balances[signer];
            if (amount > arbiterBalance) {
                revert InsufficientFunds();
            }
            balances[signer] = arbiterBalance - amount;
            debts[payment.to] += amount;
        }

        emit ArbiterBriefExecuted(paymentID, brief.rulingDigest, brief.evidenceDigest, amount, briefHash);
        _executeRefund(paymentID, payment, amount);
    }

    /**
     * A function to settle recipient debts.
     * @param recipient the recipient address
     */
    function settleDebt(address recipient) external {
        _settleDebt(recipient);
    }

    /**
     * A function to add funds to the arbiter balance.
     * Funds will be drawn from the arbiter address and added to the arbiter balance.
     * @param amount amount to deposit
     */
    function depositArbiterFunds(uint256 amount) external onlyArbiter {
        fiatToken.transferFrom(msg.sender, address(this), amount);
        balances[arbiter] += amount;
    }

    /**
     * A function to withdraw arbiter funds
     * Funds will be drawn from the arbiter balance and remitted to the arbiter address.
     * @param amount amount to withdraw
     */
    function withdrawArbiterFunds(uint256 amount) external onlyArbiter {
        uint256 arbiterBalance = balances[arbiter];
        if (amount > arbiterBalance) {
            revert InsufficientFunds();
        }

        balances[arbiter] = arbiterBalance - amount;
        fiatToken.transfer(arbiter, amount);
    }

    /**
     * A function to set the lockup period for a recipient.
     * @param recipient the recipient address
     * @param recipientLockupSeconds the lockup period in seconds
     */
    function setLockupSeconds(address recipient, uint256 recipientLockupSeconds) external onlyArbiter {
        if (recipientLockupSeconds > MAX_LOCKUP_SECONDS) {
            revert LockupSecondsExceedsMax();
        }
        lockupSeconds[recipient] = recipientLockupSeconds;
    }

    /**
     * A permissionless function that allows users to withdraw their funds
     * after the lockup period has passed.
     * It will fail if:
     * 1. The caller is not the recipient of the payment
     * 2. The payment is still locked
     * 3. The payment has already been refunded
     * @param paymentIDs an array of payments to release
     */
    function withdraw(uint256[] calldata paymentIDs) external {
        _settleDebt(msg.sender);

        uint256 totalAmount = 0;

        for (uint256 i = 0; i < paymentIDs.length; ++i) {
            Payment memory payment = payments[paymentIDs[i]];
            if (payment.to != msg.sender) {
                revert CallerNotAllowed();
            }
            if (block.timestamp < payment.releaseTimestamp) {
                revert PaymentIsStillLocked(paymentIDs[i]);
            }
            if (_fullyRefunded(payment)) {
                revert PaymentRefunded(paymentIDs[i]);
            }
            totalAmount += _remainder(payment);
            payments[paymentIDs[i]].withdrawnAmount = payment.amount - payment.refundedAmount;
        }
        uint256 recipientBalance = balances[msg.sender];
        if (totalAmount > recipientBalance) {
            revert InsufficientFunds();
        }
        balances[msg.sender] = recipientBalance - totalAmount;
        fiatToken.transfer(msg.sender, totalAmount);
        emit Withdrawal(msg.sender, totalAmount);
    }

    /**
     * Allows the arbiter to authorize early withdrawals for a recipient.
     * There is an optional fee that can be charged for the early withdrawal.
     * But the recipient must accept the terms of the early withdrawal
     * by signing the hash of the withdrawal information.
     * @param paymentIDs an array of payment IDS to release
     * @param withdrawalAmounts an array of withdrawal amounts
     * @param feeAmount an overall fee amount for the early withdrawal
     * @param expiry the expiration time for the early withdrawal
     * @param salt a value to make the hash unique
     * @param recipient the address to which to send the funds
     * @param v the v value of the signature
     * @param r the r value of the signature
     * @param s the s value of the signature
     */
    function earlyWithdrawByArbiter(
        uint256[] calldata paymentIDs,
        uint256[] calldata withdrawalAmounts,
        uint256 feeAmount,
        uint256 expiry,
        uint256 salt,
        address recipient,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external onlyArbiter {
        bytes32 withdrawalInfoHash = _hashEarlyWithdrawalInfo(paymentIDs, withdrawalAmounts, feeAmount, expiry, salt);

        // prevent replay attacks
        if (withdrawalHashes[withdrawalInfoHash]) {
            revert WithdrawalHashAlreadyUsed();
        }
        if (ecrecover(withdrawalInfoHash, v, r, s) != recipient) {
            revert InvalidSignature();
        }
        if (block.timestamp > expiry) {
            revert WithdrawalHashExpired();
        }

        uint256 totalAmount = 0;

        if (paymentIDs.length != withdrawalAmounts.length) {
            revert MismatchedEarlyWithdrawalArrays();
        }

        for (uint256 i = 0; i < paymentIDs.length; ++i) {
            uint256 paymentID = paymentIDs[i];
            uint256 withdrawalAmount = withdrawalAmounts[i];

            Payment memory payment = payments[paymentID];

            if (payment.to != recipient) {
                revert PaymentDoesNotBelongToRecipient();
            }
            if (_fullyRefunded(payment)) {
                revert PaymentRefunded(paymentID);
            }
            if (withdrawalAmount > _remainder(payment)) {
                revert InvalidWithdrawalAmount(paymentID, withdrawalAmount);
            }
            totalAmount += withdrawalAmount;
            payments[paymentID].withdrawnAmount += withdrawalAmount;
        }
        if (feeAmount > totalAmount) {
            revert InvalidFeeAmount();
        }
        uint256 recipientBalance = balances[recipient];
        if (recipientBalance < totalAmount) {
            revert InsufficientFunds();
        }
        balances[recipient] = recipientBalance - totalAmount;
        balances[arbiter] += feeAmount;

        fiatToken.transfer(recipient, totalAmount - feeAmount);
        emit Withdrawal(recipient, totalAmount);
        emit WithdrawalFeePaid(recipient, feeAmount);

        withdrawalHashes[withdrawalInfoHash] = true;
    }

    /**
     * Allows the owner to authorize early withdrawals for a merchant
     * @param paymentID the payment ID to update
     * @param newRefundTo the address to which to update the refund address
     */
    function updateRefundTo(uint256 paymentID, address newRefundTo) external {
        if (newRefundTo == address(0)) {
            revert RefundToIsZeroAddress();
        }
        Payment memory payment = payments[paymentID];
        if (msg.sender != payment.refundTo) {
            revert CallerNotAllowed();
        }
        emit RefundToUpdated(paymentID, payment.refundTo, newRefundTo);
        payments[paymentID].refundTo = newRefundTo;
    }

    /**
     * External function to hash early withdrawal information
     * @param paymentIDs an array of payment IDS to release
     * @param withdrawalAmounts an array of amounts to withdraw from those payment IDs
     * @param feeAmount the fee amount for the early withdrawal
     * @param expiry the expiration time for the early withdrawal
     * @param salt a value to make the hash unique
     */
    function hashEarlyWithdrawalInfo(
        uint256[] calldata paymentIDs,
        uint256[] calldata withdrawalAmounts,
        uint256 feeAmount,
        uint256 expiry,
        uint256 salt
    ) external view returns (bytes32) {
        return _hashEarlyWithdrawalInfo(paymentIDs, withdrawalAmounts, feeAmount, expiry, salt);
    }

    /**
     * Returns a payment as a struct.
     */
    function getPayment(uint256 paymentID) external view returns (Payment memory) {
        return payments[paymentID];
    }

    /**
     * External function to hash an arbiter brief, for signing and for offline checks.
     */
    function hashArbiterBrief(ArbiterBrief calldata brief) external view returns (bytes32) {
        return _hashArbiterBrief(brief);
    }

    function _hashArbiterBrief(ArbiterBrief calldata brief) internal view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(ARBITER_BRIEF_TYPEHASH, brief)));
    }

    /// The part of a payment not yet withdrawn or refunded.
    function _remainder(Payment memory payment) internal pure returns (uint256) {
        return payment.amount - payment.withdrawnAmount - payment.refundedAmount;
    }

    function _fullyRefunded(Payment memory payment) internal pure returns (bool) {
        return payment.refundedAmount > 0 && payment.refundedAmount == payment.amount;
    }

    /**
     * Internal function to execute a refund
     * @param paymentID the payment ID to refund
     * @param payment the payment struct
     * @param amount the amount to refund, already checked against what is left
     */
    function _executeRefund(uint256 paymentID, Payment memory payment, uint256 amount) internal {
        payments[paymentID].refundedAmount = payment.refundedAmount + amount;

        fiatToken.transfer(payment.refundTo, amount);

        emit Refund(paymentID, payment.refundTo, amount);
    }

    /**
     * Internal function to settle recipient debts
     * @param recipient the recipient address
     */
    function _settleDebt(address recipient) internal {
        uint256 recipientDebt = debts[recipient];
        uint256 recipientBalance = balances[recipient];

        uint256 settleAmount = recipientBalance < recipientDebt ? recipientBalance : recipientDebt;

        balances[recipient] = recipientBalance - settleAmount;
        balances[arbiter] += settleAmount;
        debts[recipient] = recipientDebt - settleAmount;
    }

    /**
     * Internal function to hash early withdrawal information
     * @param paymentIDs an array of payment IDS to release
     * @param withdrawalAmounts an array of amounts to withdraw from those payment IDs
     * @param feeAmount the fee amount for the early withdrawal
     * @param expiry the expiration time for the early withdrawal
     * @param salt a value to make the hash unique
     */
    function _hashEarlyWithdrawalInfo(
        uint256[] calldata paymentIDs,
        uint256[] calldata withdrawalAmounts,
        uint256 feeAmount,
        uint256 expiry,
        uint256 salt
    ) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(EARLY_WITHDRAWAL_TYPEHASH, paymentIDs, withdrawalAmounts, feeAmount, expiry, salt)
        );
        return _hashTypedDataV4(structHash);
    }
}
