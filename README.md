## Refund Protocol

A protocol for handling refunds and chargebacks in a non-custodial manner. This protocol introduces an arbiter system that can mediate disputes between payment senders and receivers, providing a better user experience to stablecoin payments while still allowing receivers to retain control over their funds.

## Security Notice
We have discovered an issue resulting from the early witdrawal function that allows an arbiter to drain other user's payments. A fix is in development.

## Arbiter brief test version (this fork)

**This is an unaudited test version for discussion. Do not use it with real funds.** It is a fork by [TruceHQ](https://trucehq.com) of [circlefin/refund-protocol](https://github.com/circlefin/refund-protocol), changed for the proposal in [issue #23](https://github.com/circlefin/refund-protocol/issues/23). It is not a Circle release and Circle has not reviewed it.

`refundByArbiter(paymentID)` becomes `refundByArbiter(brief, signature)`. The refund happens only on an EIP-712 `ArbiterBrief` signed by the arbiter recorded on that payment:

| Field | What the contract checks |
|---|---|
| `paymentID` | The payment exists. A brief for one payment cannot move another |
| `authorizedAmount` | Above zero, within what is left of the payer's cap (`refundCap - refundedAmount` when the brief executes), and within `amount - withdrawnAmount - refundedAmount` |
| `rulingDigest`, `evidenceDigest` | Signed and emitted, not opened |
| `capDigest` | Equals the digest the payer set with `payWithCap`, or zero if there is no cap |
| `issuedAt`, `expiry` | The brief is in date |
| `salt` | Not used before by this arbiter |

Digests are keccak256 over the UTF-8 bytes of [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) JSON, with no trailing newline.

### Vectors

`vectors/arbiter-brief.json` holds the ten agreed cases (12 entries, since cases 1 and 5 have two forms). `vectors/generate.py` builds the digests, EIP-712 hashes and signatures without the contract, and `test/ArbiterBrief.t.sol` runs them against it.

```shell
pip install rfc8785==0.1.4 eth-account==0.14.0
python3 vectors/generate.py --check
forge test
```

### Check a refund offline

`run/kit.py` checks a payment, its cap object, the payer's mandate and the refunds without calling the contract. `run/check_live_run.py` does the mandate part for the three payments of the [24 December 2026 test run](https://github.com/circlefin/refund-protocol/issues/23) on Base Sepolia, with the running total and revocation as read from the chain, and shows which cases are refused and which stay unverified.

```shell
pip install rfc8785==0.1.4 eth-account==0.14.0
python3 run/check_live_run.py
python3 run/check_published_mandate.py
```

A row without the data it needs says `unverified`, never `ok`.

### What to know before building on it

1. **No refund after the recipient has withdrawn.** Upstream lets the arbiter pay such a refund from its own balance and records a debt. The limit above rules that out, so new debts can no longer arise. Five upstream tests relied on it. `testRefundByArbiterWhenArbiterFundsAreUsed` is now `testRefundByArbiterAfterWithdrawalIsRefused`. `testWithdrawInsufficientFunds`, `testEarlyWithdrawByArbiterInsufficientFunds`, `testSettleDebt` and `testSettleDebtPartially` now set the debt directly.
2. **The cap is stored twice.** The contract enforces `refundCap` but cannot open `capDigest`. Anyone checking offline must confirm that both state the same amount.
3. **The cap limits arbiter briefs only.** A recipient can still refund everything that is left with `refundByRecipient`.
4. **`payments(id)` returns different fields than upstream**, so integrations that decode it need updating. `getPayment(id)` returns the struct.

## Setup

### Prerequisites

1. Install Foundry:
```shell
curl -L https://foundry.paradigm.xyz | bash
foundryup
```

2. Initialize submodules:
```shell
git submodule update --init --recursive
```

## Development

### Build

```shell
$ forge build
```

### Test

```shell
$ forge test
```

### Format

```shell
$ forge fmt
```

## License

This project is licensed under the Apache 2.0 License - see the [LICENSE](LICENSE) file for details. It has not been audited, comes with no guarantees, and is provided as is. Use at your own risk.
