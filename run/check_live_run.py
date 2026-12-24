"""The three payments of 24 December 2026 on Base Sepolia, checked offline: https://github.com/circlefin/refund-protocol/issues/23

Copied from the chain: the payer's transfers of test USDC in blocks 75880446 to 75880568 (the first block is before the mandate's
validAfter), and authorizationState(principal, revocationNonce) at each payment's block. The checks must also fail when they should.
"""
import copy, json, pathlib, sys
from kit import *

CONTRACT = "0xe5da7e8e4f6688e398073f76d5e522fae999c06b"
CAP = json.loads((pathlib.Path(__file__).parent / "live-cap.json").read_text())
PAID = {"to": CONTRACT, "value": "100"}
TOTAL, REVOKED = "the running total is within cumulativeCap", "the mandate was not revoked when the payment was made"


def rows(n, **change):
    """Payment n (1, 2 or 3): its own transfer and the ones before it."""
    run = {"cap": CAP, "contract": CONTRACT, "asset": USDC, "payment": {"amount": 100}, "spent": [PAID] * n, "revoked": False}
    run = {**copy.deepcopy(run), **change}
    return {r[0]: r[1:] for r in (check_running_total(run), check_revocation(run))}


def mandate(**change):
    return {**CAP, "mandate": {**CAP["mandate"], **change}}


assert hx(digest(CAP)) == "0x7a287e20fbca167a33a4d066ba660443936359ac5dbf63cae1b5ed08ede87ac2"
for n in (1, 2, 3):
    r = rows(n)
    assert r[TOTAL] == (True, f"{n * 100} of 300") and r[REVOKED][0] is True, r
    print("payment", n - 1, "running total", r[TOTAL][1], "| not revoked")

REFUSED = [
    ("a fourth payment goes over the cumulative cap", rows(4)[TOTAL]),
    ("an unrelated transfer by the payer counts too", rows(3, spent=[{"to": USDC, "value": "1"}] + [PAID] * 3)[TOTAL]),
    ("a list that does not end with this payment", rows(1, spent=[PAID, {"to": USDC, "value": "1"}])[TOTAL]),
    ("the mandate was revoked", rows(1, revoked=True)[REVOKED]),
]
UNKNOWN = [
    ("no transfers supplied", rows(1, spent=None)[TOTAL]),
    ("a payer that also pays for others", rows(1, cap=mandate(payerDedicated=False))[TOTAL]),
    ("a cap per time window", rows(1, cap=mandate(capWindowSeconds="86400"))[TOTAL]),
    ("no answer from the token supplied", rows(1, revoked=None)[REVOKED]),
    ("another registry than the token", rows(1, cap=mandate(revocationRegistry=CONTRACT))[REVOKED]),
]
failed = [w for w, r in REFUSED if r[0] is not False] + [w for w, r in UNKNOWN if r[0] is not None]
for w, r in REFUSED + UNKNOWN:
    print("refused   " if r[0] is False else "unverified" if r[0] is None else "PASSED    ", w)
sys.exit(f"wrong: {failed}" if failed else 0)
