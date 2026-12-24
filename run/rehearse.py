"""Plays the run on a local chain with Base Sepolia's chain ID: vectors 04, 05a and 05b, then refunds that must fail the check.

anvil --chain-id 84532 &   then   python3 run/rehearse.py
"""
import json, pathlib, sys, urllib.request
from eth_account import Account
from eth_utils import keccak
from eth_abi import encode
from kit import *

URL, OUT = "http://127.0.0.1:8545", pathlib.Path(__file__).parent.parent / "out"


def rpc(method, *params):
    req = urllib.request.Request(URL, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"content-type": "application/json"})
    r = json.load(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req))
    if "error" in r:
        raise RuntimeError(r["error"].get("data") or r["error"]["message"])
    return r["result"]


code = lambda f, n: raw(json.loads((OUT / f / f"{n}.json").read_text())["bytecode"]["object"])
call = lambda sig, types, values: hx(keccak(text=sig)[:4] + encode(types, values))
arbiter = Account.from_key(keccak(text="rehearsal arbiter"))
who = rpc("eth_accounts")
payer, seller, other, anyone = who[0], who[1], who[2], who[3]
principal = Account.from_key(keccak(text="rehearsal principal"))


def send(frm, data, to=None):
    tx = {"from": frm, "data": data, "gas": hex(6_000_000), **({"to": to} if to else {})}
    rpc("eth_call", tx, "latest")  # raises with the revert data, so a refusal is seen before anything is sent
    sent, r = rpc("eth_sendTransaction", tx), None
    while r is None:
        r = rpc("eth_getTransactionReceipt", sent)
    assert r["status"] == "0x1"
    return r


token = send(payer, hx(code("RefundProtocol.t.sol", "MockERC20") + encode(["string", "string"], ["USD Coin", "USDC"])))["contractAddress"]
contract = send(payer, hx(code("RefundProtocol.sol", "RefundProtocol") + encode(
    ["address", "address", "string", "string"], [arbiter.address, token, NAME, VERSION])))["contractAddress"]
assert rpc("eth_call", {"to": contract, "data": call("DOMAIN_SEPARATOR()", [], [])}, "latest") == hx(separator(contract))
send(payer, call("mint(address,uint256)", ["address", "uint256"], [payer, 10_000]), token)
send(payer, call("approve(address,uint256)", ["address", "uint256"], [contract, 10_000]), token)
now = int(rpc("eth_getBlockByNumber", "latest", False)["timestamp"], 16)
salt, nonce, failed = 0, 0, 0
name = lambda text: keccak(text=text)[:4].hex()


def play(title, steps, refund_to=None, max_refund=60, on_chain_cap=60, move_to=None, per_payment=100, payees=None, to=None, shout=False,
         expect=()):
    """steps: (amount, cap digest or None, expected error or None)."""
    global salt, nonce, failed
    m = {"chainId": str(CHAIN_ID), "principal": principal.address.lower(), "payer": payer.lower(), "payerDedicated": True,
         "assets": [{"token": token.lower(), "maxPerPayment": str(per_payment), "cumulativeCap": "10000"}],
         "payees": [a.lower() for a in payees or (contract, seller)], "scopes": [], "capWindowSeconds": "0", "validAfter": str(now),
         "validBefore": str(now + 86400), "revocationRegistry": "0x" + "00" * 20, "revocationNonce": "1"}
    cap = cap_object(payer, max_refund, token, m, hx(principal.sign_message(mandate_message(m)).signature))
    if shout:  # the same mandate and signature, with one address in mixed case
        m["principal"] = principal.address
    mine = hx(digest(cap))
    paid = send(payer, call("payWithCap(address,uint256,address,uint256,bytes32)", ["address", "uint256", "address", "uint256", "bytes32"],
                     [to or seller, 100, refund_to or payer, on_chain_cap, raw(mine)]), contract)
    pid, nonce, logs, briefs = nonce, nonce + 1, [], []
    if move_to:
        send(refund_to or payer, call("updateRefundTo(uint256,address)", ["uint256", "address"], [pid, move_to]), contract)
    for amount, other_cap, error in steps:
        salt += 1
        ruling = {"decision": "partial_refund", "paymentID": str(pid), "refundAmount": str(amount), "reason": "Rehearsal"}
        s = sign_brief(arbiter.key, contract, pid, amount, other_cap or mine, salt, now, now + 86400, ruling, {"artifacts": []})
        briefs.append(s)
        try:
            logs += send(anyone, refund_call(s), contract)["logs"]
            got = None
        except RuntimeError as e:
            got = str(e)[2:10]
        assert got == (name(error) if error else None), (title, amount, error, got)
    payment = read_payment(rpc("eth_call", {"to": contract, "data": call("getPayment(uint256)", ["uint256"], [pid])}, "latest"))
    rows = check({"contract": contract, "chain_id": CHAIN_ID, "asset": token, "payment_id": pid, "payment": payment, "cap": cap,
                  "briefs": briefs, "logs": logs,
                  "paid_at": int(rpc("eth_getBlockByNumber", paid["blockNumber"], False)["timestamp"], 16)})
    bad = tuple(w for w, ok, _ in rows if ok is False)
    failed += bad != expect
    print("ok  " if bad == expect else "FAIL", title, "->", "; ".join(bad) or "all checks pass")


ABOVE = "AmountAboveCap(uint256,uint256)"
play("04  brief for another cap", [(40, hx(digest(cap_object(payer, 100, token))), "CapDigestMismatch()")])
play("05a one brief above the cap", [(61, None, ABOVE)])
play("05b two briefs above the cap together", [(40, None, None), (21, None, ABOVE), (20, None, None)])
ROLES = "the mandate allows the contract and, separately, the recipient"
NOT_PAYER, NOT_CAP = "every refund went to the payer", "refundCap equals maxRefund"
play("11a refund address is not the payer", [(40, None, None)], refund_to=other, expect=(NOT_PAYER,))
play("11b refund address changed after payment", [(40, None, None)], move_to=other, expect=(NOT_PAYER,))
play("11c contract cap differs from the cap object", [(40, None, None)], on_chain_cap=80, expect=(NOT_CAP,))
play("12a payment above the mandate's limit", [(40, None, None)], per_payment=99, expect=("the amount is within maxPerPayment",))
play("12b mandate allows the contract but not this seller", [(40, None, None)], payees=(contract, other),
     expect=(ROLES,))
play("12c payment made out to the contract itself", [(40, None, None)], to=contract, expect=(ROLES,))
play("12d mixed-case address inside the mandate", [(40, None, None)], shout=True, expect=("hex in the cap object is in lower case",))
sys.exit(1 if failed else 0)
