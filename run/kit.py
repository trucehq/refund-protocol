"""Shared pieces for the Base Sepolia run of the arbiter brief test version. Test tokens only.

pip install rfc8785==0.1.4 eth-account==0.14.0
"""
import json
import rfc8785
from eth_abi import decode, encode
from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import keccak, to_checksum_address

CHAIN_ID = 84532
USDC = "0x036cbd53842c5426634e7929541ec2318f3dcf7e"  # Circle's USDC on Base Sepolia
NAME, VERSION = "Refund Protocol", "1.0"
BRIEF = (("bytes32", "paymentID"), ("uint256", "authorizedAmount"), ("bytes32", "rulingDigest"), ("bytes32", "evidenceDigest"),
         ("bytes32", "capDigest"), ("uint64", "issuedAt"), ("uint64", "expiry"), ("bytes32", "salt"))
TYPES = [t for t, _ in BRIEF]
TYPE = "ArbiterBrief(" + ",".join(f"{t} {n}" for t, n in BRIEF) + ")"
REFUND = keccak(text="Refund(uint256,address,uint256)")
EXECUTED = keccak(text="ArbiterBriefExecuted(uint256,bytes32,bytes32,uint256,bytes32)")
PAYMENT = ["address", "uint256", "uint256", "address", "uint256", "uint256", "address", "address", "bytes32", "uint256"]
PAYMENT_FIELDS = ["to", "amount", "releaseTimestamp", "refundTo", "withdrawnAmount", "refundedAmount", "payer", "arbiter",
                  "capDigest", "refundCap"]

hx = lambda b: "0x" + bytes(b).hex()
raw = lambda h: bytes.fromhex(h[2:])
digest = lambda o: keccak(rfc8785.dumps(o))


def cap_object(payer, max_refund, asset=USDC, mandate=None, mandate_signature=None):
    """Addresses in lower case, amount as a decimal string in the token's smallest unit: the digest is over this text."""
    cap = {"asset": asset.lower(), "maxRefund": str(max_refund), "payer": payer.lower()}
    return cap if mandate is None else {**cap, "mandate": mandate, "mandateSignature": mandate_signature.lower()}


# AcidJinx76's mandate, https://github.com/x402-foundation/wg-identity/issues/63#issuecomment-7957751368
f = lambda *pairs: [{"name": n, "type": t} for t, n in (p.split() for p in pairs)]
MANDATE_TYPES = {
    "EIP712Domain": f("string name", "string version", "uint256 chainId"),
    "X402Mandate": f("address principal", "address payer", "bool payerDedicated", "AssetLimit[] assets", "address[] payees",
                     "ResourceScope[] scopes", "uint64 capWindowSeconds", "uint64 validAfter", "uint64 validBefore",
                     "address revocationRegistry", "uint256 revocationNonce"),
    "AssetLimit": f("address token", "uint256 maxPerPayment", "uint256 cumulativeCap"),
    "ResourceScope": f("string method", "string origin", "string pathPrefix")}


def mandate_message(m):
    whole = lambda o, keys: {**o, **{k: int(o[k]) for k in keys}}
    message = whole({k: v for k, v in m.items() if k != "chainId"}, ("capWindowSeconds", "validAfter", "validBefore", "revocationNonce"))
    message["assets"] = [whole(a, ("maxPerPayment", "cumulativeCap")) for a in m["assets"]]
    return encode_typed_data(full_message={"types": MANDATE_TYPES, "primaryType": "X402Mandate", "message": message,
                                           "domain": {"name": "PhiKlobos.X402Mandate", "version": "0.1", "chainId": int(m["chainId"])}})


def mandate_digest(m):
    s = mandate_message(m)
    return keccak(b"\x19" + s.version + s.header + s.body)


def lower_hex(o):
    """Every 0x string in the object, nested ones too, is in lower case. JCS doesn't change what is inside a string."""
    if isinstance(o, dict):
        return all(map(lower_hex, o.values()))
    if isinstance(o, list):
        return all(map(lower_hex, o))
    return not isinstance(o, str) or not o.lower().startswith("0x") or o == o.lower()


AUTHORIZATION_STATE = keccak(text="authorizationState(address,bytes32)")[:4]


def revocation_call(m):
    """eth_call data that asks an EIP-3009 token whether the principal has used up (so: revoked) the mandate's nonce."""
    return hx(AUTHORIZATION_STATE + encode(["address", "bytes32"], [m["principal"], int(m["revocationNonce"]).to_bytes(32, "big")]))


def check_revocation(run):
    """run["revoked"]: the answer to revocation_call at the payment's block. Only read this way when the token is the registry."""
    m, what = run["cap"]["mandate"], "the mandate was not revoked when the payment was made"
    if m["revocationRegistry"].lower() != run["asset"].lower():
        return what, None, "unverified: the registry is not the token, so its interface is unknown here"
    if run.get("revoked") is None:
        return what, None, "unverified: authorizationState at the payment's block was not supplied"
    return what, run["revoked"] is False, None


def check_running_total(run):
    """run["spent"]: every transfer of the asset by the payer from validAfter up to and including this payment, in chain order.
    The last one must be this payment, so a list that stops too early can't pass."""
    m, p, what = run["cap"]["mandate"], run["payment"], "the running total is within cumulativeCap"
    cap = [int(a["cumulativeCap"]) for a in m["assets"] if a["token"].lower() == run["asset"].lower()]
    if int(m["capWindowSeconds"]) != 0:
        return what, None, "unverified: a cap per time window is not implemented here"
    if not m["payerDedicated"]:
        return what, None, "unverified: the payer also pays for other mandates"
    if not run.get("spent"):
        return what, None, "unverified: the payer's transfers were not supplied"
    last, total = run["spent"][-1], sum(int(t["value"]) for t in run["spent"])
    ends_here = last["to"].lower() == run["contract"].lower() and int(last["value"]) == p["amount"]
    return what, ends_here and bool(cap) and total <= cap[0], f"{total} of {cap[0] if cap else 'no cap for this token'}"


def check_mandate(run):
    """What a payment shows about the mandate. The last two rows need extra chain reads; without them they stay unverified."""
    m, p = run["cap"].get("mandate"), run["payment"]
    if not m:
        return [("the payment is inside the mandate", None, "no mandate in this cap object")]
    signer = Account.recover_message(mandate_message(m), signature=raw(run["cap"]["mandateSignature"])).lower()
    limit = [int(a["maxPerPayment"]) for a in m["assets"] if a["token"].lower() == run["asset"].lower()]
    payees = [a.lower() for a in m["payees"]]
    return [
        ("the mandate is signed by its principal", signer == m["principal"].lower(), signer),
        ("the mandate names this chain and this payer", int(m["chainId"]) == run["chain_id"] and m["payer"].lower() == p["payer"].lower(), None),
        ("the amount is within maxPerPayment", bool(limit) and p["amount"] <= limit[0], limit),
        # Matched by role: the USDC goes to the contract, the payment's `to` is another listed payee. Otherwise a payment
        # with `to` set to the contract itself would pass.
        ("the mandate allows the contract and, separately, the recipient", run["contract"].lower() in payees
         and p["to"].lower() in payees and p["to"].lower() != run["contract"].lower(), payees),
        ("paid while the mandate was valid", int(m["validAfter"]) <= run["paid_at"] < int(m["validBefore"]), run["paid_at"]),
        check_running_total(run),
        check_revocation(run),
    ]


def separator(contract, chain_id=CHAIN_ID):
    return keccak(encode(["bytes32", "bytes32", "bytes32", "uint256", "address"], [
        keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
        keccak(text=NAME), keccak(text=VERSION), chain_id, contract]))


def brief_hash(b, contract, chain_id=CHAIN_ID):
    values = [raw(b[n]) if t == "bytes32" else int(b[n]) for t, n in BRIEF]
    return keccak(b"\x19\x01" + separator(contract, chain_id) + keccak(encode(["bytes32"] + TYPES, [keccak(text=TYPE)] + values)))


def sign_brief(key, contract, payment_id, amount, cap_digest, salt, issued, expiry, ruling, evidence, chain_id=CHAIN_ID):
    b = {"paymentID": hx(payment_id.to_bytes(32, "big")), "authorizedAmount": str(amount), "rulingDigest": hx(digest(ruling)),
         "evidenceDigest": hx(digest(evidence)), "capDigest": cap_digest, "issuedAt": str(issued), "expiry": str(expiry),
         "salt": hx(salt.to_bytes(32, "big"))}
    sig = Account.unsafe_sign_hash(brief_hash(b, contract, chain_id), key).signature
    return {"brief": b, "signature": hx(sig), "ruling": ruling, "evidence": evidence}


def refund_call(signed):
    b = signed["brief"]
    values = tuple(raw(b[n]) if t == "bytes32" else int(b[n]) for t, n in BRIEF)
    kind = "(" + ",".join(TYPES) + ")"
    return hx(keccak(text=f"refundByArbiter({kind},bytes)")[:4] + encode([kind, "bytes"], [values, raw(signed["signature"])]))


def read_payment(data):
    out = dict(zip(PAYMENT_FIELDS, decode(PAYMENT, raw(data))))
    return {k: hx(v) if isinstance(v, bytes) else v for k, v in out.items()}


def check(run):
    """Offline. run: contract, chain_id, asset, payment_id, payment, cap, briefs, logs. Returns a list of (what, ok, detail)."""
    p, cap, pid = run["payment"], run["cap"], run["payment_id"]
    logs = [l for l in run["logs"] if l["address"].lower() == run["contract"].lower() and int(l["topics"][1], 16) == pid]
    refunds = [("0x" + l["topics"][2][-40:], int(l["data"], 16)) for l in logs if raw(l["topics"][0]) == REFUND]
    done = [raw(l["data"])[-32:] for l in logs if raw(l["topics"][0]) == EXECUTED]
    signed = {brief_hash(s["brief"], run["contract"], run["chain_id"]): s for s in run["briefs"]}
    by_arbiter = lambda h: h in signed and Account._recover_hash(h, signature=raw(signed[h]["signature"])).lower() == p["arbiter"].lower()
    return [
        ("the cap object is the one the payer committed to", hx(digest(cap)) == p["capDigest"], p["capDigest"]),
        ("hex in the cap object is in lower case", lower_hex(cap), None),
        ("refundCap equals maxRefund", str(p["refundCap"]) == cap.get("maxRefund"), f'{p["refundCap"]} / {cap.get("maxRefund")}'),
        ("the cap names this payer and this token", cap.get("payer") == p["payer"].lower() and cap.get("asset") == run["asset"].lower(), None),
        ("every refund went to the payer", all(to == p["payer"].lower() for to, _ in refunds), refunds),
        ("refunds stay within the cap", sum(a for _, a in refunds) <= p["refundCap"], sum(a for _, a in refunds)),
        ("each refund has a brief signed by the arbiter of record", len(done) == len(refunds) and all(map(by_arbiter, done)), len(done)),
    ] + check_mandate(run)
