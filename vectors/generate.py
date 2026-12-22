"""Builds arbiter-brief.json without using the contract.

pip install rfc8785==0.1.4 eth-account==0.14.0
python3 vectors/generate.py          # rewrite the file
python3 vectors/generate.py --check  # fail if the file differs

Digest rule: keccak256 over the UTF-8 bytes of the RFC 8785 (JCS) form of the object,
with no trailing newline. The private keys are published test keys. Never fund them.
"""
import json, pathlib, sys
import rfc8785
from eth_abi import encode
from eth_account import Account
from eth_utils import keccak

OUT = pathlib.Path(__file__).with_name("arbiter-brief.json")
hx = lambda b: "0x" + b.hex()
b32 = lambda n: n.to_bytes(32, "big")

KEYS = {"arbiter": 0xA11CE, "otherArbiter": 0xB0B, "payer": 0x1234, "recipient": 0x5678}
ADDR = {k: Account.from_key(b32(v)).address for k, v in KEYS.items()}
REFUND_TO = "0x0000000000000000000000000000000000009ABC"
DOMAIN = {"name": "Refund Protocol", "version": "1.0", "chainId": 84532,
          "verifyingContract": "0x00000000000000000000000000000000000A4B17"}
NOW = 1_800_000_000
TYPE = ("ArbiterBrief(bytes32 paymentID,uint256 authorizedAmount,bytes32 rulingDigest,bytes32 evidenceDigest,"
        "bytes32 capDigest,uint64 issuedAt,uint64 expiry,bytes32 salt)")
DOMAIN_TYPE = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
SEPARATOR = keccak(encode(["bytes32", "bytes32", "bytes32", "uint256", "address"], [
    keccak(text=DOMAIN_TYPE), keccak(text=DOMAIN["name"]), keccak(text=DOMAIN["version"]),
    DOMAIN["chainId"], DOMAIN["verifyingContract"]]))


def doc(text):
    """A JSON text, its canonical bytes and its digest."""
    canonical = rfc8785.dumps(json.loads(text))
    return {"json": text, "canonicalHex": hx(canonical), "digest": hx(keccak(canonical))}


def obj(o):
    return doc(json.dumps(o, ensure_ascii=False))


def ruling(payment, amount):
    return obj({"decision": "partial_refund" if amount < 100 else "refund", "paymentID": str(payment),
                "refundAmount": str(amount), "reason": "Goods arrived damaged – buyer keeps them"})


CAP = obj({"asset": "USDC", "maxRefund": "60", "payer": ADDR["payer"].lower()})
OTHER_CAP = obj({"asset": "USDC", "maxRefund": "100", "payer": ADDR["payer"].lower()})
EVIDENCE = obj({"artifacts": [
    {"digest": hx(keccak(text="photo of the parcel")), "name": "photo.jpg"},
    {"digest": hx(keccak(text="delivery receipt")), "name": "receipt.json"}]})
ZERO = hx(bytes(32))


def struct_hash(b):
    raw = lambda k: bytes.fromhex(b[k][2:])
    return keccak(encode(
        ["bytes32", "bytes32", "uint256", "bytes32", "bytes32", "bytes32", "uint64", "uint64", "bytes32"],
        [keccak(text=TYPE), raw("paymentID"), int(b["authorizedAmount"]), raw("rulingDigest"), raw("evidenceDigest"),
         raw("capDigest"), int(b["issuedAt"]), int(b["expiry"]), raw("salt")]))


def brief(amount, salt, payment=0, cap=ZERO, signer="arbiter", rule=None, issued=NOW - 60, expiry=NOW + 3600,
          signed_payment=None, expect=None, args=()):
    rule = rule or ruling(payment, amount)
    b = {"paymentID": hx(b32(payment)), "authorizedAmount": str(amount), "rulingDigest": rule["digest"],
         "evidenceDigest": EVIDENCE["digest"], "capDigest": cap, "issuedAt": str(issued), "expiry": str(expiry),
         "salt": hx(b32(salt))}
    digest = lambda x: keccak(b"\x19\x01" + SEPARATOR + struct_hash(x))
    signed = b if signed_payment is None else {**b, "paymentID": hx(b32(signed_payment))}
    sig = Account.unsafe_sign_hash(digest(signed), b32(KEYS[signer])).signature
    revert = b""
    if expect:
        revert = keccak(text=f"{expect}({','.join(['uint256'] * len(args))})")[:4] + b"".join(map(b32, args))
    return {"action": "refundByArbiter", "signer": signer, "ruling": rule, "brief": b, "briefHash": hx(digest(b)),
            "signature": hx(bytes(sig)), "expect": expect or "ok", "revertData": hx(revert)}


def withdraw():
    return {"action": "recipientWithdraws", "expect": "ok"}


def vector(i, title, steps, refunded, received, early=0, cap=None):
    """refunded and received are the balances of refundTo and the recipient at the end."""
    held = 200 - refunded - received
    return {"id": i, "title": title, "earlyWithdrawn": str(early), "capped": cap is not None,
            "refundCap": "60" if cap else "0", "cap": cap or {"json": "", "canonicalHex": "0x", "digest": ZERO},
            "steps": steps, "final": {"refundTo": str(refunded), "recipient": str(received), "contract": str(held)}}


R10A = '{"decision":"partial_refund","paymentID":"0","refundAmount":"40","reason":"Goods arrived damaged – buyer keeps them"}'
R10B = '{\n  "reason": "Goods arrived damaged \\u2013 buyer keeps them",\n  "refundAmount": "40",\n  "paymentID": "0",\n  "decision": "partial_refund"\n}\n'
C = CAP["digest"]

VECTORS = [
    vector("01a", "wrong payment: brief names a payment that does not exist",
           [brief(40, 1, payment=7, expect="UnknownPayment", args=[7])], 0, 0),
    vector("01b", "wrong payment: brief signed for payment 0, submitted for payment 1",
           [brief(40, 1, payment=1, signed_payment=0, expect="InvalidSignature")], 0, 0),
    vector("02", "expired brief", [brief(40, 2, issued=NOW - 7200, expiry=NOW - 1, expect="BriefExpired")], 0, 0),
    vector("03", "replayed salt: same brief twice",
           [brief(40, 3), brief(40, 3, expect="BriefSaltAlreadyUsed")], 40, 0),
    vector("04", "capDigest does not match the payment",
           [brief(40, 4, cap=OTHER_CAP["digest"], expect="CapDigestMismatch")], 0, 0, cap=CAP),
    vector("05a", "amount above the payer's cap",
           [brief(61, 5, cap=C, expect="AmountAboveCap", args=[61, 60])], 0, 0, cap=CAP),
    vector("05b", "two briefs that together exceed the cap",
           [brief(40, 5, cap=C), brief(21, 6, cap=C, expect="AmountAboveCap", args=[21, 20]), brief(20, 7, cap=C)],
           60, 0, cap=CAP),
    vector("06", "amount above what is left after a partial withdrawal",
           [brief(31, 8, expect="AmountAboveRemainder", args=[31, 30]), brief(30, 9)], 30, 70, early=70),
    vector("07", "two briefs that together exceed what is left",
           [brief(60, 10), brief(41, 11, expect="AmountAboveRemainder", args=[41, 40])], 60, 0),
    vector("08", "partial refund, then the recipient withdraws the rest",
           [brief(40, 12), withdraw(), brief(1, 13, expect="AmountAboveRemainder", args=[1, 0])], 40, 60),
    vector("09", "signer is not the payment's arbiter",
           [brief(40, 14, signer="otherArbiter", expect="InvalidSignature")], 0, 0),
    vector("10", "same ruling with keys reordered, whitespace changed and an escaped dash: same rulingDigest",
           [brief(40, 15, rule=doc(R10A)), brief(40, 15, rule=doc(R10B), expect="BriefSaltAlreadyUsed")], 40, 0),
]
s10 = VECTORS[-1]["steps"]
assert s10[0]["ruling"]["digest"] == s10[1]["ruling"]["digest"] and s10[0]["briefHash"] == s10[1]["briefHash"]
assert s10[0]["ruling"]["json"] != s10[1]["ruling"]["json"]

text = json.dumps({
    "version": "paymnts-arbiter-brief/1", "status": "test vectors, unaudited",
    "digestRule": "keccak256(UTF-8 bytes of RFC 8785 JSON, no trailing newline)",
    "typeString": TYPE, "typehash": hx(keccak(text=TYPE)), "domain": DOMAIN, "domainSeparator": hx(SEPARATOR),
    "setup": {"timestamp": str(NOW), "payment": "Two payments of 100 are made, IDs 0 and 1, both by payer to recipient. "
              "Payment 0 carries the cap when the vector has one.", "addresses": {**ADDR, "refundTo": REFUND_TO},
              "testPrivateKeys": {k: hx(b32(v)) for k, v in KEYS.items()}},
    "evidence": EVIDENCE, "vectorCount": len(VECTORS), "vectors": VECTORS}, indent=2, ensure_ascii=False) + "\n"

if "--check" in sys.argv:
    if OUT.read_text("utf-8") != text:
        sys.exit("arbiter-brief.json differs from what this script builds")
    print(f"{len(VECTORS)} vectors match")
else:
    OUT.write_text(text, "utf-8")
    print(f"wrote {len(VECTORS)} vectors")
