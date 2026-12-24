"""Rebuilds the mandate digest and signer that AcidJinx76 published for payment 0xf26bf859...e61f5ada (15 December mandate)."""
from kit import *

M = {"chainId": "8453", "principal": "0xf5c8513ac9520292c67d40abaddcac6f517c81e2", "payer": "0x48ece3d781881bd414d56d8a83c235a923cbc5cc",
     "payerDedicated": True, "assets": [
         {"token": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", "maxPerPayment": "10000", "cumulativeCap": "100000"},
         {"token": "0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42", "maxPerPayment": "10000", "cumulativeCap": "100000"}],
     "payees": ["0x7b5fc48b8dce941dbef44d465f11694a51249a77"], "scopes": [], "capWindowSeconds": "0", "validAfter": "1797352074",
     "validBefore": "1797438485", "revocationRegistry": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
     "revocationNonce": "110208518874276916137969309593015088172289515986703794709396251073080108605879"}
SIG = ("0x122d6ab32f73d3e2dad257c835488fa57957c50e613cf091d940d63cb000f2ce62cc1d551fc71c720372131ecdf2925cd6c7c52e76888217d2a6595695b94d401b")
assert hx(mandate_digest(M)) == "0x0dc0902c5f4bbf64ed8befc4df445a7d5af982d6abbaead1cba787e740c9e62a"
assert Account.recover_message(mandate_message(M), signature=raw(SIG)).lower() == M["principal"]
print("digest and signer match")
