"""Compares deployed code with this commit. Immutable values are not in the source, so they are blanked and then checked one by one.

python3 run/check_deployed.py CODE.txt CONTRACT     # CODE.txt holds what eth_getCode returned
"""
import json, pathlib, sys
from eth_abi import encode
from eth_utils import keccak, to_checksum_address
from kit import CHAIN_ID, NAME, VERSION, hx, raw, separator

# The arbiter and the token are storage, not code: read them with arbiter() and fiatToken().
built = json.loads((pathlib.Path(__file__).parent.parent / "out/RefundProtocol.sol/RefundProtocol.json").read_text())["deployedBytecode"]
code, want = bytearray(raw(pathlib.Path(sys.argv[1]).read_text().strip())), bytearray(raw(built["object"]))
contract = to_checksum_address(sys.argv[2])
values = set()
for places in built["immutableReferences"].values():
    for p in places:
        values.add(bytes(code[p["start"]:p["start"] + 32]))
        code[p["start"]:p["start"] + 32] = want[p["start"]:p["start"] + 32] = bytes(32)
short = lambda s: s.encode().ljust(31, b"\0") + bytes([len(s)])
expected = {separator(contract), encode(["uint256"], [CHAIN_ID]), encode(["address"], [contract]), keccak(text=NAME), keccak(text=VERSION),
            short(NAME), short(VERSION)}
rows = [("the code is this commit's code", code == want), ("its fixed values are this chain, this address, the name and the version", values == expected)]
for what, ok in rows:
    print("ok  " if ok else "FAIL", what)
sys.exit(not all(ok for _, ok in rows))
