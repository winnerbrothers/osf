"""One side of a link over stdin/stdout, one hex message per line. Then 5 frames each way."""
import sys
sys.path.insert(0, __file__.replace("\\", "/").rsplit("/interop/", 1)[0] + "/python/src")
import osf
role, key, me, peer = sys.argv[1:5]
out = lambda b: print(b.hex(), flush=True)
rd = lambda: bytes.fromhex(sys.stdin.readline().strip())
l = getattr(osf.Link, role)(key, me, peer, suite="X25519")
if role == "connect":
    out(l.hello())
while l.channel is None:
    m = l.step(rd())
    if m is not None:
        out(m)
for i in range(5):
    out(l.channel.seal(f"{me}:{i}".encode()))
    assert l.channel.open(rd()) == f"{peer}:{i}".encode()
print("ok " + l.channel.session, file=sys.stderr)
