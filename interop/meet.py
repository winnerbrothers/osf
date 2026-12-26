"""One side of a meeting over stdin/stdout, one hex message per line. meet.py request|accept KEY ME PEER"""
import sys
sys.path.insert(0, __file__.replace("\\", "/").rsplit("/interop/", 1)[0] + "/python/src")
import osf
role, key, me, peer = sys.argv[1:5]
out = lambda b: print(b.hex(), flush=True)
rd = lambda: bytes.fromhex(sys.stdin.readline().strip())
ask = role == "request"
m = osf.Meeting.request(key, me, peer, "열기", "문 1", suite="X25519") if ask else osf.Meeting.accept(key, me, peer, {"열기"}, suite="X25519")
if ask:
    out(m.start())
while not m.ready:
    r = m.step(rd())
    if r is not None:
        out(r)
if ask:
    out(m.say("하나")); assert m.hear(rd()).decode() == "둘"; assert m.hear(rd()).decode() == "완료"
else:
    assert (m.act, m.data.decode()) == ("열기", "문 1")
    assert m.hear(rd()).decode() == "하나"; out(m.say("둘")); out(m.finish("완료"))
assert not m.alive
print("ok " + ",".join(m.planets), file=sys.stderr)
