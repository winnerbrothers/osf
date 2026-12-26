"""Ground station and drone over real UDP sockets, with an attacker and a jammer in between.

python examples/python/drone_link.py        (about 6 seconds; everything runs on this computer)
"""
import os
import random
import socket
import threading
import time

import osf
from osf.defense import CommandLink

KEY = osf.new_key()                       # loaded into both devices beforehand
random.seed(1)
loss, attack = 0.0, False
seen = []                                 # frames the attacker recorded


def radio(sock, frame, addr):
    """Radio path: loses frames; the attacker records, replays, alters and invents them."""
    if random.random() >= loss:
        sock.sendto(frame, addr)
        seen.append(frame)
    if attack:
        old = random.choice(seen)
        flipped = bytearray(frame)
        flipped[random.randrange(len(flipped))] ^= 1 << random.randrange(8)
        for fake in (old, bytes(flipped), os.urandom(60)):
            sock.sendto(fake, addr)


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(0.05)
    return s


gs, ds = udp(), udp()
ga, da = gs.getsockname(), ds.getsockname()

# 1. connect: six short messages, each side proves itself to the other
drone, ground = osf.Link.connect(KEY, "drone-7", "ground"), osf.Link.accept(KEY, "ground", "drone-7")
ds.sendto(drone.hello(), ga)
while not (drone.channel and ground.channel):
    for link, sock, peer in ((ground, gs, da), (drone, ds, ga)):
        try:
            answer = link.step(sock.recvfrom(4096)[0]) if not link.channel else None
        except socket.timeout:
            continue
        if answer:
            sock.sendto(answer, peer)
print(f"connected, session {drone.channel.session}, round trip {drone.rtt_ms:.1f} ms")

g = CommandLink(ground.channel)
d = CommandLink(drone.channel, beat_ms=20, lost_after_ms=400, on_lost="return_home")
stop, done, refused = threading.Event(), [], {}


def fly():
    while not stop.is_set():
        try:
            v = d.receive(ds.recvfrom(4096)[0])
        except socket.timeout:
            continue
        if v.accepted and v.name != "heartbeat":
            done.append(v.args["n"])
        elif not v.accepted:
            refused[v.reason] = refused.get(v.reason, 0) + 1


threading.Thread(target=fly, daemon=True).start()
n = 0
for title, loss, attack in (("clear air", 0, False), ("40% of frames lost", .4, False), ("attacker active", .1, True),
                            ("jammed completely", 1, False), ("jamming ends", 0, False)):
    done.clear(), refused.clear()
    first = n
    end = time.monotonic() + 1
    while time.monotonic() < end:
        radio(gs, g.command("waypoint", {"n": n}), da)
        n += 1
        time.sleep(0.01)
    time.sleep(0.03)
    s = d.status()
    assert len(set(done)) == len(done) and all(first <= x < n for x in done), "a command ran twice or was invented"
    print(f"{title:20} sent {n - first:3}  executed {len(done):3}  refused {str(refused):58} state={s.state} action={s.action}")
stop.set()
