# Machine-checked analysis

Models of the protocol for [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) 2.05. ProVerif searches for attacks over an
unlimited number of devices, pairs and simultaneous sessions, and reports `true` only when none exists in the model.

    PROVERIF=/path/to/proverif ./run.sh

## The attacker

controls the network (reads, drops, changes and invents messages), chooses every clock value, holds the keys of any number of other
pairs, obtains the channel keys and both planets of any other finished meeting, and after the acts learns every registered key.

## Results

| file | statement | verdict |
|---|---|---|
| `meeting-act.pv` | An act is carried out only if the partner requested exactly this act with these data in this meeting, and once per request | proved |
| `meeting-result.pv` | A result is accepted only if the partner carried out this act in this meeting and sent this result, and once per result | proved |
| `meeting-secrecy.pv` | The data of an act and its result stay secret, also after the registered key has become known | proved |
| `meeting-separate.pv` | A session belongs to one act, so giving away the keys of one act says nothing about another | proved |
| `meeting-runs.pv` | The model can complete an act; otherwise the statements above would be empty | confirmed |
| `login.pv` | Login with the registered planet: server and client are authenticated to each other, once per session and for the address the client is connected to, which excludes a site that relays the messages | proved |
| `tag-only.pv` | The building blocks without the protocol: HMAC and AES-GCM under the registered key | data authentic, but ProVerif finds the replay and the later decryption |

The statements hold unless the pair key was known to the attacker during the act or the keys of that very meeting were given away.

## What each part contributes

`run.sh` also checks variants of the meeting from which parts have been removed.

| variant | act carried out once and as requested | secret after a later leak of the key |
|---|---|---|
| complete meeting | proved | proved |
| only the two planets are new; nonces and the values of the key exchange are fixed and public | **proved** | not examined |
| nothing is new for the act | replay found | not examined |
| no one-time key exchange | proved | attack found |

Two new planets are therefore enough for mutual authentication and for the single execution of an act, and without anything new
the replay succeeds. In the complete protocol the nonces and the one-time keys are new as well, so there each of them would be
enough. What counts here is that the axis, the phases and the rates are drawn at random for every act; the model says nothing
about a benefit of the rotation itself. Secrecy after a leak comes from the one-time key exchange.

`tag-only.pv` answers a common question: the same HMAC and the same cipher are used in both models, and the attacks that succeed
there are excluded in `meeting.pvl` by the protocol.

## What this does not show

- Building blocks are ideal: ProVerif reasons about the protocol, not about HMAC-SHA-256, X25519 or AES-GCM. X25519 is represented by
  the usual Diffie-Hellman equation, without points of small order.
- Clocks, time windows, the replay window of long meetings, the limits on life and idle time, and the hybrid suite are not in the
  model. The attacker may choose all clock values, so nothing above depends on them; but nothing is shown about them either.
- The model follows the specification, not the source code. That the implementations follow the specification is tested, not proved.
- Relaying genuine messages in time is not an attack in this model, and it is not prevented (see `SECURITY.md`).
- The models were written by the authors of the protocol and have not been reviewed by third parties.
