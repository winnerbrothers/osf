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
| `meeting-separate.pv` | Two requests never have the same session. The exceptions below therefore concern single acts | proved |
| `meeting-runs.pv` | Two honest devices can complete an act; otherwise the statements above would be empty | confirmed |
| `login.pv` | Login with the registered planet: server and client are authenticated to each other, once per session and for the address the client is connected to, which excludes a site that relays the messages | proved |

The first three statements hold unless the pair key was known to the attacker during the act or the channel keys and planets of that
very meeting were given away; the login unless the user's key was known. That other acts are unaffected follows because the
exception names one session.

## What each part contributes

`run.sh` also checks variants of the meeting from which parts have been removed, and two smaller constructions.

| construction | act carried out once and as requested | secret after a later leak of the key |
|---|---|---|
| complete meeting | proved | proved |
| only the two planets are new; nonces and the values of the key exchange are fixed and public | proved | not examined |
| the same, and the predictions are not compared | proved | not examined |
| nothing is new for the act | replay found | not examined |
| no one-time key exchange | proved | attack found |
| one tagged and encrypted message (`tag-only.pv`) | replay found | attack found |
| the same with a random number of the receiver (`tag-challenge.pv`) | proved | attack found |

How to read this:

- A planet acts here as a value that is new and random for the act and enters the channel keys. Two such values, one from each side,
  are enough for mutual authentication and for the single execution of an act. A random number in the place of each planet would
  give the same verdicts; the model shows no additional benefit of the rotation.
- The predictions confirm to each side during the handshake that the other one has the keys. The channel would confirm it as well,
  with the first frame.
- Secrecy after a leak comes from the one-time key exchange.
- Complete protocols such as TLS 1.3 with a pre-shared key and (EC)DHE, or Noise with a pre-shared key, have both properties too.
  What OSF adds to them is not a stronger guarantee but the unit: the act, its name, the list of permitted acts, and its end.
- The variants are for analysis only. With fixed nonces the real cipher would not be safe.

## What this does not show

- Building blocks are ideal: ProVerif reasons about the protocol, not about HMAC-SHA-256, X25519 or AES-GCM. X25519 is represented by
  the usual Diffie-Hellman equation, without points of small order.
- Clocks, time windows, the replay window of long meetings, the limits on life and idle time, and the hybrid suite are not in the
  model. The attacker may choose all clock values, so nothing above depends on them; but nothing is shown about them either.
- The model follows the specification, not the source code. That the implementations follow the specification is tested, not proved.
- Relaying genuine messages in time is not an attack in this model, and it is not prevented (see `SECURITY.md`).
- The models were written by the authors of the protocol and have not been reviewed by third parties.
