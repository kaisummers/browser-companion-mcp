# AG-CR-243: pinned relay E2EE as the default

Easy mode: relay encryption is off unless `--e2ee` is passed, and the companion's pin is of the **client's** key, not the other way round. A client that does not pin the companion's key can be given a substituted key by the relay. This note records what the code does today and proposes the default and the client-side pin. It does not change runtime behaviour.

Status: proposal. Docs corrections are in the same change. No encryption default is changed here.

## 1. Current behaviour, checked against the code

- E2EE is off by default. `src/config.ts` sets `e2ee` only when `--e2ee`, `BCM_E2EE`, or a peer public key is supplied.
- On `--relay`, `--e2ee` without `--e2ee-peer-pubkey` / `BCM_E2EE_PEER_PUBKEY` stops at startup (`src/relay.ts`).
- `--e2ee-peer-pubkey` is the **MCP client's** 32-byte X25519 public key. The companion rejects a later peer key that does not match that pin (`src/e2ee.ts`, `setPeerPublicKey`).
- This repository has no relay client that pins the **companion's** key. Client-role sessions exist only in tests. The family target in `docs/SECURITY.md` describes client-side pinning as a future control.
- Without E2EE, the relay can read MCP payloads. TLS protects each hop to the relay, not the relay itself.
- With E2EE and the companion's pin of the client key, the relay cannot impersonate that client to the companion. If the client accepts whatever companion key the relay forwards, the relay can substitute the companion key and read the client's requests.
- `e2ee_v2` adds directional keys. Once a session authenticates `e2ee_v2`, later `e2ee_v1` frames are refused. `--e2ee-require-v2` is off by default.

The public docs page that said "Add `--e2ee` so even the relay cannot read the contents" is `src/pages/docs.ts` line 481 in the a.genticly.com repository, not in this repository. That file was not changed here.

Proposed replacement for that line:

> The assistant runs in the cloud (a remote AI agent) and you do not want to run tunnels or open ports: choose Mode 3: `--relay`. Your computer connects outwards to the gateway, and the remote agent sends its requests to the gateway with your API key. Add `--e2ee --e2ee-peer-pubkey <client-pubkey>` so the companion accepts only that client. The relay cannot read the contents only when the client also pins the companion's public key, obtained out of band. Without that client-side pin, a relay could substitute the companion key and read the client's requests.

## 2. Default in relay mode

Locked sunset policy from 28 Dec 2026:

- E2EE is on by default in the next release, with a sunset date for the off switch (two releases or a fixed month).
- Until the sunset, turning it off is allowed with a prominent warning and an audit log.
- After the sunset, relay mode is always encrypted.
- Local mode keeps accepting `--e2ee` as a no-op that prints `"not needed in local mode"` until the same sunset date.

Proposed behaviour:

- Next release: `--relay` enables E2EE unless an explicit off switch is passed. The off switch name is open (P).
- The companion still requires the client's public key to be pinned whenever relay E2EE is on. If that pin is missing, startup fails. It does not fall back to plaintext.
- Until the sunset, the off switch prints a prominent warning that the relay can read MCP payloads, and writes an audit log line that records that E2EE was turned off. The log must not include payloads or keys.
- After the sunset, the off switch is refused in relay mode.
- Local stdio and local HTTP do not use the relay. Until the sunset, `--e2ee` there prints `not needed in local mode` and does not change behaviour. After the sunset, that flag can be removed (P).

"Pinned" here means both pins: the companion pins the client key, and the client pins the companion key. Turning encryption on without the client-side pin is not enough for relay confidentiality.

## 3. Client-side pin of the companion key

The client is the remote MCP caller. It is not in this repository, so this section is a proposal only.

Out-of-band sources, preferred order:

1. A pairing code or fingerprint shown by the companion on the local machine, typed or scanned by the person who controls the client.
2. A QR code that carries the companion public key and a short fingerprint, shown locally, never fetched from the relay.
3. Trust on first use only with an explicit confirm of the fingerprint. Silent TOFU is not acceptable, because the first key may already be the relay's.

Mismatch: if the companion key offered by the relay differs from the pinned key, the client fails closed. It does not send the request, does not fall back to plaintext, and does not replace the pin automatically.

Rotation: the companion shows a new fingerprint locally. The client keeps the old pin until the person confirms the new fingerprint out of band. A key change announced only by the relay is rejected.

UX: show the fingerprint in grouped hex, say where it was read from, and require an explicit confirm. A mismatch says that the companion key changed and that the relay may have substituted it. Do not print private keys.

## 4. Wire, compatibility, migration, tests, threat model

Wire: no new frame is required for pinning. The pin is local configuration on each side. `key_exchange` continues to carry the public key through the relay, and each side compares it with its own pin.

Compatibility:

- `e2ee_v1` remains accepted until the existing v1 fallback sunset, unless `--e2ee-require-v2` is set.
- `e2ee_v2` directional keys stay as they are.
- Older companions that do not enable E2EE by default need the off switch only until the sunset, and only if the client is willing to send plaintext. Safe default (P): a client that requires pinned E2EE refuses a plaintext relay session.

Migration:

1. Correct the docs, which this change does.
2. Ship client-side pin support in the client that calls the relay.
3. Turn relay E2EE on by default in the next companion release, with the warned off switch.
4. Remove the off switch at the sunset.

Test plan:

- Companion refuses `--e2ee` on `--relay` without the client pin. Already covered by current behaviour; keep the test.
- Companion rejects a substituted client key.
- Client rejects a substituted companion key and sends nothing.
- Relay default enables E2EE; off switch warns and audits until sunset; off switch is refused after sunset.
- Local `--e2ee` prints `not needed in local mode` and does not enable relay encryption.
- Docs no longer say the relay cannot read content merely because `--e2ee` is set.

Threat model:

| Threat | Today | Proposed |
|---|---|---|
| Relay reads plaintext because E2EE is off | Default | Default on; off switch warned, then removed |
| Relay substitutes the client key toward the companion | Blocked when the companion pin is set | Pin required whenever relay E2EE is on |
| Relay substitutes the companion key toward the client | Possible if the client does not pin | Client pin, mismatch fails closed |
| Replay of an old encrypted command | Companion keeps used-message state; see AG-INC-006 | Keep that behaviour; add a regression test if not already present |
| Pin learned from the relay | Unsafe | Out-of-band fingerprint, QR, or pairing code only |

## 5. AG-INC-006

In this project's ITSM, AG-INC-006 is the relay key-substitution and replay incident. `docs/SECURITY.md`, `docs/security.html` and `docs/LLM_TLDR.md` had cited AG-INC-006 for the privacy stand-off. Those citations are corrected in this change. The privacy stand-off remains documented as its own control.

## 6. Open questions

- (P) Off-switch name: `--no-e2ee` / `BCM_E2EE=0`. Safe default: explicit off only, never an implicit fallback.
- (P) Sunset date: two releases after the default-on release, unless Kai sets a fixed month. Safe default: two releases.
- (P) Whether the next release is 0.6.0. Safe default: the next release after this proposal is accepted.
- (P) Client location: the relay client is outside this repository. Safe default: do not add a client pin inside the companion.
- (P) Audit log destination for the off switch. Safe default: stderr, without payloads or keys, until a local audit file is specified.
- (P) After the sunset, whether local `--e2ee` stays as a no-op or becomes an error. Safe default: keep the no-op message.
