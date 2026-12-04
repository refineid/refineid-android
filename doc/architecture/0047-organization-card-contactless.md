# 0047. The organization card on the contactless interface

## Status

Accepted. Unit-tested against core's synthetic organizational card; hardware
validation on the phone is pending.

## Context

The organization card has no Card Access Number. PACE takes PIN 1, PIN 2 or
the PUK as its password (FINEID S1 v4.0, organizational cards, section 2.1;
FINEID S4-2 v4.0 section 6), and before PACE the card answers nothing but
EF.CardAccess (refineid-core `doc/reference/supported-cards.md`). A completed
PACE with a PIN counts as that PIN verified, and the card does not answer the
header-only VERIFY with a counter over secure messaging, so nothing that floors
on that probe can run on its channels.

## Decision

- **The kind comes from EF.CardAccess and a counter-safe `MSE:Set AT` probe,
  before any password.** FINEID citizen cards list brainpoolP384r1 alone and
  classify as personal with no extra command. Cards listing NIST P-256 or
  P-384 (alone or alongside Brainpool, covering both FINEID organization cards
  and EstEID 2025 personal cards) are probed with one secret-free `MSE:Set AT`
  naming the CAN password reference (`0x02`, BSI TR-03110-3 section B.14.1):
  `9000` identifies a personal card; an exact `6A88` (`ReferenceDataNotFound`)
  refusal on a NIST-only card is followed by counter-safe `MSE:Set AT` probes
  naming organizational PIN 1 (`0x03`) and the FINEID S4-2 organizational PUK
  (`0x12`, FINEID S4-2 v4.0 sections 4.2, 4.3 and 6), where recognized PIN/PUK
  states (`9000`, `63Cx`, `6283`, `6983`, `6984`) on both identify a FINEID
  organization card and exclude generic TR-03110-3 PIN-based eIDs. Any other
  answer or a file listing no generic-mapping suite names no kind, and no PACE
  handshake starts. The native boundary decides on every fresh channel open
  (held personal CAN sessions reuse the already-established personal channel):
  the UI's kind is a hint for what to ask, never the guard.
- **Each organization-card operation runs its own PACE with the credential it
  spends, and drops the field afterwards.** No organization PIN channel is
  held, so no PIN authorization state outlives the operation and every
  signature carries a fresh presentation.
- **The floor is `MSE:Set AT`'s answer**, which spends no try. `run_pace` applies
  core's rule to it. The counters the UI and the custody rules read come from the
  same command sent alone, in plain, with no secret.
- **A known access number asks nothing; an unknown one is asked before the
  tap.** A primed or remembered CAN opens a citizen card on the tap. Otherwise
  the CAN field is ready before the tap, so one tap opens the card. An
  organization card has no CAN: once it has named its kind, the prompt asks for
  Basic PIN 1 in place of the CAN field, and a CAN typed for it is never named
  to it.
- **Only public certificates rest in the store** for this card; PIN 1 is held as
  for any card, in memory, only when its counter read five before the handshake.
- **A PIN 1 typed before the card named its kind waits for it.** The holder
  types PIN 1 before the tap, with or without an access number, the card is
  not yet known as an organization card, or it leaves before the PIN reaches
  it: the PIN waits in memory, at most as long as a wait for a card
  (`NfcCardWait.LIMIT_MILLISECONDS`), and opens the organization card once the
  tap has named its kind and its counter (`TypedOrganizationPin1`). A citizen
  card, a kept organization card, a counter the floor refuses, a dismissed
  prompt or a forgotten card zeroes it unsent.

## Paths

| Operation | Channel | Floor |
| --- | --- | --- |
| Open, read certificates | PIN 1 PACE | `MSE:Set AT` in `run_pace` |
| PIN 1 verification, login | PIN 1 PACE, no VERIFY | `MSE:Set AT` in `run_pace` |
| Qualified signature | PIN 2 PACE, `qualified_key_after_pin2_pace`, no VERIFY | `MSE:Set AT` in `run_pace` |
| PIN 1 change | PIN 1 PACE, `change_pin1_after_pin1_pace(PresentAgain)` | `MSE:Set AT`, then the channel's record |
| PIN 2 change | PIN 2 PACE, `change_pin2_after_pin2_pace(PresentAgain)`, which selects DF.ESIGN itself | `MSE:Set AT`, then the channel's record |
| PIN 1 or PIN 2 reset | PUK PACE, `reset_pin*_after_puk_pace(PaceHandshake)` | `MSE:Set AT` on the PUK's counter |
| Counters, health | none, plain `MSE:Set AT` | no try can be spent |

## What core does not offer yet

- **A counter read without a handshake.** `set_authentication_template` is private,
  so this repository assembles the same `MSE:Set AT` from core's `MseSetAt`.
- **A held-PIN admission in `run_pace`.** Only the floor runs between `MSE:Set AT`
  and the first `GENERAL AUTHENTICATE`. A held PIN 1's stricter rule, a count of
  five, is read by a separate `MSE:Set AT` just before the handshake.
- **Identifying the card before PACE.** Nothing tells one organization card from
  another before a password is named, so a held PIN 1 offered to a substituted
  organization card is refused there and costs that card a try; the holder sees
  the refusal and the count, and the value is dropped.

## STPA

Grounded in `doc/security/stpa-rapp.md` in refineid-core. The controller is the
phone's card session; its process model is which kind of card is in the field and
what the card's counter reads.

- UCA-1: a PIN is named to a personal card's PACE, or a CAN handshake starts
  against an organization card. CC-1: the native boundary reads EF.CardAccess
  and, when NIST curves are listed, probes CAN (`0x02`) and, only on an exact
  `6A88` refusal on a NIST-only card, organizational PIN 1 (`0x03`) and FINEID
  S4-2 PUK (`0x12`) with counter-safe, secret-free `MSE:Set AT` on every fresh
  channel open, starting a PACE handshake only for the kind the card identifies.
- UCA-2: a try is spent at the last two, or silently. CC-2: core's floor reads
  `MSE:Set AT` before the first `GENERAL AUTHENTICATE`; a refusal carrying no count
  has the counter read back; the holder sees the card's count.
- UCA-3: a stale kind in the UI asks for the wrong credential. CC-3: the prompt
  follows the last probe, and the boundary of CC-1 decides anyway.
- UCA-4: a held PIN 1 goes to the card with a counter below five. CC-4: the
  custody rule reads the counter by `MSE:Set AT` before every use of a held value.
- UCA-5: an operation starts while the card is still inside the open's PIN 1
  channel; the card refuses the plain EF.CardAccess read (`6A82`, then `6985`)
  and the operation fails as a transport error. CC-5: the open drops the
  connection as soon as the certificates are read, like every other operation.
- UCA-6: a signature waits on a card the reader already holds, or closes the
  reader's session when it ends, so the reader reports a card ready with no
  session behind it. CC-6: the tap hands a held session the fresh tag and starts
  at once, and closes only a session it opened; a tap with no session reads
  EF.CardAccess first and opens the kind it names: a citizen card with its
  access number, an organization card with the certificates Basic PIN 1 read.
  A card that answered and cannot sign ends the wait with its reason
  (`SignTapFailure`), never as no card.
- UCA-7: a PIN 1 typed for an organization card goes to a card it was not typed
  for, or waits on after the holder stopped. CC-7: the typed PIN goes only to a
  card that named itself an organization card and passed the counter rule of
  CC-2, at most once, within the card wait's limit; a substituted organization
  card refuses it as under "Identifying the card before PACE".
