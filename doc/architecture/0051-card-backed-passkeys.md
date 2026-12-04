# Architecture Record 0051: Card-backed passkeys (Android)

- **Document Version**: `26.12.3`
- **Normative Status**: Active Project Standard
- **Applies To**: `RefineID-Android` (credential provider), in-app browser and any app that calls Credential Manager
- **Owner decision**: 2026-12-02 — the card is the credential; losing or blocking it loses access, as with a hardware security key

---

## 1. Decision

RefineID offers the identity card's authentication key as a WebAuthn (passkey)
credential through Android Credential Manager. The private key never leaves the
card and never exists in phone storage. A passkey login is impossible without
the card present, on any phone that runs RefineID.

The phone stores no credential records. A credential's identifier is derived
from the card's public key and the relying party's identifier, so the same card
and the same site produce the same credential identifier on any phone. The only
optional stored value is the account handle a site supplied at registration,
kept solely for the sites that require one back at login.

## 2. What the card provides, and what it cannot

- The card holds one authentication key pair, fixed at personalisation, with
  its authentication certificate in `EF.4331`. It cannot mint a key per site,
  and it has no writable store for credentials.
- The card signs a caller-supplied digest with `RSA_PKCS1_SHA256`
  (RSA 3072 profile) or `ECDSA_P384_SHA384` (P-384 profile), through the same
  prehashed signing path the TLS client-certificate flow already uses.
- Therefore one public key serves every site. That is the accepted cost of a
  credential that exists only on the card, and it is recorded in section 7.

## 3. Credential identity

A WebAuthn credential identifier is opaque to the relying party. RefineID
derives it rather than storing it:

```
credentialId = SHA-256(CREDENTIAL_ID_LABEL || cardPublicKeySpki || rpId)[0..31]
```

- `CREDENTIAL_ID_LABEL` is a fixed, named domain-separation string.
- `cardPublicKeySpki` is the SubjectPublicKeyInfo of the card's authentication
  certificate, read from the card.
- `rpId` is the relying party identifier from the verified request.

Consequences:

- Registration on any phone with the card produces the identifier the relying
  party already holds; nothing needs migrating.
- An assertion recomputes the identifier for the request's `rpId` and refuses
  when the relying party named a different one, so a site cannot present
  another site's credential.
- The identifier is public by definition; it is not a secret and is not used
  as one.

The account handle (`user.id`, returned as `userHandle`) is the one value a
relying party supplies that cannot be derived. It is stored in RefineID's
private storage when supplied, and an assertion returns it when present. On a
phone that has never registered the site the handle is absent; assertions still
carry the credential identifier, and a relying party that requires the handle
will not offer that passkey there — the accepted cost of storing nothing.

Because the identifier cannot depend on the handle, one card yields exactly one
credential per site. A second account on the same site cannot register a
distinct passkey with the same card; the holder uses the site's other methods
there.

## 4. Registration (create)

1. Credential Manager binds the provider and delivers `requestJson`,
   `clientDataHash` and the calling app's identity.
2. The provider reads the authentication certificate from the card, chooses a
   COSE algorithm the card supports and the relying party listed
   (`RS256` = -257 for the RSA 3072 profile, `ES384` = -35 for P-384), and
   refuses when the relying party offers neither.
3. It builds authenticator data: SHA-256 of `rpId`, flags with user present
   and user verified set, a zero signature counter, and attested credential
   data holding the AAGUID, the derived credential identifier and the COSE
   public key.
4. Attestation is `none`; the card's certificate is a qualified eID
   certificate, not a FIDO attestation certificate, and is never presented as
   one.
5. The holder confirms on the phone with the card present. The response is a
   standard WebAuthn registration JSON.

## 5. Assertion (get)

1. The provider recomputes the credential identifier for the request's `rpId`
   and compares it with the offered identifier, or with the one it returns in
   the discoverable (empty `allowCredentials`) case.
2. User present and user verified are reported only as they happened: the
   holder taps the card, and PIN 1 is verified by the card. PIN 1 never leaves
   the phone and is zeroized as the credential custody contract requires.
3. It builds authenticator data with the `rpId` hash, flags and counter, then
   digests `authenticatorData || SHA-256(clientDataJSON)` — or SHA-384 where the
   chosen algorithm is `ES384` — and has the card sign that digest.
4. The signature, credential identifier and optional account handle form the
   assertion JSON.

## 5a. The provider contract constrains this design

The Android credential provider contract does not hand a provider the site's
origin, and a WebAuthn response must carry the `clientDataJSON` the relying
party bound into `clientDataHash`.

- A provider receives `requestJson` and `clientDataHash`, and returns a
  response JSON containing `clientDataJSON`. Android's guidance is that a
  provider that obtained the origin uses the supplied `clientDataHash` for the
  signature and writes a placeholder `clientDataJSON`, because only the caller
  knows the exact bytes it hashed.
- The origin is available only through
  `CallingAppInfo.getOrigin(privilegedAllowlist)`, which answers when the
  caller is a privileged browser listed by package name and certificate
  fingerprint in the provider's own allowlist JSON, and the caller holds
  `android.permission.CREDENTIAL_MANAGER_SET_ORIGIN`.
- A caller that is not such a browser gets no origin, and the provider would
  have to derive the origin from the calling app's signature through Digital
  Asset Links, which requires the relying party to publish `assetlinks.json`
  for the calling app. That is not available for arbitrary sites.

A system browser is the vehicle, and it reaches this provider unevenly. Chromium
routes website WebAuthn to Credential Manager only when its own routing decides
the device supports it, and otherwise to the Play services FIDO2 API; its
support matrix sends both `create` and `get` down whichever route that decision
names. Chrome's release notes describe the Credential Manager route with
third-party providers included.

Observed on 2026-12-02 (SM-S901B, Android 16, Chrome 158.0.8127.92, this app
set as `credential_service_primary`, probe pages on a localhost origin behind
`adb reverse`):

- `navigator.credentials.get` reached this provider: the debug trace recorded
  `passkey:asked kind=GET`, and Credential Manager answered the page with "no
  passkeys available". The assertion route to a third-party provider is live.
- `navigator.credentials.create` did not reach this provider, neither for a
  non-resident nor for a resident-key request. Chrome logged
  `cr_ChromiumWebauthn: [Fido2CredentialRequest] FIDO2 API call resulted in
  error: 28 Device ineligible`, and Play services' `Fido2FullScreenActivity`
  appeared instead of Credential Manager.

Observed on the same device and day, in a WebView of this app with
`android.permission.CREDENTIAL_MANAGER_SET_ORIGIN` declared: the platform
granted browser level (`browser:web-authentication configured=BROWSER`), and
one page produced `passkey:asked kind=CREATE` and another
`passkey:asked kind=GET`. The embedded browser reaches this provider for both
operations.

Observed on 2026-12-03 (same device, Android WebView 157.0.8103.50, in-app
browser on `https://passkeydemo.refineid.fi/`, debug build installed by
`Scripts/install-device.sh`):

- Registration reached this provider (`passkey:asked kind=CREATE`), Credential
  Manager offered the RefineID entry, and the response reached its converter:
  `Final credential received from:
  fi.refineid.android/...CardPasskeyProviderService`.
- The converter is the gate. It rejected `authenticatorAttachment` carried as
  `internal`; WebAuthn defines that member as `platform` or `cross-platform`,
  and the provider now sends `platform`.
- With that corrected the converter advances to `attestationObject` and still
  refuses it. In the browser at this version, `device/fido/public_key.cc`'s
  `ParseEcP256CoseKey` returns null unless the key's curve is P-256 (at tag
  `157.0.8103.50` the curve comparison opens the function), so a P-384 COSE key
  never becomes a public key, the attested credential data fails to decode,
  and the converter discards the whole response with `MojoClassFromJSON failed
  to convert JSON: field missing or invalid: attestationObject`. A P-256 or
  RSA (RS256) key converts; the FINEID card's P-384 authentication key does
  not. The assertion path parses no public key and is unaffected.
- At that version no provider change can pass that gate. The attested key has
  to be the card's own: a P-256 stand-in would misdescribe the credential to
  the site and could not sign for it, and the converter rejects any attested
  key whose re-derived bytes differ from the `publicKey` the provider supplies.

Chromium removed the curve gate on 2026-10-14 in "[webauthn] Accept COSE keys
on unknown curves" (Fixed: 573133667). A curve it cannot convert now yields a
`PublicKey` without subject public key info instead of failing the response.
The change is in 158: at tags `158.0.8127.46` and `158.0.8127.108` the function
is `ParseEc2CoseKey` and a non-P-256 curve returns that DER-less key. The
converter then skips the comparison it can no longer make, and `publicKey`
stays mandatory only for ES256 and EdDSA, so this provider's registration
response converts as it stands.

Confirmed on 2026-12-03: the Play Store updated Android System WebView on the
same device from 157.0.8103.50 to 158.0.8127.46, and the same page, the same
debug build and an unchanged provider response then created the credential. The
demo stored algorithm `-35` under the credential identifier the provider derives
from the card and the page showed the account it had registered. Registration
verifies PIN 1 before it reads the authentication certificate, as the assertion
does, and both were exercised separately. The gate is therefore the browser
build, not the provider.

Consequence: the in-app browser is the vehicle. Its WebView runs at browser
level and Credential Manager hands it both requests; the caller is this app
itself, so the trusted-caller allowlist names this build. Registration and
assertion are therefore implementable and testable in this app, and Chrome for
Android is named too so the holder's own browser can assert with the card.

Chrome is a trusted caller as of 2026-12-03 (owner decision). The allowlist now
names this build and Chrome for Android, each pinned to the signing certificates
of that package as installed. Those certificates are read at runtime, so no
certificate is shipped and a browser update keeps its trust, and `<queries>`
names Chrome's package because package visibility otherwise hides the
certificate from this app. Observed on Chrome 158.0.8127.92 at
`https://passkeydemo.refineid.fi/`: a sign-in offered by Chrome reaches the
ceremony (`passkey:caller trusted=true`) and asks the
holder for PIN 1 on the phone, where the same request previously ended in
`ORIGIN_REFUSED`. Creation from Chrome is still refused, because Chrome hands
creation to Play services' passkey screen, whose caller is
`com.google.android.gms` and which the allowlist does not name; this provider
appears there only under "Lisää vaihtoehtoja", and creation stays in the in-app
browser. A caller outside the list is refused with `ORIGIN_REFUSED` before the
card is touched. The certificates are read from the same installed package that claims the caller,
so the allowlist proves the package still carries its own signer; it does not
prove the package is the system browser. On stock Android the platform enforces
who owns `com.android.chrome`, and that is the product's target. On a device
without the system browser, a package installed under that name would be served
too. Requiring the caller to be a system application would tighten this, and it
is a trust-policy change left to the owner.

A ceremony also refuses rather than answers when the platform's client data hash
cannot be reproduced from the request: the card signs the hash the platform
supplied, so client data this provider could not rebuild would be rejected by
the relying party in any case. The serializations rebuilt are the required
members, `crossOrigin`, `androidPackageName` and Chromium's fixed
`other_keys_can_be_added_here` member, in every order: Chromium appends the last
one to a share of the client data it hashes, so a candidate set that left it out
would refuse those ceremonies. A relying party identifier the browser would
reject as a public suffix is not re-checked here; this provider requires it to
be the origin's host or a domain under it, and the browser that built the
request enforces the registrable-domain rule.

Samsung Pass, the phone's other provider, refused the
same WebView caller ("passkeys cannot be used with this browser") and asked the
holder for a fingerprint while offering to create a passkey in its own store;
this provider offered no entry, so nothing was created and no card secret was
involved. The card-backed protocol layer is built and tested independently
(`app/src/main/java/fi/refineid/android/passkey`).

## 6. Control structure

The holder controls the card's presence and the PIN. The provider controls what
it signs. The relying party controls what it accepts.

| Controller | Control action | Feedback |
| --- | --- | --- |
| Holder | Present the card, enter PIN 1, choose the passkey | The phone shows the site and the outcome |
| Provider | Create, sign, or refuse | Credential Manager shows the result |
| Browser or app | Name the relying party identifier | The origin the holder sees |
| Card | Verify PIN, sign digest, or refuse | Status word and retry counter |

## 7. Accepted limits

- **One key for all sites.** Relying parties that compare public keys can tell
  they serve the same holder. The owner accepted this on 2026-12-02 in exchange
  for a credential that exists only on the card.
- **No sync, no backup.** A lost, blocked or replaced card means the passkeys
  are gone; the sites' other recovery paths apply.
- **No attestation.** Sites that demand an attested or synced authenticator
  refuse this credential.
- **Algorithm coverage.** A site listing only `ES256` cannot use a P-384 card;
  a site listing only `ES256` or `ES384` cannot use an RSA card.
- **PIN 1 convenience.** Per durable product decision, PIN 1 is held in process
  memory for the card's session, so a later assertion may need the card and an
  unlocked phone rather than a fresh PIN entry.
- **One account per site.** The derived identifier is one per site and card, so
  a second account on the same site cannot hold a separate passkey.
- **Account handle storage.** Only the site-supplied handle is stored, only for
  the sites that supplied one.

## 8. STPA

Losses:

- **L-1** A relying party accepts an assertion the holder did not make, or for
  an origin the holder did not intend.
- **L-2** The holder's accounts become linkable across relying parties beyond
  what the shared card key already reveals.
- **L-3** The holder cannot reach an account because the card is absent, while
  the relying party still holds the credential.

Hazards:

- **H-1** An assertion is signed for a relying party identifier other than the
  origin the holder saw.
- **H-2** Flags claim user presence or verification that did not happen.
- **H-3** PIN data or card secrets leave the phone, or reach a log.
- **H-4** A credential identifier from another card, or another site, is
  accepted.

Unsafe control actions and constraints:

- **UCA-1** The provider signs with a `rpId` taken from anywhere but the verified
  request. **CC-1** The `rpId` comes only from the Credential Manager request,
  is hashed for the signed authenticator data, and must reproduce the offered
  credential identifier.
- **UCA-2** The provider sets the presence or verification flags without a card
  tap and a PIN 1 verification. **CC-2** The flags mirror what the card
  confirmed in that session; a refusal produces no response.
- **UCA-3** A credential record is trusted as proof of the card. **CC-3** There
  are no records; the identifier is recomputed from the card present now.
- **UCA-4** A trace or error names a PIN, a digest, or a card value. **CC-4**
  Debug tracing names types and case names only, and release builds carry none.
- **UCA-5** The provider serves a caller it has not named, and signs over the
  origin that caller claims. **CC-5** Credential Manager discloses an origin
  only to a package the provider names with the certificates that package is
  installed with; this build and Chrome for Android are named, and every other
  caller is refused before the card is touched.
- **UCA-6** A build that does not ship card-backed passkeys still offers the
  provider or runs a ceremony. **CC-6** The feature gate disables the provider
  and the ceremony in the manifest, and both refuse before reading a request or
  touching the card.

Small change note: registration and assertion touch no RAPP and no transport.
PIN 1 reaches the card as it does for document signing, and the rule that holds
an accepted PIN for the card session, and never offers a rejected one again, is
the one this app already applies.

## 9. Verification plan

1. **Probe**: a provider that records whether Credential Manager asked it, with
   the holder selecting RefineID as the passkey provider. Done on 2026-12-02
   (section 5a): the embedded browser reaches this provider for registration
   and assertion, and Chrome reaches it for assertion. Chrome's request is
   served since 2026-12-03, when the caller was trusted; creation from Chrome
   still arrives as Play services' call and is refused.
2. **Registration and assertion** against a test relying party in the in-app
   browser, observed on a physical device with the card, including a wrong PIN
   and a removed card. Starts once the ceremony exists; the vehicle does.
3. **Assertion on a second device with the same card**, to prove the derived
   identifier needs nothing from the first phone.

## 10. Feature gate

Card-backed passkeys ship behind `FEATURE_IDENTYCARD_IDENTITY_AS_PASSKEY`, set
in `app/build.gradle.kts`: on in the `debug` build type, off in `release`, and
overridden for a build with `-PFEATURE_IDENTYCARD_IDENTITY_AS_PASSKEY=true` (or
`false`). The flag produces a `BuildConfig` constant that the provider's create
and get callbacks and the ceremony read, and a manifest placeholder that
declares the provider and the ceremony `android:enabled="false"` in a build
without it. Off, Credential Manager sees no provider and no entry, a reached
ceremony closes without reading a request, the provider answers with no entry,
and the card is never contacted. The clear-state callback stores nothing to
clear, so it answers the same in either build. A property starting `FEATURE_`
that is not this gate fails configuration, so a misspelt override cannot fall
back to the default in silence.

This is a declaration and entry-point gate, not a compile-out: the passkey
package remains in the artifact's bytecode and only its declarations and
entries are closed. `:app:verifyReleaseFeatureGates` parses the merged release
manifest, finds the `service` and `activity` whose `android:name` is each gated
component, and fails `check` unless its literal `android:enabled` agrees with
the gate. The `<queries>` entry naming Chrome's package stays declared in every
build, because the gate is an attribute on components declared once for both
build types; omitting the element would need a per-build-type manifest overlay
that this gate does not add. That entry grants visibility of Chrome's package,
which this app uses only to read the certificates that package is installed
with.

## 11. Non-goals

- Per-site card keys, card-side credential storage, or attestation.
- Synced or backed-up passkeys.
- Passwords or federated sign-in through this provider.
