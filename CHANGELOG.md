# Changelog

Notable changes to this service, newest first, per release. This file is written for whoever
runs the service or integrates against it.

## v0.7.2

### Changed

- **A blank PDF form with an empty place to sign is no longer taken as signed.** A validation and an archive timestamp
  refuse it, `422 err:signing:uploadRejected`; signing takes it as before. A damaged PDF without a signature is refused
  the same way, as unsigned. **What to do:** a caller that read the refusal's `detail` finds "carries no signature"
  there.
- **An answer of the CSC provider that cannot be read fails the signing**: a page instead of JSON, nothing, or more than
  8 MiB. The log names the call and what was wrong, without the answer's text; a token answer is not kept anywhere.
- go-asice v1.8.0, go-docgate v1.0.9, go-csc v0.3.0, go-eidas-audit v2.2.0, go-gdpr-audit v1.6.0, go-authbyte v0.58.0
  and go-sec-events v1.6.0.
- **Signing evidence and access records survive a power cut** once taken into an outbox folder
  (`EIDAS_AUDIT_OUTBOX_DIR`, `ACCESS_AUDIT_OUTBOX_DIR`); taking one is slower by two writes to disk. One given while the
  service stops is no longer lost without a word. Nothing to set.

### Security

- **What a provider writes in a refusal is kept short and holds no token.** It was logged and stored whole where the
  CSC provider answered with a long `error_description`. Now its printable text only, without anything that looks like
  a token and at most 512 bytes, is logged, stored or passed on, the signing provider's message included (it was cut at
  500 characters). A run of 32 or more characters with a digit among them is taken for a token, unless it has the
  shape of a UUID or of a trace id; the provider's name for what went wrong stays. The error body of a refused
  validation is passed on as JSON with its strings treated so, and without the values of members named for a secret. The
  message list still reads the whole message.
- **An uploaded container is looked at more strictly** before it goes to the signing provider. A container that two
  programs could read differently, or in which one name stands twice, is refused. Signature files are what the European
  validator takes for them, so a real container that was called unsigned may now pass.
- **A small file made to cost much is refused or costs little.** A container whose signature files and file list pass
  48 MiB or 100,000 XML elements and attributes, or that unpacks to more than 128 MiB in all, is
  `413 err:signing:fileTooLarge`; so is, in signing, a `.asice`, `.edoc` or `.sce` with more than 512 entries (it was
  `422`). A PDF is no longer parsed, only looked at for a signature.

## v0.7.1

### Changed

- **go-platform-kit v1.20.0.** The start waits up to 30 seconds for a file named by a `<NAME>_FILE` variable to exist
  and hold something; `SECRET_FILE_WAIT` changes the wait and `0` turns it off. A file that never comes is read as
  before, half a minute later, so a deploy that only looks whether the container runs learns of it later. The image’s
  `health` command never waits.
- **With it, what go-platform-kit v1.19.0 brought:** the request log carries a request’s path without its query, and
  a referrer without its query and fragment; a request the server refuses before routing it is no longer written with
  its raw bytes. **What to do:** logs already written may still hold them. Look for `error when reading request headers`
  and `contents:`, remove those lines or restrict who reads them, and treat tokens and cookies found there as exposed.
  A dashboard or search that reads a query from the request log finds nothing.

## v0.7.0

### Fixed

- **A stop closes the job store after the server, not before it.** Requests still being served lost the store at every
  deploy. A status read in flight now writes the signing evidence and keeps the note that it did. The signing job the background worker is finishing is finished and saved as it ended, and the stop waits for it;
  an eID scan that waits for the person's phone is ended and saved as failed.
- **`signing.applied` is written once for a signing.** Status reads of a finished job that arrived at the same moment
  each wrote it, and the security event of the outcome with it.
- **An answer of the signing provider longer than 64 MiB is an error.** It was cut at 64 MiB and taken for the whole, so a
  download or an archive timestamp could hand on a shortened file. The request now fails as one the provider did not
  answer (`err:upstream:unavailable`), and the provider is not asked for it again.

### Changed

- **The pseudonym of a signer changes once.** It is now made from the identity code in its one canonical spelling
  (`PNOLV-` and the eleven digits, without the second hyphen the certificate writes), so the services that share
  `AUDIT_SUBJECT_PSEUDONYM_KEY` name one person alike. Records already written keep the old pseudonym.

- **go-gdpr-audit v1.5.0.** A record of access to personal data is no longer given up while the access audit is away: it
  is sent again after a wait that grows to 5 minutes, without a maximum. One that the access audit refuses as invalid is
  set aside and logged once.
- **go-platform-kit v1.18.0.** In a logged address the values of `state`, `code`, `nonce`, `ticket`, tokens and other
  sign-in parameters read `[REDACTED]`; their names stay.
  A request's trace no longer carries the caller's address; the request log keeps it (`source.ip`).
- **The signing evidence no longer states a level nobody checked.** On `signing.applied`,
  `signature_level` is now `requested_level` and `baseline_confirmed` is now `baseline_expected`
  (go-eidas-audit v2.0.0). Events already written keep the old names; whatever reads the trail must read
  both.
- **A refusal of an archive timestamp** answers `422` with `err:signing:providerRefused` (or the code from
  the message list) and the signing provider's own message as the public `detail`. It was
  `err:signing:invalidDocument` with a fixed sentence; a caller that branches on that code must change.
- **`documents[].error` in the status answer** now holds an `err:domain:reason` code and, only for the
  provider's refusal, the provider's message. It used to hold internal codes (`signapi:finalize_failed`,
  `signing:declined`, …) with this service's own error text, the provider's response body included.
  A failure that is not the provider's refusal is `err:signing:failed`, or `err:upstream:unavailable`
  when the provider failed or did not answer at finalize.
- **A `401`, `407`, `408`, `425` or `429` from the provider is no refusal of the document.** It answers as
  an outage does: `502` `err:upstream:unavailable` on an archive timestamp, `err:upstream:unavailable` in a
  failed signing's status. The provider's text is only logged.

### Added

- **A provider message list.** A refusal gets its code by operation and message text; built in:
  `err:signing:timestampNotAuthorised` for a finalize refused over the timestamp access. A refusal nothing
  matches is logged at `WARN`.
- **`PROVIDER_MESSAGES_FILE`** (optional): a deployment's own entries, matched first. A file that does not
  parse stops the start.
- **`documents[].documentHash` in the status answer:** the SHA-256 (base64) of the file the job was given
  to sign, or the hash sent in its place, so a caller can check that the document it replaces is still the
  one that was signed. Left out for a container signed by its several files, and on jobs stored before.

## v0.6.0

### Changed

- **go-authbyte v0.50.0** (was v0.46.0): the proof check honours `X-Forwarded-Proto` and `X-Forwarded-Host` only from a proxy the service trusts (`REVERSE_PROXY_TRUSTED_IPS`, judged on the connection's own peer). A deployment behind a TLS-ending proxy must list that proxy there, or bound calls are refused with `invalid_dpop_proof`. Built with Go 1.27.5.
- **Azugo v0.53.2** (was v0.50.2), with go-platform-kit v1.16.0 and go-authbyte v0.54.0. Behind a proxy, forwarded
  values (`X-Forwarded-For`, `-Host`, `-Proto`) are taken from the nearest `REVERSE_PROXY_LIMIT` proxies only
  (default 1): a deployment with more than one proxy in front must set it, and `0` now means none (it meant no limit).
  A proxy listed by address in `REVERSE_PROXY_TRUSTED_IPS` stays trusted after the client's address is read.
- **The trace span of an outgoing call is named by its method alone** (`GET`, was `HTTP GET`): a filter or dashboard
  that names the old form needs the new one.
- A request line that carries a fragment (`/path#part`) is refused with `400` before any handler runs.
- golang.org/x/net v0.65.0 and golang.org/x/crypto v0.62.0.

### Fixed

- A call to the signing provider could read values of a later request after its own had been answered.

## v0.5.0

### Changed

- Runs on Go 1.27.4 and azugo v0.50.2.
- **Request bodies are held to the server body limit:** a body over it answers `413` as a problem
  document. The limit is `SERVER_MAX_REQUEST_BODY_SIZE`, which this service defaults to 64 MiB (the
  framework's own default is 4 MiB); no route sets a different limit.
- A malformed multipart body on `POST /api/v1/validations`, `/archive-timestamps` and
  `/signatures/prepare` still answers `400` `err:signing:invalidRequest`.

## v0.4.0

A new signing flow, **`legacyEid`**, off unless a deployment switches it on. Nothing about the
existing flows changes.

### Added

- **`legacyEid`: the local eID card read by the provider's own browser plugin** (eParakstītājs 3.0),
  for deployments whose users have that plugin and not Web eID. It signs exactly as `webEid` does:
  `prepare` returns the digests, the caller's page has the card sign them, the signatures come back
  to `POST /api/v1/signatures/{jobId}/signatures`, and finalize normalizes either encoding (DER or
  raw `r‖s`) to DER. Its `prepare` needs the card's `signingCertificate`, like `webEid`. Only the
  name differs, so a sign-in through the plugin and the signing it drives correlate.
- **`LEGACY_EID_ENABLED`** (default `false`). Set to `true`, `GET /api/v1/info` lists `legacyEid`
  right after `webEid`:

  ```json
  {"flows":[{"name":"webEid"},{"name":"legacyEid"},{"name":"eparakstsMobile"}, …]}
  ```

  Unset, it is not listed, and `prepare?flow=legacyEid` answers `501` with the new code
  `err:signing:flowNotOffered`, before anything is uploaded; a job prepared while it was on cannot have its
  signatures submitted once it is off (the same `501`). The start log says whether it is on.
- `TSA_ACCESS_CERT_FLOWS` accepts `legacyEid`; a deployment that lists `webEid` there will usually
  list `legacyEid` too, since both finalize the same way.

## v0.3.2

A security release. **The service now builds with Go 1.27.3**, and its libraries move to their
current releases. Nothing about the API, the configuration or the database changes.

### Changed

- **Go 1.27.3** (was 1.27.2), both in `go.mod` and as the image's default build toolchain
  (`ARG GO_VERSION` in the `Dockerfile`). Go 1.27.3 fixes GO-2026-6809 in `crypto/x509`, which this
  service's code reaches under 1.27.2; under 1.27.3 `govulncheck` finds none it calls. **Rebuild the
  image to pick the fix up.**
- **Libraries:** `go-authbyte` → v0.36.0 (from v0.29.1), `go-platform-kit` → v1.11.6,
  `go-sec-events` → v1.2.3, `go-gdpr-audit` → v1.1.8, `go-eidas-audit` → v1.2.7, `go-docgate` →
  v1.0.6, `go-csc` → v0.2.2, azugo → v0.41.0, `fasthttp` → v1.77.0, plus their indirect modules. The
  go-authbyte releases in between change the sign-in client the web backends use and add an optional
  second accepted audience (`AlsoAcceptedAudiences`, unset here); nothing this service configures
  changes.

## v0.3.1

A security release. **The service now builds with Go 1.27.2**, and its libraries move to their Go
1.27.2 releases. Nothing about the API, the configuration or the database changes.

### Changed

- **Go 1.27.2** (was 1.27.0), both in `go.mod` and as the image's default build toolchain
  (`ARG GO_VERSION` in the `Dockerfile`). Go 1.27.2 and `golang.org/x/net` v0.60.0 fix
  vulnerabilities that this service's code reaches under 1.27.0: `govulncheck` found nine it calls,
  GO-2026-6603, -6605, -6607, -6608, -6610, -6611, -6612, -6613 and -6617, in `net/http`,
  `crypto/tls`, `net/textproto` and `golang.org/x/net`. Under the new set it finds none. **Rebuild
  the image to pick the fixes up**; an image built before this change still carries them.
- **Libraries:** `go-authbyte` → v0.29.1 (from v0.23.1), `go-platform-kit` → v1.11.4,
  `go-sec-events` → v1.2.2, `go-gdpr-audit` → v1.1.6, `go-eidas-audit` → v1.2.6, `go-docgate` →
  v1.0.5, `go-csc` → v0.2.1, azugo → v0.40.0, `go-redis` → v9.23.0, `fasthttp` → v1.75.0,
  `VictoriaMetrics/metrics` → v1.44.1, plus 42 indirect modules with them. The go-authbyte releases
  in between add features this service does not use, with one visible change: when the authorization
  server refuses a token request, the error no longer repeats the server's answer, so a log line
  built from that error stops carrying it (the message is now `the token call responded <status>`).
  None of azugo v0.40.0's behaviour changes reaches this service: it sets no cookies, issues no
  redirects after a non-GET request, makes no outbound calls through azugo's HTTP client and
  implements no azugo cache.

### Notes

- CI's linter moved to golangci-lint v2.14.0. The earlier release cannot read Go 1.27.2's compiled
  standard library and stops before linting anything.
- The gate is green on Go 1.27.2: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`,
  golangci-lint v2.14.0, `go test -race` with **0 races**; `govulncheck` reports **no
  vulnerabilities found**.

## v0.3.0

### Changed — a SignAPI call is waited for or retried by what it does, and a close never holds an answer

The provider serves every call synchronously and keeps working on a request its caller has given up on. So the
calls now follow two rules:

- **Quick calls** — session start and close, list, download — give up on a first try that has not begun to answer
  within **10 s** and ask again. A session start the provider cannot serve answers an error only after about a minute
  while the next one is served at once, and a quick call cut short leaves nothing behind. Set with
  `SIGNAPI_FIRST_ATTEMPT_TIMEOUT`.
- **Patient calls** — `CalculateDigest`, finalize, the archive timestamp, validation — wait up to **60 s** for their
  own answer (`SIGNAPI_CALL_TIMEOUT`) and are never asked twice after a timeout: only a request the provider
  certainly did not take (no connection made, or a `502`/`503`) is asked again, and finalize and the archive
  timestamp never are. Before, `CalculateDigest` and validation were asked again after 30 s, which could leave the
  provider preparing one session twice.

Uploads and digest uploads keep their 30 s tries.

Closing a SignAPI session no longer holds anything back. A validation report and an archived document go back as
soon as they are ready, a failed job's state is saved, and a deleted job is gone, before their sessions close; a
close that fails leaves the session to expire on the provider's side.

### Added — the service says which signing flows it runs

**`GET /api/v1/info` lists the signing flows this deployment runs**, so a caller can offer a person
only those, instead of a method that would be refused. It takes the `signatures:read` scope. The two
CSC flows appear only when a CSC client is configured; every other flow appears wherever the service
runs. `prepare` refuses exactly the flows the list leaves out.

```http
GET /api/v1/info

200 OK
{ "flows": [ { "name": "webEid" }, { "name": "eparakstsMobile" }, { "name": "eidScan" },
             { "name": "eparakstsMobileEseal" }, { "name": "cscEidScan" }, { "name": "cscEidPlugin" } ] }
```

### Changed — a CSC signing without the person's certificate is refused before it starts

A CSC `prepare` that carries no `authCertificate` is now refused at once with
`400 err:signing:missingAuthCertificate`, unless `TSA_ACCESS_CERT_FLOWS` names the flow (the deployment then
requests the timestamp with its own certificate). Before, it was accepted, the person confirmed twice at the
provider, and finalize refused it for the same reason at the very end. A CSC flow cannot supply the
certificate itself: its signing credential is minted for the signing and requests no timestamp.

```http
POST /api/v1/signatures/prepare?flow=cscEidScan      (no authCertificate)

400 { "code": "err:signing:missingAuthCertificate", … }
```

### Changed — the CSC flow is two flows, and speaks the CSC API as the provider does

**The `csc` flow is gone; there are two in its place, named for how the person's eID card is read:
`cscEidScan` (a phone reads it, with eID Scan) and `cscEidPlugin` (a card reader, through the provider's
own browser extension).** A request naming `csc` is now refused as an unknown flow (`400`). Nothing
running used it: it answered `501` until a CSC client was configured.

Both flows run the provider's real sequence, rebuilt on the `go-csc` client library and its eParaksts
profile: a **credential registration** that returns a short-term signing credential, then a **signature
authorization bound to the exact digests**, each confirmed by the person in the browser, then `signHash`
with that authorization's token. Before the person confirms, the credential must stay valid for two more
minutes; before finalize, each returned value is verified against the credential's certificate; a refused
`signHash` is not retried. The `signAlgo` sent is an OID chosen from the credential's own key algorithms,
never the signing API's algorithm name. The previous flow could not complete against a CSC-conformant
service.

What an operator and a caller see:

- **`?flow=` is required on `prepare`.** It used to fall back to `csc`; a request without it is now
  `400` with *flow is required*.
- **`TSA_ACCESS_CERT_FLOWS` defaults to no flow** (was `csc`): every flow, the CSC ones included, requests the
  timestamp with the signer's own authentication certificate, the one captured at their login. A deployment that
  pays for its own timestamps lists the flows it pays for. One that set `TSA_ACCESS_CERT_FLOWS=csc` explicitly must
  rename it; the old name is reported at startup and selects nothing.
- `CSC_BASE_URL` may be the provider's full CSC base (ending `/csc/v2`) or the part before it; unset, the
  CSC layer is the TrustedX host's `/trustedx-resources/csc/v2`.
- A CSC `prepare` takes the person's **login authentication certificate** alone (`authCertificate`); it is
  what the timestamp is requested with unless `TSA_ACCESS_CERT_FLOWS` names the flow.
- New failure reasons on a CSC job: the short-term certificate expires too soon to finish, the signature
  authorization is not for these documents, a returned signature does not verify.

```http
POST /api/v1/signatures/prepare?flow=cscEidScan
{ "authCertificate": "MIIE…", "documents": [ … ] }
```

## v0.2.0

### Added — choose whose certificate requests the timestamp, per signing flow

The certificate sent as the finalize `authCertificate` is what the timestamp is requested with.
Until now that was always the signer's own authentication certificate, carried on the request — the
signer is entitled to the timestamp, so it costs the deployment nothing — except on the `csc` flow,
which used a certificate from configuration.

That choice is now configuration, and it applies to any flow:

| variable | default | meaning |
|---|---|---|
| `TSA_ACCESS_CERT` | — | this deployment's own timestamping-access certificate (base64, one line; `_FILE` also read) |
| `TSA_ACCESS_CERT_FLOWS` | `csc` | `all`, or a comma-separated list of flow names |

A flow named in the list finalizes with `TSA_ACCESS_CERT`, so **its timestamps are billed to this
deployment rather than to the signer**. Every other flow uses the signer's own certificate, exactly
as before. The default reproduces the previous behaviour, so an upgrade changes nothing.

This exists because not every signing method can supply a certificate that is entitled to a
timestamp — some methods' authentication certificates carry no timestamping entitlement, and some
issue no authentication certificate at all. Those methods send an empty `authCertificate` and can
only be finalized when the deployment supplies one.

An unrecognized flow name is **reported at startup and otherwise ignored** — it selects nothing.
The log line names the unrecognized entry and the valid flow names.

### Changed — a signing with no certificate to timestamp with is refused, not finalized with the wrong one

Previously an `eid` preparation that carried no `authCertificate` was finalized with the **signing**
certificate instead. The two are not interchangeable: only the authentication certificate is what a
timestamp can be requested with, so the substitution produced a request against the wrong
certificate — which looks correct locally and is refused by a real timestamping service.

Such a signing is now refused **before any call to the provider**, with the reason naming what is
missing and the alternative:

```
err:signing:missingAuthCertificate — no certificate to request the timestamp with (send the
signer's authCertificate, or configure this flow to use the deployment's timestamping-access
certificate)
```

Callers that already send the signer's authentication certificate — which includes the portal on
every card signing — are unaffected.

### Added — every timestamp says whose certificate requested it

A timestamp requested with `TSA_ACCESS_CERT` is billed to this deployment; one requested with the
signer's own certificate is not. Nothing in the validation answer distinguishes the two afterwards,
so the service now records it.

Two counters on the metrics endpoint, kept apart so a refusal can never inflate what the deployment
owes:

| metric | labels |
|---|---|
| `signing_timestamp_requests_total` | `source` (`deployment` \| `signer`), `flow`, `op` (`sign` \| `archive`) |
| `signing_timestamp_refused_total` | `flow`, `op` |

Summing `signing_timestamp_requests_total{source="deployment"}` over a period is what the deployment
paid for.

Each timestamp also logs one line at INFO — `certificate_source`, `flow`, `operation` and the job id
— and, when the deployment's own certificate was used, a truncated SHA-256 **fingerprint** of it, so
a charge stays reconcilable after the deployment rotates to another certificate. The certificate
itself is never logged by this line.

A signing or archive refused for want of any certificate logs at WARN and increments
`signing_timestamp_refused_total`. That is a configuration fault, and nothing else announces it
until someone tries to sign.

### Deprecated — `CSC_AUTH_CERT`

`CSC_AUTH_CERT` is the former spelling of `TSA_ACCESS_CERT` and is read only while the new variable
is unset; startup logs a warning when it is what supplied the certificate. Set `TSA_ACCESS_CERT` to
the same value. It will be removed in a later release.

### Changed — the metrics endpoint no longer offers OpenMetrics

A scraper that asked for the OpenMetrics format by sending `Accept: application/openmetrics-text`
used to be answered in it, with the `# EOF` terminator that format requires. This service now
answers in the Prometheus text format whatever the scraper asks for, and writes no `# EOF`:

```http
GET /metrics
Accept: application/openmetrics-text

200 OK
Content-Type: text/plain; version=0.0.4; charset=utf-8
```

**The metric names, labels and values are unchanged**, so Prometheus — and anything else that
accepts the plain-text exposition format — needs nothing done. Two setups need a look: a scrape
configuration that *requires* the OpenMetrics content type, and a check that reads a missing
`# EOF` as a truncated scrape. Both need their expectation relaxed.

The endpoint itself is unchanged otherwise: still `/metrics` (or `METRICS_PATH`), still enabled by
default, and still answered only for trusted addresses (`METRICS_TRUSTED_IPS`, `127.0.0.1` by
default) — so if nothing scrapes this service, there is nothing to do. The change arrives from the
web framework this service is built on rather than from a change of its own, carried in with the
shared libraries below.

### Fixed — a version tag points at the signed image digest again

Publishing a release re-pointed the version tag by rewrapping the image manifest into a new
manifest list, which gave the tag a **different digest from the one the signature covers** — so
verifying the signature on a version tag failed. The retag is now a plain pull, tag and push, which
keeps the digest and therefore keeps the signature valid. Separately, a release published right
after a merge could race the branch build; the job now waits for the image to be published before
tagging.

**A version tag published before this needs one release re-publish** to be re-pointed at the signed
digest. Verifying the rolling `:develop` or `:latest` tag was never affected.

### Notes

- **The shared libraries moved to their current releases** — `go-platform-kit` v1.11.3,
  `go-authbyte` v0.23.1, `go-eidas-audit` v1.2.5, `go-docgate` v1.0.4, `go-gdpr-audit` v1.1.5 and
  `go-sec-events` v1.2.1, with `go-asice` v1.6.2 arriving indirectly through the document gate. They
  carried the web framework, its HTTP stack and the JOSE library up with them — which is where the
  metrics change above comes from. Nothing else changes for you: no endpoint, field, error or
  setting of this service moved, no configuration needs touching, signing and finalize and the
  evidence events behave exactly as before, and the frozen audit envelope is untouched. Two crossed
  library releases are worth naming, both additions rather than changes: `go-authbyte` v0.23.0 added
  a way to tell a natural person's identity code from an organisation's, and `go-sec-events` v1.2.0
  allows a security event to be emitted from work with no request behind it.

- The move also clears two published advisories in the cryptography library this service depends on;
  a third has no fix available yet and was already present before it, and the vulnerability scanner
  reports nothing this service's own code can reach.

## v0.1.0

Initial code.

The signing service as first released: turns a "sign this document" request into a qualified
electronic signature or seal and returns a standards-compliant signed container. Drives five
signing flows over the eParaksts / Entrust family (local eID card, eID-scan, eParaksts Mobile,
cloud e-seal, CSC remote signing) and produces XAdES, PAdES and ASiC-E signatures at the B-LT
baseline, upgradeable to B-LTA by an archive timestamp. AGPL-3.0-only.
