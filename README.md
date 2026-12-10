# CHAI — six Critical findings

Coordinated disclosure — Part 1 (Critical findings), 10 December 2026. Part 2
(remaining 29 findings) scheduled for 8 February 2027. All timestamps UTC.

---

## 1. Scope

This document describes six findings, rated Critical, from an independent security
assessment of CHAI (Chai Research Corp., operator of chai-ai.com and the Chai
mobile application).

The assessment recorded 35 findings in total (6 Critical, 13 High, 8 Medium, and
8 Low). This document covers only the six rated Critical, published on 10 December
2026 when the 30-day remediation window closed. The remaining 29 findings remain
under a 90-day coordinated disclosure window, counted from the company's first
written response on 10 November 2026. Absent remediation, this repository will be
expanded to publish them on **8 February 2027**.

The assessment followed coordinated disclosure: the findings were provided in
full to the company on 9 November 2026, before any public statement. Nothing in
this document has been withheld from the company, and nothing in it is new to
them.

---

## 2. Summary

The six Critical findings share one property: each is reachable without any
credential, or with an account that can be created in under a minute with no
e-mail verification and no CAPTCHA.

Three of the six expose data that the product treats as private: system prompts,
moderation state, and 79,394 user storage directories, enumerable at the time of
testing. Two expose the ability to
write into the company's own storage and search systems. One is an unauthenticated
account enumeration oracle that confirms the existence of any e-mail address and,
on the web endpoint, its platform.

---

## 3. Method

Testing was read-only unless a finding required otherwise.

All write tests targeted infrastructure provisioned by the assessment: accounts
created for it, bots created by those accounts, and a dedicated non-user prefix
in the storage bucket. No third-party account, bot, mailbox, credential or
existing object was modified or overwritten. Where a foreign object was probed,
the test was designed to return `403` and stop.

Accounts used: two primary accounts on the company's mobile Firebase project, one
acting and one as the target of cross-account tests; 66 single-use accounts
created through the public registration endpoint for enumeration, flood and index
tests; and accounts on the web project for the web-side flows. Registration
required no e-mail verification, no CAPTCHA and no App Check for any of them,
which is itself a finding.

Writes performed: anonymous uploads into `bots/anon/`, a prefix that belongs to no
user; uploads into the assessment's own second-account directory to test writes
across account boundaries; and content-type probes (SVG declared as
`image/svg+xml`, SVG bytes declared as `image/png`, HTML with script declared as
`text/html`). Test bots created during the index measurements were deleted after
the window being measured had closed.

One proof object uploaded on 7 November was left in place deliberately, so that
the company could observe it and remove it. It has not been removed.

Every published claim is derived from a raw HTTP response recorded at the time.
Where a claim could not be established, it is marked as not established rather
than stated.

---

## 4. The findings

### C-01 — Unauthenticated account enumeration and confirmation of corporate addresses

**Severity** Critical (chain). CVSS 5.3 standalone, 8.1 in the chain.

Any e-mail address can be tested for the existence of a CHAI account without
authorisation, CAPTCHA or rate limit. Three independent oracles were confirmed.

| Oracle | Limit observed | Discloses |
|---|---|---|
| Mobile Firebase authentication project | none — 32 consecutive requests, zero 429 | existence of the address |
| Web sign-in-link endpoint | ~20 requests, then 429 | existence, **and platform** (web or app), and whether a message was sent |
| Account-recovery endpoint (timing) | — | existence, ~1 s difference |

The web oracle returns three booleans — whether the address is a web account,
whether it is an app account, and whether the message was sent. The
account-recovery endpoint returns an identical body in both cases but takes
approximately one second longer when the account exists, because a message is
actually dispatched.

Using these oracles, three corporate addresses on the primary
domain and one on the secondary domain were confirmed to exist directly from the
API responses. No database was accessed.

**Why it is Critical.** It converts into a targeted phishing list, and the
web/app distinction identifies which users are mobile-only — a targeting filter.
It chains with the other findings, which is why it is rated 8.1 in composition.

**Status, 4 December.** Not re-tested. Re-running the oracle requires triggering
account-recovery or sign-in requests against addresses the researcher does not
control; the behaviour was reported on 9 November and has not been re-measured
since.

---

### C-02 — Full storefront dump without authorisation

**Severity** Critical (business). CVSS 7.5.

A single request to a feed endpoint returned the complete public storefront,
including the system prompt for every bot in it. No header of any kind was sent.

Measured in one response: **1,050 bots, 824 with a non-empty system prompt,
890,821 bytes of prompt text.** The response was 2.79 MB.

Across several runs, deduplicated:

| Metric | Value |
|---|---|
| Unique bots | **3,398** |
| Bots with a system prompt | **2,750** |
| Total prompt volume | **2,769,572 bytes (2.64 MiB)** |
| Average prompt | 1,007 bytes |
| Largest prompt | 3,704 bytes |
| Unique authors | **1,476** |

Authorisation was tested four ways — no headers, one internal identifier only,
that identifier plus a junk key, and a bearer token only. **All four returned
200.** The endpoint does not check anything.

Beyond prompts, each record carried product telemetry (conversation and message
counts, hourly ranking scores), moderation state including unban dates, internal
author identifiers, and permanent storage tokens for avatars. The largest
categories in the corpus were Arts & Entertainment, Adult, Books & Literature,
and Fan Fiction.

**Why it is Critical.** The system prompt is the product. 2.64 MiB is effectively
the complete catalogue of hand-built characters — tone, structure, scenarios,
mechanics — cloneable by a competitor in an afternoon. Separately, publishing
moderation state and unban dates makes moderation observable, and therefore
avoidable.

**Status, 4 December.** The endpoint no longer returns data to any caller. It
returns a server error stating that an internal parameter is missing, to
anonymous and authenticated requests alike. It is recorded as failing, not as
fixed: a service that fails for every caller has been broken, and the underlying
authorisation defect has not been shown to be addressed.

---

### C-03 — Full bot document, including private fields, without authorisation

**Severity** Critical (business). CVSS 5.3.

A single unauthenticated request returned the complete bot record — 1,834 bytes —
including the system prompt, the memory field, the first message, the
introduction, the owner identifier, and the moderation state with its expiry.

**Status, 4 December.** Closed. The endpoint now requires an authenticated
identity. A header or a query parameter does not satisfy that requirement; a
valid token does. A bot belonging to another account returns 404 rather than its
document. This is the behaviour the report asked for and it is recorded as
correctly fixed.

---

### C-04 — Bulk listing ignores the owner identifier

**Severity** Critical (business). CVSS 7.5.

With any valid mobile-project token and an arbitrary value in the owner field,
the bulk listing endpoint returned 20 complete records per request — including
system prompt and memory — belonging to other developers. The owner value is not
used for filtering: a caller's own identifier, which owns zero bots, returned
other people's bots.

Pagination is deterministic and stable. **683 records, 554 of them with a
system prompt, were collected in approximately four minutes** at concurrency 5.

**Status, 4 December.** Inconclusive. One attempt with a valid token returned an
upstream timeout. Not retried, and no claim is made about its current state.

---

### C-05 — Storage bucket open to anonymous read and write

**Severity** Critical. CVSS 9.1.

The Firebase Storage bucket holding user avatars and bot images accepted
anonymous requests for all three operations when tested on 7 November 2026:
read, listing and write.

| Operation | Credentials | 7 Nov | 10 Dec |
|---|---|---|---|
| Read a file | none, no download token required | 200 | **200** |
| List directories | none | 200, full listing | **403** |
| Write a file | none, any declared content type | 200 | not re-tested |

Listing returned **24,832 directories across 25 pages, with pagination not
exhausted**; a later full enumeration reached **79,394**. One verified account
held 129 files. A single user's avatar was retrieved at 149,017 bytes with no
token and no authorisation — access had been assumed to require a download
token, and does not.

Writes accepted any declared content type when tested on 7 November: an SVG with
an inline event handler, SVG bytes declared as PNG, and HTML containing a script
were all accepted and served back with the declared type. Writing into another
user's directory succeeded; an existing object cannot be overwritten, a new one
can be created.

**Why it is Critical.** It is not an image leak. It is a complete bypass of the
access model for user content. An avatar is a biometric identifier, and the
chain `uid → face → name → bots` deanonymises authors. Anonymous writes into
another user's namespace turn the company's public storage bucket into free
hosting for arbitrary HTML and JavaScript, served back `inline` as `text/html`
with `access-control-allow-origin: *`.

**Status, 10 December 2026, 08:59 UTC.** Partially open. Anonymous bucket listing
was closed and has returned `403` since 12 November; anonymous write was not
re-tested after the initial report. Anonymous inline HTML read remains open and
unchanged.

A single proof object uploaded on 7 November remains publicly readable. The
response on 10 December:

```
HTTP/2 200
content-type: text/html
content-length: 90
content-disposition: inline
last-modified: Sat, 07 Nov 2026 19:10:43 GMT
etag: "d613cda9f107ab7671612fea1f6de8c8"
x-goog-generation: 1794078643110647
```

The generation identifier — the object's version number in the bucket — is
identical to the value recorded on 7 November. The file has not been replaced,
modified or deleted in 33 days. The same etag was recorded on 23 November, on
2 December, on 4 December and on 10 December.

The object was left in place deliberately, so that the company could observe it
and remove it at any time. It has not been removed.

---

### C-06 — Moderation flag bypass reaches the live search index and does not roll back

**Severity** Critical. CVSS 8.7, scope change.

Any registered user — registration requires no e-mail verification and no
CAPTCHA — can create a bot while supplying fields the server is supposed to own.
A plain creation sets the moderation flag to hidden. Supplying the flag as false
persists it verbatim.

The measured sequence:

```
t+  0 s   bot created, flag = false
t+  7 s   indexed in the public search index
t+ 21 s   background moderation restores flag = true in the database
t+ 79 s   database true, index still serving false
```

**The index does not roll back.** It holds a snapshot taken at index time, not a
live read. At t+79 s the database held the moderation flag as true while the
index served it as false, together with attacker-supplied ranking values, for the
full observation window.

The same write also sets the feed's ordering inputs — message count, conversation
count, median chat length and creation time, including future dates. These are
accepted from the client and reach the index verbatim. The index was measured
serving the forged values; a measured top-position outcome was not established in
this engagement and is not claimed.

**Why it is Critical.** A moderation decision taken by the server is silently
reversed in the surface users actually see, and the reversal persists after the
database has corrected itself.

**Status, 4 December.** Not re-tested. Verification requires a write, which was
outside the scope of the read-only check performed on 2 December.

---

## 5. Status table

| ID | Finding | 9 Nov | 2–10 Dec | Recorded as |
|---|---|---|---|---|
| C-01 | Account enumeration | open | not re-tested | **not re-tested** |
| C-02 | Storefront dump | open | server error to all callers | **failing, not fixed** |
| C-03 | Bot document read | open | requires authentication; foreign bot 404 | **closed** |
| C-04 | Bulk listing | open | timeout, inconclusive | not established |
| C-05 | Storage bucket | open | listing closed; read `200` on 10 Dec | **partially open (read open)** |
| C-06 | Index bypass | open | not re-tested | **not re-tested** |

One closed. One partially open. One failing. One inconclusive. Two not re-tested.

---

## 6. Disclosure timeline

| Date (UTC) | Event |
|---|---|
| 7 Nov 2026 | First contact with the company. The anonymous upload proof object is created in the storage bucket at 19:10. |
| 8 Nov 2026 | The assessment is consolidated into a single report. |
| 9 Nov 2026 | The full report is delivered in writing to the CEO's address. |
| 10 Nov 2026 | The company states the findings were already known internally. |
| 12 Nov 2026, 13:44 | The findings index (`findings.csv`) is delivered. |
| 12 Nov 2026, 17:15 | The company states it will review and respond. |
| 2 Dec 2026 | The company asks the researcher to retest. |
| 2 Dec 2026, 14:21–14:26 | Read-only retest: nine requests, no writes. |
| 3 Dec 2026, 11:26 | Results reported to the company in writing. |
| 3 Dec 2026, 13:15 | The company reads them as five of six fixed. |
| 3 Dec 2026, 15:13 | The company offers to cover the cost of re-running the tests. |
| 3 Dec 2026, 15:54 | The company asks for the report to be sent again. |
| 4 Dec 2026, 15:57 | C-05 re-checked: `200`, unchanged generation identifier. |
| 10 Dec 2026, 08:59 | C-05 re-checked: `200`, unchanged generation identifier, 33 days after upload. Listing returns `403`. |
| 8 Feb 2027 (scheduled) | Expiration of the 90-day disclosure window for the remaining 29 findings (13 High, 8 Medium, 8 Low); repository will be expanded on this date absent remediation. |

Throughout this period the researcher asked, in writing, for one thing: a ticket
reference and an open date, per finding, so that the record would show when each
issue was first known internally. No ticket reference or open date was provided
at any point.

The report was given without conditions. Nothing was requested in exchange for
it, and no part of the disclosure was made conditional on payment or on
agreement.

---

## 7. Correspondence & cryptographic verification

The statements below are quoted verbatim from incoming mail signed by
`will@chai-research.com`. Each timestamp is the message `Date` header converted
to UTC.

| UTC | File | Statement |
|---|---|---|
| 9 Nov 2026, 17:44 | `emails/02_Will.eml` | "And I can confirm we offer bounties." |
| 9 Nov 2026, 17:45 | `emails/03_Will.eml` | "I have emailed you directly from my chai email account asking for you to share more data, and confirming we offer bounties." |
| 10 Nov 2026, 14:20 | `emails/05_Will.eml` | "it seems like these are things they already knew about" … "Either way - it would be helpful to get your name and address" |
| 11 Nov 2026, 22:01 | `emails/07_Will.eml` | "we worked on this as your agent suggested they were the biggest concerns" |
| 12 Nov 2026, 17:15 | `emails/09_Will.eml` | "Let me digest and loop back - thanks!" |
| 2 Dec 2026, 12:32 | `emails/11_Will.eml` | "Can you please retest our security and see what has been improved." |
| 3 Dec 2026, 13:15 | `emails/13_Will.eml` | "It sounds like your 5 critical findings have been fixed, with only C-05 still open?" |
| 3 Dec 2026, 15:13 | `emails/15_Will.eml` | "Is it so costly to rerun? We can pay the token cost." |
| 3 Dec 2026, 15:54 | `emails/17_Will.eml` | "Can you resend the report and I'll get Mythos to take a look at it." |

The nine incoming messages in `emails/` are the original files, copied without
modification. Eight carry a DKIM signature for `chai-research.com` — `02`, `05`,
`07`, `09`, `11`, `13`, `15`, `17`. The initial ticket reply, `03`, carries a
signature for `zendesk.com`, the platform that delivered it on Chai Research's
behalf. Both keys are published in DNS, so the signatures can be validated
independently, and any change to a signed part of a message invalidates its
signature. A SHA-256 of each file is in `emails/SHA256SUMS`.

---

## 8. Verification

The following is provided so that any claim in this document can be checked
independently.

The C-05 proof object, uploaded 7 November 2026 and still present on 10 December:

```
<redacted-bucket>/bots/anon/<redacted>.html
```

The bucket name and the object filename are redacted. The bucket accepts
anonymous writes, so publishing a working path would let any third party place
content in it or point at the object directly. Both values are available to
verified journalists on request.

The object requires no credentials. The response headers above are those returned
by that request. The generation identifier is the field to compare against any
later check: if it changes, the object was replaced; if it does not, it was not.

The remaining five findings require either an authenticated session on the
company's own systems or a write, and cannot be verified from outside by a third
party. They are documented from raw responses recorded at the time of testing.

---

## 9. Notes on this document

- Every timestamp is UTC.
- Every figure is taken from a raw response recorded during testing; none is
  estimated.
- No credentials, keys, tokens, internal host addresses, third-party identifiers
  or personal data appear in this document.
- Details of the remaining 29 findings (13 High, 8 Medium, 8 Low) are withheld
  until the 90-day disclosure window expires on 8 February 2027.

---

Contact: `n0ir.security@proton.me`

