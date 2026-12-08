------------------------------ MODULE AuthCode ------------------------------
(***************************************************************************)
(* The authorization code flow of tsidp and client revocation.             *)
(*                                                                         *)
(* Two concurrent requests (each one /authorize or one /token with         *)
(* grant_type=authorization_code) and one admin action (delete the client  *)
(* or rotate its secret) on one confidential client that uses PKCE.        *)
(*                                                                         *)
(* Every TokenStore method in src/tokens.rs takes the one mutex, does its  *)
(* work and releases it, so one store call is one step.  The client store  *)
(* calls (clients.get, clients.delete, clients.update) are steps too.      *)
(* Between two such calls other requests run: either at an .await          *)
(* (authorize.rs:138 state.identify(..).await, registration.rs:233 and     *)
(* :260 the clients db write) or on another worker thread of the runtime.  *)
(*                                                                         *)
(* AuthRequest.client is a snapshot of the client taken at authorize time. *)
(* /token authenticates against that snapshot and never looks the client   *)
(* up again (token.rs:161-165).  A code or token here is [id, sec]: sec is *)
(* the secret of the snapshot it was issued under.  Each /authorize starts *)
(* a new login family, and the family of a code is its id.  origin maps    *)
(* each code or token id to its family.                                    *)
(*                                                                         *)
(* take_code records a taken code in Inner.used_codes with its family.  A  *)
(* second take_code of that code revokes the family (revoke_family_locked), *)
(* so the tokens of the first use die.  The model has no clock: codes and  *)
(* used_codes entries never expire, and cleanup is not modelled.           *)
(*                                                                         *)
(* The limits (Refused::Full) are modelled as a refusal that put_code or   *)
(* issue may return at any call.  The counts are not modelled.             *)
(*                                                                         *)
(* Each action names the code it stands for.  When that code changes,      *)
(* change the action to match before trusting a result.                    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Requests,      \* concurrent requests, each runs once
    Mutant,        \* TRUE removes the checks of commit 903fa28: put_code skips
                   \* the revocations counter check and issue skips the family
                   \* record check.  FALSE is the code today.
    ReplayMutant   \* TRUE removes the check of commit d9ef5fd: a replayed code
                   \* (take_code finds it in used_codes) revokes nothing.
                   \* FALSE is the code today.

VARIABLES
    clientExists,  \* the client is in the client store
    secret,        \* the client's current secret in the client store
    codes,         \* Inner.codes: live codes
    access,        \* Inner.access: live access tokens
    refresh,       \* Inner.refresh: live refresh tokens
    families,      \* Inner.families: ids of the live login family records
    revocations,   \* Inner.revocations: how many revoke_client calls ran
    usedCodes,     \* Inner.used_codes: ids of the codes take_code removed
    origin,        \* the family (code id) of each code or token id
    pc,            \* where each request is in its handler
    seen,          \* authorize: the revocations count it read
    held,          \* authorize: the client snapshot; token: the code it took
    cred,          \* token: the client secret the request presented
    good,          \* token: redirect_uri and code_verifier both match the code
    apc,           \* where the admin is in its handler
    nextId,        \* stands for random_hex: every new code or token is distinct
    issuedCodes,   \* every code ever handed out; anyone holding one can present it
    redeemed,      \* history: how many times tokens were issued for each code
    presented,     \* history: how many take_code calls named each code
    deleteDone,    \* history: the admin's delete request has returned
    rotateDone     \* history: the admin's rotate request has returned

store == <<codes, access, refresh, families, revocations, usedCodes, origin>>
vars == <<clientExists, secret, store, pc, seen, held, cred, good, apc,
          nextId, issuedCodes, redeemed, presented, deleteDone, rotateDone>>

Secrets == {"s1", "s2"}          \* s1 before rotation, s2 after
MaxId == 1 + 3 * Cardinality(Requests)
Ids == 0..MaxId
Item == [id : Ids, sec : Secrets]
NoItem == [id |-> 0, sec |-> "s1"]
Live == codes \cup access \cup refresh

TypeOK ==
    /\ clientExists \in BOOLEAN
    /\ secret \in Secrets
    /\ codes \subseteq Item /\ access \subseteq Item /\ refresh \subseteq Item
    /\ families \subseteq Ids
    /\ revocations \in 0..1
    /\ usedCodes \subseteq Ids
    /\ origin \in [Ids -> Ids]
    /\ pc \in [Requests -> {"idle", "counted", "looked", "took", "issued", "done"}]
    /\ seen \in [Requests -> 0..1]
    /\ held \in [Requests -> Item]
    /\ cred \in [Requests -> Secrets]
    /\ good \in [Requests -> BOOLEAN]
    /\ apc \in {"idle", "deleted", "rotated", "done"}
    /\ nextId \in 1..(MaxId + 1)
    /\ issuedCodes \subseteq Item
    /\ redeemed \in [Ids -> Nat]
    /\ presented \in [Ids -> 0..Cardinality(Requests)]
    /\ deleteDone \in BOOLEAN /\ rotateDone \in BOOLEAN

\* Start with one code already issued under secret s1, with its family record
\* (authorize.rs:228 put_code).
Init ==
    /\ clientExists = TRUE
    /\ secret = "s1"
    /\ codes = {[id |-> 0, sec |-> "s1"]}
    /\ access = {}
    /\ refresh = {}
    /\ families = {0}
    /\ revocations = 0
    /\ usedCodes = {}
    /\ origin = [i \in Ids |-> i]
    /\ pc = [r \in Requests |-> "idle"]
    /\ seen = [r \in Requests |-> 0]
    /\ held = [r \in Requests |-> NoItem]
    /\ cred = [r \in Requests |-> "s1"]
    /\ good = [r \in Requests |-> FALSE]
    /\ apc = "idle"
    /\ nextId = 1
    /\ issuedCodes = codes
    /\ redeemed = [i \in Ids |-> 0]
    /\ presented = [i \in Ids |-> 0]
    /\ deleteDone = FALSE
    /\ rotateDone = FALSE

\* The request r ends without a store change.
Finish(r) ==
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<clientExists, secret, store, seen, held, cred, good, apc,
                   nextId, issuedCodes, redeemed, presented, deleteDone,
                   rotateDone>>

(***************************************************************************)
(* /authorize: authorize.rs authorize                                      *)
(***************************************************************************)

\* authorize.rs:114 state.tokens.revocations() (tokens.rs:115).
AuthReadCount(r) ==
    /\ pc[r] = "idle"
    /\ seen' = [seen EXCEPT ![r] = revocations]
    /\ pc' = [pc EXCEPT ![r] = "counted"]
    /\ UNCHANGED <<clientExists, secret, store, held, cred, good, apc, nextId,
                   issuedCodes, redeemed, presented, deleteDone, rotateDone>>

\* authorize.rs:115 state.clients.get(client_id): the client is found and
\* copied.  Then authorize.rs:138 state.identify(&caller).await yields.
AuthLookup(r) ==
    /\ pc[r] = "counted"
    /\ clientExists
    /\ pc' = [pc EXCEPT ![r] = "looked"]
    /\ held' = [held EXCEPT ![r] = [id |-> 0, sec |-> secret]]
    /\ UNCHANGED <<clientExists, secret, store, seen, cred, good, apc, nextId,
                   issuedCodes, redeemed, presented, deleteDone, rotateDone>>

\* authorize.rs:115-121 state.clients.get(client_id) returned None: the
\* request fails with nothing stored.
AuthNoClient(r) ==
    /\ pc[r] = "counted"
    /\ ~clientExists
    /\ Finish(r)

\* authorize.rs:228 state.tokens.put_code(code, ar, seen_revocations)
\* (tokens.rs:119): the counter is unchanged since AuthReadCount, so the
\* family record and the code are stored.  ar.client is the snapshot from
\* AuthLookup.  The code is returned in the redirect.
AuthPutCode(r) ==
    /\ pc[r] = "looked"
    /\ Mutant \/ seen[r] = revocations
    /\ LET c == [id |-> nextId, sec |-> held[r].sec] IN
         /\ codes' = codes \cup {c}
         /\ issuedCodes' = issuedCodes \cup {c}
    /\ families' = families \cup {nextId}
    /\ nextId' = nextId + 1
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<clientExists, secret, access, refresh, revocations,
                   usedCodes, origin, seen, held, cred, good, apc, redeemed,
                   presented, deleteDone, rotateDone>>

\* authorize.rs:228-239 put_code returned Err(Revoked): a revoke_client ran
\* since AuthReadCount.  The request redirects with access_denied and
\* stores nothing.
AuthPutCodeRevoked(r) ==
    /\ pc[r] = "looked"
    /\ ~Mutant
    /\ seen[r] # revocations
    /\ Finish(r)

\* authorize.rs:228-239 put_code returned Err(Full) (tokens.rs:135): too many
\* pending codes.  The request redirects with temporarily_unavailable and
\* stores nothing.
AuthPutCodeFull(r) ==
    /\ pc[r] = "looked"
    /\ Mutant \/ seen[r] = revocations
    /\ Finish(r)

(***************************************************************************)
(* /token, grant_type=authorization_code: token.rs authorization_code_grant *)
(***************************************************************************)

\* token.rs:157-160 state.tokens.take_code(code) (tokens.rs:149): the code
\* is live, removed and recorded in used_codes with its family.  The request
\* presents secret s and a redirect_uri and code_verifier that match
\* (g = TRUE) or not.
TakeCode(r, c, s, g) ==
    /\ pc[r] = "idle"
    /\ c \in issuedCodes
    /\ c \in codes
    /\ codes' = codes \ {c}
    /\ usedCodes' = usedCodes \cup {c.id}
    /\ presented' = [presented EXCEPT ![c.id] = @ + 1]
    /\ pc' = [pc EXCEPT ![r] = "took"]
    /\ held' = [held EXCEPT ![r] = c]
    /\ cred' = [cred EXCEPT ![r] = s]
    /\ good' = [good EXCEPT ![r] = g]
    /\ UNCHANGED <<clientExists, secret, access, refresh, families,
                   revocations, origin, seen, apc, nextId, issuedCodes,
                   redeemed, deleteDone, rotateDone>>

\* tokens.rs:105 revoke_family_locked: drop the family record and every
\* code, access token and refresh token of the family.
RevokeFamily(f) ==
    /\ families' = families \ {f}
    /\ codes' = {c \in codes : origin[c.id] # f}
    /\ access' = {t \in access : origin[t.id] # f}
    /\ refresh' = {t \in refresh : origin[t.id] # f}

\* token.rs:157-160 take_code (tokens.rs:158-166): the code is not live but
\* is in used_codes, so it is a replay.  The entry is removed and the family
\* is revoked.  take_code returns None and the request fails.
\* ReplayMutant = TRUE: nothing is revoked.
TakeCodeReplay(r, c) ==
    /\ pc[r] = "idle"
    /\ c \in issuedCodes
    /\ c \notin codes
    /\ c.id \in usedCodes
    /\ usedCodes' = usedCodes \ {c.id}
    /\ presented' = [presented EXCEPT ![c.id] = @ + 1]
    /\ IF ReplayMutant
         THEN UNCHANGED <<codes, access, refresh, families>>
         ELSE RevokeFamily(origin[c.id])
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<clientExists, secret, revocations, origin, seen, held,
                   cred, good, apc, nextId, issuedCodes, redeemed,
                   deleteDone, rotateDone>>

\* token.rs:160 take_code returned None: the code is not live and not in
\* used_codes (revoke_client dropped it, or a replay already used the entry).
TakeCodeMissing(r, c) ==
    /\ pc[r] = "idle"
    /\ c \in issuedCodes
    /\ c \notin codes
    /\ c.id \notin usedCodes
    /\ presented' = [presented EXCEPT ![c.id] = @ + 1]
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<clientExists, secret, store, seen, held, cred, good, apc,
                   nextId, issuedCodes, redeemed, deleteDone, rotateDone>>

Proved(r) == cred[r] = held[r].sec /\ good[r]

\* token.rs:165 authenticate_client against the snapshot ar.client fails,
\* or token.rs:167 redirect_uri or the PKCE check after it fails.  Nothing
\* is stored and the code stays removed.
TokenRefused(r) ==
    /\ pc[r] = "took"
    /\ ~Proved(r)
    /\ Finish(r)

\* token.rs:388-394 issue_tokens: state.tokens.issue(access, Some(refresh))
\* (tokens.rs:174): the family record is live, so the access token and the
\* refresh token are stored in one locked step and handed to the caller.
Issue(r) ==
    /\ pc[r] = "took"
    /\ Proved(r)
    /\ Mutant \/ held[r].id \in families
    /\ access' = access \cup {[id |-> nextId, sec |-> held[r].sec]}
    /\ refresh' = refresh \cup {[id |-> nextId + 1, sec |-> held[r].sec]}
    /\ origin' = [origin EXCEPT ![nextId] = held[r].id,
                                ![nextId + 1] = held[r].id]
    /\ nextId' = nextId + 2
    /\ redeemed' = [redeemed EXCEPT ![held[r].id] = @ + 1]
    /\ pc' = [pc EXCEPT ![r] = "issued"]
    /\ UNCHANGED <<clientExists, secret, codes, families, revocations,
                   usedCodes, seen, held, cred, good, apc, issuedCodes,
                   presented, deleteDone, rotateDone>>

\* token.rs:394 issue returned Err(Revoked): the family record is gone.  The
\* request fails with invalid_grant and stores nothing.
IssueRevoked(r) ==
    /\ pc[r] = "took"
    /\ Proved(r)
    /\ ~Mutant
    /\ held[r].id \notin families
    /\ Finish(r)

\* token.rs:394 issue returned Err(Full) (tokens.rs:183): too many live access
\* tokens.  The request fails and stores nothing.
IssueFull(r) ==
    /\ pc[r] = "took"
    /\ Proved(r)
    /\ Finish(r)

(***************************************************************************)
(* Admin: registration.rs client handler and rotate_secret, ui.rs          *)
(***************************************************************************)

\* registration.rs:230-233 state.clients.delete(&id).await (ui.rs the same).
AdminDelete ==
    /\ apc = "idle"
    /\ clientExists
    /\ clientExists' = FALSE
    /\ apc' = "deleted"
    /\ UNCHANGED <<secret, store, pc, seen, held, cred, good, nextId,
                   issuedCodes, redeemed, presented, deleteDone, rotateDone>>

\* registration.rs:252-260 state.clients.update(.., c.secret = new).await
\* (ui.rs regen secret the same).
AdminRotate ==
    /\ apc = "idle"
    /\ clientExists
    /\ secret' = "s2"
    /\ apc' = "rotated"
    /\ UNCHANGED <<clientExists, store, pc, seen, held, cred, good, nextId,
                   issuedCodes, redeemed, presented, deleteDone, rotateDone>>

\* registration.rs:235 / :265 (ui.rs the same) state.tokens.revoke_client(&id)
\* (tokens.rs:233): the counter goes up by 1, every family record of the
\* client is dropped, and every code, access and refresh token of the client
\* or of a dropped family is dropped.  There is one client, so all.
\* used_codes is not touched.  Then the admin request returns.
AdminRevoke ==
    /\ apc \in {"deleted", "rotated"}
    /\ revocations' = revocations + 1
    /\ families' = {}
    /\ codes' = {}
    /\ access' = {}
    /\ refresh' = {}
    /\ deleteDone' = (deleteDone \/ apc = "deleted")
    /\ rotateDone' = (rotateDone \/ apc = "rotated")
    /\ apc' = "done"
    /\ UNCHANGED <<clientExists, secret, usedCodes, origin, pc, seen, held,
                   cred, good, nextId, issuedCodes, redeemed, presented>>

\* Every request has finished.  Not a code step: it keeps the end state from
\* counting as a deadlock.
AllDone ==
    /\ \A r \in Requests : pc[r] \in {"issued", "done"}
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Requests : AuthReadCount(r)
    \/ \E r \in Requests : AuthLookup(r)
    \/ \E r \in Requests : AuthNoClient(r)
    \/ \E r \in Requests : AuthPutCode(r)
    \/ \E r \in Requests : AuthPutCodeRevoked(r)
    \/ \E r \in Requests : AuthPutCodeFull(r)
    \/ \E r \in Requests, c \in Item, s \in Secrets, g \in BOOLEAN : TakeCode(r, c, s, g)
    \/ \E r \in Requests, c \in Item : TakeCodeReplay(r, c)
    \/ \E r \in Requests, c \in Item : TakeCodeMissing(r, c)
    \/ \E r \in Requests : TokenRefused(r)
    \/ \E r \in Requests : Issue(r)
    \/ \E r \in Requests : IssueRevoked(r)
    \/ \E r \in Requests : IssueFull(r)
    \/ AdminDelete
    \/ AdminRotate
    \/ AdminRevoke
    \/ AllDone

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* The rules                                                               *)
(***************************************************************************)

\* A code is redeemed for tokens at most once, also when two /token
\* requests present it at the same time.
CodeSingleUse == \A i \in Ids : redeemed[i] <= 1

\* Tokens are stored only for a request that presented the secret of the
\* client the code was issued to and the code's redirect_uri and PKCE verifier.
TokensNeedProof ==
    [][\A r \in Requests :
          (pc[r] = "took" /\ pc'[r] = "issued") => Proved(r)]_vars

\* A code that has left the store, redeemed or refused, never comes back.
SpentCodeStaysSpent ==
    [][\A c \in issuedCodes : c \notin codes => c \notin codes']_vars

\* The revoke_client step itself leaves no code or token of the client.
RevokeClearsNow ==
    [][apc # "done" /\ apc' = "done" => Live' = {}]_vars

\* THE PROMISE: once the admin's delete has returned, no code, access token
\* or refresh token of the client is usable, now or later.
DeleteIsFinal == deleteDone => Live = {}

\* THE PROMISE: once the admin's secret rotation has returned, no code or
\* token issued under the old secret is usable, now or later.
RotateIsFinal == rotateDone => \A t \in Live : t.sec = secret

\* After a code is presented to take_code two times, no access or refresh
\* token issued from that code is live, now or later.
ReplayRevokes ==
    \A i \in Ids :
        presented[i] >= 2 => \A t \in access \cup refresh : origin[t.id] # i

=============================================================================
