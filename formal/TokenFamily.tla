---------------------------- MODULE TokenFamily ----------------------------
(***************************************************************************)
(* Refresh token rotation with reuse detection in tsidp (RFC 6819          *)
(* section 5.2.2.3): a refresh token works once, and presenting it a       *)
(* second time revokes every token that descends from the same login.      *)
(*                                                                         *)
(* The model is the token store in src/tokens.rs plus the three request    *)
(* handlers in src/server/token.rs that write to it.  Every TokenStore     *)
(* method takes the one mutex, does its work and releases it, and no       *)
(* handler holds the mutex across two calls.  So one store method call is  *)
(* one step here, and a handler is a short sequence of steps that other    *)
(* requests can run between.                                               *)
(*                                                                         *)
(* Each action names the code it stands for.  When that code changes,      *)
(* change the action to match before trusting a result.                    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Families,      \* logins: AuthRequest.family, set once in authorize.rs
    Requests,      \* concurrent /token requests, each runs once
    EnableSts,     \* TRUE when started with --enable-sts (token exchange)
    Mutant         \* FALSE is the code today.  TRUE removes the family check in
                   \* tokens.rs issue (families.get_mut(...).ok_or(Revoked)), so
                   \* tokens are stored for a family a replay already revoked,
                   \* as the code before 903fa28 did.

VARIABLES
    refresh,       \* Inner.refresh: live refresh tokens
    access,        \* Inner.access: live access tokens
    used,          \* Inner.used_refresh: redeemed refresh tokens, kept to tell a replay
    families,      \* Inner.families: logins whose record is still in the store
    pc,            \* where each request is in its handler
    held,          \* the family a request carries between store calls (its AuthRequest)
    nextId,        \* stands for random_hex: every new token is distinct
    issuedRefresh, \* every refresh token ever handed out; a client or a thief can present any
    detected,      \* history: families for which a replay was detected
    redeemed       \* history: how many times each refresh token was accepted

vars == <<refresh, access, used, families, pc, held, nextId, issuedRefresh, detected, redeemed>>

\* A token is <<family, serial>>.  The store finds the family through the
\* AuthRequest stored under the token string.
Fam(t) == t[1]
Live == refresh \cup access
NoFamily == "none"

MaxId == 1 + 2 * Cardinality(Requests)
Tokens == Families \X (0..MaxId)

TypeOK ==
    /\ refresh \subseteq Tokens
    /\ access \subseteq Tokens
    /\ used \subseteq Tokens
    /\ families \subseteq Families
    /\ pc \in [Requests -> {"idle", "took", "exchanging", "done"}]
    /\ held \in [Requests -> Families \cup {NoFamily}]
    /\ nextId \in 1..(MaxId + 1)
    /\ issuedRefresh \subseteq Tokens
    /\ detected \subseteq Families
    /\ redeemed \in [Tokens -> Nat]

\* Start right after one completed login per family: put_code stored the
\* family record, and issue_tokens has stored one access token and one
\* refresh token (tokens.rs put_code, token.rs issue_tokens).
Init ==
    /\ families = Families
    /\ refresh = {<<f, 0>> : f \in Families}
    /\ access = {<<f, 1>> : f \in Families}
    /\ used = {}
    /\ pc = [r \in Requests |-> "idle"]
    /\ held = [r \in Requests |-> NoFamily]
    /\ nextId = 2
    /\ issuedRefresh = refresh
    /\ detected = {}
    /\ redeemed = [t \in Tokens |-> 0]

(***************************************************************************)
(* refresh_token grant: token.rs refresh_token_grant                       *)
(***************************************************************************)

\* tokens.rs take_refresh, the Some(ar) arm: the token is live.  It is
\* removed, a tombstone is kept, and the request goes on with its family.
RedeemRefresh(r, t) ==
    /\ pc[r] = "idle"
    /\ t \in issuedRefresh
    /\ t \in refresh
    /\ refresh' = refresh \ {t}
    /\ used' = used \cup {t}
    /\ pc' = [pc EXCEPT ![r] = "took"]
    /\ held' = [held EXCEPT ![r] = Fam(t)]
    /\ redeemed' = [redeemed EXCEPT ![t] = @ + 1]
    /\ UNCHANGED <<access, families, nextId, issuedRefresh, detected>>

\* tokens.rs take_refresh, the None arm with a tombstone: a replay.  The
\* tombstone is removed and revoke_family_locked drops the family record
\* and every token of the family, all under the same lock.  The request ends with invalid_grant.
ReplayDetected(r, t) ==
    /\ pc[r] = "idle"
    /\ t \in issuedRefresh
    /\ t \notin refresh
    /\ t \in used
    /\ used' = used \ {t}
    /\ families' = families \ {Fam(t)}
    /\ refresh' = {x \in refresh : Fam(x) # Fam(t)}
    /\ access' = {x \in access : Fam(x) # Fam(t)}
    /\ detected' = detected \cup {Fam(t)}
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<held, nextId, issuedRefresh, redeemed>>

\* tokens.rs take_refresh, the None arm without a tombstone: unknown token.
RejectUnknown(r, t) ==
    /\ pc[r] = "idle"
    /\ t \in issuedRefresh
    /\ t \notin refresh
    /\ t \notin used
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<refresh, access, used, families, held, nextId, issuedRefresh, detected, redeemed>>

\* token.rs refresh_token_grant between take_refresh and issue_tokens: the
\* client secret is wrong, the user is gone from the tailnet, or the scope or
\* resource is refused.  Nothing is stored.  The refresh token stays spent.
RefreshRefused(r) ==
    /\ pc[r] = "took"
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<refresh, access, used, families, held, nextId, issuedRefresh, detected, redeemed>>

\* tokens.rs issue: under one lock, look up the family record and store the
\* tokens.  The record is gone after a replay, so the call fails with
\* Revoked and nothing is stored.  Mutant = TRUE skips that lookup.
MayIssue(f) == Mutant \/ f \in families

\* token.rs issue_tokens: state.tokens.issue((access, ar), Some((refresh, rt))).
\* On Ok the response hands both tokens to the caller.  On Err(Revoked) the
\* request ends with invalid_grant.
IssueRefresh(r) ==
    /\ pc[r] = "took"
    /\ IF MayIssue(held[r])
          THEN /\ access' = access \cup {<<held[r], nextId>>}
               /\ refresh' = refresh \cup {<<held[r], nextId + 1>>}
               /\ issuedRefresh' = issuedRefresh \cup {<<held[r], nextId + 1>>}
               /\ nextId' = nextId + 2
          ELSE UNCHANGED <<access, refresh, issuedRefresh, nextId>>
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<used, families, held, detected, redeemed>>

(***************************************************************************)
(* token exchange grant: token.rs token_exchange (needs --enable-sts)      *)
(***************************************************************************)

\* tokens.rs get_access on the subject token: it is live, and the request
\* goes on with its family.
ExchangeRead(r, a) ==
    /\ EnableSts
    /\ pc[r] = "idle"
    /\ a \in access
    /\ pc' = [pc EXCEPT ![r] = "exchanging"]
    /\ held' = [held EXCEPT ![r] = Fam(a)]
    /\ UNCHANGED <<refresh, access, used, families, nextId, issuedRefresh, detected, redeemed>>

\* token.rs token_exchange between get_access and issue: refused.
ExchangeRefused(r) ==
    /\ pc[r] = "exchanging"
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<refresh, access, used, families, held, nextId, issuedRefresh, detected, redeemed>>

\* token.rs token_exchange: state.tokens.issue((new_token, new_ar), None)
\* with family: subject.family.  On Err(Revoked) the request ends with
\* invalid_grant.
IssueExchange(r) ==
    /\ pc[r] = "exchanging"
    /\ IF MayIssue(held[r])
          THEN /\ access' = access \cup {<<held[r], nextId>>}
               /\ nextId' = nextId + 1
          ELSE UNCHANGED <<access, nextId>>
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<refresh, used, families, held, issuedRefresh, detected, redeemed>>

\* Every request has finished.  Not a code step: it keeps the end state from
\* counting as a deadlock.
AllDone ==
    /\ \A r \in Requests : pc[r] = "done"
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Requests, t \in Tokens : RedeemRefresh(r, t)
    \/ \E r \in Requests, t \in Tokens : ReplayDetected(r, t)
    \/ \E r \in Requests, t \in Tokens : RejectUnknown(r, t)
    \/ \E r \in Requests : RefreshRefused(r)
    \/ \E r \in Requests : IssueRefresh(r)
    \/ \E r \in Requests, a \in Tokens : ExchangeRead(r, a)
    \/ \E r \in Requests : ExchangeRefused(r)
    \/ \E r \in Requests : IssueExchange(r)
    \/ AllDone

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* The rules                                                               *)
(***************************************************************************)

\* A refresh token is accepted at most once.
SingleUse == \A t \in Tokens : redeemed[t] <= 1

\* The step that detects a replay leaves no token of that family in the store.
ReplayRevokesFamilyNow ==
    [][\A f \in Families :
          (f \in detected' /\ f \notin detected) => (\A t \in Live' : Fam(t) # f)]_vars

\* A live token leaves the store only when it is redeemed itself or when a
\* replay in its own family is detected in that step.  A replay in one login
\* never logs out another.
OtherFamiliesUntouched ==
    [][\A t \in Live :
          t \notin Live' => (redeemed'[t] > redeemed[t] \/ (Fam(t) \in detected' /\ Fam(t) \notin detected))]_vars

\* THE PROMISE: once a replay has been detected for a login, no token of
\* that login is usable, now or later.
RevocationIsFinal == \A t \in Live : Fam(t) \notin detected

=============================================================================
