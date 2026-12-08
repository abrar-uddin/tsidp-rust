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
    GuardIssue     \* FALSE is the code today.  TRUE is a PROPOSED fix that is
                   \* not in the code: the store remembers revoked families and
                   \* refuses to store a new token for one.

VARIABLES
    refresh,       \* Inner.refresh: live refresh tokens
    access,        \* Inner.access: live access tokens
    used,          \* Inner.used_refresh: redeemed refresh tokens, kept to tell a replay
    pc,            \* where each request is in its handler
    held,          \* the family a request carries between store calls (its AuthRequest)
    nextId,        \* stands for random_hex: every new token is distinct
    issuedRefresh, \* every refresh token ever handed out; a client or a thief can present any
    detected,      \* history: families for which a replay was detected
    redeemed       \* history: how many times each refresh token was accepted

vars == <<refresh, access, used, pc, held, nextId, issuedRefresh, detected, redeemed>>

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
    /\ pc \in [Requests -> {"idle", "took", "putAccess", "exchanging", "done"}]
    /\ held \in [Requests -> Families \cup {NoFamily}]
    /\ nextId \in 1..(MaxId + 1)
    /\ issuedRefresh \subseteq Tokens
    /\ detected \subseteq Families
    /\ redeemed \in [Tokens -> Nat]

\* Start right after one completed login per family: issue_tokens has stored
\* one access token and one refresh token (token.rs issue_tokens).
Init ==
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
    /\ UNCHANGED <<access, nextId, issuedRefresh, detected>>

\* tokens.rs take_refresh, the None arm with a tombstone: a replay.  The
\* tombstone is removed and revoke_family_locked drops the family, all under
\* the same lock.  The request ends with invalid_grant.
ReplayDetected(r, t) ==
    /\ pc[r] = "idle"
    /\ t \in issuedRefresh
    /\ t \notin refresh
    /\ t \in used
    /\ used' = used \ {t}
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
    /\ UNCHANGED <<refresh, access, used, held, nextId, issuedRefresh, detected, redeemed>>

\* token.rs refresh_token_grant between take_refresh and issue_tokens: the
\* client secret is wrong, the user is gone from the tailnet, or the scope or
\* resource is refused.  Nothing is stored.  The refresh token stays spent.
RefreshRefused(r) ==
    /\ pc[r] = "took"
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<refresh, access, used, held, nextId, issuedRefresh, detected, redeemed>>

\* The proposed guard.  With GuardIssue = FALSE it is always true: the code
\* stores the token whatever happened to the family meanwhile.
MayStore(f) == ~GuardIssue \/ f \notin detected

\* token.rs issue_tokens: state.tokens.put_access(...)
StoreAccess(r) ==
    /\ pc[r] = "took"
    /\ access' = IF MayStore(held[r]) THEN access \cup {<<held[r], nextId>>} ELSE access
    /\ nextId' = nextId + 1
    /\ pc' = [pc EXCEPT ![r] = "putAccess"]
    /\ UNCHANGED <<refresh, used, held, issuedRefresh, detected, redeemed>>

\* token.rs issue_tokens: state.tokens.put_refresh(...), then the response
\* hands both tokens to the caller.
StoreRefresh(r) ==
    /\ pc[r] = "putAccess"
    /\ IF MayStore(held[r])
          THEN /\ refresh' = refresh \cup {<<held[r], nextId>>}
               /\ issuedRefresh' = issuedRefresh \cup {<<held[r], nextId>>}
          ELSE UNCHANGED <<refresh, issuedRefresh>>
    /\ nextId' = nextId + 1
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<access, used, held, detected, redeemed>>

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
    /\ UNCHANGED <<refresh, access, used, nextId, issuedRefresh, detected, redeemed>>

\* token.rs token_exchange between get_access and put_access: refused.
ExchangeRefused(r) ==
    /\ pc[r] = "exchanging"
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<refresh, access, used, held, nextId, issuedRefresh, detected, redeemed>>

\* token.rs token_exchange: state.tokens.put_access(new_token, ...) with
\* family: subject.family.
ExchangeStore(r) ==
    /\ pc[r] = "exchanging"
    /\ access' = IF MayStore(held[r]) THEN access \cup {<<held[r], nextId>>} ELSE access
    /\ nextId' = nextId + 1
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<refresh, used, held, issuedRefresh, detected, redeemed>>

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
    \/ \E r \in Requests : StoreAccess(r)
    \/ \E r \in Requests : StoreRefresh(r)
    \/ \E r \in Requests, a \in Tokens : ExchangeRead(r, a)
    \/ \E r \in Requests : ExchangeRefused(r)
    \/ \E r \in Requests : ExchangeStore(r)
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
