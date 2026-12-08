----------------------------- MODULE ServeLink -----------------------------
(***************************************************************************)
(* How tsidp tracks tailscaled, writes the `tailscale serve` config and    *)
(* reports readiness.                                                      *)
(*                                                                         *)
(* The model is link_task in src/server/mod.rs: one task that loops        *)
(* poll_link_once -> sleep, where poll_link_once awaits LocalAPI status,   *)
(* then (inside ensure_serve_config) awaits GET serve-config, then awaits  *)
(* POST serve-config with If-Match.  Each of those three LocalAPI calls is *)
(* an await, so tailscaled and other serve-config writers can act between  *)
(* them.  The code between two awaits takes the link and issuer locks     *)
(* briefly and never across an await, so it is folded into the step that  *)
(* ends at the preceding await.  The sleep changes no state and is not a   *)
(* step.  /readyz (admin.rs readyz) only reads state, so it is the state   *)
(* function `Ready`, observable in every state.                            *)
(*                                                                         *)
(* tailscaled is the environment: it goes up and down, its DNS name can    *)
(* change, other writers (the operator, containerboot TS_SERVE_CONFIG)     *)
(* change the serve config, and any LocalAPI call can fail.                *)
(*                                                                         *)
(* link_task never ends (only shutdown stops it), so there is no end state *)
(* and no AllDone action: a link step is always enabled.                   *)
(*                                                                         *)
(* Whether tailscaled sends an ETag on GET serve-config is fixed per run   *)
(* but not known to tsidp, so Init picks it (etagSent) and one run checks  *)
(* both kinds of tailscaled.                                               *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Hosts,          \* DNS names tailscaled may report
    Writers,        \* other serve-config writers
    MaxOther,       \* bound on other writers' writes
    IssuerUrl,      \* TRUE: started with --issuer-url (issuer set in AppState::build)
    DevIdentity,    \* TRUE: started with a dev identity (AppState::ready bypasses link.running)
    Mutant          \* FALSE is the code today.  TRUE removes the two checks of
                    \* 4194268 in ensure_serve_config: it returns early once
                    \* serve_config is Ok (no recheck on later passes), and it
                    \* writes without If-Match when the GET reply has no ETag,
                    \* as the code before 4194268 did.

NoIssuer == "none"
NoEtag == 0          \* versions start at 1, so 0 stands for "no ETag"

VARIABLES
    tsRunning,      \* env: tailscaled BackendState = Running
    dnsName,        \* env: Self.DNSName tailscaled reports
    cfg,            \* env: tailscaled's serve config: [mine: tsidp's handler present, others: entries of other writers]
    ver,            \* env: version of cfg; its ETag
    otherWrites,    \* env: writes done by other writers (bounded)
    issuer,         \* AppState.issuer
    linkRunning,    \* AppState.link.running
    serveRec,       \* AppState.link.serve_config: "none" | "ok" | "err"
    pc,             \* where link_task is: "status" | "get" | "set"
    snap,           \* the config ensure_serve_config read (`current`)
    etag,           \* the ETag it read, or NoEtag
    seenSince,      \* history: a status reply arrived since tailscaled last left Running
    clobbered,      \* history: tsidp wrote over a config other than the one it read
    etagSent        \* env, fixed: tailscaled's GET serve-config reply carries an ETag

vars == <<tsRunning, dnsName, cfg, ver, otherWrites, issuer, linkRunning,
          serveRec, pc, snap, etag, seenSince, clobbered, etagSent>>

Configs == [mine : BOOLEAN, others : SUBSET Writers]

TypeOK ==
    /\ tsRunning \in BOOLEAN
    /\ dnsName \in Hosts
    /\ cfg \in Configs
    /\ ver \in Nat
    /\ otherWrites \in 0..MaxOther
    /\ issuer \in Hosts \cup {"flag", NoIssuer}
    /\ linkRunning \in BOOLEAN
    /\ serveRec \in {"none", "ok", "err"}
    /\ pc \in {"status", "get", "set"}
    /\ snap \in Configs
    /\ etag \in Nat
    /\ seenSince \in BOOLEAN
    /\ clobbered \in BOOLEAN
    /\ etagSent \in BOOLEAN

\* mod.rs AppState::ready, read by admin.rs readyz.
Ready == issuer # NoIssuer /\ (DevIdentity \/ linkRunning)

\* AppState::build: issuer comes from --issuer-url or stays None;
\* link is LinkStatus::default().  run spawns link_task.
Init ==
    /\ tsRunning \in BOOLEAN
    /\ dnsName \in Hosts
    /\ cfg \in [mine : {FALSE}, others : SUBSET Writers]
    /\ ver = 1
    /\ otherWrites = 0
    /\ issuer = IF IssuerUrl THEN "flag" ELSE NoIssuer
    /\ linkRunning = FALSE
    /\ serveRec = "none"
    /\ pc = "status"
    /\ snap = cfg
    /\ etag = NoEtag
    /\ seenSince = TRUE
    /\ clobbered = FALSE
    /\ etagSent \in BOOLEAN

(***************************************************************************)
(* Environment: tailscaled and other writers                               *)
(***************************************************************************)

EnvUp ==
    /\ ~tsRunning
    /\ tsRunning' = TRUE
    /\ UNCHANGED <<dnsName, cfg, ver, otherWrites, issuer, linkRunning, serveRec, pc, snap, etag, seenSince, clobbered, etagSent>>

EnvDown ==
    /\ tsRunning
    /\ tsRunning' = FALSE
    /\ seenSince' = FALSE
    /\ UNCHANGED <<dnsName, cfg, ver, otherWrites, issuer, linkRunning, serveRec, pc, snap, etag, clobbered, etagSent>>

\* The node is renamed (MagicDNS name changes).
EnvRename(h) ==
    /\ dnsName # h
    /\ dnsName' = h
    /\ UNCHANGED <<tsRunning, cfg, ver, otherWrites, issuer, linkRunning, serveRec, pc, snap, etag, seenSince, clobbered, etagSent>>

\* Another writer replaces the serve config.  It adds its own entry and may
\* or may not keep tsidp's handler (containerboot with TS_SERVE_CONFIG
\* writes its file's config whole).
OtherWrite(w, keepMine) ==
    /\ otherWrites < MaxOther
    /\ cfg' = [mine |-> cfg.mine /\ keepMine, others |-> cfg.others \cup {w}]
    /\ ver' = ver + 1
    /\ otherWrites' = otherWrites + 1
    /\ UNCHANGED <<tsRunning, dnsName, issuer, linkRunning, serveRec, pc, snap, etag, seenSince, clobbered, etagSent>>

(***************************************************************************)
(* link_task: mod.rs link_task -> poll_link_once -> ensure_serve_config    *)
(***************************************************************************)

\* poll_link_once calls ensure_serve_config when Running and the issuer is
\* known (mod.rs 579-581); its synchronous guards (mod.rs 597-611) pass:
\* configure_serve is on, a LocalApi exists, an issuer exists.  The code
\* today reads the config on every such pass; the Mutant returns early once
\* serve_config is Ok.
WantsServe(running, iss) ==
    running /\ iss # NoIssuer /\ (Mutant => serveRec # "ok")

\* mod.rs poll_link_once, the Ok(st) arm: resolver.status() returned; the
\* link lock records running; if Running and no issuer yet, the issuer is
\* derived from the DNS name; then ensure_serve_config runs up to its first
\* await, or poll_link_once returns and link_task sleeps.
StatusOk ==
    /\ pc = "status"
    /\ LET iss == IF tsRunning /\ issuer = NoIssuer THEN dnsName ELSE issuer
       IN /\ linkRunning' = tsRunning
          /\ issuer' = iss
          /\ pc' = IF WantsServe(tsRunning, iss) THEN "get" ELSE "status"
    /\ seenSince' = TRUE
    /\ UNCHANGED <<tsRunning, dnsName, cfg, ver, otherWrites, serveRec, snap, etag, clobbered, etagSent>>

\* mod.rs poll_link_once, the Err(e) arm: tailscaled unreachable, failed or
\* timed out (localapi.rs request, 10 s): link.running = false.
StatusErr ==
    /\ pc = "status"
    /\ linkRunning' = FALSE
    /\ seenSince' = TRUE
    /\ UNCHANGED <<tsRunning, dnsName, cfg, ver, otherWrites, issuer, serveRec, pc, snap, etag, clobbered, etagSent>>

\* mod.rs ensure_serve_config 613-627: api.get_serve_config() (localapi.rs
\* get_serve_config) returned config and ETag.  desired_serve_config returns
\* None when tsidp's handler is already there: "already configured", Ok.
\* Otherwise, with no ETag in the reply, etag.ok_or_else fails the pass
\* without writing: serve_config = Err.  The Mutant goes on to write.
GetOk ==
    /\ pc = "get"
    /\ snap' = cfg
    /\ etag' = IF etagSent THEN ver ELSE NoEtag
    /\ IF cfg.mine
          THEN /\ serveRec' = "ok"
               /\ pc' = "status"
          ELSE IF ~etagSent /\ ~Mutant
          THEN /\ serveRec' = "err"
               /\ pc' = "status"
          ELSE /\ serveRec' = serveRec
               /\ pc' = "set"
    /\ UNCHANGED <<tsRunning, dnsName, cfg, ver, otherWrites, issuer, linkRunning, seenSince, clobbered, etagSent>>

\* mod.rs ensure_serve_config: get_serve_config failed; serve_config = Err.
GetErr ==
    /\ pc = "get"
    /\ serveRec' = "err"
    /\ pc' = "status"
    /\ UNCHANGED <<tsRunning, dnsName, cfg, ver, otherWrites, issuer, linkRunning, snap, etag, seenSince, clobbered, etagSent>>

\* tailscaled accepts the POST when there is no If-Match or it matches.
\* Today pc = "set" implies an ETag; only the Mutant posts without one.
Accepts == etag = NoEtag \/ etag = ver

\* tailscaled applies tsidp's write: desired_serve_config(current) is the
\* config tsidp read plus its own handler.
Apply ==
    /\ cfg' = [mine |-> TRUE, others |-> snap.others]
    /\ ver' = ver + 1
    /\ clobbered' = (clobbered \/ cfg # snap)

\* mod.rs ensure_serve_config 628: api.set_serve_config(&next, &etag)
\* (localapi.rs set_serve_config, If-Match: etag) returned 200;
\* serve_config = Ok.
SetOk ==
    /\ pc = "set"
    /\ Accepts
    /\ Apply
    /\ serveRec' = "ok"
    /\ pc' = "status"
    /\ UNCHANGED <<tsRunning, dnsName, otherWrites, issuer, linkRunning, snap, etag, seenSince, etagSent>>

\* set_serve_config: 412 Precondition Failed because the config changed
\* since the GET.  serve_config = Err; the next pass reads again.
SetConflict ==
    /\ pc = "set"
    /\ ~Accepts
    /\ serveRec' = "err"
    /\ pc' = "status"
    /\ UNCHANGED <<tsRunning, dnsName, cfg, ver, otherWrites, issuer, linkRunning, snap, etag, seenSince, clobbered, etagSent>>

\* set_serve_config: 403, connect error, or timeout before tailscaled
\* applied it.  serve_config = Err.
SetErr ==
    /\ pc = "set"
    /\ serveRec' = "err"
    /\ pc' = "status"
    /\ UNCHANGED <<tsRunning, dnsName, cfg, ver, otherWrites, issuer, linkRunning, snap, etag, seenSince, clobbered, etagSent>>

\* set_serve_config: tailscaled applied the write, but the reply was lost
\* or came after the 10 s timeout.  serve_config = Err.
SetAppliedButErr ==
    /\ pc = "set"
    /\ Accepts
    /\ Apply
    /\ serveRec' = "err"
    /\ pc' = "status"
    /\ UNCHANGED <<tsRunning, dnsName, otherWrites, issuer, linkRunning, snap, etag, seenSince, etagSent>>

LinkStep ==
    \/ StatusOk \/ StatusErr
    \/ GetOk \/ GetErr
    \/ SetOk \/ SetConflict \/ SetErr \/ SetAppliedButErr

EnvStep ==
    \/ EnvUp \/ EnvDown
    \/ \E h \in Hosts : EnvRename(h)
    \/ \E w \in Writers, k \in BOOLEAN : OtherWrite(w, k)

Next == LinkStep \/ EnvStep

\* tokio runs link_task: it keeps taking steps.  The environment owes nothing.
Spec == Init /\ [][Next]_vars /\ WF_vars(LinkStep)

(***************************************************************************)
(* The rules                                                               *)
(***************************************************************************)

\* The serve-config write is a compare-and-swap: tsidp never writes over a
\* serve config that changed after it read it.
NoClobber == ~clobbered

\* /readyz reports ready only when the issuer is known and the last status
\* reply said Running.
ReadyOnlyWhenSeenRunning == Ready => (issuer # NoIssuer /\ linkRunning)

\* /readyz is never stale by more than one pass of the link loop: if it says
\* ready while tailscaled is not Running, no status reply has arrived since
\* tailscaled left Running.
ReadyNotStale == (Ready /\ ~tsRunning) => ~seenSince

\* When tailscaled leaves Running and never comes back, /readyz becomes not
\* ready and stays not ready.
DownMeansNotReady == (<>[]~tsRunning) => <>[]~Ready

\* The issuer, once set, never changes while the process runs.
IssuerStable == [][issuer # NoIssuer => issuer' = issuer]_vars

\* A failed serve-config write does not stop the loop: after a failure the
\* link task polls tailscaled again and, whenever tailscaled is Running at
\* that poll, tries the write again.  It never gives up: the startup timeout
\* in link_task only logs, and a 403 is retried like any other error.  (If
\* every status call fails, the loop never gets to the write; then
\* link.running is false and /readyz says not ready.)
FailRetried == (serveRec = "err") ~> (pc = "get" \/ ~tsRunning \/ ~linkRunning)

\* A failed serve-config write never makes /readyz not ready: readiness does
\* not depend on the serve config.
ServeFailureKeepsServing == (issuer # NoIssuer /\ linkRunning) => Ready

\* When a pass of the link loop that saw tailscaled Running ends with
\* serve_config Ok, tsidp's handler is in tailscaled's serve config at the
\* end of that pass.  (Another writer may remove it later; the next such
\* pass reads the config again and either writes the handler back or
\* records an error, so it never ends Ok without the handler.)
PassEndsOk ==
    /\ LinkStep
    /\ pc' = "status"
    /\ linkRunning'
    /\ issuer' # NoIssuer
    /\ serveRec' = "ok"

ServeOkMeansInstalledAfterPass == [][PassEndsOk => cfg'.mine]_vars

=============================================================================
