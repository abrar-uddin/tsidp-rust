------------------------------ MODULE KeyInit ------------------------------
(***************************************************************************)
(* How tsidp loads or creates its RS256 signing key at startup.            *)
(*                                                                         *)
(* The model is AppState::build and build_with in src/server/mod.rs and    *)
(* the two StateStore backends they call: FileStore (src/store/file.rs)    *)
(* and KubeSecretStore (src/store/kube.rs).  Every .await on a file system *)
(* call or an HTTP request to the API server is a point where the other    *)
(* process runs, so each such call is one step here.  SigningKey::generate *)
(* is local work between two awaits and is one step.                       *)
(*                                                                         *)
(* Two processes start against the same state: two replicas, or an old    *)
(* and a new pod that overlap.  Either may crash at any step and start     *)
(* again from the top, and a serving process may restart later.            *)
(*                                                                         *)
(* Each action names the code it stands for.  When that code changes,      *)
(* change the action to match before trusting a result.                    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Procs,         \* tsidp processes that share one state directory or Secret
    MaxCrashes     \* how many times each process may crash and start again

VARIABLES
    backend,       \* "file" (--state-backend file) or "kube" (kubernetes)
    secretExists,  \* kube: the Secret object exists.  Always TRUE for file.
    stored,        \* the persisted oidc-key.json: NoKey or the id of a complete key
    tmp,           \* file: each process's .oidc-key.json.tmp-<hex> file
    pc,            \* where each process is in startup
    mem,           \* the SigningKey a process holds in memory (and signs with)
    nextKey,       \* stands for SigningKey::generate: every new key is distinct
    crashes,       \* crashes so far per process
    adoptOk        \* history: FALSE once a write landed on an existing key
                   \* and the writer kept its own key instead of that one

vars == <<backend, secretExists, stored, tmp, pc, mem, nextKey, crashes, adoptOk>>

\* Key ids are 1..MaxKey.  The markers are numbers outside that range so
\* that TLC compares like with like.
MaxKey == Cardinality(Procs) * (MaxCrashes + 1)   \* one generate per start
KeyIds == 1..MaxKey
NoKey == 0
NoTmp == 0
Partial == MaxKey + 1  \* a file whose write_all or sync_all has not finished

PcValues == {"start", "ckCreate", "load", "gen",
             "wtmpOpen", "wtmpSync", "rename",
             "putFetch", "putCreate", "patch",
             "serving", "failed"}

TypeOK ==
    /\ backend \in {"file", "kube"}
    /\ secretExists \in BOOLEAN
    /\ stored \in {NoKey} \cup KeyIds \cup {Partial}
    /\ tmp \in [Procs -> {NoTmp, Partial} \cup KeyIds]
    /\ pc \in [Procs -> PcValues]
    /\ mem \in [Procs -> {NoKey} \cup KeyIds]
    /\ nextKey \in 1..(MaxKey + 1)
    /\ crashes \in [Procs -> 0..MaxCrashes]
    /\ adoptOk \in BOOLEAN

\* A fresh install: no state directory contents and no Secret.
Init ==
    /\ backend \in {"file", "kube"}
    /\ secretExists = (backend = "file")
    /\ stored = NoKey
    /\ tmp = [p \in Procs |-> NoTmp]
    /\ pc = [p \in Procs |-> "start"]
    /\ mem = [p \in Procs |-> NoKey]
    /\ nextKey = 1
    /\ crashes = [p \in Procs |-> 0]
    /\ adoptOk = TRUE

Goto(p, where) == pc' = [pc EXCEPT ![p] = where]

(***************************************************************************)
(* store.check_writable(): server/mod.rs AppState::build                   *)
(***************************************************************************)

\* file.rs FileStore::check_writable writes and removes a probe file.  It
\* never touches oidc-key.json, so it is no step here.
\* kube.rs KubeSecretStore::check_writable: self.fetch() (GET the Secret).
CheckWritable(p) ==
    /\ pc[p] = "start"
    /\ IF backend = "kube" /\ ~secretExists
          THEN Goto(p, "ckCreate")
          ELSE Goto(p, "load")
    /\ UNCHANGED <<backend, secretExists, stored, tmp, mem, nextKey, crashes, adoptOk>>

\* kube.rs KubeSecretStore::create_empty: POST an empty Secret.  201 and
\* 409 Conflict (another process created it first) both return Ok.
CreateEmptyAtStart(p) ==
    /\ pc[p] = "ckCreate"
    /\ secretExists' = TRUE
    /\ Goto(p, "load")
    /\ UNCHANGED <<backend, stored, tmp, mem, nextKey, crashes, adoptOk>>

(***************************************************************************)
(* store.get(KEY_FILE): server/mod.rs build_with, line 153                 *)
(***************************************************************************)

\* file.rs FileStore::get (tokio::fs::read), or kube.rs KubeSecretStore::get
\* (fetch, then data["oidc-key.json"]).  A complete key is loaded and used
\* (mod.rs:154-158).  No key, or an empty Secret, goes on to generate
\* (mod.rs:166).  A partial key would fail SigningKey::from_json and also
\* go on to generate (mod.rs:159-164).
LoadKey(p) ==
    /\ pc[p] = "load"
    /\ IF stored \in KeyIds
          THEN /\ mem' = [mem EXCEPT ![p] = stored]
               /\ Goto(p, "serving")
          ELSE /\ Goto(p, "gen")
               /\ UNCHANGED mem
    /\ UNCHANGED <<backend, secretExists, stored, tmp, nextKey, crashes, adoptOk>>

\* keys.rs SigningKey::generate, mod.rs:161 or mod.rs:167.  Local work with
\* no await, then store.put(KEY_FILE, ...) begins.
Generate(p) ==
    /\ pc[p] = "gen"
    /\ mem' = [mem EXCEPT ![p] = nextKey]
    /\ nextKey' = nextKey + 1
    /\ Goto(p, IF backend = "file" THEN "wtmpOpen" ELSE "putFetch")
    /\ UNCHANGED <<backend, secretExists, stored, tmp, crashes, adoptOk>>

(***************************************************************************)
(* store.put(KEY_FILE, ...) on the file backend: file.rs FileStore::put     *)
(***************************************************************************)

\* file.rs write_private: open the temp file (create, truncate) and
\* write_all.  The temp file name has a random suffix, so the two processes
\* never share one.
WriteTmp(p) ==
    /\ pc[p] = "wtmpOpen"
    /\ tmp' = [tmp EXCEPT ![p] = Partial]
    /\ Goto(p, "wtmpSync")
    /\ UNCHANGED <<backend, secretExists, stored, mem, nextKey, crashes, adoptOk>>

\* file.rs write_private: sync_all.  The temp file now holds the whole key.
SyncTmp(p) ==
    /\ pc[p] = "wtmpSync"
    /\ tmp' = [tmp EXCEPT ![p] = mem[p]]
    /\ Goto(p, "rename")
    /\ UNCHANGED <<backend, secretExists, stored, mem, nextKey, crashes, adoptOk>>

\* file.rs FileStore::put: tokio::fs::rename(tmp, oidc-key.json).  Atomic,
\* and it replaces whatever oidc-key.json holds.
RenameTmp(p) ==
    /\ pc[p] = "rename"
    /\ stored' = tmp[p]
    /\ tmp' = [tmp EXCEPT ![p] = NoTmp]
    /\ adoptOk' = (adoptOk /\ ~(stored \in KeyIds /\ stored # mem[p]))
    /\ Goto(p, "serving")
    /\ UNCHANGED <<backend, secretExists, mem, nextKey, crashes>>

(***************************************************************************)
(* store.put(KEY_FILE, ...) on the kube backend: kube.rs put               *)
(***************************************************************************)

\* kube.rs KubeSecretStore::put: self.fetch().
PutFetch(p) ==
    /\ pc[p] = "putFetch"
    /\ Goto(p, IF secretExists THEN "patch" ELSE "putCreate")
    /\ UNCHANGED <<backend, secretExists, stored, tmp, mem, nextKey, crashes, adoptOk>>

\* kube.rs KubeSecretStore::put: create_empty().  409 returns Ok.
PutCreate(p) ==
    /\ pc[p] = "putCreate"
    /\ secretExists' = TRUE
    /\ Goto(p, "patch")
    /\ UNCHANGED <<backend, stored, tmp, mem, nextKey, crashes, adoptOk>>

\* kube.rs KubeSecretStore::put: PATCH with application/merge-patch+json
\* and no resourceVersion.  The API server applies it whatever the Secret
\* holds, so it replaces an existing oidc-key.json.  On a missing Secret it
\* gets 404, put returns Err and build fails.
Patch(p) ==
    /\ pc[p] = "patch"
    /\ IF secretExists
          THEN /\ stored' = mem[p]
               /\ adoptOk' = (adoptOk /\ ~(stored \in KeyIds /\ stored # mem[p]))
               /\ Goto(p, "serving")
          ELSE /\ Goto(p, "failed")
               /\ UNCHANGED <<stored, adoptOk>>
    /\ UNCHANGED <<backend, secretExists, tmp, mem, nextKey, crashes>>

(***************************************************************************)
(* Crash and restart                                                       *)
(***************************************************************************)

\* The process dies at any step (OOM kill, node loss, pod deletion) and its
\* container starts again from main.  Memory is lost.  A temp file it left
\* stays on disk and is never read.  A serving process restarting is the
\* "later restart" of the rules.
Crash(p) ==
    /\ crashes[p] < MaxCrashes
    /\ pc[p] # "failed"
    /\ crashes' = [crashes EXCEPT ![p] = @ + 1]
    /\ mem' = [mem EXCEPT ![p] = NoKey]
    /\ Goto(p, "start")
    /\ UNCHANGED <<backend, secretExists, stored, tmp, nextKey, adoptOk>>

\* Every process is serving or has failed.  Not a code step: it keeps the
\* end state from counting as a deadlock.
AllDone ==
    /\ \A p \in Procs : pc[p] \in {"serving", "failed"}
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Procs : CheckWritable(p)
    \/ \E p \in Procs : CreateEmptyAtStart(p)
    \/ \E p \in Procs : LoadKey(p)
    \/ \E p \in Procs : Generate(p)
    \/ \E p \in Procs : WriteTmp(p)
    \/ \E p \in Procs : SyncTmp(p)
    \/ \E p \in Procs : RenameTmp(p)
    \/ \E p \in Procs : PutFetch(p)
    \/ \E p \in Procs : PutCreate(p)
    \/ \E p \in Procs : Patch(p)
    \/ \E p \in Procs : Crash(p)
    \/ AllDone

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* The rules                                                               *)
(***************************************************************************)

\* A crash at any step leaves either no key or a complete key in the store,
\* never a partial one.
NoPartialKey == stored \in {NoKey} \cup KeyIds

\* Startup never fails because the Secret is missing when the key is written.
NoStartupFailure == \A p \in Procs : pc[p] # "failed"

\* A serving process signs with the key that is in the store, so its peer
\* and its own next restart verify what it signs.
KeyAgreement == \A p \in Procs : pc[p] = "serving" => mem[p] = stored

\* Once a key is persisted it is never replaced.
KeyNeverReplaced == [][(stored \in KeyIds) => stored' = stored]_vars

\* A process whose write meets a key that is already persisted uses that
\* key, not its own.
ExistingKeyWins == adoptOk

=============================================================================
