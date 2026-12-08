------------------------------ MODULE KeyInit ------------------------------
(***************************************************************************)
(* How tsidp loads or creates its RS256 signing key at startup.            *)
(*                                                                         *)
(* The model is AppState::build and load_or_create_key in                  *)
(* src/server/mod.rs and the two StateStore backends they call: FileStore  *)
(* (src/store/file.rs) and KubeSecretStore (src/store/kube.rs).  Every     *)
(* .await on a file system call or an HTTP request to the API server is a  *)
(* point where the other process runs, so each such call is one step here. *)
(* SigningKey::generate is local work between two awaits and is one step.  *)
(*                                                                         *)
(* Two processes start against the same state: two replicas, or an old    *)
(* and a new pod that overlap.  Either may crash at any step and start     *)
(* again from the top, and a serving process may restart later.            *)
(*                                                                         *)
(* Each action names the code it stands for.  When that code changes,      *)
(* change the action to match before trusting a result.  The model         *)
(* describes commit d9ef5fd: put_new for a first key, and a refusal to    *)
(* start on a stored key that from_json rejects.                           *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Procs,         \* tsidp processes that share one state directory or Secret
    MaxCrashes,    \* how many times each process may crash and start again
    UnreadableAtStart, \* TRUE: oidc-key.json exists but fails from_json
                   \* (disk damage, an older format).  FALSE: a fresh install.
    Mutant         \* FALSE is the code today.  TRUE removes two checks, as the
                   \* code before b450a31 did: the put_new check (hard_link
                   \* fails on an existing file, PATCH carries the
                   \* resourceVersion), so the first key write overwrites with
                   \* put; and the refusal on an unreadable key (mod.rs:503),
                   \* so that key is replaced with a new one through put.

VARIABLES
    backend,       \* "file" (--state-backend file) or "kube" (kubernetes)
    secretExists,  \* kube: the Secret object exists.  Always TRUE for file.
    rv,            \* kube: the Secret's resourceVersion, bumped on each write
    stored,        \* the persisted oidc-key.json: NoKey, Unreadable, or a key id
    tmp,           \* file: each process's .oidc-key.json.tmp-<hex> file
    pc,            \* where each process is in startup
    mem,           \* the SigningKey a process holds in memory (and signs with)
    seen,          \* kube put_new: the resourceVersion of the last fetch
    attempts,      \* kube put_new: loop iterations started, at most 5
    nextKey,       \* stands for SigningKey::generate: every new key is distinct
    crashes,       \* crashes so far per process
    adoptOk        \* history: FALSE once a write landed on an existing key
                   \* and the writer kept its own key instead of that one

vars == <<backend, secretExists, rv, stored, tmp, pc, mem, seen, attempts,
          nextKey, crashes, adoptOk>>

\* Key ids are 1..MaxKey.  The markers are numbers outside that range so
\* that TLC compares like with like.
MaxKey == Cardinality(Procs) * (MaxCrashes + 1)   \* one generate per start
KeyIds == 1..MaxKey
NoKey == 0
NoTmp == 0
Partial == MaxKey + 1     \* a file whose write_all or sync_all has not finished
Unreadable == MaxKey + 2  \* a complete file that SigningKey::from_json rejects
PutNewAttempts == 5       \* kube.rs PUT_NEW_ATTEMPTS

PcValues == {"start", "ckCreate", "load", "gen",
             \* Mutant only: generate, then put over an unreadable key
             "genPut",
             \* put (Mutant only)
             "wtmpOpen", "wtmpSync", "rename",
             "putFetch", "putCreate", "patch",
             \* put_new
             "nWtmpOpen", "nWtmpSync", "link", "rmTmpWon", "rmTmpLost",
             "nFetch", "nCreate", "nPatch",
             \* put_new returned false
             "reload",
             \* "refused": the stored key is unreadable and the process exits
             \* without a write.  "failed": a startup error of any other kind.
             "serving", "refused", "failed"}

TypeOK ==
    /\ backend \in {"file", "kube"}
    /\ secretExists \in BOOLEAN
    /\ rv \in Nat
    /\ stored \in {NoKey, Unreadable} \cup KeyIds
    /\ tmp \in [Procs -> {NoTmp, Partial} \cup KeyIds]
    /\ pc \in [Procs -> PcValues]
    /\ mem \in [Procs -> {NoKey} \cup KeyIds]
    /\ seen \in [Procs -> Nat]
    /\ attempts \in [Procs -> 0..PutNewAttempts]
    /\ nextKey \in 1..(MaxKey + 1)
    /\ crashes \in [Procs -> 0..MaxCrashes]
    /\ adoptOk \in BOOLEAN

\* A fresh install (no state directory contents and no Secret), or, with
\* UnreadableAtStart, a store that holds a key file from_json rejects.
Init ==
    /\ backend \in {"file", "kube"}
    /\ secretExists = (backend = "file" \/ UnreadableAtStart)
    /\ rv = 0
    /\ stored = IF UnreadableAtStart THEN Unreadable ELSE NoKey
    /\ tmp = [p \in Procs |-> NoTmp]
    /\ pc = [p \in Procs |-> "start"]
    /\ mem = [p \in Procs |-> NoKey]
    /\ seen = [p \in Procs |-> 0]
    /\ attempts = [p \in Procs |-> 0]
    /\ nextKey = 1
    /\ crashes = [p \in Procs |-> 0]
    /\ adoptOk = TRUE

Goto(p, where) == pc' = [pc EXCEPT ![p] = where]

\* TRUE when a write of mem[p] lands on a persisted key that is not mem[p].
Overwrites(p) == stored \in KeyIds /\ stored # mem[p]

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
    /\ UNCHANGED <<backend, secretExists, rv, stored, tmp, mem, seen, attempts,
                   nextKey, crashes, adoptOk>>

\* kube.rs KubeSecretStore::create_empty: POST an empty Secret.  201 and
\* 409 Conflict (another process created it first) both return Ok.  Only
\* the 201 changes the Secret.
CreateEmptyAtStart(p) ==
    /\ pc[p] = "ckCreate"
    /\ secretExists' = TRUE
    /\ rv' = IF secretExists THEN rv ELSE rv + 1
    /\ Goto(p, "load")
    /\ UNCHANGED <<backend, stored, tmp, mem, seen, attempts, nextKey, crashes,
                   adoptOk>>

(***************************************************************************)
(* load_or_create_key: server/mod.rs:496-522                               *)
(***************************************************************************)

\* mod.rs:497 store.get(KEY_FILE): file.rs FileStore::get (tokio::fs::read)
\* or kube.rs KubeSecretStore::get (fetch, then data["oidc-key.json"]).
\* A readable key is used (mod.rs:499-502).  An unreadable one is an Err
\* (mod.rs:503-505): build fails and the process exits with the stored
\* bytes left as they are.  Mutant generates and puts instead.  No key goes
\* to the put_new path (mod.rs:508).
LoadKey(p) ==
    /\ pc[p] = "load"
    /\ CASE stored \in KeyIds ->
              /\ mem' = [mem EXCEPT ![p] = stored]
              /\ Goto(p, "serving")
         [] stored = Unreadable ->
              /\ Goto(p, IF Mutant THEN "genPut" ELSE "refused")
              /\ UNCHANGED mem
         [] stored = NoKey ->
              /\ Goto(p, "gen")
              /\ UNCHANGED mem
    /\ UNCHANGED <<backend, secretExists, rv, stored, tmp, seen, attempts,
                   nextKey, crashes, adoptOk>>

\* keys.rs SigningKey::generate at mod.rs:508.  Local work with no await.
\* Then mod.rs:509 store.put_new begins.  Mutant sends both "gen" and
\* "genPut" (the old unreadable-key branch) to store.put instead.
Generate(p) ==
    /\ pc[p] \in {"gen", "genPut"}
    /\ mem' = [mem EXCEPT ![p] = nextKey]
    /\ nextKey' = nextKey + 1
    /\ attempts' = [attempts EXCEPT ![p] = 0]
    /\ LET putNew == pc[p] = "gen" /\ ~Mutant
       IN Goto(p, CASE putNew /\ backend = "file" -> "nWtmpOpen"
                    [] putNew /\ backend = "kube" -> "nFetch"
                    [] backend = "file"           -> "wtmpOpen"
                    [] OTHER                      -> "putFetch")
    /\ UNCHANGED <<backend, secretExists, rv, stored, tmp, seen, crashes,
                   adoptOk>>

\* mod.rs:513-516: put_new returned false.  store.get(KEY_FILE), then
\* SigningKey::from_json.  No key is an Err (mod.rs:513-515), and so is an
\* unreadable key (mod.rs:516): build fails.
Reload(p) ==
    /\ pc[p] = "reload"
    /\ IF stored \in KeyIds
          THEN /\ mem' = [mem EXCEPT ![p] = stored]
               /\ Goto(p, "serving")
          ELSE /\ Goto(p, "failed")
               /\ UNCHANGED mem
    /\ UNCHANGED <<backend, secretExists, rv, stored, tmp, seen, attempts,
                   nextKey, crashes, adoptOk>>

(***************************************************************************)
(* store.put(KEY_FILE, ...) on the file backend: file.rs:35 FileStore::put  *)
(* load_or_create_key no longer calls put.  Only Mutant reaches these.     *)
(***************************************************************************)

\* file.rs:40 write_private: open the temp file (create, truncate) and
\* write_all.  The temp file name has a random suffix, so the two processes
\* never share one.
WriteTmp(p) ==
    /\ pc[p] = "wtmpOpen"
    /\ tmp' = [tmp EXCEPT ![p] = Partial]
    /\ Goto(p, "wtmpSync")
    /\ UNCHANGED <<backend, secretExists, rv, stored, mem, seen, attempts,
                   nextKey, crashes, adoptOk>>

\* file.rs:102 write_private: sync_all.  The temp file now holds the key.
SyncTmp(p) ==
    /\ pc[p] = "wtmpSync"
    /\ tmp' = [tmp EXCEPT ![p] = mem[p]]
    /\ Goto(p, "rename")
    /\ UNCHANGED <<backend, secretExists, rv, stored, mem, seen, attempts,
                   nextKey, crashes, adoptOk>>

\* file.rs:43 tokio::fs::rename(tmp, oidc-key.json).  Atomic, and it
\* replaces whatever oidc-key.json holds.
RenameTmp(p) ==
    /\ pc[p] = "rename"
    /\ stored' = tmp[p]
    /\ tmp' = [tmp EXCEPT ![p] = NoTmp]
    /\ adoptOk' = (adoptOk /\ ~Overwrites(p))
    /\ Goto(p, "serving")
    /\ UNCHANGED <<backend, secretExists, rv, mem, seen, attempts, nextKey,
                   crashes>>

(***************************************************************************)
(* store.put(KEY_FILE, ...) on the kube backend: kube.rs KubeSecretStore::put *)
(* Only Mutant reaches these.                                              *)
(***************************************************************************)

\* kube.rs KubeSecretStore::put: self.fetch().
PutFetch(p) ==
    /\ pc[p] = "putFetch"
    /\ Goto(p, IF secretExists THEN "patch" ELSE "putCreate")
    /\ UNCHANGED <<backend, secretExists, rv, stored, tmp, mem, seen, attempts,
                   nextKey, crashes, adoptOk>>

\* kube.rs KubeSecretStore::put: create_empty().  409 returns Ok.
PutCreate(p) ==
    /\ pc[p] = "putCreate"
    /\ secretExists' = TRUE
    /\ rv' = IF secretExists THEN rv ELSE rv + 1
    /\ Goto(p, "patch")
    /\ UNCHANGED <<backend, stored, tmp, mem, seen, attempts, nextKey, crashes,
                   adoptOk>>

\* kube.rs KubeSecretStore::put: PATCH with application/merge-patch+json
\* and no resourceVersion.  The API server applies it whatever the Secret
\* holds, so it replaces an existing oidc-key.json.  On a missing Secret it
\* gets 404, put returns Err and build fails.
Patch(p) ==
    /\ pc[p] = "patch"
    /\ IF secretExists
          THEN /\ stored' = mem[p]
               /\ rv' = rv + 1
               /\ adoptOk' = (adoptOk /\ ~Overwrites(p))
               /\ Goto(p, "serving")
          ELSE /\ Goto(p, "failed")
               /\ UNCHANGED <<stored, rv, adoptOk>>
    /\ UNCHANGED <<backend, secretExists, tmp, mem, seen, attempts, nextKey,
                   crashes>>

(***************************************************************************)
(* store.put_new(KEY_FILE, ...) on the file backend: file.rs:53            *)
(***************************************************************************)

\* file.rs:58 write_private: open the temp file and write_all.
NWriteTmp(p) ==
    /\ pc[p] = "nWtmpOpen"
    /\ tmp' = [tmp EXCEPT ![p] = Partial]
    /\ Goto(p, "nWtmpSync")
    /\ UNCHANGED <<backend, secretExists, rv, stored, mem, seen, attempts,
                   nextKey, crashes, adoptOk>>

\* file.rs:102 write_private: sync_all.
NSyncTmp(p) ==
    /\ pc[p] = "nWtmpSync"
    /\ tmp' = [tmp EXCEPT ![p] = mem[p]]
    /\ Goto(p, "link")
    /\ UNCHANGED <<backend, secretExists, rv, stored, mem, seen, attempts,
                   nextKey, crashes, adoptOk>>

\* file.rs:61 tokio::fs::hard_link(tmp, oidc-key.json).  Atomic.  It fails
\* with AlreadyExists when oidc-key.json exists, whatever it holds.
Link(p) ==
    /\ pc[p] = "link"
    /\ IF stored = NoKey
          THEN /\ stored' = tmp[p]
               /\ Goto(p, "rmTmpWon")
          ELSE /\ Goto(p, "rmTmpLost")
               /\ UNCHANGED stored
    /\ UNCHANGED <<backend, secretExists, rv, tmp, mem, seen, attempts,
                   nextKey, crashes, adoptOk>>

\* file.rs:62 remove_file(tmp), then return true (file.rs:64, mod.rs:511)
\* or false (file.rs:65, on to mod.rs:513).
RemoveTmp(p) ==
    /\ pc[p] \in {"rmTmpWon", "rmTmpLost"}
    /\ tmp' = [tmp EXCEPT ![p] = NoTmp]
    /\ Goto(p, IF pc[p] = "rmTmpWon" THEN "serving" ELSE "reload")
    /\ UNCHANGED <<backend, secretExists, rv, stored, mem, seen, attempts,
                   nextKey, crashes, adoptOk>>

(***************************************************************************)
(* store.put_new(KEY_FILE, ...) on the kube backend: kube.rs:193           *)
(***************************************************************************)

\* One pass of the loop at kube.rs:194 starts with kube.rs:195 self.fetch().
\* No Secret goes to create_empty.  A Secret whose data holds the key,
\* readable or not, returns false (kube.rs:202-203).  Otherwise remember
\* the resourceVersion (kube.rs:205).
NFetch(p) ==
    /\ pc[p] = "nFetch"
    /\ attempts' = [attempts EXCEPT ![p] = @ + 1]
    /\ CASE ~secretExists ->
              /\ Goto(p, "nCreate")
              /\ UNCHANGED seen
         [] stored # NoKey ->
              /\ Goto(p, "reload")
              /\ UNCHANGED seen
         [] OTHER ->
              /\ seen' = [seen EXCEPT ![p] = rv]
              /\ Goto(p, "nPatch")
    /\ UNCHANGED <<backend, secretExists, rv, stored, tmp, mem, nextKey,
                   crashes, adoptOk>>

\* After `continue`: the next pass, or kube.rs:231 Err after 5 passes.
Continue(p) == Goto(p, IF attempts[p] < PutNewAttempts THEN "nFetch" ELSE "failed")

\* kube.rs:198 create_empty(), then continue.  409 returns Ok.
NCreate(p) ==
    /\ pc[p] = "nCreate"
    /\ secretExists' = TRUE
    /\ rv' = IF secretExists THEN rv ELSE rv + 1
    /\ Continue(p)
    /\ UNCHANGED <<backend, stored, tmp, mem, seen, attempts, nextKey, crashes,
                   adoptOk>>

\* kube.rs:210-218 PATCH with metadata.resourceVersion.  The API server
\* applies it only when the Secret still has that version (kube.rs:219,
\* return true).  Otherwise 409 and continue (kube.rs:220).
NPatch(p) ==
    /\ pc[p] = "nPatch"
    /\ IF rv = seen[p]
          THEN /\ stored' = mem[p]
               /\ rv' = rv + 1
               /\ adoptOk' = (adoptOk /\ ~Overwrites(p))
               /\ Goto(p, "serving")
          ELSE /\ Continue(p)
               /\ UNCHANGED <<stored, rv, adoptOk>>
    /\ UNCHANGED <<backend, secretExists, tmp, mem, seen, attempts, nextKey,
                   crashes>>

(***************************************************************************)
(* Crash and restart                                                       *)
(***************************************************************************)

\* The process dies at any step (OOM kill, node loss, pod deletion) and its
\* container starts again from main.  Memory is lost.  A temp file it left
\* stays on disk and is never read.  A serving process restarting is the
\* "later restart" of the rules.  A process that failed or refused has
\* exited, so it does not crash.
Crash(p) ==
    /\ crashes[p] < MaxCrashes
    /\ pc[p] \notin {"failed", "refused"}
    /\ crashes' = [crashes EXCEPT ![p] = @ + 1]
    /\ mem' = [mem EXCEPT ![p] = NoKey]
    /\ Goto(p, "start")
    /\ UNCHANGED <<backend, secretExists, rv, stored, tmp, seen, attempts,
                   nextKey, adoptOk>>

\* Every process is serving, has refused or has failed.  Not a code step:
\* it keeps the end state from counting as a deadlock.
AllDone ==
    /\ \A p \in Procs : pc[p] \in {"serving", "refused", "failed"}
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Procs : CheckWritable(p)
    \/ \E p \in Procs : CreateEmptyAtStart(p)
    \/ \E p \in Procs : LoadKey(p)
    \/ \E p \in Procs : Generate(p)
    \/ \E p \in Procs : Reload(p)
    \/ \E p \in Procs : WriteTmp(p)
    \/ \E p \in Procs : SyncTmp(p)
    \/ \E p \in Procs : RenameTmp(p)
    \/ \E p \in Procs : PutFetch(p)
    \/ \E p \in Procs : PutCreate(p)
    \/ \E p \in Procs : Patch(p)
    \/ \E p \in Procs : NWriteTmp(p)
    \/ \E p \in Procs : NSyncTmp(p)
    \/ \E p \in Procs : Link(p)
    \/ \E p \in Procs : RemoveTmp(p)
    \/ \E p \in Procs : NFetch(p)
    \/ \E p \in Procs : NCreate(p)
    \/ \E p \in Procs : NPatch(p)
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
\* A refusal to start on an unreadable stored key ("refused") is not a
\* failure in this sense: it is the intended answer to that store.
NoStartupFailure == \A p \in Procs : pc[p] # "failed"

\* A serving process signs with the key that is in the store, so its peer
\* and its own next restart verify what it signs.
KeyAgreement == \A p \in Procs : pc[p] = "serving" => mem[p] = stored

\* Once a key is persisted it is never replaced.
KeyNeverReplaced == [][(stored \in KeyIds) => stored' = stored]_vars

\* A process whose write meets a key that is already persisted uses that
\* key, not its own.
ExistingKeyWins == adoptOk

\* While the store holds an unreadable key, that stored value never
\* changes and no process serves.
UnreadableNeverReplaced ==
    [][stored = Unreadable =>
         /\ stored' = Unreadable
         /\ \A p \in Procs : pc'[p] # "serving"]_vars

=============================================================================
