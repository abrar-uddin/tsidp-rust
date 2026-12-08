---------------------------- MODULE ClientStore ----------------------------
(***************************************************************************)
(* The OIDC client registry in tsidp and its persistence.                  *)
(*                                                                         *)
(* The model is ClientRegistry in src/clients.rs, the StateStore backends  *)
(* in src/store/file.rs and src/store/kube.rs, and the admin handlers that *)
(* call insert, update and delete (src/server/registration.rs and          *)
(* src/server/ui.rs).                                                      *)
(*                                                                         *)
(* insert, update and delete each take the parking_lot write lock on the   *)
(* map, change it and drop the lock.  Then persist takes the read lock,    *)
(* clones the map and drops the lock.  Then it awaits store.put with no    *)
(* lock held.  So a request is three steps: mutate, snapshot, write, and   *)
(* other requests run between any two of them.  Nothing orders two puts.   *)
(*                                                                         *)
(* FileStore.put writes a temp file and renames it over the clients file;  *)
(* the rename is the one step that changes what is persisted, and the last *)
(* rename wins.  KubeSecretStore.put sends a merge patch that replaces the *)
(* whole clients key, with no resourceVersion; the last patch wins.  Both  *)
(* are modelled as one atomic Commit of the request's snapshot.            *)
(*                                                                         *)
(* Each action names the code it stands for.  When that code changes,      *)
(* change the action to match before trusting a result.                    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Requests,      \* concurrent admin requests, each runs once.  A create by
                   \* request r makes the client whose id is r (random_hex ids
                   \* are fresh, so two creates never share an id).
    Existing,      \* clients loaded from the backend at startup
    CanFail        \* TRUE: store.put can return an error

VARIABLES
    mem,           \* ClientRegistry.clients: id -> value, or Absent
    disk,          \* the clients file / the Secret key oidc-funnel-clients.json
    pc,            \* where each request is
    snap,          \* the clone persist took under the read lock
    op,            \* what each request does
    createdAck,    \* history: ids whose create returned success to the admin
    deletedAck,    \* history: ids whose delete returned success to the admin
    removed,       \* history: ids that some delete took out of memory
    failed         \* history: requests whose store.put returned an error

vars == <<mem, disk, pc, snap, op, createdAck, deletedAck, removed, failed>>

Absent == "absent"
Ids == Existing \cup Requests
\* "v0" is a value from startup or a create; an update by request r writes r.
Vals == {"v0"} \cup Requests
Map == [Ids -> Vals \cup {Absent}]
NoOp == <<"none", "none">>
Ops == {NoOp} \cup ({"create", "update", "delete"} \X Ids)

TypeOK ==
    /\ mem \in Map
    /\ disk \in Map
    /\ pc \in [Requests -> {"idle", "mutated", "snapped", "done", "failed"}]
    /\ snap \in [Requests -> Map \cup {NoOp}]
    /\ op \in [Requests -> Ops]
    /\ createdAck \subseteq Ids
    /\ deletedAck \subseteq Ids
    /\ removed \subseteq Ids
    /\ failed \subseteq Requests

\* main.rs runs ClientRegistry::load before serving: memory equals the file.
Init ==
    /\ mem = [id \in Ids |-> IF id \in Existing THEN "v0" ELSE Absent]
    /\ disk = mem
    /\ pc = [r \in Requests |-> "idle"]
    /\ snap = [r \in Requests |-> NoOp]
    /\ op = [r \in Requests |-> NoOp]
    /\ createdAck = {}
    /\ deletedAck = {}
    /\ removed = {}
    /\ failed = {}

(***************************************************************************)
(* Step 1: change memory under the write lock                              *)
(***************************************************************************)

\* clients.rs ClientRegistry::insert line 262, called from
\* registration.rs register (DCR) and clients_new, and ui.rs new_client.
MutateCreate(r) ==
    /\ pc[r] = "idle"
    /\ mem' = [mem EXCEPT ![r] = "v0"]
    /\ op' = [op EXCEPT ![r] = <<"create", r>>]
    /\ pc' = [pc EXCEPT ![r] = "mutated"]
    /\ UNCHANGED <<disk, snap, createdAck, deletedAck, removed, failed>>

\* clients.rs ClientRegistry::update lines 269-273, called from
\* registration.rs client_rotate_secret and ui.rs edit_client (save,
\* regenerate_secret).  The client is present: f changes it.
MutateUpdate(r, id) ==
    /\ pc[r] = "idle"
    /\ mem[id] # Absent
    /\ mem' = [mem EXCEPT ![id] = r]
    /\ op' = [op EXCEPT ![r] = <<"update", id>>]
    /\ pc' = [pc EXCEPT ![r] = "mutated"]
    /\ UNCHANGED <<disk, snap, createdAck, deletedAck, removed, failed>>

\* clients.rs ClientRegistry::delete line 280, called from
\* registration.rs client_by_id (DELETE) and ui.rs edit_client (delete).
MutateDelete(r, id) ==
    /\ pc[r] = "idle"
    /\ mem[id] # Absent
    /\ mem' = [mem EXCEPT ![id] = Absent]
    /\ removed' = removed \cup {id}
    /\ op' = [op EXCEPT ![r] = <<"delete", id>>]
    /\ pc' = [pc EXCEPT ![r] = "mutated"]
    /\ UNCHANGED <<disk, snap, createdAck, deletedAck, failed>>

\* clients.rs update line 270 / delete line 280 (or the handler's earlier
\* clients.get): the client is gone.  Returns not found or Ok(false) with
\* no persist.
MissingClient(r, id) ==
    /\ pc[r] = "idle"
    /\ mem[id] = Absent
    /\ op' = [op EXCEPT ![r] = <<"update", id>>]
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<mem, disk, snap, createdAck, deletedAck, removed, failed>>

(***************************************************************************)
(* Step 2: persist clones the map under the read lock                      *)
(***************************************************************************)

\* clients.rs ClientRegistry::persist line 234.
Snapshot(r) ==
    /\ pc[r] = "mutated"
    /\ snap' = [snap EXCEPT ![r] = mem]
    /\ pc' = [pc EXCEPT ![r] = "snapped"]
    /\ UNCHANGED <<mem, disk, op, createdAck, deletedAck, removed, failed>>

(***************************************************************************)
(* Step 3: store.put(...).await with no lock held (clients.rs line 240)    *)
(***************************************************************************)

Ack(r) ==
    /\ createdAck' = IF op[r][1] = "create" THEN createdAck \cup {op[r][2]} ELSE createdAck
    /\ deletedAck' = IF op[r][1] = "delete" THEN deletedAck \cup {op[r][2]} ELSE deletedAck

\* file.rs FileStore::put line 43 (rename) or kube.rs KubeSecretStore::put
\* line 171 (PATCH) succeeds.  The handler returns success.
Commit(r) ==
    /\ pc[r] = "snapped"
    /\ disk' = snap[r]
    /\ Ack(r)
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<mem, snap, op, removed, failed>>

\* file.rs FileStore::put lines 40-49 or kube.rs KubeSecretStore::put
\* lines 167-186 returns an error before the commit.  Memory is not rolled
\* back.  The handler reports failure.
WriteFails(r) ==
    /\ CanFail
    /\ pc[r] = "snapped"
    /\ failed' = failed \cup {r}
    /\ pc' = [pc EXCEPT ![r] = "failed"]
    /\ UNCHANGED <<mem, disk, snap, op, createdAck, deletedAck, removed>>

\* kube.rs KubeSecretStore::put line 178: the PATCH reached the API server
\* but the response was lost (reqwest timeout).  Persisted, reported failed.
CommitUnacked(r) ==
    /\ CanFail
    /\ pc[r] = "snapped"
    /\ disk' = snap[r]
    /\ failed' = failed \cup {r}
    /\ pc' = [pc EXCEPT ![r] = "failed"]
    /\ UNCHANGED <<mem, snap, op, createdAck, deletedAck, removed>>

Finished(r) == pc[r] \in {"done", "failed"}

\* Every request has finished.  Not a code step: it keeps the end state from
\* counting as a deadlock.
AllDone ==
    /\ \A r \in Requests : Finished(r)
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Requests : MutateCreate(r)
    \/ \E r \in Requests, id \in Ids : MutateUpdate(r, id)
    \/ \E r \in Requests, id \in Ids : MutateDelete(r, id)
    \/ \E r \in Requests, id \in Ids : MissingClient(r, id)
    \/ \E r \in Requests : Snapshot(r)
    \/ \E r \in Requests : Commit(r)
    \/ \E r \in Requests : WriteFails(r)
    \/ \E r \in Requests : CommitUnacked(r)
    \/ AllDone

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* The rules                                                               *)
(***************************************************************************)

\* No request is between its mutate and its backend write.
Quiet == \A r \in Requests : pc[r] \in {"idle", "done", "failed"}

\* A client whose delete returned success is gone from memory and stays gone.
DeletedGoneFromMemory == \A id \in deletedAck : mem[id] = Absent

\* A client whose create returned success stays in memory until deleted.
CreatesSurviveInMemory == \A id \in createdAck \ removed : mem[id] # Absent

\* Once every write has finished and none failed, the persisted clients
\* equal the in-memory clients (no lost update between two admin requests).
NoLostUpdate == (Quiet /\ failed = {}) => disk = mem

\* Once every write has finished, even one that failed, the persisted
\* clients equal the in-memory clients.
FailedWriteKeepsSync == Quiet => disk = mem

\* A client whose delete returned success is never in the persisted state
\* again, so a restart cannot bring it back.
DeletedNeverReturns == \A id \in deletedAck : disk[id] = Absent

\* A client whose create returned success is persisted until it is deleted,
\* so two concurrent creates both survive a restart.
BothCreatesSurvive == \A id \in createdAck \ removed : disk[id] # Absent

=============================================================================
