---------------------------- MODULE ClientStore ----------------------------
(***************************************************************************)
(* The OIDC client registry in tsidp and its persistence.                  *)
(*                                                                         *)
(* The model is ClientRegistry in src/clients.rs, the StateStore backends  *)
(* in src/store/file.rs and src/store/kube.rs, and the admin handlers that *)
(* call insert, update and delete (src/server/registration.rs and          *)
(* src/server/ui.rs).                                                      *)
(*                                                                         *)
(* Since 1ed237b, insert, update and delete all go through commit.  commit *)
(* takes the async writes lock and holds it to the end.  Under it, it      *)
(* clones the map and applies the change to the clone, awaits store.put    *)
(* with the clone, and only after put succeeds replaces the map in memory. *)
(* Other requests run at the put await, but none can write: they wait on   *)
(* the writes lock.  So a request is three steps: begin (lock, clone,      *)
(* change), the backend write, and apply (memory, unlock, reply).          *)
(*                                                                         *)
(* Since d9ef5fd, when store.put returns an error, commit calls resync     *)
(* with the writes lock still held.  resync awaits store.get of the        *)
(* clients key.  If the read works, memory becomes the stored map.  If it  *)
(* fails, memory stays as it was and a warning is logged.  So a failed     *)
(* request is: begin, the failed write, then the resync read.              *)
(*                                                                         *)
(* Mutant = TRUE is the code before 1ed237b: no writes lock, memory is     *)
(* changed first under the map lock, then persist clones the map, then     *)
(* store.put runs with no lock held, and a failed put has no resync.       *)
(*                                                                         *)
(* FileStore.put writes a temp file and renames it over the clients file;  *)
(* the rename is the one step that changes what is persisted.             *)
(* KubeSecretStore.put sends a merge patch that replaces the whole clients *)
(* key.  Both are modelled as one atomic write of the request's map.      *)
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
    CanFail,       \* TRUE: store.put can return an error before it writes
    LostReply,     \* TRUE: store.put can write and still return an error
                   \* (the PATCH lands, the reply times out)
    ReadCanFail,   \* TRUE: the store.get in resync can return an error
    Mutant        \* FALSE is the code today.  TRUE removes the writes lock
                   \* in commit and changes memory before the backend write,
                   \* as the code before 1ed237b did.  It has no resync.

VARIABLES
    mem,           \* ClientRegistry.clients: id -> value, or Absent
    disk,          \* the clients file / the Secret key oidc-funnel-clients.json
    lock,          \* ClientRegistry.writes: the request that holds it, or None
    pc,            \* where each request is
    snap,          \* the map this request will write (commit's next, or the
                   \* clone persist took in the old code)
    op,            \* what each request does
    createdAck,    \* history: ids whose create returned success to the admin
    deletedAck,    \* history: ids whose delete returned success to the admin
    removed,       \* history: ids that some delete took out of memory or out
                   \* of the backend
    failed         \* history: requests whose store.put returned an error

vars == <<mem, disk, lock, pc, snap, op, createdAck, deletedAck, removed, failed>>

Absent == "absent"
None == "none"
Ids == Existing \cup Requests
\* "v0" is a value from startup or a create; an update by request r writes r.
Vals == {"v0"} \cup Requests
Map == [Ids -> Vals \cup {Absent}]
NoOp == <<"none", "none">>
Ops == {NoOp} \cup ({"create", "update", "delete"} \X Ids)

TypeOK ==
    /\ mem \in Map
    /\ disk \in Map
    /\ lock \in Requests \cup {None}
    /\ pc \in [Requests -> {"idle", "mutated", "snapped", "written", "resync", "done", "failed"}]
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
    /\ lock = None
    /\ pc = [r \in Requests |-> "idle"]
    /\ snap = [r \in Requests |-> NoOp]
    /\ op = [r \in Requests |-> NoOp]
    /\ createdAck = {}
    /\ deletedAck = {}
    /\ removed = {}
    /\ failed = {}

Ack(r) ==
    /\ createdAck' = IF op[r][1] = "create" THEN createdAck \cup {op[r][2]} ELSE createdAck
    /\ deletedAck' = IF op[r][1] = "delete" THEN deletedAck \cup {op[r][2]} ELSE deletedAck

\* A delete whose map reaches the backend has removed the id there.
RemovedOnWrite(r) ==
    removed' = IF op[r][1] = "delete" THEN removed \cup {op[r][2]} ELSE removed

Unlock(r) == lock' = IF lock = r THEN None ELSE lock

(***************************************************************************)
(* Code today (Mutant = FALSE), step 1: commit takes the writes lock       *)
(* (clients.rs line 261), clones the map under the read lock (line 262)    *)
(* and applies the change to the clone (line 263).  No await between the   *)
(* lock and the change, and nothing else writes the map, so one step.      *)
(***************************************************************************)

\* clients.rs ClientRegistry::insert line 313, called from
\* registration.rs register (DCR) and clients_new, and ui.rs new_client.
BeginCreate(r) ==
    /\ ~Mutant
    /\ pc[r] = "idle"
    /\ lock = None
    /\ lock' = r
    /\ snap' = [snap EXCEPT ![r] = [mem EXCEPT ![r] = "v0"]]
    /\ op' = [op EXCEPT ![r] = <<"create", r>>]
    /\ pc' = [pc EXCEPT ![r] = "snapped"]
    /\ UNCHANGED <<mem, disk, createdAck, deletedAck, removed, failed>>

\* clients.rs ClientRegistry::update line 322, called from
\* registration.rs client_rotate_secret and ui.rs edit_client (save,
\* regenerate_secret).  The client is present: f changes it in the clone.
BeginUpdate(r, id) ==
    /\ ~Mutant
    /\ pc[r] = "idle"
    /\ lock = None
    /\ mem[id] # Absent
    /\ lock' = r
    /\ snap' = [snap EXCEPT ![r] = [mem EXCEPT ![id] = r]]
    /\ op' = [op EXCEPT ![r] = <<"update", id>>]
    /\ pc' = [pc EXCEPT ![r] = "snapped"]
    /\ UNCHANGED <<mem, disk, createdAck, deletedAck, removed, failed>>

\* clients.rs ClientRegistry::delete line 326, called from
\* registration.rs client_by_id (DELETE) and ui.rs edit_client (delete).
BeginDelete(r, id) ==
    /\ ~Mutant
    /\ pc[r] = "idle"
    /\ lock = None
    /\ mem[id] # Absent
    /\ lock' = r
    /\ snap' = [snap EXCEPT ![r] = [mem EXCEPT ![id] = Absent]]
    /\ op' = [op EXCEPT ![r] = <<"delete", id>>]
    /\ pc' = [pc EXCEPT ![r] = "snapped"]
    /\ UNCHANGED <<mem, disk, createdAck, deletedAck, removed, failed>>

\* clients.rs commit lines 263-264 (change returns false), or the
\* handler's earlier clients.get: the client is gone.  Returns not found or
\* Ok(false) with no write.  Today the lock is taken and dropped in this
\* step; the old code took no lock.
MissingClient(r, id) ==
    /\ pc[r] = "idle"
    /\ Mutant \/ lock = None
    /\ mem[id] = Absent
    /\ op' = [op EXCEPT ![r] = <<"update", id>>]
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<mem, disk, lock, snap, createdAck, deletedAck, removed, failed>>

(***************************************************************************)
(* Code today, step 2: store.put(...).await with the writes lock held      *)
(* (clients.rs lines 269-272).                                             *)
(***************************************************************************)

\* file.rs FileStore::put line 43 (rename) or kube.rs KubeSecretStore::put
\* lines 168-190 (PATCH) succeeds.  The await has not resumed yet.
Write(r) ==
    /\ ~Mutant
    /\ pc[r] = "snapped"
    /\ disk' = snap[r]
    /\ RemovedOnWrite(r)
    /\ pc' = [pc EXCEPT ![r] = "written"]
    /\ UNCHANGED <<mem, lock, snap, op, createdAck, deletedAck, failed>>

(***************************************************************************)
(* Code today, step 3: the put returned Ok.  commit replaces the map       *)
(* (clients.rs line 277) with no await before it, drops the writes lock    *)
(* and the handler returns success.                                        *)
(***************************************************************************)

Apply(r) ==
    /\ ~Mutant
    /\ pc[r] = "written"
    /\ mem' = snap[r]
    /\ Ack(r)
    /\ Unlock(r)
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<disk, snap, op, removed, failed>>

(***************************************************************************)
(* Old code (Mutant = TRUE): change memory under the map lock, then        *)
(* persist clones the map, then store.put with no lock held.               *)
(***************************************************************************)

\* Old clients.rs insert: clients.write().insert, then persist.
MutateCreate(r) ==
    /\ Mutant
    /\ pc[r] = "idle"
    /\ mem' = [mem EXCEPT ![r] = "v0"]
    /\ op' = [op EXCEPT ![r] = <<"create", r>>]
    /\ pc' = [pc EXCEPT ![r] = "mutated"]
    /\ UNCHANGED <<disk, lock, snap, createdAck, deletedAck, removed, failed>>

\* Old clients.rs update: f on the map entry under the write lock.
MutateUpdate(r, id) ==
    /\ Mutant
    /\ pc[r] = "idle"
    /\ mem[id] # Absent
    /\ mem' = [mem EXCEPT ![id] = r]
    /\ op' = [op EXCEPT ![r] = <<"update", id>>]
    /\ pc' = [pc EXCEPT ![r] = "mutated"]
    /\ UNCHANGED <<disk, lock, snap, createdAck, deletedAck, removed, failed>>

\* Old clients.rs delete: clients.write().remove, then persist.
MutateDelete(r, id) ==
    /\ Mutant
    /\ pc[r] = "idle"
    /\ mem[id] # Absent
    /\ mem' = [mem EXCEPT ![id] = Absent]
    /\ removed' = removed \cup {id}
    /\ op' = [op EXCEPT ![r] = <<"delete", id>>]
    /\ pc' = [pc EXCEPT ![r] = "mutated"]
    /\ UNCHANGED <<disk, lock, snap, createdAck, deletedAck, failed>>

\* Old clients.rs persist: clone the map under the read lock.
Snapshot(r) ==
    /\ Mutant
    /\ pc[r] = "mutated"
    /\ snap' = [snap EXCEPT ![r] = mem]
    /\ pc' = [pc EXCEPT ![r] = "snapped"]
    /\ UNCHANGED <<mem, disk, lock, op, createdAck, deletedAck, removed, failed>>

\* Old persist: store.put succeeds and the handler returns success.
OldCommit(r) ==
    /\ Mutant
    /\ pc[r] = "snapped"
    /\ disk' = snap[r]
    /\ Ack(r)
    /\ pc' = [pc EXCEPT ![r] = "done"]
    /\ UNCHANGED <<mem, lock, snap, op, removed, failed>>

(***************************************************************************)
(* Failed backend writes, both versions                                    *)
(***************************************************************************)

\* file.rs FileStore::put lines 35-49 or kube.rs KubeSecretStore::put
\* lines 168-190 returns an error before anything is written.  Today
\* clients.rs line 269 takes the error branch and line 274 calls resync
\* with the writes lock held; memory is unchanged so far.  In the old code
\* memory already had the change, no resync ran, and the handler reported
\* failure.
WriteFails(r) ==
    /\ CanFail
    /\ pc[r] = "snapped"
    /\ failed' = failed \cup {r}
    /\ pc' = [pc EXCEPT ![r] = IF Mutant THEN "failed" ELSE "resync"]
    /\ UNCHANGED <<mem, disk, lock, snap, op, createdAck, deletedAck, removed>>

\* kube.rs KubeSecretStore::put: the PATCH reached the API server but the
\* reply was lost (reqwest timeout of 15 s, kube.rs line 70).  The map is
\* persisted and put returns an error.  Today memory is not changed yet and
\* clients.rs line 274 calls resync with the writes lock held.  In the old
\* code the handler reported failure here.
CommitUnacked(r) ==
    /\ LostReply
    /\ pc[r] = "snapped"
    /\ disk' = snap[r]
    /\ IF Mutant THEN UNCHANGED removed ELSE RemovedOnWrite(r)
    /\ failed' = failed \cup {r}
    /\ pc' = [pc EXCEPT ![r] = IF Mutant THEN "failed" ELSE "resync"]
    /\ UNCHANGED <<mem, lock, snap, op, createdAck, deletedAck>>

\* clients.rs ClientRegistry::resync lines 282-288: store.get (file.rs
\* FileStore::get line 27, kube.rs KubeSecretStore::get line 154) returns
\* the stored map and memory becomes that map (line 288).  Then commit
\* returns the put error on line 275, the writes lock guard drops and the
\* handler reports failure.
Resync(r) ==
    /\ pc[r] = "resync"
    /\ mem' = disk
    /\ Unlock(r)
    /\ pc' = [pc EXCEPT ![r] = "failed"]
    /\ UNCHANGED <<disk, snap, op, createdAck, deletedAck, removed, failed>>

\* clients.rs ClientRegistry::resync lines 282-292: store.get returns an
\* error (line 285), memory stays as it was and a warning is logged
\* (line 289).  Then commit returns the put error, the lock drops and the
\* handler reports failure.
ResyncFails(r) ==
    /\ ReadCanFail
    /\ pc[r] = "resync"
    /\ Unlock(r)
    /\ pc' = [pc EXCEPT ![r] = "failed"]
    /\ UNCHANGED <<mem, disk, snap, op, createdAck, deletedAck, removed, failed>>

Finished(r) == pc[r] \in {"done", "failed"}

\* Every request has finished.  Not a code step: it keeps the end state from
\* counting as a deadlock.
AllDone ==
    /\ \A r \in Requests : Finished(r)
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Requests : BeginCreate(r)
    \/ \E r \in Requests, id \in Ids : BeginUpdate(r, id)
    \/ \E r \in Requests, id \in Ids : BeginDelete(r, id)
    \/ \E r \in Requests, id \in Ids : MissingClient(r, id)
    \/ \E r \in Requests : Write(r)
    \/ \E r \in Requests : Apply(r)
    \/ \E r \in Requests : MutateCreate(r)
    \/ \E r \in Requests, id \in Ids : MutateUpdate(r, id)
    \/ \E r \in Requests, id \in Ids : MutateDelete(r, id)
    \/ \E r \in Requests : Snapshot(r)
    \/ \E r \in Requests : OldCommit(r)
    \/ \E r \in Requests : WriteFails(r)
    \/ \E r \in Requests : CommitUnacked(r)
    \/ \E r \in Requests : Resync(r)
    \/ \E r \in Requests : ResyncFails(r)
    \/ AllDone

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* The rules                                                               *)
(***************************************************************************)

\* No request is between its first step and its reply.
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
