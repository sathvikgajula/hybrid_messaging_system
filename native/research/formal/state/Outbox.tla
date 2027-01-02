----------------------------- MODULE Outbox -----------------------------
EXTENDS Integers
\* One immutable (peer, dispatch ID, wire). Effects on a receiver are
\* idempotent only under a durable, atomic receipt + payload transaction.
VARIABLES
  \* @type: Bool;
  durable,
  \* @type: Bool;
  queued,
  \* @type: Bool;
  indexed,
  \* @type: Int;
  attempts,
  \* @type: Bool;
  delivered,
  \* @type: Int;
  applied,
  \* @type: Bool;
  ack,
  \* @type: Bool;
  lost,
  \* @type: Bool;
  held,
  \* @type: Bool;
  online,
  \* @type: Bool;
  staged,
  \* @type: Bool;
  interrupted

Init == /\ staged=FALSE /\ interrupted=FALSE
        /\ online=TRUE /\ durable = FALSE /\ queued = FALSE /\ indexed = FALSE
        /\ attempts = 0 /\ delivered = FALSE /\ applied = 0
        /\ ack = FALSE /\ lost = FALSE /\ held = FALSE

Persist == /\ ~durable /\ durable' = TRUE
           /\ UNCHANGED <<queued,indexed,attempts,delivered,applied,ack,lost,held>>
Queue == /\ durable /\ ~queued /\ ~indexed /\ ~held /\ ~ack
         /\ queued' = TRUE
         /\ UNCHANGED <<durable,indexed,attempts,delivered,applied,ack,lost,held>>
Index == /\ queued /\ ~indexed /\ indexed' = TRUE
         /\ UNCHANGED <<durable,queued,attempts,delivered,applied,ack,lost,held>>
\* Two attempts suffice to exercise both a lost reply and replay.
Submit == /\ queued /\ indexed /\ ~ack /\ ~held /\ attempts < 2
          /\ attempts' = attempts + 1
          /\ UNCHANGED <<durable,queued,indexed,delivered,applied,ack,lost,held>>
Stage == /\ attempts > 0 /\ ~staged /\ staged' = TRUE
         /\ UNCHANGED <<online,durable,queued,indexed,attempts,delivered,applied,ack,lost,held,interrupted>>
\* A receiver crash discards uncommitted data. Durable delivery and its
\* deduplication marker are committed together, even if the reply is lost.
Abort == /\ staged /\ staged' = FALSE /\ interrupted' = TRUE
         /\ UNCHANGED <<online,durable,queued,indexed,attempts,delivered,applied,ack,lost,held>>
Receive == /\ staged /\ staged'=FALSE /\ delivered' = TRUE
           /\ applied' = IF delivered THEN applied ELSE applied + 1
           /\ UNCHANGED <<durable,queued,indexed,attempts,ack,lost,held>>
Confirm == /\ delivered /\ ack' = TRUE /\ queued' = FALSE
           /\ UNCHANGED <<durable,indexed,attempts,delivered,applied,lost,held>>
Evict == /\ indexed /\ ack /\ indexed' = FALSE
         /\ UNCHANGED <<durable,queued,attempts,delivered,applied,ack,lost,held>>
\* Missing queue file after durable dispatch is ambiguous. Recovery holds
\* this ID instead of allocating a fresh sequence. Earlier sends can arrive.
Missing == /\ queued /\ indexed /\ queued' = FALSE /\ lost' = TRUE
           /\ UNCHANGED <<durable,indexed,attempts,delivered,applied,ack,held>>
Crash == /\ online /\ online'=FALSE
         /\ UNCHANGED <<durable,queued,indexed,attempts,delivered,applied,ack,lost,held>>
Restart == /\ ~online /\ online'=TRUE
           /\ held' = (held \/ (indexed /\ ~queued /\ ~ack))
           /\ UNCHANGED <<durable,queued,indexed,attempts,delivered,applied,ack,lost>>
Sender == Crash \/ Restart
          \/ (online /\ online'=TRUE /\ (Persist \/ Queue \/ Index \/ Submit \/ Confirm \/ Evict \/ Missing))
Next == (Sender /\ UNCHANGED <<staged,interrupted>>)
        \/ Stage \/ Abort \/ (Receive /\ UNCHANGED <<online,interrupted>>)
Safe == /\ ((staged \/ interrupted) => attempts > 0)
        /\ (queued \/ indexed \/ attempts > 0 => durable)
        /\ (attempts > 0 /\ ~ack => indexed)
        /\ (ack => delivered) /\ (delivered => attempts > 0)
        /\ (lost => ~queued) /\ (held => ~queued)
        /\ (applied = IF delivered THEN 1 ELSE 0)
NoReceiverRecovery == ~(interrupted /\ attempts = 2 /\ ack /\ ~indexed)
NoOfflineReceipt == ~(~online /\ delivered /\ ~ack)
NoRetryCompletion == ~(ack /\ attempts = 2 /\ ~indexed)
NoAmbiguousHold == ~(held /\ lost /\ ~ack)
=============================================================================
