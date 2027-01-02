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
  held

Init == /\ durable = FALSE /\ queued = FALSE /\ indexed = FALSE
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
Receive == /\ attempts > 0 /\ delivered' = TRUE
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
Restart == /\ held' = (held \/ (indexed /\ ~queued /\ ~ack))
           /\ UNCHANGED <<durable,queued,indexed,attempts,delivered,applied,ack,lost>>
Next == Persist \/ Queue \/ Index \/ Submit \/ Receive \/ Confirm \/ Evict \/ Missing \/ Restart
Safe == /\ (queued \/ indexed \/ attempts > 0 => durable)
        /\ (attempts > 0 /\ ~ack => indexed)
        /\ (ack => delivered) /\ (delivered => attempts > 0)
        /\ (lost => ~queued) /\ (held => ~queued)
        /\ (applied = IF delivered THEN 1 ELSE 0)
NoRetryCompletion == ~(ack /\ attempts = 2 /\ ~indexed)
NoAmbiguousHold == ~(held /\ lost /\ ~ack)
=============================================================================
