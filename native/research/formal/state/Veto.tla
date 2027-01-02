-------------------------------- MODULE Veto --------------------------------
EXTENDS Integers
\* One authorized attempt. Wall and monotonic time are measured from the last
\* required notification and approval. Model the two sides of the boundary.
VARIABLES
  \* @type: Bool;
  ready,
  \* @type: Int;
  wall,
  \* @type: Int;
  elapsed,
  \* @type: Bool;
  rebooted,
  \* @type: Bool;
  proof,
  \* @type: Bool;
  vetoed,
  \* @type: Bool;
  consumed,
  \* @type: Bool;
  applied,
  \* @type: Int;
  signer,
  \* @type: Bool;
  restartedAfterProof
Delay == 604800
Init == /\ restartedAfterProof=FALSE
        /\ signer = 0 /\ ready = FALSE /\ wall = 0 /\ elapsed = 0 /\ rebooted = FALSE
        /\ proof = FALSE /\ vetoed = FALSE /\ consumed = FALSE /\ applied = FALSE
Start == /\ ~ready /\ ready' = TRUE
         /\ UNCHANGED <<wall,elapsed,rebooted,proof,vetoed,consumed,applied>>
Tick(t) == IF t = 0 THEN Delay - 1 ELSE Delay
Wall == /\ ready /\ wall' = Tick(wall)
        /\ UNCHANGED <<ready,elapsed,rebooted,proof,vetoed,consumed,applied>>
Elapsed == /\ ready /\ elapsed' = Tick(elapsed)
           /\ UNCHANGED <<ready,wall,rebooted,proof,vetoed,consumed,applied>>
Reboot == /\ ready /\ ~consumed /\ rebooted' = TRUE /\ proof' = FALSE
          /\ restartedAfterProof' = (restartedAfterProof \/ proof)
          /\ UNCHANGED signer
          /\ UNCHANGED <<ready,wall,elapsed,vetoed,consumed,applied>>
Attest == /\ rebooted /\ wall >= Delay /\ elapsed >= Delay /\ proof' = TRUE
          /\ UNCHANGED <<ready,wall,elapsed,rebooted,vetoed,consumed,applied>>
\* A validated veto wins until the serialization point. A partitioned,
\* undelivered veto has no modeled effect. No quorum is needed to veto.
VetoNow == /\ ready /\ ~consumed /\ ~vetoed /\ vetoed' = TRUE
           /\ signer' \in 1..3
           /\ UNCHANGED <<ready,wall,elapsed,rebooted,proof,consumed,applied>>
Consume == /\ ready /\ ~vetoed /\ ~consumed /\ wall >= Delay
           /\ (IF rebooted THEN proof ELSE elapsed >= Delay)
           /\ consumed' = TRUE
           /\ UNCHANGED <<ready,wall,elapsed,rebooted,proof,vetoed,applied>>
Publish == /\ consumed /\ applied' = TRUE
           /\ UNCHANGED <<ready,wall,elapsed,rebooted,proof,vetoed,consumed>>
Normal == VetoNow \/ ((Start \/ Wall \/ Elapsed \/ Attest \/ Consume \/ Publish) /\ UNCHANGED signer)
Next == Reboot \/ (Normal /\ UNCHANGED restartedAfterProof)
Safe == /\ (vetoed = (signer > 0)) /\ (signer > 0 => ~applied)
        /\ (consumed => (ready /\ ~vetoed /\ wall >= Delay /\ elapsed >= Delay))
        /\ (consumed /\ rebooted => proof) /\ (applied => consumed)
NoSecondBootVeto == ~(restartedAfterProof /\ ~proof /\ vetoed)
NoRebootApply == ~(rebooted /\ applied)
NoThirdVeto == ~(signer=3 /\ rebooted /\ proof)
NoLateVeto == ~(vetoed /\ wall = Delay /\ elapsed = Delay)
=============================================================================
