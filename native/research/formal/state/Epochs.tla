------------------------------ MODULE Epochs ------------------------------
EXTENDS Integers
\* Positive indices, zero denotes an empty slot. One writer, two earlier
\* epochs and at most one pending commit. A fencing counter is independent
\* of the encrypted snapshot. No recovery without equality.
VARIABLES
  \* @type: Int;
  epoch,
  \* @type: Int;
  last,
  \* @type: Int;
  older,
  \* @type: Int;
  staged,
  \* @type: Int;
  fence,
  \* @type: Bool;
  running,
  \* @type: Bool;
  retired,
  \* @type: Bool;
  resumed
Init == /\ epoch=1 /\ last=0 /\ older=0 /\ staged=0 /\ fence=1
        /\ running=TRUE /\ retired=FALSE /\ resumed=FALSE
Prepare == /\ running /\ ~retired /\ staged=0 /\ epoch<5 /\ staged'=epoch+1
           /\ UNCHANGED <<epoch,last,older,fence,running,retired,resumed>>
Reserve == /\ running /\ staged=epoch+1 /\ fence=epoch /\ fence'=staged
           /\ UNCHANGED <<epoch,last,older,staged,running,retired,resumed>>
Install == /\ running /\ staged=epoch+1 /\ fence=staged
           /\ epoch'=staged /\ last'=epoch /\ older'=last /\ staged'=0
           /\ UNCHANGED <<fence,running,retired,resumed>>
Crash == /\ running /\ running'=FALSE /\ staged'=0
         /\ UNCHANGED <<epoch,last,older,fence,retired,resumed>>
Restore == /\ ~running /\ fence=epoch /\ ~retired /\ running'=TRUE /\ resumed'=TRUE
           /\ UNCHANGED <<epoch,last,older,staged,fence,retired>>
Retire == /\ running /\ staged=0 /\ ~retired /\ retired'=TRUE
          /\ last'=0 /\ older'=0 /\ running'=FALSE
          /\ UNCHANGED <<epoch,fence,staged,resumed>>
\* A missing newer snapshot or a retired identity is a terminal hold.
Hold == /\ ~running /\ (retired \/ fence # epoch)
        /\ UNCHANGED <<epoch,last,older,staged,fence,running,retired,resumed>>
Next == Prepare \/ Reserve \/ Install \/ Crash \/ Restore \/ Retire \/ Hold
Safe == /\ epoch>=1 /\ epoch<=5 /\ epoch<=fence /\ fence<=epoch+1
        /\ (running => (fence=epoch \/ (staged=fence /\ staged=epoch+1)))
        /\ (staged # 0 => (running /\ staged=epoch+1))
        /\ (retired => (~running /\ last=0 /\ older=0 /\ staged=0))
        /\ (~retired => (last=epoch-1 /\ older=(IF epoch<=2 THEN 0 ELSE epoch-2)))
NoEviction == ~(resumed /\ epoch>=4 /\ running /\ older=epoch-2)
NoFenceGap == ~(~running /\ fence>epoch)
NoRetirement == ~(retired /\ epoch>=4)
=============================================================================
