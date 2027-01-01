; Accounting after atomic enrollment of n distinct serials in one grant.
; A selected credit is tracked exactly. All other credits form a population.
; The two services serialize independently and share no transaction.
(set-logic QF_AUFLIA)
(declare-const n Int)
(declare-const start Int)
(declare-const expiry Int)
(assert (and (<= 1 n) (<= n 4096) (<= 0 start) (< start expiry)))

; Inductive abstraction of the spending authority and an *ideal* verifier.
; left = other unspent credits, ready = other valid unredeemed credentials.
; d/i/r count successful debits, released credentials and redemptions.
; mine, issued, spent are counts for the one distinguished credit.
(define-fun inv ((left Int) (ready Int) (d Int) (i Int) (r Int)
                 (mine Int) (issued Int) (spent Int) (clock Int)) Bool
 (and (<= 0 left) (< left n) (<= 0 ready)
      (<= 0 spent) (<= spent issued) (<= issued mine) (<= mine 1)
      (<= spent r) (<= issued i) (<= mine d) (<= start clock)
      (= d (+ mine (- (- n 1) left)))
      (= i (+ r ready (- issued spent)))
      (<= (- i issued) (- d mine))
      (<= 0 r) (<= r i) (<= i d) (<= d n)))
(declare-const remaining Int)
(declare-const unredeemed Int)
(declare-const debits Int)
(declare-const releases Int)
(declare-const redeems Int)
(declare-const chosenDebit Int)
(declare-const chosenIssue Int)
(declare-const chosenSpend Int)
(declare-const observed Int)
(declare-const active Bool)
(define-fun initial () Bool
 (and (= remaining (- n 1)) (= unredeemed 0)
      (= debits 0) (= releases 0) (= redeems 0)
      (= chosenDebit 0) (= chosenIssue 0) (= chosenSpend 0)
      (= observed start) active))
(define-fun ih () Bool
 (inv remaining unredeemed debits releases redeems
      chosenDebit chosenIssue chosenSpend observed))

; 0 issue attempt, 1 revoke, 2 redeem, 3 reopen after interruption.
; A failed COMMIT is a stutter. A failure AFTER debit can consume the
; credit with no usable response. No replica can authorize locally.
(declare-const action Int)
(declare-const commitOK Bool)
(declare-const requestOK Bool)
(declare-const sameScope Bool)
(declare-const sameEpoch Bool)
(declare-const eligible Bool)
(declare-const returned Bool)
(declare-const focused Bool)
(declare-const verified Bool)
(declare-const now Int)
(assert (and (<= 0 action) (<= action 3) (>= now 0)))
; requestOK includes input validation. An unknown well-formed serial can
; advance the observed time even when the conditional UPDATE finds no row.
(define-fun touch () Bool
 (and (= action 0) requestOK commitOK active sameScope sameEpoch (>= now observed)))
(define-fun debit () Bool
 (and touch (< now expiry) eligible (ite focused (= chosenDebit 0) (> remaining 0))))
(define-fun give () Bool (and debit returned))
; verified represents a distinct context-accepted credential from this grant.
; Selection of another credential abstracts a fresh nonce lookup.
(define-fun accept () Bool
 (and (= action 2) commitOK verified
      (ite focused (> chosenIssue chosenSpend) (> unredeemed 0))))
(define-fun inc ((condition Bool)) Int (ite condition 1 0))
(define-fun left2 () Int (- remaining (inc (and debit (not focused)))))
(define-fun ready2 () Int
 (+ unredeemed (inc (and give (not focused))) (- (inc (and accept (not focused))))))
(define-fun d2 () Int (+ debits (inc debit)))
(define-fun i2 () Int (+ releases (inc give)))
(define-fun r2 () Int (+ redeems (inc accept)))
(define-fun mine2 () Int (+ chosenDebit (inc (and debit focused))))
(define-fun issued2 () Int (+ chosenIssue (inc (and give focused))))
(define-fun spent2 () Int (+ chosenSpend (inc (and accept focused))))
(define-fun clock2 () Int (ite touch now observed))
(define-fun active2 () Bool
 (and active (not (and (= action 1) requestOK commitOK sameScope))))
(define-fun unchanged () Bool
 (and (= remaining left2) (= unredeemed ready2) (= debits d2)
      (= releases i2) (= redeems r2) (= chosenDebit mine2)
      (= chosenIssue issued2) (= chosenSpend spent2)
      (= observed clock2) (= active active2)))

; expect unsat | enrollment establishes the invariant
(push 1)
(assert (and initial (not ih)))
(check-sat)
(pop 1)
(assert ih)
; expect unsat | one step preserves population and per-ticket conservation
(push 1)
(assert (not (inv left2 ready2 d2 i2 r2 mine2 issued2 spent2 clock2)))
(check-sat)
(pop 1)
; expect unsat | never spend or issue beyond committed debits or grant size
(push 1)
(assert (or (> r2 i2) (> i2 d2) (> d2 n)))
(check-sat)
(pop 1)
; expect unsat | one charged credit and at most one redemption per chosen serial
(push 1)
(assert (and focused (or (and debit (= chosenDebit 1))
                         (and accept (= chosenSpend 1)))))
(check-sat)
(pop 1)
; expect unsat | failed transaction or restart preserves all durable state
(push 1)
(assert (and (or (not commitOK) (= action 3)) (not unchanged)))
(check-sat)
(pop 1)
; expect unsat | revocation persists and excludes later issuance
(push 1)
(assert (and (not active) (or active2 debit give)))
(check-sat)
(pop 1)
; expect unsat | observed time cannot retreat and expiry excludes debits
(push 1)
(assert (or (< clock2 observed) (and debit (or (< now observed) (>= now expiry)))))
(check-sat)
(pop 1)
; expect unsat | issued and consumed counts cannot retreat
(push 1)
(assert (or (< d2 debits) (< i2 releases) (< r2 redeems)
            (< mine2 chosenDebit) (< issued2 chosenIssue) (< spent2 chosenSpend)))
(check-sat)
(pop 1)
; expect unsat | commit without response irreversibly loses one credit
(push 1)
(assert (and focused debit (not returned) (or (distinct mine2 1) (distinct issued2 0))))
(check-sat)
(pop 1)
; expect unsat | mismatch cannot charge or advance the issuer clock
(push 1)
(assert (and (or (not sameScope) (not sameEpoch)) (or debit (distinct observed clock2))))
(check-sat)
(pop 1)
; expect sat | fresh single-credit issuance
(push 1)
(assert (and initial (= n 1) focused debit give (= now start)))
(check-sat)
(pop 1)
; expect sat | full-size grant can lose a committed response
(push 1)
(assert (and initial (= n 4096) focused debit (not give)))
(check-sat)
(pop 1)
; expect sat | unknown validly formatted ticket advances clock without debit
(push 1)
(assert (and initial touch (not eligible) (> clock2 observed) (not debit)))
(check-sat)
(pop 1)
; expect sat | selected credential can complete redemption at the exact budget
(push 1)
(assert (and (= n 1) accept focused (= r2 n)))
(check-sat)
(pop 1)
; expect sat | nonselected credential can redeem
(push 1)
(assert (and (= n 2) accept (not focused) (= r2 1)))
(check-sat)
(pop 1)
; expect sat | policy revocation can commit
(push 1)
(assert (and initial (not active2)))
(check-sat)
(pop 1)

; Completed batch. A and B are different eligible owners of two valid,
; interchangeable credentials. Public token labels stay fixed. Their private
; ownership association is exchanged in the second world. Ranks are private
; bookkeeping labels, never values sent with a redemption.
(declare-const a Int)
(declare-const b Int)
(declare-const owner Int)
(declare-const valid Bool)
(declare-const world (Array Int Int))
(declare-const other (Array Int Int))
(declare-const emptyLedger (Array Int Int))
(assert (and (<= 0 a) (< a n) (<= 0 b) (< b n) (distinct a b)
             (<= 0 owner) (< owner n)))
(define-fun exchange ((s (Array Int Int))) (Array Int Int)
 (store (store s a (select s b)) b (select s a)))
(define-fun mirror () Int (ite (= owner a) b (ite (= owner b) a owner)))
(define-fun ok ((s (Array Int Int)) (j Int)) Bool
 (and valid commitOK (= (select s j) 0)))
(define-fun advance ((s (Array Int Int)) (j Int)) (Array Int Int)
 (ite (ok s j) (store s j 1) s))
; expect unsat | equal initial values at the exchanged positions are symmetric
(push 1)
(assert (= (select emptyLedger a) 0))
(assert (= (select emptyLedger b) 0))
(assert (distinct emptyLedger (exchange emptyLedger)))
(check-sat)
(pop 1)
(assert (= other (exchange world)))
; expect unsat | public decision agrees on each matched request
(push 1)
(assert (distinct (ok world owner) (ok other mirror)))
(check-sat)
(pop 1)
; expect unsat | ledger relation survives every redemption or refusal
(push 1)
(assert (distinct (advance other mirror) (exchange (advance world owner))))
(check-sat)
(pop 1)
; expect sat | actual owner differs while both requests succeed
(push 1)
(assert (and (= owner a) (distinct owner mirror) (ok world owner) (ok other mirror)))
(check-sat)
(pop 1)
; expect sat | repeat request rejected in both worlds
(push 1)
(assert (and valid commitOK (= owner b) (= (select world b) 1)
             (not (ok world owner)) (not (ok other mirror))))
(check-sat)
(pop 1)
; expect sat | independent third position succeeds in both worlds
(push 1)
(assert (and (= n 3) (distinct owner a) (distinct owner b)
             (ok world owner) (ok other mirror)))
(check-sat)
(pop 1)
