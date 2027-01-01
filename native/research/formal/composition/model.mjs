// One arbitrary MLS receive position and one arbitrary losing D2b position.
// Unbounded integers. The relation advances one serialized durable operation.
// No crypto operations or secrets are inputs to this model.
export const parameters = {
  int: ['local', 'peer', 'target', 'slot', 'skipped', 'budget'],
  bool: ['established'],
  valid: '(and (>= local 0) (>= peer 0) (>= target 0) (<= 0 slot) (< slot 16) (<= 0 skipped) (<= skipped budget) (<= budget 16))'
};

export const actions = [
  'Cross', 'ReadDrain', 'Message', 'Receipt', 'Revoke', 'Rotate',
  'ReadGroup', 'Publish', 'Crash', 'Restart', 'Expose', 'Observe'
];
export const input = {
  int: ['op','now'],
  bool: ['verified','exact','newTurn','honest','focused'],
  valid: '(and (<= Cross op) (<= op Observe) (>= now 0))'
};

// The first column is the initial value, the second the next-state function.
// Definitions are deterministic given the event and the durable state.
export const state = {
  int: {
    winner: ['(- 1)', '(ite crossing smaller winner)'],
    issued: ['0', '(ite crossing now issued)'],
    seen: ['0', '(ite (or crossing (and lookup timely)) now seen)'],
    events: ['0', '(ite charge (+ events 1) events)'],
    available: ['0', '(ite crossing granted (ite retire 0 (ite take (- available 1) available)))'],
    dUses: ['0', '(ite consume (+ dUses 1) dUses)'],
    dTicket: ['(- 1)', '(ite loseD (- 1) (ite stageD events dTicket))'],
    epoch: ['0', '(ite advance (+ epoch 1) epoch)'],
    version: ['0', '(ite (or advance publish) (+ version 1) version)'],
    gTicket: ['(- 1)', '(ite loseG (- 1) (ite stageG version gTicket))'],
    gUses: ['0', '(ite publish (+ gUses 1) gUses)'],
    tick: ['0', '(+ tick 1)'],
    breach: ['0', '(ite expose (+ tick 1) breach)'],
    renewal: ['0', '(ite heal (+ tick 1) renewal)']
  },
  bool: {
    running: ['true', '(ite crash false (or running (= op Restart)))'],
    deriveLoser: ['true', '(and deriveLoser (not crossing))'],
    drain: ['false', '(or crossing (and drain (not retire)))'],
    dKey: ['false', '(ite crossing (< slot granted) (and dKey (not retire) (not consume)))'],
    head: ['(= target 0)', '(ite advance (= target (+ epoch 1)) (and head (not publish)))'],
    prior: ['false', '(ite advance head (and prior (not publish)))'],
    older: ['false', '(ite advance prior (and older (not publish)))'],
    // Dependency labels. Exposure is a snapshot, healing requires an
    // authenticated fresh contribution after control has ended.
    tainted: ['false', '(or expose (and tainted (not heal)))'],
    disclosed: ['false', '(or disclosed (and expose retained) (and born tainted (not heal)))']
  }
};

export const derived = {
  int: {
    smaller: '(ite (< local peer) local peer)',
    granted: '(ite established budget skipped)'
  },
  bool: {
    crash: '(= op Crash)',
    bound: '(and running verified exact)',
    crossing: '(and bound (= op Cross) (= winner (- 1)) (distinct local peer))',
    lookup: '(and drain (or (and running (or (= op ReadDrain) (= op Message) (= op Receipt) (= op Observe))) (and (not running) (= op Restart))))',
    timely: '(and (<= seen now) (< now (+ issued 300)))',
    stageD: '(and lookup (= op ReadDrain) timely)',
    validD: '(and bound drain timely (= dTicket events) (< events 32))',
    take: '(and validD (= op Message) (not newTurn) (ite focused dKey (> available (ite dKey 1 0))))',
    consume: '(and take focused)',
    charge: '(or take (and validD (= op Receipt)))',
    retire: '(or (and running (= op Revoke)) (and lookup (not timely)) (and charge (= events 31)))',
    loseD: '(or crash retire (and (= op Message) focused) (= op Receipt))',
    advance: '(and bound (= op Rotate))',
    retained: '(or head prior older)',
    stageG: '(and running (= op ReadGroup) retained)',
    publish: '(and bound (= op Publish) retained (= gTicket version))',
    loseG: '(or crash (= op Publish))',
    expose: '(= op Expose)',
    heal: '(and advance honest)',
    born: '(and advance (= target (+ epoch 1)))'
  }
};

// The epoch invariant compares the actual shift-register projection to a
// separate arithmetic age specification. The exposure invariant compares
// incremental dependency labels to independent last-event timestamps.
export const invariant = {
  election: `(and (= deriveLoser (= winner (- 1)))
    (or deriveLoser (and (distinct local peer) (= winner smaller)))
    (=> deriveLoser (= events 0)) (=> drain (not deriveLoser)))`,
  drainBound: `(and (<= 0 issued) (<= issued seen) (< seen (+ issued 300))
    (<= 0 events) (<= events 32) (=> drain (< events 32))
    (<= 0 available) (<= available granted)
    (=> (not drain) (= available 0))
    (<= 0 dUses) (<= dUses 1) (<= dUses events)
    (= dKey (and drain (< slot granted) (= dUses 0)))
    (=> dKey (> available 0)) (<= (+ available dUses) granted))`,
  groupBound: `(and (>= epoch 0) (= version (+ epoch gUses))
    (<= 0 gUses) (<= gUses 1) (=> (= gUses 1) (>= epoch target))
    (= head (and (= gUses 0) (= epoch target)))
    (= prior (and (= gUses 0) (= epoch (+ target 1))))
    (= older (and (= gUses 0) (= epoch (+ target 2)))))`,
  workers: `(and (<= (- 1) dTicket) (<= dTicket events)
    (<= (- 1) gTicket) (<= gTicket version)
    (=> (not running) (and (= dTicket (- 1)) (= gTicket (- 1))))
    (=> (>= dTicket 0) drain))`,
  influence: `(and (<= 0 breach) (<= breach tick) (<= 0 renewal) (<= renewal tick)
    (= tainted (> breach renewal)) (=> disclosed (>= epoch target))
    (=> (and tainted head) disclosed))`
};
