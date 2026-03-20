;; FlashPrint
;; Analyzes flash-loan usage legitimacy, execution patterns,
;; and protocol-interaction intent signals on the Stacks blockchain.

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-OWNER             (err u100))
(define-constant ERR-ALREADY-REGISTERED   (err u101))
(define-constant ERR-NOT-REGISTERED       (err u102))
(define-constant ERR-INVALID-AMOUNT       (err u103))
(define-constant ERR-LOAN-ACTIVE          (err u104))
(define-constant ERR-NO-ACTIVE-LOAN       (err u105))
(define-constant ERR-LOAN-NOT-REPAID      (err u106))
(define-constant ERR-BLACKLISTED          (err u107))
(define-constant ERR-PATTERN-THRESHOLD    (err u108))
(define-constant ERR-INVALID-PROTOCOL     (err u109))
(define-constant ERR-UNAUTHORIZED         (err u110))
(define-constant ERR-INVALID-SCORE        (err u111))
(define-constant ERR-WINDOW-TOO-SHORT     (err u112))
(define-constant ERR-ALREADY-FLAGGED      (err u113))
(define-constant ERR-NOT-FLAGGED          (err u114))

;; Risk score thresholds (0-100 scale)
(define-constant SCORE-LOW-RISK    u25)
(define-constant SCORE-MED-RISK    u50)
(define-constant SCORE-HIGH-RISK   u75)
(define-constant SCORE-MAX         u100)

;; Pattern detection limits
(define-constant MAX-LOANS-PER-WINDOW     u10)
(define-constant ANALYSIS-WINDOW-BLOCKS  u144)  ;; ~1 day at 10-min blocks
(define-constant MAX-PROTOCOLS-PER-LOAN  u8)
(define-constant MAX-REPAY-DELAY-BLOCKS  u1)    ;; flash loans must repay same/next block
(define-constant SUSPICIOUS-AMOUNT-RATIO u80)   ;; % of pool drained = suspicious

;; Intent signal weights (out of 100 total)
(define-constant WEIGHT-REPAY-SPEED      u20)
(define-constant WEIGHT-PROTOCOL-SPREAD  u20)
(define-constant WEIGHT-LOAN-FREQUENCY   u20)
(define-constant WEIGHT-AMOUNT-RATIO     u20)
(define-constant WEIGHT-CALLER-HISTORY   u20)

;; ============================================================
;; DATA MAPS AND VARS
;; ============================================================

;; Protocol registry
(define-map registered-protocols
  { protocol-id: principal }
  {
    name:           (string-ascii 64),
    pool-size:      uint,
    total-loans:    uint,
    total-volume:   uint,
    registered-at:  uint,
    is-active:      bool,
    risk-tier:      uint   ;; 1=low, 2=med, 3=high
  }
)

;; Borrower profiles
(define-map borrower-profiles
  { borrower: principal }
  {
    total-loans:        uint,
    total-volume:       uint,
    repay-violations:   uint,
    flagged-count:      uint,
    risk-score:         uint,
    first-seen-block:   uint,
    last-seen-block:    uint,
    is-blacklisted:     bool
  }
)

;; Active loan tracking (one active loan per borrower at a time)
(define-map active-loans
  { borrower: principal }
  {
    loan-id:           uint,
    protocol-id:       principal,
    amount:            uint,
    initiated-block:   uint,
    repaid:            bool,
    protocols-touched: uint,  ;; number of distinct protocol interactions
    intent-score:      uint   ;; 0=benign .. 100=malicious
  }
)

;; Historical loan records
(define-map loan-records
  { loan-id: uint }
  {
    borrower:          principal,
    protocol-id:       principal,
    amount:            uint,
    initiated-block:   uint,
    repaid-block:      uint,
    protocols-touched: uint,
    intent-score:      uint,
    outcome:           (string-ascii 16)  ;; "repaid" | "defaulted" | "suspicious"
  }
)

;; Per-borrower loan-count within the current analysis window
(define-map borrower-window-stats
  { borrower: principal }
  {
    window-start:  uint,
    loan-count:    uint,
    volume:        uint
  }
)

;; Protocol interaction log per active loan
(define-map loan-protocol-interactions
  { loan-id: uint, protocol-id: principal }
  {
    interaction-count: uint,
    first-block:       uint,
    last-block:        uint
  }
)

;; Flagged-loan set
(define-map flagged-loans
  { loan-id: uint }
  {
    flagged-by:    principal,
    flagged-block: uint,
    reason:        (string-ascii 128)
  }
)

;; Analyst / auditor role
(define-map analysts
  { analyst: principal }
  { approved-at: uint }
)

;; Global counters / state
(define-data-var next-loan-id       uint u1)
(define-data-var total-loans-global uint u0)
(define-data-var total-volume-global uint u0)
(define-data-var paused             bool false)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-analyst)
  (is-some (map-get? analysts { analyst: tx-sender }))
)

(define-private (assert-not-paused)
  (ok (asserts! (not (var-get paused)) ERR-UNAUTHORIZED))
)

(define-private (min-uint (a uint) (b uint))
  (if (<= a b) a b)
)

(define-private (max-uint (a uint) (b uint))
  (if (>= a b) a b)
)

;; Clamp a uint to [0, 100]
(define-private (clamp-score (v uint))
  (min-uint SCORE-MAX v)
)

;; Compute how many blocks elapsed since a given block
(define-private (blocks-since (start-block uint))
  (if (>= stacks-block-height start-block)
    (- stacks-block-height start-block)
    u0)
)

;; ============================================================
;; RISK SCORING LOGIC
;; ============================================================

;; Score contribution from repayment speed (lower delay = lower risk)
;; delay 0 = best (score 0), delay >= MAX-REPAY-DELAY-BLOCKS = max penalty
(define-private (score-repay-speed (initiated-block uint) (repaid-block uint))
  (let ((delay (if (>= repaid-block initiated-block)
                   (- repaid-block initiated-block)
                   u0)))
    (if (> delay MAX-REPAY-DELAY-BLOCKS)
      WEIGHT-REPAY-SPEED
      (/ (* delay WEIGHT-REPAY-SPEED) (+ MAX-REPAY-DELAY-BLOCKS u1)))
  )
)

;; Score contribution from protocol spread (more protocols touched = higher risk)
(define-private (score-protocol-spread (protocols-touched uint))
  (let ((ratio (/ (* protocols-touched u100) MAX-PROTOCOLS-PER-LOAN)))
    (/ (* (min-uint ratio u100) WEIGHT-PROTOCOL-SPREAD) u100))
)

;; Score contribution from loan frequency within the analysis window
(define-private (score-loan-frequency (loan-count uint))
  (let ((ratio (/ (* loan-count u100) MAX-LOANS-PER-WINDOW)))
    (/ (* (min-uint ratio u100) WEIGHT-LOAN-FREQUENCY) u100))
)

;; Score contribution from loan amount relative to pool size
(define-private (score-amount-ratio (amount uint) (pool-size uint))
  (if (is-eq pool-size u0)
    WEIGHT-AMOUNT-RATIO
    (let ((pct (/ (* amount u100) pool-size)))
      (if (>= pct SUSPICIOUS-AMOUNT-RATIO)
        WEIGHT-AMOUNT-RATIO
        (/ (* pct WEIGHT-AMOUNT-RATIO) SUSPICIOUS-AMOUNT-RATIO)))
  )
)

;; Score contribution from caller history (violations, prior flags)
(define-private (score-caller-history (violations uint) (flags uint))
  (let ((raw (+ (* violations u8) (* flags u4))))
    (/ (* (min-uint raw u100) WEIGHT-CALLER-HISTORY) u100))
)

;; Aggregate intent score for a loan (0 = benign, 100 = malicious)
(define-private (compute-intent-score
    (initiated-block   uint)
    (repaid-block      uint)
    (protocols-touched uint)
    (loan-count        uint)
    (amount            uint)
    (pool-size         uint)
    (violations        uint)
    (flags             uint))
  (let (
    (s1 (score-repay-speed     initiated-block repaid-block))
    (s2 (score-protocol-spread protocols-touched))
    (s3 (score-loan-frequency  loan-count))
    (s4 (score-amount-ratio    amount pool-size))
    (s5 (score-caller-history  violations flags))
  )
    (clamp-score (+ s1 s2 s3 s4 s5))
  )
)

;; Determine outcome label from intent score
(define-private (outcome-from-score (score uint))
  (if (>= score SCORE-HIGH-RISK)
    "suspicious"
    (if (>= score SCORE-MED-RISK)
      "review"
      "repaid")
  )
)

;; ============================================================
;; ADMIN FUNCTIONS
;; ============================================================

(define-public (set-paused (state bool))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (ok (var-set paused state))
  )
)

(define-public (add-analyst (analyst principal))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (ok (map-set analysts
      { analyst: analyst }
      { approved-at: stacks-block-height }))
  )
)

(define-public (remove-analyst (analyst principal))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (ok (map-delete analysts { analyst: analyst }))
  )
)

;; ============================================================
;; PROTOCOL REGISTRATION
;; ============================================================

(define-public (register-protocol
    (protocol-id principal)
    (name        (string-ascii 64))
    (pool-size   uint)
    (risk-tier   uint))
  (begin
    (try! (assert-not-paused))
    (asserts! (or (is-owner) (is-analyst)) ERR-UNAUTHORIZED)
    (asserts! (is-none (map-get? registered-protocols { protocol-id: protocol-id }))
              ERR-ALREADY-REGISTERED)
    (asserts! (and (>= risk-tier u1) (<= risk-tier u3)) ERR-INVALID-PROTOCOL)
    (asserts! (> pool-size u0) ERR-INVALID-AMOUNT)
    (ok (map-set registered-protocols
      { protocol-id: protocol-id }
      {
        name:          name,
        pool-size:     pool-size,
        total-loans:   u0,
        total-volume:  u0,
        registered-at: stacks-block-height,
        is-active:     true,
        risk-tier:     risk-tier
      }))
  )
)

(define-public (update-protocol-pool-size (protocol-id principal) (new-pool-size uint))
  (let ((proto (unwrap! (map-get? registered-protocols { protocol-id: protocol-id })
                         ERR-NOT-REGISTERED)))
    (asserts! (or (is-owner) (is-analyst)) ERR-UNAUTHORIZED)
    (asserts! (> new-pool-size u0) ERR-INVALID-AMOUNT)
    (ok (map-set registered-protocols
      { protocol-id: protocol-id }
      (merge proto { pool-size: new-pool-size })))
  )
)

(define-public (deactivate-protocol (protocol-id principal))
  (let ((proto (unwrap! (map-get? registered-protocols { protocol-id: protocol-id })
                         ERR-NOT-REGISTERED)))
    (asserts! (or (is-owner) (is-analyst)) ERR-UNAUTHORIZED)
    (ok (map-set registered-protocols
      { protocol-id: protocol-id }
      (merge proto { is-active: false })))
  )
)

;; ============================================================
;; BORROWER MANAGEMENT
;; ============================================================

;; Auto-register a borrower on first interaction (called internally)
(define-private (ensure-borrower-registered (borrower principal))
  (if (is-none (map-get? borrower-profiles { borrower: borrower }))
    (map-set borrower-profiles
      { borrower: borrower }
      {
        total-loans:      u0,
        total-volume:     u0,
        repay-violations: u0,
        flagged-count:    u0,
        risk-score:       u0,
        first-seen-block: stacks-block-height,
        last-seen-block:  stacks-block-height,
        is-blacklisted:   false
      })
    true
  )
)

(define-public (blacklist-borrower (borrower principal))
  (let ((profile (unwrap! (map-get? borrower-profiles { borrower: borrower })
                           ERR-NOT-REGISTERED)))
    (asserts! (or (is-owner) (is-analyst)) ERR-UNAUTHORIZED)
    (ok (map-set borrower-profiles
      { borrower: borrower }
      (merge profile { is-blacklisted: true })))
  )
)

(define-public (unblacklist-borrower (borrower principal))
  (let ((profile (unwrap! (map-get? borrower-profiles { borrower: borrower })
                           ERR-NOT-REGISTERED)))
    (asserts! (is-owner) ERR-NOT-OWNER)
    (ok (map-set borrower-profiles
      { borrower: borrower }
      (merge profile { is-blacklisted: false })))
  )
)

;; ============================================================
;; WINDOW STATS HELPER
;; ============================================================

;; Return current window loan-count for borrower, resetting if window expired
(define-private (get-window-loan-count (borrower principal))
  (match (map-get? borrower-window-stats { borrower: borrower })
    stats
      (if (>= (blocks-since (get window-start stats)) ANALYSIS-WINDOW-BLOCKS)
        u0  ;; window expired - treat as fresh
        (get loan-count stats))
    u0
  )
)

(define-private (update-window-stats (borrower principal) (amount uint))
  (match (map-get? borrower-window-stats { borrower: borrower })
    stats
      (if (>= (blocks-since (get window-start stats)) ANALYSIS-WINDOW-BLOCKS)
        (map-set borrower-window-stats
          { borrower: borrower }
          { window-start: stacks-block-height, loan-count: u1, volume: amount })
        (map-set borrower-window-stats
          { borrower: borrower }
          (merge stats {
            loan-count: (+ (get loan-count stats) u1),
            volume:     (+ (get volume stats) amount)
          }))
      )
    (map-set borrower-window-stats
      { borrower: borrower }
      { window-start: stacks-block-height, loan-count: u1, volume: amount })
  )
)

;; ============================================================
;; CORE FLASH-LOAN LIFECYCLE
;; ============================================================

;; Initiate a flash loan - records intent signals at the start
(define-public (initiate-flash-loan
    (protocol-id principal)
    (amount      uint))
  (let (
    (borrower tx-sender)
    (proto    (unwrap! (map-get? registered-protocols { protocol-id: protocol-id })
                        ERR-NOT-REGISTERED))
  )
    (try! (assert-not-paused))
    (asserts! (get is-active proto) ERR-INVALID-PROTOCOL)
    (asserts! (> amount u0) ERR-INVALID-AMOUNT)
    (asserts! (<= amount (get pool-size proto)) ERR-INVALID-AMOUNT)

    ;; Ensure borrower profile exists
    (ensure-borrower-registered borrower)

    (let ((profile (unwrap! (map-get? borrower-profiles { borrower: borrower })
                             ERR-NOT-REGISTERED)))
      ;; Reject blacklisted borrowers
      (asserts! (not (get is-blacklisted profile)) ERR-BLACKLISTED)
      ;; Reject if borrower already has an active loan
      (asserts! (is-none (map-get? active-loans { borrower: borrower })) ERR-LOAN-ACTIVE)

      ;; Check frequency pattern
      (let ((window-count (get-window-loan-count borrower)))
        (asserts! (< window-count MAX-LOANS-PER-WINDOW) ERR-PATTERN-THRESHOLD)

        (let ((loan-id (var-get next-loan-id)))
          ;; Record active loan
          (map-set active-loans
            { borrower: borrower }
            {
              loan-id:           loan-id,
              protocol-id:       protocol-id,
              amount:            amount,
              initiated-block:   stacks-block-height,
              repaid:            false,
              protocols-touched: u0,
              intent-score:      u0
            })

          ;; Update counters
          (var-set next-loan-id (+ loan-id u1))
          (update-window-stats borrower amount)

          ;; Update protocol stats
          (map-set registered-protocols
            { protocol-id: protocol-id }
            (merge proto {
              total-loans:  (+ (get total-loans proto) u1),
              total-volume: (+ (get total-volume proto) amount)
            }))

          ;; Update global stats
          (var-set total-loans-global  (+ (var-get total-loans-global) u1))
          (var-set total-volume-global (+ (var-get total-volume-global) amount))

          (ok loan-id)
        )
      )
    )
  )
)

;; Record a protocol interaction during an active flash loan
(define-public (record-protocol-interaction (interacted-protocol principal))
  (let (
    (borrower  tx-sender)
    (loan-data (unwrap! (map-get? active-loans { borrower: borrower })
                         ERR-NO-ACTIVE-LOAN))
    (loan-id   (get loan-id loan-data))
  )
    (try! (assert-not-paused))
    (asserts! (not (get repaid loan-data)) ERR-NO-ACTIVE-LOAN)

    ;; Increment protocols-touched if this is a new protocol
    (let (
      (existing        (map-get? loan-protocol-interactions
                                  { loan-id: loan-id, protocol-id: interacted-protocol }))
      (current-touched (get protocols-touched loan-data))
    )
      (if (is-none existing)
        (begin
          ;; New protocol - increment counter (up to max)
          (let ((new-touched (min-uint (+ current-touched u1) MAX-PROTOCOLS-PER-LOAN)))
            (map-set active-loans
              { borrower: borrower }
              (merge loan-data { protocols-touched: new-touched }))
            (map-set loan-protocol-interactions
              { loan-id: loan-id, protocol-id: interacted-protocol }
              {
                interaction-count: u1,
                first-block:       stacks-block-height,
                last-block:        stacks-block-height
              })
          )
        )
        (begin
          ;; Existing protocol - update interaction count
          (let ((existing-data (unwrap-panic existing)))
            (map-set loan-protocol-interactions
              { loan-id: loan-id, protocol-id: interacted-protocol }
              (merge existing-data {
                interaction-count: (+ (get interaction-count existing-data) u1),
                last-block:        stacks-block-height
              }))
          )
        )
      )
      (ok true)
    )
  )
)

;; Repay a flash loan and finalize intent-score analysis
(define-public (repay-flash-loan)
  (let (
    (borrower  tx-sender)
    (loan-data (unwrap! (map-get? active-loans { borrower: borrower })
                         ERR-NO-ACTIVE-LOAN))
    (profile   (unwrap! (map-get? borrower-profiles { borrower: borrower })
                         ERR-NOT-REGISTERED))
    (proto     (unwrap! (map-get? registered-protocols
                                   { protocol-id: (get protocol-id loan-data) })
                         ERR-NOT-REGISTERED))
  )
    (try! (assert-not-paused))
    (asserts! (not (get repaid loan-data)) ERR-NO-ACTIVE-LOAN)

    (let (
      (loan-id      (get loan-id loan-data))
      (amount       (get amount loan-data))
      (init-block   (get initiated-block loan-data))
      (touched      (get protocols-touched loan-data))
      (window-count (get-window-loan-count borrower))
      (violations   (get repay-violations profile))
      (flags        (get flagged-count profile))
      (pool-size    (get pool-size proto))
    )
      ;; Compute intent score
      (let ((intent-score (compute-intent-score
                            init-block
                            stacks-block-height
                            touched
                            window-count
                            amount
                            pool-size
                            violations
                            flags)))
        (let ((outcome (outcome-from-score intent-score)))

          ;; Archive loan record
          (map-set loan-records
            { loan-id: loan-id }
            {
              borrower:          borrower,
              protocol-id:       (get protocol-id loan-data),
              amount:            amount,
              initiated-block:   init-block,
              repaid-block:      stacks-block-height,
              protocols-touched: touched,
              intent-score:      intent-score,
              outcome:           outcome
            })

          ;; Update borrower profile
          (map-set borrower-profiles
            { borrower: borrower }
            (merge profile {
              total-loans:     (+ (get total-loans profile) u1),
              total-volume:    (+ (get total-volume profile) amount),
              risk-score:      intent-score,
              last-seen-block: stacks-block-height
            }))

          ;; Remove active loan
          (map-delete active-loans { borrower: borrower })

          (ok {
            loan-id:      loan-id,
            intent-score: intent-score,
            outcome:      outcome
          })
        )
      )
    )
  )
)

;; Mark a loan as defaulted (called by owner/analyst when repay-deadline passed)
(define-public (record-default (borrower principal))
  (let (
    (loan-data (unwrap! (map-get? active-loans { borrower: borrower })
                         ERR-NO-ACTIVE-LOAN))
    (profile   (unwrap! (map-get? borrower-profiles { borrower: borrower })
                         ERR-NOT-REGISTERED))
  )
    (asserts! (or (is-owner) (is-analyst)) ERR-UNAUTHORIZED)
    (asserts! (not (get repaid loan-data)) ERR-LOAN-NOT-REPAID)

    (let (
      (loan-id (get loan-id loan-data))
      (amount  (get amount loan-data))
      (touched (get protocols-touched loan-data))
    )
      ;; Archive as defaulted
      (map-set loan-records
        { loan-id: loan-id }
        {
          borrower:          borrower,
          protocol-id:       (get protocol-id loan-data),
          amount:            amount,
          initiated-block:   (get initiated-block loan-data),
          repaid-block:      u0,
          protocols-touched: touched,
          intent-score:      SCORE-MAX,
          outcome:           "defaulted"
        })

      ;; Penalize borrower profile
      (map-set borrower-profiles
        { borrower: borrower }
        (merge profile {
          total-loans:      (+ (get total-loans profile) u1),
          total-volume:     (+ (get total-volume profile) amount),
          repay-violations: (+ (get repay-violations profile) u1),
          risk-score:       SCORE-MAX,
          last-seen-block:  stacks-block-height
        }))

      ;; Remove active loan
      (map-delete active-loans { borrower: borrower })

      (ok loan-id)
    )
  )
)

;; ============================================================
;; FLAGGING SYSTEM
;; ============================================================

(define-public (flag-loan (loan-id uint) (reason (string-ascii 128)))
  (let ((record (unwrap! (map-get? loan-records { loan-id: loan-id })
                          ERR-NO-ACTIVE-LOAN)))
    (asserts! (or (is-owner) (is-analyst)) ERR-UNAUTHORIZED)
    (asserts! (is-none (map-get? flagged-loans { loan-id: loan-id })) ERR-ALREADY-FLAGGED)

    ;; Mark loan flagged
    (map-set flagged-loans
      { loan-id: loan-id }
      {
        flagged-by:    tx-sender,
        flagged-block: stacks-block-height,
        reason:        reason
      })

    ;; Increment borrower flagged-count
    (match (map-get? borrower-profiles { borrower: (get borrower record) })
      profile
        (map-set borrower-profiles
          { borrower: (get borrower record) }
          (merge profile { flagged-count: (+ (get flagged-count profile) u1) }))
      false
    )

    (ok true)
  )
)

(define-public (unflag-loan (loan-id uint))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (asserts! (is-some (map-get? flagged-loans { loan-id: loan-id })) ERR-NOT-FLAGGED)
    (ok (map-delete flagged-loans { loan-id: loan-id }))
  )
)

;; ============================================================
;; ANALYSIS / READ-ONLY FUNCTIONS
;; ============================================================

;; Get full borrower profile
(define-read-only (get-borrower-profile (borrower principal))
  (map-get? borrower-profiles { borrower: borrower })
)

;; Get active loan for a borrower
(define-read-only (get-active-loan (borrower principal))
  (map-get? active-loans { borrower: borrower })
)

;; Get a finalized loan record
(define-read-only (get-loan-record (loan-id uint))
  (map-get? loan-records { loan-id: loan-id })
)

;; Get protocol info
(define-read-only (get-protocol (protocol-id principal))
  (map-get? registered-protocols { protocol-id: protocol-id })
)

;; Get borrower window stats
(define-read-only (get-borrower-window-stats (borrower principal))
  (map-get? borrower-window-stats { borrower: borrower })
)

;; Get flagged loan info
(define-read-only (get-flagged-loan (loan-id uint))
  (map-get? flagged-loans { loan-id: loan-id })
)

;; Check if a loan is flagged
(define-read-only (is-loan-flagged (loan-id uint))
  (is-some (map-get? flagged-loans { loan-id: loan-id }))
)

;; Get protocol interaction detail for a loan
(define-read-only (get-interaction
    (loan-id     uint)
    (protocol-id principal))
  (map-get? loan-protocol-interactions { loan-id: loan-id, protocol-id: protocol-id })
)

;; Get global counters
(define-read-only (get-global-stats)
  {
    total-loans:   (var-get total-loans-global),
    total-volume:  (var-get total-volume-global),
    next-loan-id:  (var-get next-loan-id),
    paused:        (var-get paused),
    current-block: stacks-block-height
  }
)

;; Simulate intent score without creating a loan
(define-read-only (simulate-intent-score
    (borrower    principal)
    (protocol-id principal)
    (amount      uint))
  (let (
    (profile (map-get? borrower-profiles { borrower: borrower }))
    (proto   (map-get? registered-protocols { protocol-id: protocol-id }))
    (w-stats (map-get? borrower-window-stats { borrower: borrower }))
  )
    (let (
      (violations (match profile p (get repay-violations p) u0))
      (flags      (match profile p (get flagged-count p) u0))
      (pool-size  (match proto    p (get pool-size p) u0))
      (loan-count (match w-stats  s
                    (if (>= (blocks-since (get window-start s)) ANALYSIS-WINDOW-BLOCKS)
                      u0
                      (get loan-count s))
                    u0))
    )
      {
        estimated-score: (compute-intent-score
                           stacks-block-height
                           stacks-block-height
                           u0
                           loan-count
                           amount
                           pool-size
                           violations
                           flags),
        borrower-known:  (is-some profile),
        protocol-known:  (is-some proto),
        is-blacklisted:  (match profile p (get is-blacklisted p) false)
      }
    )
  )
)

;; Classify a risk score into a human-readable tier label
(define-read-only (classify-score (score uint))
  (if (> score SCORE-MAX)
    "invalid"
    (if (>= score SCORE-HIGH-RISK)
      "high-risk"
      (if (>= score SCORE-MED-RISK)
        "medium-risk"
        (if (>= score SCORE-LOW-RISK)
          "low-risk"
          "benign"))))
)

;; Check whether a borrower is currently blacklisted
(define-read-only (is-blacklisted (borrower principal))
  (match (map-get? borrower-profiles { borrower: borrower })
    profile (get is-blacklisted profile)
    false
  )
)

;; Check whether a principal is an approved analyst
(define-read-only (is-approved-analyst (who principal))
  (is-some (map-get? analysts { analyst: who }))
)
