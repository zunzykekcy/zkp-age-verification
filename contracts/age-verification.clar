;; ZKP Age Verification Contract
;; A privacy-preserving age verification system using cryptographic commitments

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-authorized (err u101))
(define-constant err-invalid-commitment (err u102))
(define-constant err-commitment-exists (err u103))
(define-constant err-commitment-not-found (err u104))
(define-constant err-invalid-threshold (err u105))
(define-constant err-verification-expired (err u106))
(define-constant err-invalid-verifier (err u107))
(define-constant err-verifier-exists (err u108))
(define-constant err-verifier-not-found (err u109))
(define-constant err-invalid-trust-level (err u110))
(define-constant err-already-verified (err u111))
(define-constant err-commitment-revoked (err u112))

;; Age thresholds supported
(define-constant threshold-teen u13)
(define-constant threshold-permit u16)
(define-constant threshold-adult u18)
(define-constant threshold-alcohol u21)
(define-constant threshold-senior u25)

;; Verification validity period (blocks)
(define-constant verification-validity u52560) ;; Approximately 1 year

;; Data Variables
(define-data-var total-commitments uint u0)
(define-data-var total-verifiers uint u0)
(define-data-var total-verifications uint u0)

;; Data Maps

;; Age commitment storage - maps user to their age commitment
(define-map age-commitments
  principal
  {
    commitment-hash: (buff 32),
    salt: (buff 32),
    registered-at: uint,
    updated-at: uint,
    is-active: bool,
    verifier: (optional principal)
  }
)

;; Verification records - tracks which thresholds users have verified
(define-map verification-records
  { user: principal, threshold: uint }
  {
    verified: bool,
    verified-at: uint,
    expires-at: uint,
    verifier: principal,
    proof-hash: (buff 32)
  }
)

;; Verifier registry - authorized entities that can validate commitments
(define-map verifier-registry
  principal
  {
    is-active: bool,
    trust-level: uint,
    registered-at: uint,
    total-verifications: uint,
    reputation-score: uint
  }
)

;; Verifier approvals - tracks which verifiers can validate specific users
(define-map verifier-approvals
  { user: principal, verifier: principal }
  { approved: bool, approved-at: uint }
)

;; Commitment revocations - tracks revoked commitments
(define-map commitment-revocations
  principal
  { revoked: bool, revoked-at: uint, reason: (string-ascii 256) }
)

;; Read-only functions

;; Get age commitment for a user
(define-read-only (get-age-commitment (user principal))
  (map-get? age-commitments user)
)

;; Get verification record for user and threshold
(define-read-only (get-verification-record (user principal) (threshold uint))
  (map-get? verification-records { user: user, threshold: threshold })
)

;; Get verifier information
(define-read-only (get-verifier-info (verifier principal))
  (map-get? verifier-registry verifier)
)

;; Check if user meets age threshold
(define-read-only (check-age-threshold (user principal) (threshold uint) (current-height uint))
  (let
    (
      (verification (map-get? verification-records { user: user, threshold: threshold }))
    )
    (match verification
      record
        (and
          (get verified record)
          (< current-height (get expires-at record))
        )
      false
    )
  )
)

;; Check if verifier is authorized
(define-read-only (is-authorized-verifier (verifier principal))
  (match (map-get? verifier-registry verifier)
    record (get is-active record)
    false
  )
)

;; Get verifier approval status
(define-read-only (get-verifier-approval (user principal) (verifier principal))
  (map-get? verifier-approvals { user: user, verifier: verifier })
)

;; Check if commitment is revoked
(define-read-only (is-commitment-revoked (user principal))
  (match (map-get? commitment-revocations user)
    record (get revoked record)
    false
  )
)

;; Get total statistics
(define-read-only (get-total-commitments)
  (var-get total-commitments)
)

(define-read-only (get-total-verifiers)
  (var-get total-verifiers)
)

(define-read-only (get-total-verifications)
  (var-get total-verifications)
)

;; Validate threshold value
(define-read-only (is-valid-threshold (threshold uint))
  (or
    (is-eq threshold threshold-teen)
    (or
      (is-eq threshold threshold-permit)
      (or
        (is-eq threshold threshold-adult)
        (or
          (is-eq threshold threshold-alcohol)
          (is-eq threshold threshold-senior)
        )
      )
    )
  )
)

;; Public functions

;; Register a new age commitment
(define-public (register-age-commitment (commitment-hash (buff 32)) (salt (buff 32)))
  (let
    (
      (existing-commitment (map-get? age-commitments tx-sender))
    )
    (asserts! (is-none existing-commitment) err-commitment-exists)
    (asserts! (> (len commitment-hash) u0) err-invalid-commitment)
    (asserts! (> (len salt) u0) err-invalid-commitment)
    
    (map-set age-commitments
      tx-sender
      {
        commitment-hash: commitment-hash,
        salt: salt,
        registered-at: stacks-block-height,
        updated-at: stacks-block-height,
        is-active: true,
        verifier: none
      }
    )
    
    (var-set total-commitments (+ (var-get total-commitments) u1))
    (ok true)
  )
)

;; Update existing age commitment
(define-public (update-age-commitment (commitment-hash (buff 32)) (salt (buff 32)))
  (let
    (
      (existing-commitment (map-get? age-commitments tx-sender))
    )
    (asserts! (is-some existing-commitment) err-commitment-not-found)
    (asserts! (> (len commitment-hash) u0) err-invalid-commitment)
    (asserts! (> (len salt) u0) err-invalid-commitment)
    (asserts! (not (is-commitment-revoked tx-sender)) err-commitment-revoked)
    
    (map-set age-commitments
      tx-sender
      {
        commitment-hash: commitment-hash,
        salt: salt,
        registered-at: (get registered-at (unwrap-panic existing-commitment)),
        updated-at: stacks-block-height,
        is-active: true,
        verifier: none
      }
    )
    
    (ok true)
  )
)

;; Register as a verifier (owner only)
(define-public (register-verifier (verifier principal) (trust-level uint))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-none (map-get? verifier-registry verifier)) err-verifier-exists)
    (asserts! (and (>= trust-level u1) (<= trust-level u5)) err-invalid-trust-level)
    
    (map-set verifier-registry
      verifier
      {
        is-active: true,
        trust-level: trust-level,
        registered-at: stacks-block-height,
        total-verifications: u0,
        reputation-score: u100
      }
    )
    
    (var-set total-verifiers (+ (var-get total-verifiers) u1))
    (ok true)
  )
)

;; Deactivate a verifier (owner only)
(define-public (deactivate-verifier (verifier principal))
  (let
    (
      (verifier-info (map-get? verifier-registry verifier))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-some verifier-info) err-verifier-not-found)
    
    (map-set verifier-registry
      verifier
      (merge (unwrap-panic verifier-info) { is-active: false })
    )
    
    (ok true)
  )
)

;; Approve a verifier for user's commitment
(define-public (approve-verifier (verifier principal))
  (begin
    (asserts! (is-authorized-verifier verifier) err-invalid-verifier)
    (asserts! (is-some (map-get? age-commitments tx-sender)) err-commitment-not-found)
    
    (map-set verifier-approvals
      { user: tx-sender, verifier: verifier }
      { approved: true, approved-at: stacks-block-height }
    )
    
    (ok true)
  )
)

;; Verify age threshold (verifier only)
(define-public (verify-age-threshold
  (user principal)
  (threshold uint)
  (proof-hash (buff 32))
)
  (let
    (
      (verifier-info (map-get? verifier-registry tx-sender))
      (commitment (map-get? age-commitments user))
      (approval (map-get? verifier-approvals { user: user, verifier: tx-sender }))
      (existing-verification (map-get? verification-records { user: user, threshold: threshold }))
    )
    (asserts! (is-some verifier-info) err-not-authorized)
    (asserts! (get is-active (unwrap-panic verifier-info)) err-not-authorized)
    (asserts! (is-some commitment) err-commitment-not-found)
    (asserts! (get is-active (unwrap-panic commitment)) err-commitment-not-found)
    (asserts! (is-valid-threshold threshold) err-invalid-threshold)
    (asserts! (is-some approval) err-not-authorized)
    (asserts! (get approved (unwrap-panic approval)) err-not-authorized)
    (asserts! (not (is-commitment-revoked user)) err-commitment-revoked)
    (asserts! (> (len proof-hash) u0) err-invalid-commitment)
    
    ;; Check if already verified and still valid
    (asserts! 
      (match existing-verification
        record (>= stacks-block-height (get expires-at record))
        true
      )
      err-already-verified
    )
    
    ;; Record the verification
    (map-set verification-records
      { user: user, threshold: threshold }
      {
        verified: true,
        verified-at: stacks-block-height,
        expires-at: (+ stacks-block-height verification-validity),
        verifier: tx-sender,
        proof-hash: proof-hash
      }
    )
    
    ;; Update verifier statistics
    (map-set verifier-registry
      tx-sender
      (merge
        (unwrap-panic verifier-info)
        { total-verifications: (+ (get total-verifications (unwrap-panic verifier-info)) u1) }
      )
    )
    
    (var-set total-verifications (+ (var-get total-verifications) u1))
    (ok true)
  )
)

;; Revoke a commitment (user or owner)
(define-public (revoke-commitment (user principal) (reason (string-ascii 256)))
  (begin
    (asserts!
      (or (is-eq tx-sender user) (is-eq tx-sender contract-owner))
      err-not-authorized
    )
    (asserts! (is-some (map-get? age-commitments user)) err-commitment-not-found)
    
    (map-set commitment-revocations
      user
      {
        revoked: true,
        revoked-at: stacks-block-height,
        reason: reason
      }
    )
    
    (map-set age-commitments
      user
      (merge
        (unwrap-panic (map-get? age-commitments user))
        { is-active: false }
      )
    )
    
    (ok true)
  )
)

;; Update verifier reputation (owner only)
(define-public (update-verifier-reputation (verifier principal) (new-score uint))
  (let
    (
      (verifier-info (map-get? verifier-registry verifier))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-some verifier-info) err-verifier-not-found)
    (asserts! (<= new-score u100) err-invalid-trust-level)
    
    (map-set verifier-registry
      verifier
      (merge (unwrap-panic verifier-info) { reputation-score: new-score })
    )
    
    (ok true)
  )
)

;; Reactivate a revoked commitment (user only)
(define-public (reactivate-commitment (commitment-hash (buff 32)) (salt (buff 32)))
  (begin
    (asserts! (is-commitment-revoked tx-sender) err-commitment-not-found)
    (asserts! (> (len commitment-hash) u0) err-invalid-commitment)
    (asserts! (> (len salt) u0) err-invalid-commitment)
    
    (map-set commitment-revocations
      tx-sender
      (merge
        (unwrap-panic (map-get? commitment-revocations tx-sender))
        { revoked: false }
      )
    )
    
    (map-set age-commitments
      tx-sender
      {
        commitment-hash: commitment-hash,
        salt: salt,
        registered-at: stacks-block-height,
        updated-at: stacks-block-height,
        is-active: true,
        verifier: none
      }
    )
    
    (ok true)
  )
)

;; title: age-verification
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

