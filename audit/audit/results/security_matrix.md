| # | Goal | Property | V2b | D1 | D2 (fixed) | Mechanism V2b / D1 / D2 |
|---:|---|---|---|---|---|---|
| 1 | G1 | Only authorised engines submit | pass | enforced | enforced | isAIEngine check / isAIEngine check in submitPredictionBatch / same as D1 |
| 2 | G1 | Only the approved model hash is accepted | pass | audit-only | challengeable | modelHash == approved, per record / declared batch model only / declared batch model + challengePrediction (reason 2) |
| 3 | G1 | Scores bounded to [0, 100] | pass | audit-only | challengeable | ScoreOutOfRange, per record / none / challengePrediction (reason 1) |
| 4 | G1 | Unknown or inactive course rejected | pass | enforced | enforced | CourseInactive / CourseInactive / CourseInactive / CourseClosed |
| 5 | G1 | Revoked engine can no longer submit | pass | enforced | enforced | setAIEngine(false) / setAIEngine(false) / setAIEngine(false); also automatic after a proven violation |
| 6 | G2 | Engine address stored for each prediction | pass | holds | holds | engine stored per record (+ hM, hx per record) / engine stored per batch; hM, hx only in off-chain opening / same as D1 |
| 7 | G3 | No credential without official grade | pass | audit-only | enforced | issueCredential requires Graded / none (only the registrar submits batches, but the grade is never checked) / issueCredential requires Graded |
| 8 | G3 | Only the registrar enters grades | pass | enforced | enforced | onlyAdmin / onlyAdmin / onlyAdmin |
| 9 | G3 | Threshold read from storage, not from the call | pass | audit-only | enforced | BelowThreshold, threshold from storage / none (grade inside leaf, never checked) / BelowThreshold |
| 10 | G4 | Record frozen after grading | pass | audit-only | enforced | state machine: BadState / none (append-only, no freeze) / closeCourse -> CourseClosed |
| 11 | G4 | Record frozen after issuance | pass | audit-only | enforced | state machine: BadState / none (append-only, no freeze) / CourseClosed + BadState |
| 12 | G5 | No duplicate issuance | pass | audit-only | enforced | BadState / none / BadState |
| 13 | G5 | Credential hash recomputable from state | pass | holds | holds | hC recomputed from stored fields / leaf recomputed from holder's opening / hC recomputed from stored fields |
| 14 | G5 | Genuine credential verifies | pass | holds | holds | verifyCredential / verifyCredential (Merkle proof) / verifyCredential |
| 15 | G5 | Forged hash rejected | pass | holds | holds | verifyCredential / verifyCredential (Merkle proof) / verifyCredential |
| 16 | G5 | Revoked credential no longer verifies | pass | holds | holds | status Revoked / revokedCredentialLeaf / status Revoked |
| 17 | G6 | Two-step admin transfer | pass | holds | holds | transferAdmin / acceptAdmin / same / same |
| 18 | G6 | Pending admin cannot act before accepting | pass | enforced | enforced | onlyAdmin before acceptAdmin / same / same |
| 19 | -- | Honest leaf cannot be challenged (no false penalty) | n/a | n/a | holds | challengePrediction |
| 20 | -- | Forged opening not in the batch is rejected | n/a | n/a | holds | challengePrediction |

Tests: V2b `test_properties.py`; D1/D2 `test_properties_designs.py` (HYBRID=EduChainHybridFixed).
