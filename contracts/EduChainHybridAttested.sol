// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title EduChainHybridAttested (design D2-att, equivocation mitigation of 21/12/2026)
/// @notice Identical to EduChainHybridFixed, plus: a prediction batch is valid only after the registrar
///         accepts it (acceptBatch). Off-chain, the registrar first recomputes the root from the
///         openings delivered by the engine and checks one leaf per enrolled student and the rules
///         (see registrar_check.py). Equivocation (hidden extra leaves) changes the root and is refused.
/// @notice Identical to EduChainHybrid except: a batch already proven invalid cannot be challenged again
///         (the original accepted replays, which de-authorised a re-authorised engine).
/// @notice Predictions (sensitive "at-risk" scores) are anchored in salted Merkle batches, so they
///         never appear on-chain in clear. Per-prediction rules that the contract can no longer check
///         at write time (score <= 100, approved model, right course) become publicly CHALLENGEABLE:
///         anyone holding the opening of a leaf (e.g. the student, who receives it as a receipt) can
///         prove a violation on-chain, which invalidates the batch and de-authorises the engine.
///         Official grades and credentials stay per student and are enforced as in EduChain V2b.
///   prediction leaf = keccak256(bytes.concat(keccak256(abi.encode(
///                         student, course, score, modelHash, inputHash, reportHash, salt))))
contract EduChainHybridAttested {
    enum Status { None, Graded, Issued, Revoked }
    struct Course { bytes32 approvedModelHash; uint8 threshold; bool active; bool closed; }
    struct Batch { bytes32 root; bytes32 course; bytes32 modelHash; address engine; uint32 count; uint64 time; }
    /// one storage slot per (student, course)
    struct Record { uint8 officialGrade; Status status; uint64 issuedAt; }

    address public admin;
    address public pendingAdmin;
    mapping(address => bool) public isAIEngine;
    mapping(bytes32 => Course) public courses;
    mapping(uint256 => Batch) public predictionBatches;
    mapping(uint256 => bool) public batchInvalid;
    mapping(uint256 => bool) public batchAccepted;
    uint256 public nPredictionBatches;
    mapping(address => mapping(bytes32 => Record)) public records;

    error NotAdmin(); error NotPendingAdmin(); error NotAIEngine(); error CourseInactive();
    error CourseClosed(); error CourseNotClosed(); error ModelNotApproved(); error InvalidThreshold();
    error ScoreOutOfRange(); error BadState(); error BelowThreshold(); error ZeroAddress(); error EmptyBatch();
    error UnknownBatch(); error NotInBatch(); error NoViolation(); error AlreadyInvalid(); error AlreadyAccepted();

    event AIEngineSet(address indexed engine, bool allowed);
    event CourseConfigured(bytes32 indexed course, bytes32 approvedModelHash, uint8 threshold, bool active);
    event CourseClosedEvt(bytes32 indexed course);
    event PredictionBatch(uint256 indexed id, bytes32 indexed course, bytes32 root, address indexed engine, uint32 count);
    event BatchAccepted(uint256 indexed id);
    event ViolationProven(uint256 indexed batchId, address indexed engine, address indexed challenger, uint8 reason);
    event OfficialGradeRecorded(address indexed student, bytes32 indexed course, uint8 grade);
    event CredentialIssued(address indexed student, bytes32 indexed course, bytes32 credentialHash);
    event CredentialRevoked(address indexed student, bytes32 indexed course);
    event AdminTransferStarted(address indexed current, address indexed pending);
    event AdminTransferred(address indexed previous, address indexed current);

    modifier onlyAdmin() { if (msg.sender != admin) revert NotAdmin(); _; }

    constructor() { admin = msg.sender; emit AdminTransferred(address(0), msg.sender); }

    // ---------------------------------------------------------------- governance
    function setAIEngine(address engine, bool allowed) external onlyAdmin {
        if (engine == address(0)) revert ZeroAddress();
        isAIEngine[engine] = allowed; emit AIEngineSet(engine, allowed);
    }
    function transferAdmin(address a) external onlyAdmin {
        if (a == address(0)) revert ZeroAddress();
        pendingAdmin = a; emit AdminTransferStarted(admin, a);
    }
    function acceptAdmin() external {
        if (msg.sender != pendingAdmin) revert NotPendingAdmin();
        emit AdminTransferred(admin, msg.sender); admin = msg.sender; pendingAdmin = address(0);
    }
    function configureCourse(bytes32 course, bytes32 modelHash, uint8 threshold, bool active) external onlyAdmin {
        if (threshold > 100) revert InvalidThreshold();
        Course storage c = courses[course];
        if (c.closed) revert CourseClosed();
        c.approvedModelHash = modelHash; c.threshold = threshold; c.active = active;
        emit CourseConfigured(course, modelHash, threshold, active);
    }
    /// End of the prediction phase: no prediction batch can be added afterwards (freeze).
    function closeCourse(bytes32 course) external onlyAdmin {
        courses[course].closed = true; emit CourseClosedEvt(course);
    }

    // --------------------------------------------------------------- predictions
    function submitPredictionBatch(bytes32 course, bytes32 root, bytes32 modelHash, uint32 count) external {
        if (!isAIEngine[msg.sender]) revert NotAIEngine();
        Course storage c = courses[course];
        if (!c.active) revert CourseInactive();
        if (c.closed) revert CourseClosed();
        if (modelHash != c.approvedModelHash) revert ModelNotApproved();
        if (count == 0) revert EmptyBatch();
        uint256 id = nPredictionBatches++;
        predictionBatches[id] = Batch(root, course, modelHash, msg.sender, count, uint64(block.timestamp));
        emit PredictionBatch(id, course, root, msg.sender, count);
    }

    function predictionLeaf(address student, bytes32 course, uint256 score, bytes32 modelHash,
                            bytes32 inputHash, bytes32 reportHash, bytes32 salt) public pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(student, course, score, modelHash, inputHash, reportHash, salt))));
    }

    /// Registrar acceptance after the off-chain recomputation of the root (one leaf per enrolled student).
    function acceptBatch(uint256 id) external onlyAdmin {
        if (id >= nPredictionBatches) revert UnknownBatch();
        if (batchInvalid[id]) revert AlreadyInvalid();
        if (batchAccepted[id]) revert AlreadyAccepted();
        batchAccepted[id] = true;
        emit BatchAccepted(id);
    }

    function verifyPrediction(uint256 id, bytes32 leaf, bytes32[] calldata proof) external view returns (bool) {
        return id < nPredictionBatches && batchAccepted[id] && !batchInvalid[id] && _root(leaf, proof) == predictionBatches[id].root;
    }

    /// Public challenge: open one leaf of a batch; if it breaks a rule, the batch is invalidated
    /// and the engine loses its authorisation. Reason: 1 score > 100, 2 wrong model, 3 wrong course.
    function challengePrediction(uint256 id, address student, bytes32 course, uint256 score, bytes32 modelHash,
                                 bytes32 inputHash, bytes32 reportHash, bytes32 salt, bytes32[] calldata proof) external {
        if (id >= nPredictionBatches) revert UnknownBatch();
        if (batchInvalid[id]) revert AlreadyInvalid();
        Batch storage b = predictionBatches[id];
        bytes32 leaf = predictionLeaf(student, course, score, modelHash, inputHash, reportHash, salt);
        if (_root(leaf, proof) != b.root) revert NotInBatch();
        uint8 reason;
        if (score > 100) reason = 1;
        else if (modelHash != b.modelHash) reason = 2;
        else if (course != b.course) reason = 3;
        else revert NoViolation();
        batchInvalid[id] = true;
        isAIEngine[b.engine] = false;
        emit ViolationProven(id, b.engine, msg.sender, reason);
    }

    // ------------------------------------------------------ grades & credentials
    function recordOfficialGrade(address student, bytes32 course, uint8 grade) external onlyAdmin {
        if (!courses[course].closed) revert CourseNotClosed();
        if (grade > 100) revert ScoreOutOfRange();
        Record storage r = records[student][course];
        if (r.status != Status.None) revert BadState();
        r.officialGrade = grade; r.status = Status.Graded;
        emit OfficialGradeRecorded(student, course, grade);
    }

    function issueCredential(address student, bytes32 course) external onlyAdmin {
        Record storage r = records[student][course];
        if (r.status != Status.Graded) revert BadState();
        if (r.officialGrade < courses[course].threshold) revert BelowThreshold();
        r.issuedAt = uint64(block.timestamp); r.status = Status.Issued;
        emit CredentialIssued(student, course, _credHash(student, course, r));
    }

    function revokeCredential(address student, bytes32 course) external onlyAdmin {
        Record storage r = records[student][course];
        if (r.status != Status.Issued) revert BadState();
        r.status = Status.Revoked; emit CredentialRevoked(student, course);
    }

    function verifyCredential(address student, bytes32 course, bytes32 h) external view returns (bool) {
        Record storage r = records[student][course];
        return r.status == Status.Issued && h == _credHash(student, course, r);
    }

    function _credHash(address student, bytes32 course, Record storage r) internal view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), student, course, r.officialGrade, r.issuedAt));
    }

    function _root(bytes32 leaf, bytes32[] calldata proof) internal pure returns (bytes32 h) {
        h = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 p = proof[i];
            h = h < p ? keccak256(abi.encodePacked(h, p)) : keccak256(abi.encodePacked(p, h));
        }
    }
}
