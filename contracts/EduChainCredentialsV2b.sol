// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title EduChainCredentialsV2b (REIMPLEMENTATION, variant b)
/// @notice Variant b: the credential hash is NOT stored; verifyCredential recomputes it
///         from the stored fields. This variant reproduces the paper's issuance gas.
/// @notice Rebuilt on 2026-12-21 from the specification in Section VI of the
///         EduChain paper (IRASET 2027 submission). The original source file
///         was lost; this is NOT the original code. Gas figures measured on
///         this contract must be reported as "reimplementation" values.
contract EduChainCredentialsV2b {
    // ------------------------------------------------------------------ types
    enum Status { None, Evaluated, Graded, Issued, Revoked }

    /// Six storage slots per (student, course) record, as described in the paper:
    /// slot 1: predictedScore, officialGrade, status, engine (3 + 20 bytes)
    /// slot 2: two timestamps (evaluatedAt, issuedAt)
    /// slots 3-5: hM, hx, hR (credential hash recomputed, not stored)
    struct Record {
        uint8 predictedScore;
        uint8 officialGrade;
        Status status;
        address engine;
        uint64 evaluatedAt;
        uint64 issuedAt;
        bytes32 modelHash;
        bytes32 inputHash;
        bytes32 reportHash;
    }

    struct Course {
        bytes32 approvedModelHash;
        uint8 threshold;
        bool active;
    }

    // ------------------------------------------------------------------ state
    address public admin;          // registrar (ideally a multisig)
    address public pendingAdmin;
    mapping(address => bool) public isAIEngine;
    mapping(bytes32 => Course) public courses;
    mapping(address => mapping(bytes32 => Record)) public records;

    // ----------------------------------------------------------------- errors
    error NotAdmin();
    error NotPendingAdmin();
    error NotAIEngine();
    error CourseInactive();
    error ModelNotApproved();
    error ScoreOutOfRange();
    error InvalidThreshold();
    error BadState();
    error BelowThreshold();
    error ZeroAddress();

    // ----------------------------------------------------------------- events
    event AIEngineSet(address indexed engine, bool allowed);
    event CourseConfigured(bytes32 indexed course, bytes32 approvedModelHash, uint8 threshold, bool active);
    event EvaluationRecorded(address indexed student, bytes32 indexed course, uint8 score,
                             address indexed engine, bytes32 modelHash, bytes32 inputHash, bytes32 reportHash);
    event OfficialGradeRecorded(address indexed student, bytes32 indexed course, uint8 grade);
    event CredentialIssued(address indexed student, bytes32 indexed course, bytes32 credentialHash);
    event CredentialRevoked(address indexed student, bytes32 indexed course, bytes32 credentialHash);
    event AdminTransferStarted(address indexed current, address indexed pending);
    event AdminTransferred(address indexed previous, address indexed current);

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    constructor() {
        admin = msg.sender;
        emit AdminTransferred(address(0), msg.sender);
    }

    // -------------------------------------------------------------- governance
    function setAIEngine(address engine, bool allowed) external onlyAdmin {
        if (engine == address(0)) revert ZeroAddress();
        isAIEngine[engine] = allowed;
        emit AIEngineSet(engine, allowed);
    }

    function transferAdmin(address newAdmin) external onlyAdmin {
        if (newAdmin == address(0)) revert ZeroAddress();
        pendingAdmin = newAdmin;
        emit AdminTransferStarted(admin, newAdmin);
    }

    function acceptAdmin() external {
        if (msg.sender != pendingAdmin) revert NotPendingAdmin();
        emit AdminTransferred(admin, msg.sender);
        admin = msg.sender;
        pendingAdmin = address(0);
    }

    // ----------------------------------------------------------------- courses
    function configureCourse(bytes32 course, bytes32 approvedModelHash, uint8 threshold, bool active)
        external
        onlyAdmin
    {
        if (threshold > 100) revert InvalidThreshold();
        courses[course] = Course(approvedModelHash, threshold, active);
        emit CourseConfigured(course, approvedModelHash, threshold, active);
    }

    // ------------------------------------------------------------- life cycle
    function recordEvaluation(
        address student,
        bytes32 course,
        uint8 score,
        bytes32 modelHash,
        bytes32 inputHash,
        bytes32 reportHash
    ) external {
        if (!isAIEngine[msg.sender]) revert NotAIEngine();
        Course storage c = courses[course];
        if (!c.active) revert CourseInactive();
        if (modelHash != c.approvedModelHash) revert ModelNotApproved();
        if (score > 100) revert ScoreOutOfRange();
        Record storage r = records[student][course];
        if (r.status != Status.None && r.status != Status.Evaluated) revert BadState();

        r.predictedScore = score;
        r.status = Status.Evaluated;
        r.engine = msg.sender;
        r.evaluatedAt = uint64(block.timestamp);
        r.modelHash = modelHash;
        r.inputHash = inputHash;
        r.reportHash = reportHash;
        emit EvaluationRecorded(student, course, score, msg.sender, modelHash, inputHash, reportHash);
    }

    function recordOfficialGrade(address student, bytes32 course, uint8 grade) external onlyAdmin {
        if (grade > 100) revert ScoreOutOfRange();
        Record storage r = records[student][course];
        if (r.status != Status.Evaluated) revert BadState();
        r.officialGrade = grade;
        r.status = Status.Graded;
        emit OfficialGradeRecorded(student, course, grade);
    }

    function issueCredential(address student, bytes32 course) external onlyAdmin {
        Record storage r = records[student][course];
        if (r.status != Status.Graded) revert BadState();
        if (r.officialGrade < courses[course].threshold) revert BelowThreshold();
        uint64 t = uint64(block.timestamp);
        bytes32 h = keccak256(
            abi.encode(
                block.chainid, address(this), student, course, r.officialGrade, r.predictedScore,
                r.modelHash, r.inputHash, r.reportHash, t
            )
        );
        r.issuedAt = t;
        r.status = Status.Issued;
        emit CredentialIssued(student, course, h);
    }

    function revokeCredential(address student, bytes32 course) external onlyAdmin {
        Record storage r = records[student][course];
        if (r.status != Status.Issued) revert BadState();
        r.status = Status.Revoked;
        emit CredentialRevoked(student, course, bytes32(0));
    }

    // ----------------------------------------------------------- verification
    function verifyCredential(address student, bytes32 course, bytes32 credentialHash)
        external
        view
        returns (bool)
    {
        Record storage r = records[student][course];
        if (r.status != Status.Issued) return false;
        return credentialHash == _hash(student, course, r);
    }

    function _hash(address student, bytes32 course, Record storage r) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                block.chainid, address(this), student, course, r.officialGrade, r.predictedScore,
                r.modelHash, r.inputHash, r.reportHash, r.issuedAt
            )
        );
    }

    /// Recompute hC from stored fields (lets anyone check that the hash matches the state).
    function recomputeCredentialHash(address student, bytes32 course) external view returns (bytes32) {
        Record storage r = records[student][course];
        return keccak256(
            abi.encode(
                block.chainid, address(this), student, course, r.officialGrade, r.predictedScore,
                r.modelHash, r.inputHash, r.reportHash, r.issuedAt
            )
        );
    }
}
