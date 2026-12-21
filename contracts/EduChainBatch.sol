// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title EduChainBatch (design D1: pure Merkle batching) - NEW for the STSE 2027 study
/// @notice Predictions and credentials are anchored only as Merkle roots. Leaves are salted
///         commitments computed off-chain; scores never appear on-chain.
///   prediction leaf  = keccak256(bytes.concat(keccak256(abi.encode(
///                          student, course, score, modelHash, inputHash, reportHash, salt))))
///   credential leaf  = keccak256(bytes.concat(keccak256(abi.encode(
///                          student, course, grade, salt))))
contract EduChainBatch {
    struct Course { bytes32 approvedModelHash; uint8 threshold; bool active; }
    /// 4 storage slots per batch
    struct Batch { bytes32 root; bytes32 course; bytes32 modelHash; address submitter; uint32 count; uint64 time; }

    address public admin;
    address public pendingAdmin;
    mapping(address => bool) public isAIEngine;
    mapping(bytes32 => Course) public courses;
    mapping(uint256 => Batch) public predictionBatches;
    mapping(uint256 => Batch) public credentialBatches;
    uint256 public nPredictionBatches;
    uint256 public nCredentialBatches;
    mapping(bytes32 => bool) public revokedCredentialLeaf;

    error NotAdmin(); error NotPendingAdmin(); error NotAIEngine(); error CourseInactive();
    error ModelNotApproved(); error InvalidThreshold(); error ZeroAddress(); error EmptyBatch();

    event AIEngineSet(address indexed engine, bool allowed);
    event CourseConfigured(bytes32 indexed course, bytes32 approvedModelHash, uint8 threshold, bool active);
    event PredictionBatch(uint256 indexed id, bytes32 indexed course, bytes32 root, address indexed engine, uint32 count);
    event CredentialBatch(uint256 indexed id, bytes32 indexed course, bytes32 root, uint32 count);
    event CredentialRevoked(bytes32 indexed leaf);
    event AdminTransferStarted(address indexed current, address indexed pending);
    event AdminTransferred(address indexed previous, address indexed current);

    modifier onlyAdmin() { if (msg.sender != admin) revert NotAdmin(); _; }

    constructor() { admin = msg.sender; emit AdminTransferred(address(0), msg.sender); }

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
        courses[course] = Course(modelHash, threshold, active);
        emit CourseConfigured(course, modelHash, threshold, active);
    }

    function submitPredictionBatch(bytes32 course, bytes32 root, bytes32 modelHash, uint32 count) external {
        if (!isAIEngine[msg.sender]) revert NotAIEngine();
        Course storage c = courses[course];
        if (!c.active) revert CourseInactive();
        if (modelHash != c.approvedModelHash) revert ModelNotApproved();
        if (count == 0) revert EmptyBatch();
        uint256 id = nPredictionBatches++;
        predictionBatches[id] = Batch(root, course, modelHash, msg.sender, count, uint64(block.timestamp));
        emit PredictionBatch(id, course, root, msg.sender, count);
    }

    function submitCredentialBatch(bytes32 course, bytes32 root, uint32 count) external onlyAdmin {
        if (!courses[course].active) revert CourseInactive();
        if (count == 0) revert EmptyBatch();
        uint256 id = nCredentialBatches++;
        credentialBatches[id] = Batch(root, course, bytes32(0), msg.sender, count, uint64(block.timestamp));
        emit CredentialBatch(id, course, root, count);
    }

    function revokeCredential(bytes32 leaf) external onlyAdmin {
        revokedCredentialLeaf[leaf] = true; emit CredentialRevoked(leaf);
    }

    function verifyPrediction(uint256 id, bytes32 leaf, bytes32[] calldata proof) external view returns (bool) {
        return id < nPredictionBatches && _root(leaf, proof) == predictionBatches[id].root;
    }
    function verifyCredential(uint256 id, bytes32 leaf, bytes32[] calldata proof) external view returns (bool) {
        return id < nCredentialBatches && !revokedCredentialLeaf[leaf] && _root(leaf, proof) == credentialBatches[id].root;
    }

    /// Sorted-pair Merkle path (same convention as OpenZeppelin MerkleProof)
    function _root(bytes32 leaf, bytes32[] calldata proof) internal pure returns (bytes32 h) {
        h = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 p = proof[i];
            h = h < p ? keccak256(abi.encodePacked(h, p)) : keccak256(abi.encodePacked(p, h));
        }
    }
}
