// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title AuditAnchorRegistry
 * @dev Append-only, owner-authorized on-chain checkpoint registry for off-chain
 * tamper-evident SQLite audit hash chains.
 *
 * Stores ONLY compact cryptographic checkpoint metadata (streamId, 1-based anchorIndex,
 * committedSequence, chainHeadHash, previousAnchorHash, schemaVersion, anchorer, anchoredAt).
 * Does NOT store raw network traffic, 42-feature vectors, predictions, or detailed audit JSON.
 *
 * Trust Boundary:
 * - Validates checkpoint metadata invariants (monotonic sequence, previousAnchorHash linkage,
 *   non-zero stream/hash, schema version consistency).
 * - Does NOT verify off-chain SQLite row existence or row-by-row hash-chain continuity;
 *   independent off-chain recomputation + on-chain anchor comparison is required.
 */
contract AuditAnchorRegistry {
    address public owner;
    uint16 public constant SUPPORTED_SCHEMA_VERSION = 1;

    struct AnchorRecord {
        bytes32 streamId;
        uint256 anchorIndex;        // 1-based per-stream checkpoint index (1, 2, 3, ...)
        uint256 committedSequence;  // Off-chain chain sequence covered through this checkpoint
        bytes32 chainHeadHash;      // Off-chain entry_hash at committedSequence
        bytes32 previousAnchorHash; // Previous checkpoint's chainHeadHash (bytes32(0) for first)
        uint16 schemaVersion;
        address anchorer;
        uint256 anchoredAt;
    }

    // Mapping: sha256(stream_id_utf8) => append-only list of checkpoints (0-indexed internally)
    mapping(bytes32 => AnchorRecord[]) private _streamAnchors;

    event AnchorSubmitted(
        bytes32 indexed streamId,
        uint256 indexed anchorIndex,
        uint256 committedSequence,
        bytes32 chainHeadHash,
        bytes32 previousAnchorHash,
        uint16 schemaVersion,
        address anchorer,
        uint256 anchoredAt
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "AuditAnchorRegistry: caller is not the authorized owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /**
     * @notice Append a new cryptographic audit checkpoint for a given stream.
     * @dev Enforces strict monotonicity, previousAnchorHash continuity, schema consistency,
     *      and non-zero identifiers without overwriting or deleting prior checkpoints.
     */
    function submitAnchor(
        bytes32 streamId,
        uint256 committedSequence,
        bytes32 chainHeadHash,
        bytes32 previousAnchorHash,
        uint16 schemaVersion
    ) external onlyOwner returns (uint256 anchorIndex) {
        require(streamId != bytes32(0), "AuditAnchorRegistry: streamId cannot be zero");
        require(committedSequence > 0, "AuditAnchorRegistry: committedSequence must be greater than zero");
        require(chainHeadHash != bytes32(0), "AuditAnchorRegistry: chainHeadHash cannot be zero");
        require(schemaVersion == SUPPORTED_SCHEMA_VERSION, "AuditAnchorRegistry: unsupported schemaVersion");

        AnchorRecord[] storage anchors = _streamAnchors[streamId];
        uint256 count = anchors.length;

        if (count == 0) {
            require(
                previousAnchorHash == bytes32(0),
                "AuditAnchorRegistry: first anchor must reference zero genesis anchor"
            );
        } else {
            AnchorRecord storage prev = anchors[count - 1];
            require(
                committedSequence > prev.committedSequence,
                "AuditAnchorRegistry: committedSequence must strictly increase"
            );
            require(
                previousAnchorHash == prev.chainHeadHash,
                "AuditAnchorRegistry: previousAnchorHash must match previous chainHeadHash"
            );
            require(
                schemaVersion == prev.schemaVersion,
                "AuditAnchorRegistry: schemaVersion must remain consistent within stream"
            );
            require(
                chainHeadHash != prev.chainHeadHash,
                "AuditAnchorRegistry: chainHeadHash must advance at higher sequence"
            );
        }

        anchorIndex = count + 1;

        anchors.push(
            AnchorRecord({
                streamId: streamId,
                anchorIndex: anchorIndex,
                committedSequence: committedSequence,
                chainHeadHash: chainHeadHash,
                previousAnchorHash: previousAnchorHash,
                schemaVersion: schemaVersion,
                anchorer: msg.sender,
                anchoredAt: block.timestamp
            })
        );

        emit AnchorSubmitted(
            streamId,
            anchorIndex,
            committedSequence,
            chainHeadHash,
            previousAnchorHash,
            schemaVersion,
            msg.sender,
            block.timestamp
        );

        return anchorIndex;
    }

    /**
     * @notice Retrieve a historical checkpoint by its 1-based anchorIndex.
     */
    function getAnchor(bytes32 streamId, uint256 anchorIndex)
        external
        view
        returns (AnchorRecord memory)
    {
        require(anchorIndex > 0, "AuditAnchorRegistry: anchorIndex must be >= 1");
        AnchorRecord[] storage anchors = _streamAnchors[streamId];
        require(anchorIndex <= anchors.length, "AuditAnchorRegistry: anchorIndex out of range");
        return anchors[anchorIndex - 1];
    }

    /**
     * @notice Retrieve the latest checkpoint for a given stream.
     */
    function getLatestAnchor(bytes32 streamId)
        external
        view
        returns (AnchorRecord memory)
    {
        AnchorRecord[] storage anchors = _streamAnchors[streamId];
        uint256 count = anchors.length;
        require(count > 0, "AuditAnchorRegistry: stream has no anchors");
        return anchors[count - 1];
    }

    /**
     * @notice Return total number of anchored checkpoints for a stream.
     */
    function getAnchorCount(bytes32 streamId) external view returns (uint256) {
        return _streamAnchors[streamId].length;
    }

    /**
     * @notice Return true if at least one checkpoint has been anchored for the stream.
     */
    function hasAnchors(bytes32 streamId) external view returns (bool) {
        return _streamAnchors[streamId].length > 0;
    }
}
