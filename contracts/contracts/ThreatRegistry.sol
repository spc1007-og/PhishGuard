// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title ThreatRegistry
/// @notice Tamper-proof record of URL verdicts. Only hashes and verdicts are stored,
///         never the URL text or any private message content.
contract ThreatRegistry {
    enum Verdict { None, Safe, Suspicious, Phishing }

    struct Record {
        Verdict verdict;
        uint16 riskScore;      // 0-1000 (risk score x 1000)
        uint64 timestamp;
        address reporter;
        uint32 upvotes;
        uint32 downvotes;
        string evidenceCid;    // optional IPFS content ID
    }

    address public owner;
    mapping(address => bool) public analyzers;           // trusted AI backend wallets
    mapping(bytes32 => Record) private records;
    mapping(bytes32 => mapping(address => bool)) public hasVoted;
    mapping(address => int256) public reputation;

    event ThreatRecorded(bytes32 indexed urlHash, Verdict verdict, uint16 riskScore, address indexed reporter);
    event Voted(bytes32 indexed urlHash, address indexed voter, bool upvote);
    event AnalyzerSet(address indexed analyzer, bool allowed);

    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
        analyzers[msg.sender] = true;
    }

    function setAnalyzer(address analyzer, bool allowed) external onlyOwner {
        analyzers[analyzer] = allowed;
        emit AnalyzerSet(analyzer, allowed);
    }

    /// @notice Record a verdict for a URL hash. Callable by the AI backend wallet.
    function recordThreat(
        bytes32 urlHash,
        Verdict verdict,
        uint16 riskScore,
        string calldata evidenceCid
    ) external {
        require(analyzers[msg.sender], "Not an analyzer");
        require(verdict != Verdict.None, "Invalid verdict");
        require(riskScore <= 1000, "Score out of range");
        require(records[urlHash].verdict == Verdict.None, "Already recorded");

        records[urlHash] = Record({
            verdict: verdict,
            riskScore: riskScore,
            timestamp: uint64(block.timestamp),
            reporter: msg.sender,
            upvotes: 0,
            downvotes: 0,
            evidenceCid: evidenceCid
        });
        emit ThreatRecorded(urlHash, verdict, riskScore, msg.sender);
    }

    /// @notice Community members confirm or dispute a recorded verdict.
    function vote(bytes32 urlHash, bool upvote) external {
        Record storage r = records[urlHash];
        require(r.verdict != Verdict.None, "Unknown URL");
        require(!hasVoted[urlHash][msg.sender], "Already voted");

        hasVoted[urlHash][msg.sender] = true;
        if (upvote) {
            r.upvotes += 1;
            reputation[r.reporter] += 1;
        } else {
            r.downvotes += 1;
            reputation[r.reporter] -= 1;
        }
        emit Voted(urlHash, msg.sender, upvote);
    }

    function getRecord(bytes32 urlHash) external view returns (Record memory) {
        return records[urlHash];
    }

    function isKnown(bytes32 urlHash) external view returns (bool) {
        return records[urlHash].verdict != Verdict.None;
    }
}
