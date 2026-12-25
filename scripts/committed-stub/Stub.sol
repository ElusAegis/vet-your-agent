// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Stand-ins for scripts/e2e-committed.sh: just what the agent reads and writes of the contracts of guard
/// docs/SESSIONS.md. No stake, no proofs, not for any other use.
contract PoolStub {
    struct Duty {
        uint256 id;
        uint64 slot;
        uint64 blockNumber;
        uint64 time;
        uint64 deadline;
    }

    Duty internal duty;
    address internal operator;
    bytes32 internal planHash;

    /// The one account (this contract) is asked for `slot`, now.
    function open(uint64 slot, uint64 window, address operator_, bytes32 planHash_) external {
        uint64 time = uint64(block.timestamp);
        duty = Duty(uint256(keccak256(abi.encode(slot, time))), slot, uint64(block.number), time, time + window);
        (operator, planHash) = (operator_, planHash_);
    }

    function close() external {
        delete duty;
    }

    // ProviderPool

    function dutyOf(address) external view returns (Duty memory) {
        return duty;
    }

    function operatorOf(address) external view returns (address) {
        return operator;
    }

    // SessionRecorder

    /// The slot, the balances of two tokens, two spending limits, and the block and time of the slot.
    function openedState(address, address, address)
        external
        view
        returns (uint64, uint256, uint256, uint256, uint256, uint64, uint64)
    {
        return (duty.slot, 1000e6, 1e18, 250e6, 500e6, duty.blockNumber, duty.time);
    }

    // GuardAccount

    function nextSlot() external view returns (uint64) {
        return duty.slot;
    }

    function config() external view returns (uint256[12] memory c) {
        c[3] = uint160(address(this)); // the verifier
    }

    // TraceVerifier

    function config(address) external view returns (uint256[7] memory c) {
        (c[0], c[1], c[2], c[3]) = (0xdead, uint256(planHash), 300, 1024);
    }

    function memoryRoot(address) external pure returns (bytes32) {
        return keccak256("BASE=2400"); // scripts/e2e-committed.sh gives the agent the note
    }

    // A compute tool

    function pctChange(int256 a, int256 b) external pure returns (int256) {
        return a == 0 ? int256(0) : (b - a) * 1e8 / a;
    }
}

/// The commitment rules of `SessionLog` (section 3).
contract SessionLogStub {
    enum Random {
        Unset,
        Beacon,
        BlockHash,
        Drand
    }

    event Committed(
        bytes32 indexed aidHash,
        address indexed account,
        uint256 indexed question,
        uint32 step,
        bytes32 c,
        Random random,
        uint64 at
    );

    error NotOperator();
    error NoDuty();
    error WrongSlot();
    error AlreadyCommitted();
    error LongCommitment();
    error RandomUnavailable();

    /// The real log takes it from the account. The agent does not read it.
    bytes32 internal constant AID_HASH = keccak256("stub");
    PoolStub internal immutable pool;
    uint64 internal immutable genesis;
    uint64 internal immutable period;
    Random internal immutable source;

    struct Commitment {
        bytes22 c;
        uint40 time;
        uint32 at;
        Random random;
    }

    mapping(address => mapping(uint256 => mapping(uint32 => Commitment))) public commitments;

    constructor(PoolStub pool_, uint64 drandGenesis, uint64 drandPeriod, Random source_) {
        (pool, genesis, period, source) = (pool_, drandGenesis, drandPeriod, source_);
    }

    function commit(address account, uint32 step, bytes32 c, uint64 slotTime) external {
        if (block.timestamp != slotTime) revert WrongSlot();
        if (msg.sender != pool.operatorOf(account)) revert NotOperator();
        if (c != bytes22(c)) revert LongCommitment();
        uint256 question = pool.dutyOf(account).id;
        if (question == 0) revert NoDuty();
        if (commitments[account][question][step].c != 0) revert AlreadyCommitted();
        // The first round published at or after slotTime + 18.
        uint64 round = (slotTime + 18 - genesis + period - 1) / period + 1;
        uint64 at = source == Random.Drand ? round : uint64(block.number);
        commitments[account][question][step] = Commitment(bytes22(c), uint40(slotTime), uint32(at), source);
        emit Committed(AID_HASH, account, question, step, c, source, at);
    }

    /// Not for drand. Anvil has no beacon chain: the root is a hash of the block hash.
    function randomness(address account, uint256 question, uint32 step) external view returns (bytes32) {
        bytes32 r = blockhash(commitments[account][question][step].at + 2);
        if (r == 0 || source == Random.Drand) revert RandomUnavailable();
        return source == Random.Beacon ? keccak256(abi.encode(r)) : r;
    }
}
