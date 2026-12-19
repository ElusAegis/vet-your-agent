//! GUARD TEE agent (guard.tee.v1; spec: ElusAegis/guard `docs/tee-session-spec.md`, guide: `docs/guard-tee.md`).
//!
//! * [`enclave`]: the trusted part (simulated platform [`sim`]): fresh keys and a quote per session, one model call
//!   per admitted session, outcome escrowed to the witnesses.
//! * [`host`]: the untrusted operator: fetches drand, asks the witnesses to admit the enclave, relays shares and
//!   escrows, submits the attested outcome. Also the attacks a host could try (`--attack`).
//! * [`wire`], [`crypto`], [`aid`], [`decision`]: copies of the witness side's definitions (guard attester).

pub mod aid;
pub mod crypto;
pub mod decision;
pub mod enclave;
pub mod host;
pub mod sim;
pub mod wire;

alloy::sol! {
    #[sol(rpc)]
    interface ITeeAccount {
        struct Config {
            address identityRegistry;
            uint256 agentId;
            bytes32 aidHash;
            address verifier;
            uint64 maxWindow;
            uint64 epochLength;
            uint128 maxValuePerAction;
            uint128 maxValuePerEpoch;
            bool allowlistEnabled;
        }
        struct Intent {
            address target;
            uint256 value;
            bytes data;
            uint64 gasLimit;
            uint64 slot;
            uint64 notBefore;
            uint64 deadline;
            bytes32 inputCommitment;
        }
        function config() external view returns (Config memory);
        function nextSlot() external view returns (uint64);
        function executeAgent(Intent calldata intent, bytes calldata evidence) external returns (bytes memory);
        function recordNoAction(uint64 slot, uint64 notBefore, uint64 deadline, bytes32 inputCommitment, bytes calldata evidence) external;
        function reportAbort(uint64 slot, uint64 startedAt, bytes calldata signature) external;
        function sessionPolicy() external view returns (address sessionNotary, address sessionHost, uint64 abortGrace, uint128 abortPenalty, uint128 reporterReward);
        function hostBond() external view returns (uint256);
    }
    #[sol(rpc)]
    interface ITeeErc20 {
        function balanceOf(address who) external view returns (uint256);
    }
    #[sol(rpc)]
    interface ITeeOracle {
        function priceUsd(address token) external view returns (uint256);
    }
}
