// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IInnocenceVerifier} from "./interfaces/IInnocenceVerifier.sol";

/// @title StarkSweepBench
/// @notice Minimal pool stand-in that mirrors StealthInnocencePool._sweep verification:
///         builds pubSignals = [stateRoot, aspRoot, nullifierHash, value, contextHash],
///         staticcalls IInnocenceVerifier.verify, treats revert / bad return data as failure,
///         marks the nullifier spent, and pays recipient and relayer.
/// @dev contextHash = keccak256(abi.encode(chainid, pool, recipient, relayer, relayerFee)) % SNARK_SCALAR_FIELD,
///      the same formula as StealthInnocencePool.computeContextHash. State roots and association roots
///      are registered by the harness owner role for benchmarking; this is not the production pool.
///
///      Statement encoding for the v2 verifier (proof format SIV2): stateRoot, aspRoot and nullifierHash are
///      4-element Goldilocks digests packed into one word (limb i is bits 64 i to 64 i + 63, each limb below
///      p = 2^64 - 2^32 + 1), and value is below 2^128. The harness checks the same encoding before it calls
///      the verifier, so a root that no proof can match is never registered and a sweep with a statement the
///      verifier would reject fails early with BadParams.
contract StarkSweepBench {
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    /// @notice Goldilocks prime, the bound for every digest limb.
    uint256 public constant GOLDILOCKS_P = 0xFFFFFFFF00000001;
    /// @notice Exclusive bound for value in the v2 statement.
    uint256 public constant MAX_VALUE = 1 << 128;

    struct SweepParams {
        uint256 stateRoot;
        uint256 aspRoot;
        uint256 nullifierHash;
        uint256 value;
        address payable recipient;
        address payable relayer;
        uint256 relayerFee;
    }

    IInnocenceVerifier public immutable VERIFIER;
    address public immutable OWNER;
    mapping(uint256 => bool) public knownStateRoot;
    mapping(uint256 => bool) public knownAspRoot;
    mapping(uint256 => bool) public nullifierSpent;

    error InvalidProof();
    error NullifierAlreadySpent();
    error UnknownStateRoot();
    error InvalidAspRoot();
    error TransferFailed();
    error BadParams();
    error NotOwner();

    constructor(address verifier) {
        VERIFIER = IInnocenceVerifier(verifier);
        OWNER = msg.sender;
    }

    receive() external payable {}

    function registerRoots(uint256 stateRoot, uint256 aspRoot) external {
        if (msg.sender != OWNER) revert NotOwner();
        if (!isCanonicalDigest(stateRoot) || !isCanonicalDigest(aspRoot)) revert BadParams();
        knownStateRoot[stateRoot] = true;
        knownAspRoot[aspRoot] = true;
    }

    /// @notice True if every 64-bit limb of the packed digest is below the Goldilocks prime.
    function isCanonicalDigest(uint256 d) public pure returns (bool) {
        for (uint256 i = 0; i < 4; ++i) {
            if (((d >> (64 * i)) & 0xFFFFFFFFFFFFFFFF) >= GOLDILOCKS_P) return false;
        }
        return true;
    }

    function computeContextHash(address recipient, address relayer, uint256 relayerFee) public view returns (uint256) {
        return uint256(keccak256(abi.encode(block.chainid, address(this), recipient, relayer, relayerFee)))
            % SNARK_SCALAR_FIELD;
    }

    function sweepWithInnocenceProof(bytes calldata proof, SweepParams calldata params) external {
        if (params.value == 0 || params.recipient == address(0) || params.relayerFee > params.value) revert BadParams();
        if (params.value >= MAX_VALUE || !isCanonicalDigest(params.nullifierHash)) revert BadParams();
        if (nullifierSpent[params.nullifierHash]) revert NullifierAlreadySpent();
        if (!knownStateRoot[params.stateRoot]) revert UnknownStateRoot();
        if (!knownAspRoot[params.aspRoot]) revert InvalidAspRoot();

        uint256 contextHash = computeContextHash(params.recipient, params.relayer, params.relayerFee);
        uint256[5] memory pubSignals =
            [params.stateRoot, params.aspRoot, params.nullifierHash, params.value, contextHash];

        (bool success, bytes memory ret) =
            address(VERIFIER).staticcall(abi.encodeCall(IInnocenceVerifier.verify, (proof, pubSignals)));
        if (!success || ret.length != 32 || abi.decode(ret, (uint256)) != 1) revert InvalidProof();

        nullifierSpent[params.nullifierHash] = true;

        uint256 recipientAmount = params.value - params.relayerFee;
        if (recipientAmount != 0) {
            // slither-disable-next-line arbitrary-send-eth -- recipient is bound into contextHash checked by the verifier
            (bool sent,) = params.recipient.call{value: recipientAmount}("");
            if (!sent) revert TransferFailed();
        }
        if (params.relayerFee != 0) {
            // slither-disable-next-line arbitrary-send-eth -- relayer and fee are bound into contextHash checked by the verifier
            (bool sentFee,) = params.relayer.call{value: params.relayerFee}("");
            if (!sentFee) revert TransferFailed();
        }
    }
}
