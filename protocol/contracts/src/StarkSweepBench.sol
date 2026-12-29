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
contract StarkSweepBench {
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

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
        knownStateRoot[stateRoot] = true;
        knownAspRoot[aspRoot] = true;
    }

    function computeContextHash(address recipient, address relayer, uint256 relayerFee) public view returns (uint256) {
        return uint256(keccak256(abi.encode(block.chainid, address(this), recipient, relayer, relayerFee)))
            % SNARK_SCALAR_FIELD;
    }

    function sweepWithInnocenceProof(bytes calldata proof, SweepParams calldata params) external {
        if (params.value == 0 || params.recipient == address(0) || params.relayerFee > params.value) revert BadParams();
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
