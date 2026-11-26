// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./PaymentContract.sol";

/// @title VerificationContract (SC_VER) for ETLVS
/// @notice Authenticates DO-authorized search requests, verifies CS-signed
///         domain-separated Keccak-256 cumulative prefix proofs, supports
///         C-ES-attested settlement fallback, and enforces timeout slashing.
contract VerificationContract {
    address public ownerDO;
    address public serverCS;
    address public edgeCES;
    PaymentContract public SCPay;

    uint256 public constant TIME_WINDOW = 300; // 5 minutes

    mapping(bytes32 => bytes32) public VT;
    mapping(bytes32 => uint256) public maxDocCount;
    mapping(bytes32 => bool) public scopeInit;

    struct SearchReq {
        address payable du;
        uint256 epoch;
        bytes32 scopeId;
        uint256 num;
        bytes32 tokenHash;
        uint256 ts;
        bool settled;
    }

    mapping(bytes32 => SearchReq) public requests;

    event ProofAnchored(bytes32 indexed reqId, uint256 kwId, bytes32[] eid, bytes32[] tag);

    modifier onlyDO() {
        require(msg.sender == ownerDO, "Only DO");
        _;
    }

    modifier onlyCS() {
        require(msg.sender == serverCS, "Only CS");
        _;
    }

    constructor(
        address _ownerDO,
        address _serverCS,
        address _edgeCES,
        address _scPay
    ) {
        require(
            _ownerDO != address(0) &&
                _serverCS != address(0) &&
                _edgeCES != address(0) &&
                _scPay != address(0),
            "Zero address"
        );
        ownerDO = _ownerDO;
        serverCS = _serverCS;
        edgeCES = _edgeCES;
        SCPay = PaymentContract(_scPay);
    }

    /// @notice Recovers an EIP-191 Ethereum Signed Message signer from a 65-byte ECDSA signature.
    function recoverSigner(bytes32 h, bytes memory sig) internal pure returns (address) {
        require(sig.length == 65, "Bad sig");
        bytes32 ethH = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", h));
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        if (v < 27) {
            v += 27;
        }
        require(v == 27 || v == 28, "Bad v");
        address signer = ecrecover(ethH, v, r, s);
        require(signer != address(0), "Invalid sig");
        return signer;
    }

    /// @notice Recomputes the domain-separated Keccak-256 cumulative prefix chain against VT.
    function _checkPrefix(
        SearchReq storage req,
        uint256 kwId,
        bytes32[] memory eid,
        bytes32[] memory tag
    ) internal view returns (bool) {
        bytes32 sKey = keccak256(abi.encode(req.epoch, req.scopeId, kwId));
        if (!scopeInit[sKey]) return false;
        uint256 tot = maxDocCount[sKey];
        uint256 expNum = req.num <= tot ? req.num : tot;
        if (eid.length != expNum || eid.length != tag.length) return false;
        bytes32 acc = keccak256(abi.encode("ETLVS-v1", req.epoch, req.scopeId, kwId, tot));
        for (uint256 i = 0; i < eid.length; i++) {
            acc = keccak256(abi.encode("ETLVS-item", acc, eid[i], tag[i], i + 1));
        }
        return acc == VT[keccak256(abi.encode(req.epoch, req.scopeId, kwId, expNum))];
    }

    function storeVT(
        bytes32[] memory keys,
        bytes32[] memory digests,
        bytes32[] memory sKeys,
        uint256[] memory cnts
    ) public onlyDO {
        require(keys.length == digests.length && sKeys.length == cnts.length, "Length mismatch");
        for (uint256 i = 0; i < keys.length; i++) {
            VT[keys[i]] = digests[i];
        }
        for (uint256 j = 0; j < sKeys.length; j++) {
            maxDocCount[sKeys[j]] = cnts[j];
            scopeInit[sKeys[j]] = true;
        }
    }

    function registerSearch(
        bytes32 reqId,
        uint256 epoch,
        bytes32 scopeId,
        uint256 num,
        uint256 exp,
        bytes32 tokenHash,
        bytes memory sigDO
    ) public {
        require(requests[reqId].ts == 0 && num > 0 && block.timestamp <= exp, "Invalid req");
        bytes32 ah = keccak256(abi.encode("ETLVS-auth", msg.sender, epoch, scopeId, exp));
        require(recoverSigner(ah, sigDO) == ownerDO, "Invalid DO auth");
        SCPay.reserveFunds(); // Escrows both PENALTY (from CS stake) and SERVICE_FEE (from DO balance)
        requests[reqId] = SearchReq(
            payable(msg.sender),
            epoch,
            scopeId,
            num,
            tokenHash,
            block.timestamp,
            false
        );
    }

    function commitResponse(
        bytes32 reqId,
        uint256 kwId,
        bytes32[] memory eid,
        bytes32[] memory tag,
        bytes memory sigCES
    ) external onlyCS {
        SearchReq storage req = requests[reqId];
        require(req.ts > 0 && !req.settled && block.timestamp <= req.ts + TIME_WINDOW, "Cannot commit");
        bytes32 rh = keccak256(abi.encode("ETLVS-res", reqId, req.tokenHash, kwId, eid, tag));
        bytes32 ack = keccak256(abi.encode("ETLVS-ack", reqId, rh));
        require(recoverSigner(ack, sigCES) == edgeCES, "Invalid C-ES ack");
        require(_checkPrefix(req, kwId, eid, tag), "Invalid prefix proof");
        req.settled = true;
        emit ProofAnchored(reqId, kwId, eid, tag);
        SCPay.distributeFee();
    }

    function verify(
        bytes32 reqId,
        uint256 kwId,
        bytes32[] memory eid,
        bytes32[] memory tag,
        bytes memory sigCS
    ) public returns (bool) {
        SearchReq storage req = requests[reqId];
        require(!req.settled && req.ts > 0 && msg.sender == req.du, "Invalid caller/state");
        bytes32 rh = keccak256(abi.encode("ETLVS-res", reqId, req.tokenHash, kwId, eid, tag));
        require(recoverSigner(rh, sigCS) == serverCS, "Invalid CS sig");
        req.settled = true;
        if (_checkPrefix(req, kwId, eid, tag)) {
            SCPay.distributeFee();
            return true;
        }
        SCPay.compensateDU(req.du);
        return false;
    }

    function claimTimeout(bytes32 reqId) public {
        SearchReq storage req = requests[reqId];
        require(!req.settled && req.ts > 0 && msg.sender == req.du, "Invalid caller/state");
        require(block.timestamp > req.ts + TIME_WINDOW, "Not timed out");
        req.settled = true;
        SCPay.compensateDU(req.du);
    }
}
