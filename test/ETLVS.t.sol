// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../contracts/PaymentContract.sol";
import "../contracts/VerificationContract.sol";

/// @title Foundry Security-Invariant Tests for ETLVS Smart Contracts
/// @notice Verifies Theorem 5 (Replay Resistance) and Theorem 6 (Smart Contract State Invariants).
contract ETLVSTest is Test {
    PaymentContract internal pay;
    VerificationContract internal ver;

    uint256 internal constant DO_KEY = 0xA11CE;
    uint256 internal constant CS_KEY = 0xB0B;
    uint256 internal constant CES_KEY = 0xC35;
    uint256 internal constant DU_KEY = 0xD00D;

    address internal ownerDO;
    address internal serverCS;
    address internal edgeCES;
    address payable internal du;

    uint256 internal constant EPOCH = 1;
    bytes32 internal constant SCOPE_ID = keccak256("scope-enron-v1");
    uint256 internal constant KW_ID = 7;

    bytes32[] internal validEids;
    bytes32[] internal validTags;

    function setUp() public {
        ownerDO = vm.addr(DO_KEY);
        serverCS = vm.addr(CS_KEY);
        edgeCES = vm.addr(CES_KEY);
        du = payable(vm.addr(DU_KEY));

        vm.deal(ownerDO, 10 ether);
        vm.deal(serverCS, 10 ether);
        vm.deal(du, 1 ether);

        pay = new PaymentContract(ownerDO, serverCS);
        ver = new VerificationContract(ownerDO, serverCS, edgeCES, address(pay));

        vm.prank(ownerDO);
        pay.setVerContract(address(ver));

        vm.prank(ownerDO);
        pay.depositServiceFee{value: 1 ether}();

        vm.prank(serverCS);
        pay.stakeCS{value: 0.5 ether}();

        // Populate a 2-document committed prefix chain for (EPOCH, SCOPE_ID, KW_ID)
        validEids = new bytes32[](2);
        validTags = new bytes32[](2);
        validEids[0] = keccak256("doc-1");
        validEids[1] = keccak256("doc-2");
        validTags[0] = keccak256("tag-1");
        validTags[1] = keccak256("tag-2");

        _commitVT(EPOCH, SCOPE_ID, KW_ID, validEids, validTags);
    }

    function _signEIP191(uint256 privKey, bytes32 h) internal pure returns (bytes memory) {
        bytes32 ethH = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", h));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privKey, ethH);
        return abi.encodePacked(r, s, v);
    }

    function _commitVT(
        uint256 epoch,
        bytes32 scopeId,
        uint256 kwId,
        bytes32[] memory eids,
        bytes32[] memory tags
    ) internal {
        uint256 tot = eids.length;
        bytes32[] memory keys = new bytes32[](tot + 1);
        bytes32[] memory digests = new bytes32[](tot + 1);
        bytes32 acc = keccak256(abi.encode("ETLVS-v1", epoch, scopeId, kwId, tot));
        keys[0] = keccak256(abi.encode(epoch, scopeId, kwId, uint256(0)));
        digests[0] = acc;
        for (uint256 i = 0; i < tot; i++) {
            acc = keccak256(abi.encode("ETLVS-item", acc, eids[i], tags[i], i + 1));
            keys[i + 1] = keccak256(abi.encode(epoch, scopeId, kwId, i + 1));
            digests[i + 1] = acc;
        }
        bytes32[] memory sKeys = new bytes32[](1);
        uint256[] memory cnts = new uint256[](1);
        sKeys[0] = keccak256(abi.encode(epoch, scopeId, kwId));
        cnts[0] = tot;

        vm.prank(ownerDO);
        ver.storeVT(keys, digests, sKeys, cnts);
    }

    function _register(bytes32 reqId, uint256 num, bytes32 tokenHash) internal {
        uint256 exp = block.timestamp + 600;
        bytes32 ah = keccak256(abi.encode("ETLVS-auth", du, EPOCH, SCOPE_ID, exp));
        bytes memory sigDO = _signEIP191(DO_KEY, ah);
        vm.prank(du);
        ver.registerSearch(reqId, EPOCH, SCOPE_ID, num, exp, tokenHash, sigDO);
    }

    function testStoreVTOnlyDO() public {
        bytes32[] memory emptyB = new bytes32[](0);
        uint256[] memory emptyU = new uint256[](0);
        vm.prank(du);
        vm.expectRevert(bytes("Only DO"));
        ver.storeVT(emptyB, emptyB, emptyB, emptyU);
    }

    function testRegisterSearchRejectsBadAuthAndExpiry() public {
        bytes32 reqId = keccak256("req-bad-auth");
        bytes32 tokenHash = keccak256("tok-1");
        uint256 exp = block.timestamp + 600;
        bytes32 ah = keccak256(abi.encode("ETLVS-auth", du, EPOCH, SCOPE_ID, exp));
        bytes memory forgedSig = _signEIP191(CS_KEY, ah);

        vm.prank(du);
        vm.expectRevert(bytes("Invalid DO auth"));
        ver.registerSearch(reqId, EPOCH, SCOPE_ID, 2, exp, tokenHash, forgedSig);

        // Expired authorization must revert
        vm.warp(exp + 1);
        bytes memory validSig = _signEIP191(DO_KEY, ah);
        vm.prank(du);
        vm.expectRevert(bytes("Invalid req"));
        ver.registerSearch(reqId, EPOCH, SCOPE_ID, 2, exp, tokenHash, validSig);
    }

    function testNormalVerifyPassDistributesFeeAndReleasesEscrow() public {
        bytes32 reqId = keccak256("req-pass");
        bytes32 tokenHash = keccak256("tok-pass");
        _register(reqId, 2, tokenHash);

        assertEq(pay.reservedStake(), pay.PENALTY());
        assertEq(pay.reservedFees(), pay.SERVICE_FEE());

        bytes32 rh = keccak256(abi.encode("ETLVS-res", reqId, tokenHash, KW_ID, validEids, validTags));
        bytes memory sigCS = _signEIP191(CS_KEY, rh);

        uint256 csBefore = serverCS.balance;
        vm.prank(du);
        bool ok = ver.verify(reqId, KW_ID, validEids, validTags, sigCS);

        assertTrue(ok);
        assertEq(serverCS.balance, csBefore + pay.SERVICE_FEE());
        assertEq(pay.reservedStake(), 0);
        assertEq(pay.reservedFees(), 0);

        // Replay must revert
        vm.prank(du);
        vm.expectRevert(bytes("Invalid caller/state"));
        ver.verify(reqId, KW_ID, validEids, validTags, sigCS);
    }

    function testTamperedOrTruncatedCSSignedProofSlashesCS() public {
        bytes32 reqId = keccak256("req-slash");
        bytes32 tokenHash = keccak256("tok-slash");
        _register(reqId, 2, tokenHash);

        // CS returns truncated 1-item prefix instead of K = 2
        bytes32[] memory truncEids = new bytes32[](1);
        bytes32[] memory truncTags = new bytes32[](1);
        truncEids[0] = validEids[0];
        truncTags[0] = validTags[0];

        bytes32 rh = keccak256(abi.encode("ETLVS-res", reqId, tokenHash, KW_ID, truncEids, truncTags));
        bytes memory sigCS = _signEIP191(CS_KEY, rh);

        uint256 duBefore = du.balance;
        uint256 stakeBefore = pay.csStake();
        vm.prank(du);
        bool ok = ver.verify(reqId, KW_ID, truncEids, truncTags, sigCS);

        assertFalse(ok);
        assertEq(du.balance, duBefore + pay.PENALTY());
        assertEq(pay.csStake(), stakeBefore - pay.PENALTY());
        assertEq(pay.reservedStake(), 0);
        assertEq(pay.reservedFees(), 0);
    }

    function testMaliciousDUCannotForgeProofToSlashCS() public {
        bytes32 reqId = keccak256("req-forged");
        bytes32 tokenHash = keccak256("tok-forged");
        _register(reqId, 2, tokenHash);

        bytes32[] memory emptyEids = new bytes32[](0);
        bytes32[] memory emptyTags = new bytes32[](0);
        bytes32 rh = keccak256(abi.encode("ETLVS-res", reqId, tokenHash, KW_ID, emptyEids, emptyTags));
        bytes memory fakeSig = _signEIP191(DU_KEY, rh);

        vm.prank(du);
        vm.expectRevert(bytes("Invalid CS sig"));
        ver.verify(reqId, KW_ID, emptyEids, emptyTags, fakeSig);
    }

    function testCommitResponseRequiresValidCESReceiptAndPrefix() public {
        bytes32 reqId = keccak256("req-commit");
        bytes32 tokenHash = keccak256("tok-commit");
        _register(reqId, 2, tokenHash);

        bytes32 rh = keccak256(abi.encode("ETLVS-res", reqId, tokenHash, KW_ID, validEids, validTags));
        bytes32 ack = keccak256(abi.encode("ETLVS-ack", reqId, rh));

        // 1) CS cannot forge C-ES receipt
        bytes memory badAck = _signEIP191(CS_KEY, ack);
        vm.prank(serverCS);
        vm.expectRevert(bytes("Invalid C-ES ack"));
        ver.commitResponse(reqId, KW_ID, validEids, validTags, badAck);

        // 2) Even with a C-ES receipt over bad data, invalid prefix must revert
        bytes32[] memory badEids = new bytes32[](1);
        bytes32[] memory badTags = new bytes32[](1);
        badEids[0] = validEids[0];
        badTags[0] = validTags[0];
        bytes32 badRh = keccak256(abi.encode("ETLVS-res", reqId, tokenHash, KW_ID, badEids, badTags));
        bytes memory ackOverBad = _signEIP191(CES_KEY, keccak256(abi.encode("ETLVS-ack", reqId, badRh)));
        vm.prank(serverCS);
        vm.expectRevert(bytes("Invalid prefix proof"));
        ver.commitResponse(reqId, KW_ID, badEids, badTags, ackOverBad);

        // 3) Valid C-ES receipt + valid prefix settles atomically
        bytes memory validAck = _signEIP191(CES_KEY, ack);
        uint256 csBefore = serverCS.balance;
        vm.prank(serverCS);
        ver.commitResponse(reqId, KW_ID, validEids, validTags, validAck);
        assertEq(serverCS.balance, csBefore + pay.SERVICE_FEE());
        assertEq(pay.reservedStake(), 0);
        assertEq(pay.reservedFees(), 0);
    }

    function testTimeoutSlashAndConcurrentEscrowSolvency() public {
        // Reserve 50 concurrent unsettled requests (0.5 ETH stake / 0.01 ETH penalty = 50)
        for (uint256 i = 0; i < 50; i++) {
            _register(keccak256(abi.encode("req-conc", i)), 2, keccak256(abi.encode("tok", i)));
        }
        assertEq(pay.reservedStake(), 0.5 ether);

        // 51st concurrent request must revert due to stake reservation cap
        uint256 exp = block.timestamp + 600;
        bytes32 ah = keccak256(abi.encode("ETLVS-auth", du, EPOCH, SCOPE_ID, exp));
        bytes memory sigDO = _signEIP191(DO_KEY, ah);
        vm.prank(du);
        vm.expectRevert(bytes("Low free stake"));
        ver.registerSearch(keccak256("req-51"), EPOCH, SCOPE_ID, 2, exp, keccak256("tok-51"), sigDO);

        // Advance past TIME_WINDOW; all 50 timeouts slash cleanly without reverting
        vm.warp(block.timestamp + ver.TIME_WINDOW() + 1);
        uint256 duBefore = du.balance;
        for (uint256 i = 0; i < 50; i++) {
            vm.prank(du);
            ver.claimTimeout(keccak256(abi.encode("req-conc", i)));
        }
        assertEq(du.balance, duBefore + 0.5 ether);
        assertEq(pay.csStake(), 0);
        assertEq(pay.reservedStake(), 0);
        assertEq(pay.reservedFees(), 0);
    }
}
