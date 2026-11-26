// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title PaymentContract (SC_PAY) for ETLVS
/// @notice Manages DO prepaid service fees and CS mandatory security stake
///         with dual per-request escrow reservation for concurrent solvency.
contract PaymentContract {
    address public ownerDO;
    address public serverCS;
    address public verContract;

    uint256 public constant SERVICE_FEE = 0.002 ether;
    uint256 public constant PENALTY = 0.01 ether;
    uint256 public constant MIN_STAKE = 0.5 ether;

    uint256 public doBalance;
    uint256 public reservedFees;
    uint256 public csStake;
    uint256 public reservedStake;

    event VerContractBound(address indexed boundVerContract);
    event ServiceFeeDeposited(address indexed doAddr, uint256 amount, uint256 newBalance);
    event CSStaked(address indexed csAddr, uint256 amount, uint256 newStake);
    event FundsReserved(uint256 newReservedStake, uint256 newReservedFees);
    event DUCompensated(address indexed du, uint256 penalty);
    event FeeDistributed(address indexed cs, uint256 fee);

    modifier onlyDO() {
        require(msg.sender == ownerDO, "Only DO");
        _;
    }

    modifier onlyVer() {
        require(msg.sender == verContract, "Only VerContract");
        _;
    }

    constructor(address _ownerDO, address _serverCS) {
        require(_ownerDO != address(0) && _serverCS != address(0), "Zero address");
        ownerDO = _ownerDO;
        serverCS = _serverCS;
    }

    /// @notice One-time binding of VerificationContract (SC_VER) after deployment.
    function setVerContract(address _verContract) external onlyDO {
        require(verContract == address(0), "Already bound");
        require(_verContract != address(0), "Zero address");
        verContract = _verContract;
        emit VerContractBound(_verContract);
    }

    function depositServiceFee() public payable onlyDO {
        require(msg.value > 0, "Zero deposit");
        doBalance += msg.value;
        emit ServiceFeeDeposited(msg.sender, msg.value, doBalance);
    }

    function stakeCS() public payable {
        require(msg.sender == serverCS, "Only CS");
        require(msg.value > 0, "Zero stake");
        csStake += msg.value;
        emit CSStaked(msg.sender, msg.value, csStake);
    }

    function reserveFunds() external onlyVer {
        require(csStake >= MIN_STAKE && csStake - reservedStake >= PENALTY, "Low free stake");
        require(doBalance - reservedFees >= SERVICE_FEE, "Low free DO balance");
        reservedStake += PENALTY;
        reservedFees += SERVICE_FEE;
        emit FundsReserved(reservedStake, reservedFees);
    }

    function compensateDU(address payable DU) external onlyVer {
        reservedStake -= PENALTY;
        reservedFees -= SERVICE_FEE;
        csStake -= PENALTY;
        emit DUCompensated(DU, PENALTY);
        DU.transfer(PENALTY); // Solvent via reservedStake
    }

    function distributeFee() external onlyVer {
        reservedStake -= PENALTY;
        reservedFees -= SERVICE_FEE;
        doBalance -= SERVICE_FEE;
        emit FeeDistributed(serverCS, SERVICE_FEE);
        payable(serverCS).transfer(SERVICE_FEE); // Solvent via reservedFees
    }
}
