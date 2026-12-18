// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
// Adapted from EigenEarth clean-v4 (src/EigenEarth.sol), Saxon Nicholls.
pragma solidity 0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {ERC721Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC721/ERC721Upgradeable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";

import {InterestType, LandAsset, LandState, Tenement} from "./EigenTypes.sol";

/// @title EigenEarth (mine twin registry)
/// @notice One NFT per registered interest; for EigenGold, **one NFT per mine
/// project** (D19). Services (gold, copper, lending, carbon …) attach to the
/// NFT through the ServiceRegistry and keep their own ledgers keyed by its
/// token ID. Tenements are linked records with their own geometry.
///
/// Adapted from the owner's EigenEarth clean-v4: ERC-721 + AccessControl +
/// UUPS, ERC-4906 metadata events, ERC-5192 soulbound option, permissionless
/// minting gated by verification. Changes: solc 0.8.26 / OZ 5.5.0, custom
/// errors, a separate UPGRADER_ROLE, no Foundation, token IDs start at 1 (so
/// `mineKey(tokenId) = bytes32(tokenId)` is never zero), a jurisdiction field
/// and linked tenements.
///
/// Mine key: contracts that predate the NFT (HoldbackEscrow, Treasury,
/// DeliveryAgreementRegistry, DocumentRegistry, EnforcementAgent) key mines by
/// `bytes32 mineId`. They are not changed: `mineId = bytes32(tokenId)`, a pure
/// 1:1 mapping with no lookup table.
///
/// Treasury twin (D36, docs/TREASURY_NFT.md §6): an interest of type `Treasury` stands for RCH's Treasury, not a
/// mine. Only TREASURY_REGISTRAR_ROLE may mint one (minting is otherwise permissionless), it is always soulbound,
/// and no tenement can be linked to it (its location is a point: RCH's registered office).
contract EigenEarth is Initializable, ERC721Upgradeable, AccessControlUpgradeable, UUPSUpgradeable {
    using Strings for uint256;

    bytes32 public constant LAND_VERIFIER_ROLE = keccak256("LAND_VERIFIER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The guardian (the owner's Safe; owner, 4 December 2026): revokes an operational role at once, without
    /// the timelock. It can't grant, upgrade or touch the admin; granting stays the timelock's (its delay).
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The guardian may not revoke this role (the admin's and the upgrader's stay with the timelock).
    error GuardianCannotRevoke(bytes32 role);
    /// @notice May mint an interest of type `Treasury` (the Treasury twin, D36). Held by the timelock or the deployer
    /// during deployment only.
    bytes32 public constant TREASURY_REGISTRAR_ROLE = keccak256("TREASURY_REGISTRAR_ROLE");

    bytes4 private constant _INTERFACE_ID_ERC4906 = 0x49064906;
    bytes4 private constant _INTERFACE_ID_ERC5192 = 0xb45a3c0e;

    uint256 public nextTokenId;
    mapping(uint256 tokenId => LandAsset) private _assets;
    mapping(uint256 tokenId => bool) public landVerified;
    mapping(uint256 tokenId => bool) private _locked;
    mapping(bytes32 geomKey => uint256[]) private _geomKeyTokens;
    mapping(uint256 tokenId => Tenement[]) private _tenements;
    string private _baseTokenURI;

    event LandAssetMinted(
        address indexed to,
        uint256 indexed tokenId,
        bytes32 indexed geomKey,
        uint8 interest,
        uint16 jurisdiction,
        string title
    );
    event LandVerificationUpdated(uint256 indexed tokenId, bool verified, address indexed verifier);
    event LandStateChanged(uint256 indexed tokenId, LandState previous, LandState current, address indexed by);
    event TenementLinked(
        uint256 indexed tokenId, uint256 index, bytes32 indexed ref, bytes32 geomKey, bytes32 indexed tenure, string uri
    );
    event TenementActive(uint256 indexed tokenId, uint256 index, bool active);
    event MetadataUpdate(uint256 _tokenId);
    event BatchMetadataUpdate(uint256 _fromTokenId, uint256 _toTokenId);
    event Locked(uint256 tokenId);
    event BaseURISet(string baseURI);

    error ZeroAddress();
    error UnknownToken(uint256 tokenId);
    error NotOwnerOrVerifier();
    error RetiredIsTerminal();
    error Soulbound(uint256 tokenId);
    error BadIndex();
    /// @notice A `Treasury` interest needs TREASURY_REGISTRAR_ROLE to mint.
    error NotTreasuryRegistrar();
    /// @notice A `Treasury` interest has no tenements.
    error TreasuryHasNoTenements(uint256 tokenId);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(string calldata name_, string calldata symbol_, address admin) external initializer {
        if (admin == address(0)) revert ZeroAddress();
        __ERC721_init(name_, symbol_);
        __AccessControl_init();
        nextTokenId = 1;
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(LAND_VERIFIER_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    // ------------------------------------------------------------------ mint

    /// @notice Mint a registered interest. Permissionless: verification gates effect.
    function mint(address to, LandAsset calldata asset) external returns (uint256 tokenId) {
        if (to == address(0)) revert ZeroAddress();
        LandAsset memory a = asset;
        if (a.interest == InterestType.Treasury) {
            if (!hasRole(TREASURY_REGISTRAR_ROLE, msg.sender)) revert NotTreasuryRegistrar();
            a.soulbound = true; // always: the Treasury twin never moves to anyone else
        }
        tokenId = nextTokenId++;
        _mint(to, tokenId);
        a.state = LandState.Submitted;
        if (a.version == 0) a.version = 1;
        _assets[tokenId] = a;
        _geomKeyTokens[a.geomKey].push(tokenId);
        if (a.soulbound) {
            _locked[tokenId] = true;
            emit Locked(tokenId);
        }
        emit LandAssetMinted(to, tokenId, a.geomKey, uint8(a.interest), a.jurisdiction, a.title);
    }

    // --------------------------------------------- verification and lifecycle

    function setLandVerified(uint256 tokenId, bool verified) external onlyRole(LAND_VERIFIER_ROLE) {
        _requireExists(tokenId);
        landVerified[tokenId] = verified;
        if (verified && _assets[tokenId].state == LandState.Submitted) _setState(tokenId, LandState.Verified);
        emit LandVerificationUpdated(tokenId, verified, msg.sender);
        emit MetadataUpdate(tokenId);
    }

    function setState(uint256 tokenId, LandState newState) external onlyRole(LAND_VERIFIER_ROLE) {
        _requireExists(tokenId);
        if (_assets[tokenId].state == LandState.Retired) revert RetiredIsTerminal();
        _setState(tokenId, newState);
        emit MetadataUpdate(tokenId);
    }

    // -------------------------------------------------------------- tenements

    /// @notice Link a tenement or other interest to the mine (owner or verifier).
    /// @param tenure jurisdiction-qualified tenure code, e.g. "AU-QLD:ML" (MineCodes.sol); 0 if not stated
    function linkTenement(uint256 tokenId, bytes32 ref, bytes32 geomKey, bytes32 tenure, string calldata uri)
        external
    {
        _requireOwnerOrVerifier(tokenId);
        if (_assets[tokenId].interest == InterestType.Treasury) revert TreasuryHasNoTenements(tokenId);
        _tenements[tokenId].push(Tenement({ref: ref, geomKey: geomKey, uri: uri, active: true, tenure: tenure}));
        emit TenementLinked(tokenId, _tenements[tokenId].length - 1, ref, geomKey, tenure, uri);
        emit MetadataUpdate(tokenId);
    }

    /// @notice Mark a linked tenement surrendered or reinstated (verifier).
    function setTenementActive(uint256 tokenId, uint256 index, bool active) external onlyRole(LAND_VERIFIER_ROLE) {
        if (index >= _tenements[tokenId].length) revert BadIndex();
        _tenements[tokenId][index].active = active;
        emit TenementActive(tokenId, index, active);
        emit MetadataUpdate(tokenId);
    }

    // ------------------------------------------------------------------ views

    function exists(uint256 tokenId) public view returns (bool) {
        return _ownerOf(tokenId) != address(0);
    }

    /// @notice The gate services check: verified, and not Disputed or Retired.
    function isVerified(uint256 tokenId) external view returns (bool) {
        LandState st = _assets[tokenId].state;
        return exists(tokenId) && landVerified[tokenId] && st != LandState.Disputed && st != LandState.Retired;
    }

    /// @notice True if the NFT is a Treasury twin (interest `Treasury`, D36).
    function isTreasury(uint256 tokenId) external view returns (bool) {
        return exists(tokenId) && _assets[tokenId].interest == InterestType.Treasury;
    }

    /// @notice Key used by the bytes32-keyed contracts (1:1, never zero).
    function mineKey(uint256 tokenId) external pure returns (bytes32) {
        return bytes32(tokenId);
    }

    function getLandAsset(uint256 tokenId) external view returns (LandAsset memory) {
        _requireExists(tokenId);
        return _assets[tokenId];
    }

    function tenementsOf(uint256 tokenId) external view returns (Tenement[] memory) {
        return _tenements[tokenId];
    }

    function getInterestsByGeomKey(bytes32 geomKey) external view returns (uint256[] memory) {
        return _geomKeyTokens[geomKey];
    }

    function locked(uint256 tokenId) external view returns (bool) {
        _requireExists(tokenId);
        return _locked[tokenId];
    }

    function tokenURI(uint256 tokenId) public view override returns (string memory) {
        _requireOwned(tokenId);
        if (bytes(_baseTokenURI).length != 0) return string.concat(_baseTokenURI, tokenId.toString());
        string memory cid = _assets[tokenId].metadataCid;
        return bytes(cid).length == 0 ? "" : string.concat("ipfs://", cid);
    }

    function setBaseURI(string calldata baseURI_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _baseTokenURI = baseURI_;
        emit BaseURISet(baseURI_);
        emit BatchMetadataUpdate(0, type(uint256).max);
    }

    // --------------------------------------------------------------- internal

    function _setState(uint256 tokenId, LandState newState) private {
        LandState prev = _assets[tokenId].state;
        if (prev == newState) return;
        _assets[tokenId].state = newState;
        emit LandStateChanged(tokenId, prev, newState, msg.sender);
    }

    function _requireExists(uint256 tokenId) private view {
        if (!exists(tokenId)) revert UnknownToken(tokenId);
    }

    function _requireOwnerOrVerifier(uint256 tokenId) private view {
        _requireExists(tokenId);
        if (msg.sender != ownerOf(tokenId) && !hasRole(LAND_VERIFIER_ROLE, msg.sender)) revert NotOwnerOrVerifier();
    }

    /// @dev ERC-5192: soulbound interests cannot move (mint and burn allowed).
    function _update(address to, uint256 tokenId, address auth) internal override returns (address) {
        address from = _ownerOf(tokenId);
        if (from != address(0) && to != address(0) && _locked[tokenId]) revert Soulbound(tokenId);
        return super._update(to, tokenId, auth);
    }

    function supportsInterface(bytes4 interfaceId)
        public
        view
        override(ERC721Upgradeable, AccessControlUpgradeable)
        returns (bool)
    {
        return interfaceId == _INTERFACE_ID_ERC4906 || interfaceId == _INTERFACE_ID_ERC5192
            || super.supportsInterface(interfaceId);
    }

    /// @notice The guardian's instant revoke of `role` from `account` (never DEFAULT_ADMIN_ROLE or UPGRADER_ROLE).
    /// Granting is not the guardian's: it goes through the timelock.
    function guardianRevoke(bytes32 role, address account) external onlyRole(GUARDIAN_ROLE) {
        if (role == DEFAULT_ADMIN_ROLE || role == UPGRADER_ROLE) revert GuardianCannotRevoke(role);
        _revokeRole(role, account);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    uint256[42] private __gap;
}
