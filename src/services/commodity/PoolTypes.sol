// SPDX-License-Identifier: BUSL-1.1
// Copyright 2010-2026 Saxon Herschel Nicholls
pragma solidity 0.8.26;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

uint16 constant POOL_BPS = 10_000;
uint16 constant TOPUP_CAP_BPS = 1_000; // D3: 10% of own volume (in value, D19)
bytes32 constant DEFAULT_GROUP = "ALL";
bytes32 constant TREASURY_CLAIMANT = bytes32(0);

struct Member {
    bool listed;
    address service;
    uint16 year;
    bytes32 group;
    bytes32 commodity;
}

struct PoolPos {
    bytes32 series;
    uint256 tokenId;
    uint256 shortfall;
    uint256 ownCovered;
    uint256 pooledCovered; // own units, after haircut
    uint256 holdersOwed; // still owed to this series' holders for this mine
    uint256 transferIn; // covered by another metal, swap not yet settled
    uint256 topUpDue; // own units
    uint256 topUpPaid;
    uint256 topUpDeducted;
    uint256 reserveCovered;
    uint256 reserveRepaid;
    uint256 recovered;
}

/// Support given to a failed position, in US$ × 1e18 at reference prices.
struct Support {
    bytes32 supporter; // position key
    bool topUp; // true: Top-Up; false: Holdback draw
    uint256 assessedUsd;
    uint256 paidUsd;
    uint256 repaidUsd;
}

struct Ref {
    bytes32 covered;
    uint256 idx;
}

struct Transfer {
    bytes32 fromSeries;
    bytes32 toSeries;
    bytes32 coveredPos;
    uint256 fromUnits;
    uint256 toUnits;
    uint256 valueUsd;
    bool settled;
}

/// Working row for one position during settlement (memory only).
struct Row {
    bytes32 series;
    bytes32 pos;
    uint256 id;
    uint256 price;
    uint256 one;
    address escrow;
    uint256 issued;
    uint256 shortfall;
    uint256 bal;
    uint256 residual;
    bool eligible;
}

/// All MutualPool state, in one struct so the linked library can work on it.
struct PoolState {
    address treasury;
    uint16 haircutBps;
    bool reserveSubrogation;
    mapping(bytes32 seriesKey => Member) members;
    mapping(bytes32 group => mapping(uint16 year => bytes32[])) groupMembers;
    mapping(bytes32 group => mapping(uint16 year => uint8)) groupStage; // 0 open, 1 settled, 2 Top-Ups closed
    mapping(bytes32 commodity => uint256) refPrice; // US$ per whole unit × 1e18
    mapping(bytes32 posKey => PoolPos) pp;
    mapping(bytes32 coveredPos => Support[]) supportList;
    mapping(bytes32 payerPos => Ref[]) payerRefs;
    Transfer[] transfers;
    mapping(bytes32 seriesKey => uint256) seriesHoldersOwed;
    mapping(bytes32 seriesKey => uint256) seriesTransferIn;
    mapping(bytes32 seriesKey => mapping(bytes32 claimant => uint256)) claims;
}

function seriesKeyOf(address service, uint16 year) pure returns (bytes32) {
    return keccak256(abi.encode(service, year));
}

function posKeyOf(bytes32 series, uint256 tokenId) pure returns (bytes32) {
    return keccak256(abi.encode(series, tokenId));
}

function usdOf(uint256 units, uint256 price, uint256 one) pure returns (uint256) {
    return Math.mulDiv(units, price, one);
}
