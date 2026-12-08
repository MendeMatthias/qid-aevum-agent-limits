// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title Blob
/// @notice Stores immutable bytes as the runtime code of a tiny contract and reads them back
///         with EXTCODECOPY. Reading 4 KB this way costs a few thousand gas, far less than SLOAD.
/// @dev The same idea as SSTORE2 (Solmate / Solady); this is a minimal version written for this repo.
///      Runtime code = 0x00 (STOP, so the contract cannot be called) || data.
library Blob {
    error BlobWriteFailed();

    function write(bytes memory data) internal returns (address ptr) {
        // init code: PUSH2 size, DUP1, PUSH1 0x0a, RETURNDATASIZE, CODECOPY, RETURNDATASIZE, RETURN
        // followed by the runtime code (0x00 || data)
        bytes memory init = abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a3d393df300", data);
        assembly ("memory-safe") {
            ptr := create(0, add(init, 32), mload(init))
        }
        if (ptr == address(0)) revert BlobWriteFailed();
    }

    function read(address ptr) internal view returns (bytes memory data) {
        uint256 size = ptr.code.length;
        if (size == 0) return data;
        data = new bytes(size - 1);
        assembly ("memory-safe") {
            extcodecopy(ptr, add(data, 32), 1, sub(size, 1))
        }
    }
}
