"""
Error codes that the Bitcoin app returns as two bytes of response data, in
addition to the status word, for some of the errors of a command. The same
value has a different meaning for each command.

See src/error_codes.h in https://github.com/LedgerHQ/app-bitcoin (as of version 2.6.0).
"""

from typing import Dict

from .command_builder import BitcoinInsType

ERROR_CODES: Dict[BitcoinInsType, Dict[int, str]] = {
    BitcoinInsType.REGISTER_WALLET: {
        0x0000: "The name of the wallet policy is not acceptable",
        0x0001: "The wallet policy does not meet the requirements of BIP 388 or the sanity rules of Miniscript",
        0x0002: "No key in the wallet policy was recognized as internal",
        0x0003: "A musig() key expression in the wallet policy has more than one internal key",
        0x0004: "The wallet policy has more key expressions with internal keys than supported for signing",
    },
    BitcoinInsType.SIGN_PSBT: {
        0x0000: "The wallet policy is not standard and must be registered first",
        0x0001: "A standard wallet policy must have an empty name",
        0x0002: "No key in the wallet policy was recognized as internal",
        0x0003: "An input has neither a non-witness UTXO nor a witness UTXO",
        0x0004: "The txid computed from a non-witness UTXO does not match the input's previous txid",
        0x0005: "The scriptPubKey or amount of a non-witness UTXO does not match the witness UTXO",
        0x0006: "A legacy input must have a non-witness UTXO and no witness UTXO",
        0x0007: "A segwit or taproot input must have a witness UTXO",
        0x0008: "An input with SIGHASH_SINGLE has no output at the same index",
        0x0009: "The transaction has more change outputs than allowed",
        0x000a: "The witness script of an input is incorrect",
        0x000b: "The redeem script of an input is incorrect",
        0x000c: "The wallet policy has too many internal keys",
        0x000d: "Non-standard sighash types must first be allowed in the app's settings",
        0x000e: "No lock time satisfies both the height-based and time-based requirements of the inputs",
        0x000f: "The required lock time of an input is out of range",
        0x0010: "The transaction does not have the structure of a BIP 322 to_sign transaction",
        0x0011: "The first input of the BIP 322 to_sign transaction does not spend the to_spend transaction",
        0x0012: "BIP 322 requires SIGHASH_ALL, or SIGHASH_DEFAULT for taproot inputs",
        0x0013: "The BIP 322 transaction uses an unsupported lock time, sequence or relative timelock",
        0x0014: "BIP 322 message signing is not allowed in a swap",
        0x0015: "All inputs of a BIP 322 proof of funds must belong to the wallet policy",
        0x0016: "The MuSig2 session id is empty or longer than 32 bytes",
        0x0017: "The device has no MuSig2 session for the public nonces in the PSBT",
    },
}


def describe_error_data(ins: BitcoinInsType, data: bytes) -> str:
    """Describe the response data that the app returned along with an error status word.

    Returns an empty string if there is no data.
    """
    if len(data) == 0:
        return ""
    if len(data) != 2:
        return f"error data {data.hex()}"

    code = int.from_bytes(data, byteorder="big")
    description = ERROR_CODES.get(ins, {}).get(code)
    if description is None:
        return f"error code 0x{code:04x}"
    return f"{description} (error code 0x{code:04x})"
