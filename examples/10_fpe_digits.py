#!/usr/bin/env python
"""Format-preserving encryption of a 9-digit identifier.

Using the same 9-digit format for input and output lets ``ff1`` encrypt an
identifier without changing its length. The result fits the same fixed-width
field.

FF1 is deterministic and unauthenticated. Equal plaintexts map to equal
covertexts under the same tweak. Use distinct tweaks for different records
or contexts, such as a row ID or column name.
"""

import os

import fte


def main():
    print("=== Format-Preserving Encryption (9-digit identifier) ===\n")

    # This format has 10**9 values. FTE requires at least one million for FF1.
    id_format = fte.RegexFormat(r"^[0-9]+$", length=9)
    # Use 16, 24, or 32 bytes for FF1. Never reuse an AES-CTR-HMAC key.
    key = os.urandom(16)

    # Same format in and out -> FPE. Length is preserved automatically.
    cipher = fte.FTE(
        input_format=id_format, output_format=id_format, key=key, cipher="ff1"
    )

    # Synthetic demo identifiers (not real records).
    for account in (b"100000042", b"100000043", b"100000042"):
        # Each column uses its own tweak. The two covertexts can coincide.
        col_a = cipher.encrypt(account, tweak=b"accounts.number")
        col_b = cipher.encrypt(account, tweak=b"orders.account")

        print(f"input:                    {account.decode()}")
        print(f"  tweak accounts.number:  {col_a.decode()}")
        print(f"  tweak orders.account:   {col_b.decode()}")

        assert len(col_a) == 9 and col_a.isdigit()
        assert len(col_b) == 9 and col_b.isdigit()
        assert cipher.decrypt(col_a, tweak=b"accounts.number") == account
        assert cipher.decrypt(col_b, tweak=b"orders.account") == account
        print()

    print("The repeated input maps to the same covertext for a given tweak.")
    print("Every 9-digit value round-trips to a 9-digit covertext.")


if __name__ == "__main__":
    main()
