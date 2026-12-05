#!/usr/bin/env python3
"""IDA Pro 9.4 license generator and binary patcher.

Port of the reference ``keygen-9.4.js``. Two independent jobs:

1. Emit ``idapro.hexlic``: a canonical-JSON license payload signed with
   RSA-1024 (raw, unpadded, non-standard byte order -- see ``RsaSigner``).
2. Optionally patch the embedded RSA-1024 modulus in IDA's core binaries
   so the running product accepts that signature.

The byte order is NOT textbook RSA, and it is not even self-consistent. The
reference implementation reads the modulus and the private exponent as
little-endian integers, reads the message block as a big-endian integer, and
writes the result back as a little-endian byte string zero-extended to 128
bytes. ``RsaSigner.sign`` reproduces that exactly; do not "fix" it. Verified
byte-for-byte against the JS reference output.

Requires Python 3.10+. Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Iterator, TypeAlias, Union

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

#: Length of the pre-encryption block fed into the RSA primitive.
BLOCK_BYTES: Final[int] = 127

#: Offset at which the 32-byte SHA-256 digest lands inside that block.
HASH_OFFSET: Final[int] = 95

#: RSA modulus width in bytes (1024 bit).
SIG_BYTES: Final[int] = 128

#: Number of add-on licenses emitted.
ADDON_COUNT: Final[int] = 16

ADDON_CODES: Final[tuple[str, ...]] = (
    "LUMINA",
    "TEAMS",
    "HEXX86",
    "HEXX64",
    "HEXARM",
    "HEXARM64",
    "HEXMIPS",
    "HEXMIPS64",
    "HEXPPC",
    "HEXPPC64",
    "HEXRV",
    "HEXRV64",
    "HEXARC",
    "HEXARC64",
    "HEXV850",
    "HEXDALVIK",
)

LICENSE_ID: Final[str] = "14-0000-FFFF-88"
ADDON_START: Final[str] = "2025-07-20 00:00:00"
LICENSE_START: Final[str] = "2024-08-10 00:00:00"
EXPIRY: Final[str] = "2033-12-31 23:59:59"
ISSUED_ON: Final[str] = "2025-07-20 00:00:00"

MODULUS_HEX: Final[str] = (
    "3f0307607fed562fd5a163adc40fcc603373caa28414e64cdc4552a555b13ad4"
    "b3ad0a812800a03195300fd71634b90edb0d69ea710efebb2b0b9e72da2effb1"
    "49de70bcbfa94b86af01ce455dbbd5fa987207651c7b60c2e4cafd0654188d98"
    "c30f64dc084d8547f0ac32db91124af82b3b15bf922a31f1d5e332f27615cea7"
)

PRIVATE_EXPONENT_HEX: Final[str] = (
    "8b3f5fdfad7f87239734c530e2ecebeb4fa48d79518756c15fd54636801cf7ea"
    "6367100566bf8b52b16bec05258d8426ea94c15841ab2d37802c07349df4c208"
    "584e86d25a6bfb82966cb2ddcd3d654e9994e814ca470577362a937cc984e404"
    "a0b68d173aab3180130118e1b03ed209a9d8757560a85a3c9b0d3380e7907c4f"
)

#: 32-byte pad key, repeated to fill BLOCK_BYTES. Stored compactly because the
#: first 32 bytes repeat verbatim four times (last repetition truncated).
PADKEY_PERIOD_HEX: Final[str] = "e2a7c300dfcc777f89b57500d8151c7fb1d97b3f9f170393311234ceeb9e377a"

#: 128-byte modulus image as it appears in IDA 9.4 binaries.
PATCH_SEARCH_HEX: Final[str] = (
    "29f4481f796f9f66f2ff13cc4ab5b54f60845db603ba2c0bac8a9bc4b6cbdefc"
    "5c62bfc2f5ee850ac45ea97ad347e8b56dba5085af8c8aad9cc2ec626ca78a06"
    "8006d658f68651da31a0a77c65a70ed73a40d53b08edd403c095aa0bcffa52f3"
    "13ebcacaaa2ce5024a4e2b9aa70fc6092f38ae094d71e43f7690b5ddd3e9e4f7"
)

#: Replacement modulus image.
PATCH_REPLACE_HEX: Final[str] = (
    "a107b71c8a08ba5350934f7cf6e81be3a24dc2e35f7200d80cbd70b37ed6811d"
    "d2146d3cb7e20ad19b2544c0ef14c5c66ffbbdf226ec3f3d544c04385303ca4a"
    "7179299340022f5d50948bcf8a60307e2c196329e51a5296dc419e40fef3ef7c"
    "6f015a09ebd979e79615338985643e666c14897f9f597e11f44341f496d56861"
)

PATCH_TARGETS: Final[tuple[str, ...]] = (
    "ida.dll",
    "ida32.dll",
    "libida.so",
    "libida32.so",
    "libida.dylib",
    "libida32.dylib",
)

# --------------------------------------------------------------------------
# JSON value model
# --------------------------------------------------------------------------

JsonScalar: TypeAlias = Union[None, bool, int, float, str]
JsonValue: TypeAlias = Union[
    None,
    bool,
    int,
    float,
    str,
    list["JsonValue"],
    dict[str, "JsonValue"],
]


def canonical_json(value: JsonValue) -> str:
    """Serialize ``value`` the way the reference ``sort()`` does.

    Object keys sorted lexicographically at every depth, no whitespace, and
    strings escaped with JSON rules. Faithful port of the JS helper: identical
    key order is a hard requirement, because the digest is taken over this
    exact byte string.
    """
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _quote(value)
    if isinstance(value, bool):  # pragma: no cover - unreachable, bools handled above
        raise AssertionError("bool fell through")
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value))
        return repr(value)
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    return _object(value)


def _object(value: dict[str, JsonValue]) -> str:
    items: Iterator[str] = (
        f"{_quote(key)}:{canonical_json(value[key])}" for key in sorted(value)
    )
    return "{" + ",".join(items) + "}"


_ESCAPES: Final[dict[str, str]] = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _quote(text: str) -> str:
    """JSON string literal, matching ``JSON.stringify`` for the ASCII subset."""
    parts: list[str] = ['"']
    for char in text:
        escaped = _ESCAPES.get(char)
        if escaped is not None:
            parts.append(escaped)
        elif char < " ":
            parts.append(f"\\u{ord(char):04x}")
        else:
            parts.append(char)
    parts.append('"')
    return "".join(parts)


# --------------------------------------------------------------------------
# RSA primitive
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RsaSigner:
    """Raw RSA-1024 signer with the reference implementation's byte order.

    ``sign`` interprets the block big-endian, exponentiates with the private
    exponent, and emits the result little-endian, zero-extended to 128 bytes.
    The key material itself is loaded little-endian by :meth:`from_hex`.
    """

    modulus: int
    private_exponent: int

    def __post_init__(self) -> None:
        if not 0 < self.modulus < 1 << (SIG_BYTES * 8):
            raise ValueError(
                f"modulus must fit in {SIG_BYTES} bytes, "
                f"got {self.modulus.bit_length()} bits"
            )
        if not 0 < self.private_exponent < 1 << (SIG_BYTES * 8 + 8):
            raise ValueError("private exponent out of range for a 128-byte key")

    @classmethod
    def from_hex(cls, modulus_hex: str, exponent_hex: str) -> RsaSigner:
        """Load a key pair from big-endian-looking hex that is read reversed."""
        return cls(
            modulus=int.from_bytes(bytes.fromhex(modulus_hex), "little"),
            private_exponent=int.from_bytes(bytes.fromhex(exponent_hex), "little"),
        )

    def sign(self, block: bytes) -> bytes:
        if len(block) != BLOCK_BYTES:
            raise ValueError(f"block must be {BLOCK_BYTES} bytes, got {len(block)}")
        message = int.from_bytes(block, "big")
        signature = pow(message, self.private_exponent, self.modulus)
        out = signature.to_bytes(SIG_BYTES, "little")
        return out

    def verify_roundtrip(self, block: bytes, public_exponent: int) -> bool:
        """Sanity check: re-encrypt a signature and compare the integer."""
        message = int.from_bytes(block, "big")
        signature = pow(message, self.private_exponent, self.modulus)
        restored = pow(signature, public_exponent, self.modulus)
        return restored == message % self.modulus


def pad_key() -> bytes:
    """Expand the repeating 32-byte pad key to exactly BLOCK_BYTES."""
    period = bytes.fromhex(PADKEY_PERIOD_HEX)
    reps = (BLOCK_BYTES + len(period) - 1) // len(period)
    return (period * reps)[:BLOCK_BYTES]


def build_signing_block(digest: bytes) -> bytes:
    """Assemble the 127-byte block: zero padding, digest at offset 95, XOR pad."""
    if len(digest) != 32:
        raise ValueError(f"digest must be 32 bytes, got {len(digest)}")
    frame = bytearray(BLOCK_BYTES)
    frame[HASH_OFFSET : HASH_OFFSET + 32] = digest
    key = pad_key()
    block = bytearray(BLOCK_BYTES)
    for index in range(BLOCK_BYTES):
        block[index] = frame[index] ^ key[index]
    if block[0] == 0:
        block[0] = 1
    return bytes(block)


# --------------------------------------------------------------------------
# License document
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LicenseSpec:
    """Inputs for one license file."""

    name: str = "auth"
    email: str = "admin@hex-rays.com"
    product_version: str = "9.4"

    def addon_codes(self) -> tuple[str, ...]:
        return ADDON_CODES[:ADDON_COUNT]


def build_addon(index: int, code: str) -> dict[str, JsonValue]:
    return {
        "id": f"48-1337-B00B-{index:02d}",
        "code": code,
        "owner": LICENSE_ID,
        "start_date": ADDON_START,
        "end_date": EXPIRY,
    }


def build_payload(spec: LicenseSpec) -> dict[str, JsonValue]:
    addons: list[JsonValue] = [
        build_addon(index, code)
        for index, code in enumerate(spec.addon_codes(), start=1)
    ]
    entry: dict[str, JsonValue] = {
        "description": "license",
        "edition_id": "ida-pro",
        "id": LICENSE_ID,
        "license_type": "named",
        "product": "IDA",
        "seats": 1,
        "start_date": LICENSE_START,
        "end_date": EXPIRY,
        "issued_on": ISSUED_ON,
        "owner": spec.name,
        "product_id": "IDAPRO",
        "product_version": spec.product_version,
        "add_ons": addons,
        "features": [],
    }
    return {
        "name": spec.name,
        "email": spec.email,
        "licenses": [entry],
    }


def sign_payload(payload: dict[str, JsonValue], signer: RsaSigner) -> str:
    """Digest the canonical ``{"payload": ...}`` wrapper and sign it."""
    wrapper: dict[str, JsonValue] = {"payload": payload}
    data = canonical_json(wrapper).encode("utf-8")
    digest = hashlib.sha256(data).digest()
    block = build_signing_block(digest)
    return signer.sign(block).hex().upper()


def render_license(spec: LicenseSpec, signer: RsaSigner) -> str:
    """Produce the final JSON document as the reference script writes it."""
    payload = build_payload(spec)
    document: dict[str, JsonValue] = {
        "header": {"version": 1},
        "payload": payload,
        "signature": sign_payload(payload, signer),
    }
    # The reference writes the *sorted* form to disk, not a pretty form.
    return canonical_json(document)


# --------------------------------------------------------------------------
# Binary patcher
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PatchOutcome:
    path: Path
    hits: int
    already: int
    applied: bool
    backup: Path | None = None
    offsets: tuple[int, ...] = ()
    error: str = ""

    def describe(self, verbose: bool = False) -> str:
        if self.error:
            return f"{self.path.name}: {self.error}"
        if self.hits == 0:
            if self.already:
                return f"{self.path.name}: already patched ({self.already} occurrence(s))"
            return f"{self.path.name}: pattern not found"
        verb = "patched" if self.applied else "would patch"
        note = f", backup {self.backup.name}" if self.backup is not None else ""
        line = f"{self.path.name}: {verb} {self.hits} occurrence(s){note}"
        if verbose:
            spots = " ".join(f"@{offset:#010x}" for offset in self.offsets)
            line += f"\n    {spots}"
        return line


@dataclass(frozen=True, slots=True)
class RevertOutcome:
    path: Path
    status: str
    applied: bool
    backup: Path | None = None

    def describe(self) -> str:
        if self.status == "restored":
            return f"{self.path.name}: restored from {self.backup.name if self.backup else '.bak'}"
        return f"{self.path.name}: {self.status}"


def find_all(data: bytes, needle: bytes) -> list[int]:
    """Every offset at which ``needle`` starts, including overlapping hits."""
    if not needle:
        raise ValueError("needle must be non-empty")
    hits: list[int] = []
    start = 0
    while True:
        found = data.find(needle, start)
        if found < 0:
            return hits
        hits.append(found)
        start = found + 1


def count_occurrences(data: bytes, needle: bytes) -> int:
    return len(find_all(data, needle))


def replace_all(data: bytes, needle: bytes, replacement: bytes) -> tuple[bytes, int]:
    if len(needle) != len(replacement):
        raise ValueError("in-place patch requires equal lengths")
    if not needle:
        raise ValueError("needle must be non-empty")
    out = bytearray()
    hits = 0
    cursor = 0
    while True:
        found = data.find(needle, cursor)
        if found < 0:
            out += data[cursor:]
            return bytes(out), hits
        out += data[cursor:found]
        out += replacement
        cursor = found + len(needle)
        hits += 1


def patch_binary(path: Path, *, apply: bool) -> PatchOutcome:
    """Patch every occurrence of the modulus image in one binary.

    Writes only when ``apply`` is true, and only after laying down a ``.bak``
    copy of the untouched original on first run.
    """
    search = bytes.fromhex(PATCH_SEARCH_HEX)
    replacement = bytes.fromhex(PATCH_REPLACE_HEX)
    try:
        data = path.read_bytes()
    except PermissionError:
        return PatchOutcome(
            path=path, hits=0, already=0, applied=False,
            error="permission denied reading (run as administrator)",
        )

    already = count_occurrences(data, replacement)
    offsets = find_all(data, search)
    hits = len(offsets)
    if hits == 0:
        return PatchOutcome(path=path, hits=0, already=already, applied=False)

    try:
        new_data, replaced = replace_all(data, search, replacement)
        backup: Path | None = None
        if apply:
            backup = path.with_suffix(path.suffix + ".bak")
            if not backup.exists():
                backup.write_bytes(data)
            path.write_bytes(new_data)
    except PermissionError:
        return PatchOutcome(
            path=path, hits=hits, already=already, applied=False,
            offsets=tuple(offsets),
            error="permission denied writing (run as administrator)",
        )

    return PatchOutcome(
        path=path,
        hits=replaced,
        already=already,
        applied=apply,
        backup=backup,
        offsets=tuple(offsets),
    )


def revert_binary(path: Path, *, apply: bool) -> RevertOutcome:
    """Restore one binary from its ``.bak`` sibling, verifying the backup.

    Refuses to touch anything unless the backup demonstrably holds the
    unpatched image; a wrong or stale backup would be worse than no undo.
    """
    search = bytes.fromhex(PATCH_SEARCH_HEX)
    replacement = bytes.fromhex(PATCH_REPLACE_HEX)
    backup = path.with_suffix(path.suffix + ".bak")

    if not backup.is_file():
        return RevertOutcome(path=path, status="no backup found", applied=False)
    try:
        original = backup.read_bytes()
        current = path.read_bytes()
    except PermissionError:
        return RevertOutcome(
            path=path, status="permission denied (run as administrator)", applied=False
        )

    if not find_all(original, search):
        return RevertOutcome(
            path=path,
            status="backup does not contain the unpatched image, refusing",
            applied=False,
            backup=backup,
        )
    if current == original:
        return RevertOutcome(
            path=path, status="already pristine (matches backup)", applied=False, backup=backup
        )
    if not apply:
        return RevertOutcome(
            path=path, status="would restore from backup", applied=False, backup=backup
        )
    try:
        path.write_bytes(original)
    except PermissionError:
        return RevertOutcome(
            path=path, status="permission denied (run as administrator)", applied=False
        )
    restored = path.read_bytes()
    if find_all(restored, replacement):
        return RevertOutcome(
            path=path, status="restore incomplete, patched image still present", applied=False
        )
    return RevertOutcome(path=path, status="restored", applied=True, backup=backup)


def patch_directory(root: Path, *, apply: bool) -> list[PatchOutcome]:
    outcomes: list[PatchOutcome] = []
    for name in PATCH_TARGETS:
        candidate = root / name
        if not candidate.is_file():
            continue
        outcomes.append(patch_binary(candidate, apply=apply))
    return outcomes


def revert_directory(root: Path, *, apply: bool) -> list[RevertOutcome]:
    outcomes: list[RevertOutcome] = []
    for name in PATCH_TARGETS:
        candidate = root / name
        if not candidate.is_file():
            continue
        outcomes.append(revert_binary(candidate, apply=apply))
    return outcomes


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


@dataclass(slots=True)
class Options:
    output: Path = field(default_factory=lambda: Path("idapro.hexlic"))
    ida_dir: Path | None = None
    apply: bool = False
    revert: bool = False
    verbose: bool = False
    name: str = "auth"
    email: str = "admin@hex-rays.com"
    version: str = "9.4"
    quiet: bool = False


def parse_args(argv: list[str]) -> Options:
    parser = argparse.ArgumentParser(
        prog="keygen-9.4.py",
        description="Generate idapro.hexlic and optionally patch IDA binaries.",
    )
    parser.add_argument("-o", "--out", type=Path, default=Path("idapro.hexlic"))
    parser.add_argument(
        "--ida-dir",
        type=Path,
        default=None,
        help="directory holding ida.dll / libida.so; patched only with --apply",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="write the binary patch or revert (default: report only, nothing modified)",
    )
    parser.add_argument(
        "--revert",
        action="store_true",
        help="restore binaries from their .bak copies instead of patching",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="print the file offset of every patched occurrence",
    )
    parser.add_argument("--name", default="auth")
    parser.add_argument("--email", default="admin@hex-rays.com")
    parser.add_argument("--version", default="9.4", dest="version")
    parser.add_argument("-q", "--quiet", action="store_true")
    parsed = parser.parse_args(argv)
    return Options(
        output=parsed.out,
        ida_dir=parsed.ida_dir,
        apply=parsed.apply,
        revert=parsed.revert,
        verbose=parsed.verbose,
        name=parsed.name,
        email=parsed.email,
        version=parsed.version,
        quiet=parsed.quiet,
    )


def run(options: Options) -> int:
    if options.revert:
        return run_revert(options)

    signer = RsaSigner.from_hex(MODULUS_HEX, PRIVATE_EXPONENT_HEX)
    spec = LicenseSpec(
        name=options.name,
        email=options.email,
        product_version=options.version,
    )
    document = render_license(spec, signer)
    options.output.write_text(document, encoding="utf-8")
    if not options.quiet:
        print(f"license written: {options.output} ({len(document)} bytes)")

    if options.ida_dir is None:
        return 0
    outcomes = patch_directory(options.ida_dir, apply=options.apply)
    if not outcomes:
        print(f"no patch targets under {options.ida_dir}", file=sys.stderr)
        return 1
    for outcome in outcomes:
        print(outcome.describe(verbose=options.verbose))
    if not options.apply:
        print("dry run: pass --apply to modify binaries")
    return 0


def run_revert(options: Options) -> int:
    """Undo path: restores from backups, never touches the license file."""
    if options.ida_dir is None:
        print("--revert requires --ida-dir", file=sys.stderr)
        return 1
    outcomes = revert_directory(options.ida_dir, apply=options.apply)
    if not outcomes:
        print(f"no patch targets under {options.ida_dir}", file=sys.stderr)
        return 1
    for outcome in outcomes:
        print(outcome.describe())
    if not options.apply:
        print("dry run: pass --apply to actually restore")
    failures = [o for o in outcomes if o.status not in ("restored", "would restore from backup")]
    return 0 if not failures else 1


def main(argv: list[str] | None = None) -> int:
    return run(parse_args(sys.argv[1:] if argv is None else argv))


if __name__ == "__main__":
    raise SystemExit(main())
