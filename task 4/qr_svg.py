"""Pure-Python ISO/IEC 18004 QR Code SVG generator (Byte mode, ECC Level L, Versions 1-10).

Generates crisp inline ``<svg>`` QR codes for ``otpauth://`` URIs without
external dependencies or network requests.
"""

from __future__ import annotations

# Version capacity table for Byte mode, ECC Level L:
# version -> (size, total_codewords, ec_codewords_per_block, num_blocks_g1, data_cw_g1, num_blocks_g2, data_cw_g2)
_VERSION_SPECS: dict[int, tuple[int, int, int, int, int, int, int]] = {
    1: (21, 26, 7, 1, 19, 0, 0),
    2: (25, 44, 10, 1, 34, 0, 0),
    3: (29, 70, 15, 1, 55, 0, 0),
    4: (33, 100, 20, 1, 80, 0, 0),
    5: (37, 134, 26, 1, 108, 0, 0),
    6: (41, 172, 18, 2, 68, 0, 0),
    7: (45, 196, 20, 2, 78, 0, 0),
    8: (49, 242, 24, 2, 97, 0, 0),
    9: (53, 292, 30, 2, 116, 0, 0),
    10: (57, 346, 18, 2, 68, 2, 69),
}

_ALIGNMENT_CENTERS: dict[int, tuple[int, ...]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
}

# GF(256) lookup tables with primitive polynomial 0x11d (285)
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        next_poly = [0] * (len(poly) + 1)
        factor = _GF_EXP[i]
        for j, coeff in enumerate(poly):
            next_poly[j] ^= coeff
            next_poly[j + 1] ^= _gf_mul(coeff, factor)
        poly = next_poly
    return poly


def _rs_remainder(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_generator_poly(ec_len)
    res = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            for j in range(1, len(gen)):
                res[i + j] ^= _gf_mul(gen[j], coef)
    return res[len(data) :]


def _select_version(byte_len: int) -> int:
    for version, (_, _, _, b1, c1, b2, c2) in _VERSION_SPECS.items():
        data_cap = b1 * c1 + b2 * c2
        char_count_bits = 8 if version < 10 else 16
        header_bits = 4 + char_count_bits
        max_bytes = (data_cap * 8 - header_bits) // 8
        if byte_len <= max_bytes:
            return version
    raise ValueError("Payload too long for QR versions 1-10")


def _encode_data_codewords(payload: bytes, version: int) -> list[int]:
    _, _, _, b1, c1, b2, c2 = _VERSION_SPECS[version]
    total_data_cw = b1 * c1 + b2 * c2
    total_bits = total_data_cw * 8

    bits: list[int] = []

    def append_bits(val: int, length: int) -> None:
        for shift in range(length - 1, -1, -1):
            bits.append((val >> shift) & 1)

    # Mode indicator: Byte = 0100
    append_bits(0b0100, 4)
    char_count_bits = 8 if version < 10 else 16
    append_bits(len(payload), char_count_bits)
    for b in payload:
        append_bits(b, 8)

    # Terminator (up to 4 zeros)
    terminator_len = min(4, total_bits - len(bits))
    bits.extend([0] * terminator_len)
    # Pad to byte boundary
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords = [
        int("".join(str(bit) for bit in bits[i : i + 8]), 2)
        for i in range(0, len(bits), 8)
    ]
    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(codewords) < total_data_cw:
        codewords.append(pad_bytes[pad_idx % 2])
        pad_idx += 1
    return codewords


def _interleave_blocks(data_cw: list[int], version: int) -> list[int]:
    _, _, ec_cw, b1, c1, b2, c2 = _VERSION_SPECS[version]
    blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0
    for count, length in ((b1, c1), (b2, c2)):
        for _ in range(count):
            blk = data_cw[offset : offset + length]
            offset += length
            blocks.append(blk)
            ec_blocks.append(_rs_remainder(blk, ec_cw))

    result: list[int] = []
    max_data_len = max(len(b) for b in blocks)
    for i in range(max_data_len):
        for blk in blocks:
            if i < len(blk):
                result.append(blk[i])
    for i in range(ec_cw):
        for ec in ec_blocks:
            result.append(ec[i])
    return result


def _place_function_patterns(version: int) -> tuple[list[list[bool]], list[list[bool]]]:
    size = _VERSION_SPECS[version][0]
    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, dark: bool) -> None:
        modules[r][c] = dark
        is_func[r][c] = True

    def draw_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                rr, cc = top + dr, left + dc
                if 0 <= rr < size and 0 <= cc < size:
                    dark = (
                        0 <= dr <= 6
                        and 0 <= dc <= 6
                        and (
                            dr in (0, 6)
                            or dc in (0, 6)
                            or (2 <= dr <= 4 and 2 <= dc <= 4)
                        )
                    )
                    set_func(rr, cc, dark)

    draw_finder(0, 0)
    draw_finder(0, size - 7)
    draw_finder(size - 7, 0)

    # Alignment patterns
    centers = _ALIGNMENT_CENTERS[version]
    for r_c in centers:
        for c_c in centers:
            if is_func[r_c][c_c]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    set_func(r_c + dr, c_c + dc, dark)

    # Timing patterns
    for i in range(8, size - 8):
        dark = i % 2 == 0
        if not is_func[6][i]:
            set_func(6, i, dark)
        if not is_func[i][6]:
            set_func(i, 6, dark)

    # Dark module
    set_func(4 * version + 9, 8, True)

    # Reserve format info areas
    for i in range(9):
        if not is_func[8][i]:
            is_func[8][i] = True
        if not is_func[i][8]:
            is_func[i][8] = True
    for i in range(8):
        is_func[8][size - 1 - i] = True
        if i < 7:
            is_func[size - 1 - i][8] = True

    # Reserve version info areas for version >= 7
    if version >= 7:
        for r in range(6):
            for c in range(size - 11, size - 8):
                is_func[r][c] = True
                is_func[c][r] = True

    return modules, is_func


def _draw_format_bits(modules: list[list[bool]], size: int, mask: int) -> None:
    # ECC level L = 01
    data = (0b01 << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    bits = ((data << 10) | rem) ^ 0x5412

    for i in range(6):
        modules[8][i] = bool((bits >> i) & 1)
    modules[8][7] = bool((bits >> 6) & 1)
    modules[8][8] = bool((bits >> 7) & 1)
    modules[7][8] = bool((bits >> 8) & 1)
    for i in range(9, 15):
        modules[14 - i][8] = bool((bits >> i) & 1)

    for i in range(8):
        modules[size - 1 - i][8] = bool((bits >> i) & 1)
    for i in range(8, 15):
        modules[8][size - 15 + i] = bool((bits >> i) & 1)


def _draw_version_bits(modules: list[list[bool]], version: int) -> None:
    if version < 7:
        return
    size = len(modules)
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    bits = (version << 12) | rem
    for i in range(18):
        dark = bool((bits >> i) & 1)
        r = i // 3
        c = size - 11 + (i % 3)
        modules[r][c] = dark
        modules[c][r] = dark


def _place_data_bits(
    modules: list[list[bool]], is_func: list[list[bool]], all_cw: list[int]
) -> None:
    size = len(modules)
    bit_stream = []
    for cw in all_cw:
        for shift in range(7, -1, -1):
            bit_stream.append(bool((cw >> shift) & 1))

    idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for row in rows:
            for c in (col, col - 1):
                if not is_func[row][c]:
                    modules[row][c] = bit_stream[idx] if idx < len(bit_stream) else False
                    idx += 1
        upward = not upward
        col -= 2


def _mask_predicate(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _penalty_score(modules: list[list[bool]]) -> int:
    size = len(modules)
    penalty = 0

    # Rule 1: runs of 5+ same color
    for r in range(size):
        run = 1
        for c in range(1, size):
            if modules[r][c] == modules[r][c - 1]:
                run += 1
                if run == 5:
                    penalty += 3
                elif run > 5:
                    penalty += 1
            else:
                run = 1
    for c in range(size):
        run = 1
        for r in range(1, size):
            if modules[r][c] == modules[r - 1][c]:
                run += 1
                if run == 5:
                    penalty += 3
                elif run > 5:
                    penalty += 1
            else:
                run = 1

    # Rule 2: 2x2 blocks
    for r in range(size - 1):
        for c in range(size - 1):
            v = modules[r][c]
            if v == modules[r][c + 1] == modules[r + 1][c] == modules[r + 1][c + 1]:
                penalty += 3

    # Rule 3: finder-like patterns 1:1:3:1:1 with 4 light before/after
    pat1 = [True, False, True, True, True, False, True, False, False, False, False]
    pat2 = [False, False, False, False, True, False, True, True, True, False, True]
    for r in range(size):
        for c in range(size - 10):
            row_slice = modules[r][c : c + 11]
            if row_slice == pat1 or row_slice == pat2:
                penalty += 40
    for c in range(size):
        for r in range(size - 10):
            col_slice = [modules[r + k][c] for k in range(11)]
            if col_slice == pat1 or col_slice == pat2:
                penalty += 40

    # Rule 4: dark module ratio
    dark_count = sum(1 for row in modules for cell in row if cell)
    total = size * size
    pct = (dark_count * 100) // total
    penalty += (abs(pct - 50) // 5) * 10
    return penalty


def build_qr_matrix(text: str) -> list[list[bool]]:
    """Build a boolean QR matrix (True = dark module) for the given text."""
    payload = text.encode("utf-8")
    version = _select_version(len(payload))
    data_cw = _encode_data_codewords(payload, version)
    all_cw = _interleave_blocks(data_cw, version)
    base_modules, is_func = _place_function_patterns(version)
    _place_data_bits(base_modules, is_func, all_cw)
    _draw_version_bits(base_modules, version)

    size = len(base_modules)
    best_mask = 0
    best_score = 10**9
    best_modules: list[list[bool]] = []

    for mask in range(8):
        cand = [row[:] for row in base_modules]
        for r in range(size):
            for c in range(size):
                if not is_func[r][c] and _mask_predicate(mask, r, c):
                    cand[r][c] = not cand[r][c]
        _draw_format_bits(cand, size, mask)
        score = _penalty_score(cand)
        if score < best_score:
            best_score = score
            best_mask = mask
            best_modules = cand

    return best_modules


def generate_qr_svg(text: str, box_size: int = 5, border: int = 3) -> str:
    """Render an inline ``<svg>`` QR code for ``text`` with quiet-zone border."""
    matrix = build_qr_matrix(text)
    n = len(matrix)
    dim = (n + border * 2) * box_size
    rects: list[str] = []
    for r, row in enumerate(matrix):
        for c, dark in enumerate(row):
            if dark:
                x = (c + border) * box_size
                y = (r + border) * box_size
                rects.append(f'<rect x="{x}" y="{y}" width="{box_size}" height="{box_size}"/>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" '
        f'width="196" height="196" role="img" aria-label="TOTP QR Code">'
        f'<rect width="{dim}" height="{dim}" fill="#ffffff"/>'
        f'<g fill="#0f172a">{"".join(rects)}</g>'
        f"</svg>"
    )
