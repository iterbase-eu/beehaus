"""Read Zstandard data (RFC 8878), the form into which Codex can compress old chats.

Python can do this by itself only since 3.14. Older versions use the small decoder below.
It checks every size and position before use, and damaged data ends in a ZstdError.
Two things are left out: frames that need a dictionary, and windows above 128 MiB.
The checksum at the end of a frame is skipped here. Python's own module does check it.
"""

from __future__ import annotations

import io
import sys
from typing import Any, BinaryIO, Callable, NamedTuple

_MAGIC = b"\x28\xb5\x2f\xfd"
_WINDOW_LOG_MAX = 27
_BLOCK_MAX = 128 * 1024
_HUFFMAN_BITS_MAX = 11
_REFILL = 32  # bytes that a bit container takes at once

_LENGTH_EXTRA = (1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
_LITERAL_LENGTHS = [(i, 0) for i in range(16)] + list(
    zip((16, 18, 20, 22, 24, 28, 32, 40, 48, *(1 << i for i in range(6, 17))), _LENGTH_EXTRA)
)
_MATCH_LENGTHS = [(i + 3, 0) for i in range(32)] + list(
    zip(
        (35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, *((1 << i) + 3 for i in range(7, 17))),
        (1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, *range(7, 17)),
    )
)
_OFFSETS = [(1 << i, i) for i in range(32)]
_MASKS = [(1 << i) - 1 for i in range(65)]
_BYTES = [bytes((i,)) for i in range(256)]


class ZstdError(ValueError):
    """The data is broken, or uses something this reader does not support."""


class _Header(NamedTuple):
    window: int
    size: int | None
    checksum: bool


class _Kind(NamedTuple):
    """One of the three numbers of a sequence: its values, its largest table and its usual table."""

    values: list[tuple[int, int]]
    accuracy_max: int
    usual_accuracy: int
    usual_counts: tuple[int, ...]


_KINDS = (
    _Kind(_LITERAL_LENGTHS, 9, 6, (4, 3, *(2,) * 11, 1, 1, 1, *(2,) * 9, 3, 2, *(1,) * 5, *(-1,) * 4)),
    _Kind(_OFFSETS, 8, 5, (*(1,) * 6, 2, 2, 2, *(1,) * 15, *(-1,) * 5)),
    _Kind(_MATCH_LENGTHS, 9, 6, (1, 4, 3, *(2,) * 6, *(1,) * 37, *(-1,) * 7)),
)


def decompress(stream: BinaryIO, max_bytes: int) -> bytes:
    """Return the decoded bytes of all frames, at most max_bytes of them."""
    reader = _decompress_native if _native_module() else _decompress_python
    return reader(stream, max_bytes)


def stated_size(head: bytes) -> int | None:
    """Return the decoded size that the first frame states, None if it does not say."""
    if head[:4] != _MAGIC:
        return None
    try:
        return _read_header(_exact_reader(io.BytesIO(head[4:]))).size
    except ZstdError:
        return None


def _native_module() -> Any:
    """Return Python's own module, or None before 3.14 and if Python was built without it."""
    if sys.version_info < (3, 14):
        return None  # a package of this name would be a foreign one
    try:
        from compression import zstd
    except ImportError:
        return None
    return zstd


def _decompress_native(stream: BinaryIO, max_bytes: int) -> bytes:
    native = _native_module()
    options = {native.DecompressionParameter.window_log_max: _WINDOW_LOG_MAX}
    try:
        with native.ZstdFile(stream, "rb", options=options) as decoded:
            return decoded.read(max(0, max_bytes))
    except (native.ZstdError, EOFError) as err:
        raise ZstdError("The compressed data is damaged or not supported.") from err


def _decompress_python(stream: BinaryIO, max_bytes: int) -> bytes:
    out = bytearray()
    read = _exact_reader(stream)
    first = True
    while len(out) < max_bytes or first:
        magic = _read_up_to(stream, 4)
        if not magic and not first:
            break
        first = False
        if len(magic) == 4 and magic[0] & 0xF0 == 0x50 and magic[1:] == b"\x2a\x4d\x18":
            _skip(read, int.from_bytes(read(4), "little"))
        elif magic == _MAGIC:
            _decode_frame(read, out, max_bytes)
        else:
            raise ZstdError("This is not Zstandard data.")
    del out[max(0, max_bytes) :]
    return bytes(out)


def _read_up_to(stream: BinaryIO, size: int) -> bytes:
    """Read size bytes, or fewer if the data ends. A stream may give them in several pieces."""
    parts = []
    while size > 0:
        part = stream.read(size)
        if not part:
            break
        parts.append(part)
        size -= len(part)
    return b"".join(parts)


def _exact_reader(stream: BinaryIO) -> Callable[[int], bytes]:
    def read(size: int) -> bytes:
        data = _read_up_to(stream, size)
        if len(data) != size:
            raise ZstdError("The compressed data ends too early.")
        return data

    return read


def _skip(read: Callable[[int], bytes], size: int) -> None:
    while size > 0:
        step = min(size, _BLOCK_MAX)
        read(step)
        size -= step


def _read_header(read: Callable[[int], bytes]) -> _Header:
    flags = read(1)[0]
    if flags & 0x08:
        raise ZstdError("The compressed data is damaged.")
    single = bool(flags & 0x20)
    window = 0
    if not single:
        value = read(1)[0]
        base = 1 << (10 + (value >> 3))
        window = base + (base >> 3) * (value & 7)
    if any(read((0, 1, 2, 4)[flags & 3])):
        raise ZstdError("The compressed data needs a dictionary.")
    width = (1 if single else 0, 2, 4, 8)[flags >> 6]
    size = None
    if width:
        size = int.from_bytes(read(width), "little") + (256 if width == 2 else 0)
    if single:
        window = size or 0
    if window > 1 << _WINDOW_LOG_MAX:
        raise ZstdError("The compressed data needs too much memory.")
    return _Header(window, size, bool(flags & 0x04))


def _decode_frame(read: Callable[[int], bytes], out: bytearray, max_bytes: int) -> None:
    """Decode the blocks of one frame into out. Stop early once out has max_bytes."""
    header = _read_header(read)
    block_max = min(header.window, _BLOCK_MAX)
    start = len(out)
    blocks = _Blocks(out, start, header.window, block_max)
    last = 0
    while not last:
        value = int.from_bytes(read(3), "little")
        last, kind, size = value & 1, (value >> 1) & 3, value >> 3
        if size > block_max or kind == 3:
            raise ZstdError("The compressed data is damaged.")
        if kind == 0:
            out += read(size)
        elif kind == 1:
            out += read(1) * size
        else:
            try:
                blocks.decode(read(size))
            except (IndexError, OverflowError, ValueError) as err:
                # Damaged numbers point behind the end of a table or of the data.
                if isinstance(err, ZstdError):
                    raise
                raise ZstdError("The compressed data is damaged.") from err
        if len(out) >= max_bytes and not last:
            return
    if header.checksum:
        read(4)
    if header.size is not None and header.size != len(out) - start:
        raise ZstdError("The compressed data is damaged.")


def _damaged_if(condition: Any) -> None:
    if condition:
        raise ZstdError("The compressed data is damaged.")


def _bits_backwards(data: bytes) -> tuple[int, int]:
    """Return a number with all bits of data and how many there are, without the mark at the end."""
    _damaged_if(not data or not data[-1])
    value = int.from_bytes(data, "little")
    count = value.bit_length() - 1
    return value & ((1 << count) - 1), count


def _read_counts(data: bytes, accuracy_max: int, symbols_max: int) -> tuple[list[int], int, int]:
    """Read how often each symbol is in a table. Return the counts, the accuracy and the bytes used."""
    bits = int.from_bytes(data[:512], "little")
    accuracy = (bits & 15) + 5
    _damaged_if(accuracy > accuracy_max)
    pos = 4
    left = 1 << accuracy
    counts: list[int] = []
    while left > 0:
        width = (left + 1).bit_length()
        value = (bits >> pos) & _MASKS[width]
        short = value & _MASKS[width - 1]
        threshold = _MASKS[width] - (left + 1)
        if short < threshold:
            value = short
            pos += width - 1
        else:
            if value > _MASKS[width - 1]:
                value -= threshold
            pos += width
        count = value - 1
        left -= abs(count)
        counts.append(count)
        while count == 0:
            repeat = (bits >> pos) & 3
            pos += 2
            counts.extend((0,) * repeat)
            if repeat < 3 or len(counts) > symbols_max:
                break
        _damaged_if(len(counts) > symbols_max)
    used = (pos + 7) >> 3
    _damaged_if(left or used > len(data))
    return counts, accuracy, used


def _build_table(counts: list[int] | tuple[int, ...], accuracy: int) -> list[tuple[int, int, int]]:
    """Return for every state its symbol, the bits to read next and the base of the next state."""
    size = 1 << accuracy
    symbols = [0] * size
    top = size
    for symbol, count in enumerate(counts):
        if count == -1:
            top -= 1
            symbols[top] = symbol
    step, mask, pos = (size >> 1) + (size >> 3) + 3, size - 1, 0
    for symbol, count in enumerate(counts):
        for _ in range(count):
            symbols[pos] = symbol
            pos = (pos + step) & mask
            while pos >= top:
                pos = (pos + step) & mask
    _damaged_if(pos)
    seen = [abs(count) for count in counts]
    table = []
    for symbol in symbols:
        state = seen[symbol]
        seen[symbol] += 1
        width = accuracy + 1 - state.bit_length()
        table.append((symbol, width, (state << width) - size))
    return table


def _read_weights(data: bytes) -> tuple[list[int], int]:
    """Read the description of a Huffman tree. Return the weights and the bytes used."""
    size = data[0]
    if size >= 128:
        count = size - 127
        packed = data[1 : 1 + (count + 1) // 2]
        _damaged_if(len(packed) != (count + 1) // 2)
        weights = [half for byte in packed for half in (byte >> 4, byte & 15)][:count]
        return weights, 1 + len(packed)
    data = data[1 : 1 + size]
    _damaged_if(len(data) != size)
    counts, accuracy, used = _read_counts(data, 6, 256)
    table = _build_table(counts, accuracy)
    bits, left = _bits_backwards(data[used:])
    states = []
    for _ in range(2):
        left -= accuracy
        _damaged_if(left < 0)
        states.append((bits >> left) & _MASKS[accuracy])
    weights = []
    turn = 0
    while True:
        symbol, width, base = table[states[turn]]
        weights.append(symbol)
        _damaged_if(len(weights) > 254)
        left -= width
        if left < 0:
            weights.append(table[states[1 - turn]][0])
            return weights, 1 + size
        states[turn] = base + ((bits >> left) & _MASKS[width])
        turn = 1 - turn


class _Huffman:
    """A Huffman table that gives one or two bytes for each look into it."""

    def __init__(self, weights: list[int]) -> None:
        total = sum(1 << (weight - 1) for weight in weights if weight)
        _damaged_if(not total or max(weights) > _HUFFMAN_BITS_MAX)
        self.bits = bits = total.bit_length()
        rest = (1 << bits) - total
        _damaged_if(bits > _HUFFMAN_BITS_MAX or rest & (rest - 1))
        weights = [*weights, rest.bit_length()]
        _damaged_if(weights.count(1) < 2)
        symbols: list[int] = []
        widths: list[int] = []
        for weight in range(1, bits + 1):
            for symbol, own in enumerate(weights):
                if own == weight:
                    symbols += [symbol] * (1 << (weight - 1))
                    widths += [bits + 1 - weight] * (1 << (weight - 1))
        self.symbols, self.widths = symbols, widths
        self.texts = texts = []
        self.steps = steps = []
        mask = (1 << bits) - 1
        for index, (symbol, width) in enumerate(zip(symbols, widths)):
            follow = (index << width) & mask
            both = width + widths[follow]
            if both <= bits:
                texts.append(_BYTES[symbol] + _BYTES[symbols[follow]])
                steps.append(both)
            else:
                texts.append(_BYTES[symbol])
                steps.append(width)

    def decode(self, data: bytes, size: int) -> bytes:
        """Decode one stream, which is read from its end to its start and must be used up exactly."""
        _damaged_if(not data or not data[-1])
        bits, texts, steps = self.bits, self.texts, self.steps
        mask = (1 << bits) - 1
        end = max(0, len(data) - _REFILL)
        held = int.from_bytes(data[end:], "little")
        left = held.bit_length() - 1
        parts: list[bytes] = []
        add = parts.append
        while True:
            while left >= bits:
                index = (held >> (left - bits)) & mask
                add(texts[index])
                left -= steps[index]
            if not end:
                break
            start = max(0, end - _REFILL)
            held = ((held & _MASKS[left]) << (8 * (end - start))) | int.from_bytes(data[start:end], "little")
            left += 8 * (end - start)
            end = start
        while left > 0:
            index = ((held & _MASKS[left]) << (bits - left)) & mask
            add(_BYTES[self.symbols[index]])
            left -= self.widths[index]
        text = b"".join(parts)
        _damaged_if(left or len(text) != size)
        return text


class _Blocks:
    """Decode the compressed blocks of one frame. Tables and offsets live on from block to block."""

    def __init__(self, out: bytearray, start: int, window: int, block_max: int) -> None:
        self.out, self.start, self.window, self.block_max = out, start, window, block_max
        self.huffman: _Huffman | None = None
        # For literal lengths, offsets and match lengths: bits of a state, and the table itself.
        self.tables: list[tuple[int, list[tuple[int, int, int, int]]]] = [(0, []), (0, []), (0, [])]
        self.recent = (1, 4, 8)

    def decode(self, data: bytes) -> None:
        literals, pos = self._literals(data)
        count = data[pos]
        pos += 1
        if count > 127:
            if count == 255:
                count = data[pos] + (data[pos + 1] << 8) + 0x7F00
                pos += 2
            else:
                count = ((count - 128) << 8) + data[pos]
                pos += 1
        if not count:
            _damaged_if(pos != len(data))
            self.out += literals
            return
        modes = data[pos]
        _damaged_if(modes & 3)
        pos += 1
        for index in range(3):
            pos = self._read_table(index, (modes >> (6 - 2 * index)) & 3, data, pos)
        self._sequences(data[pos:], count, literals)

    def _literals(self, data: bytes) -> tuple[bytes, int]:
        """Return the literals of a block and where its sequences start."""
        kind, form = data[0] & 3, (data[0] >> 2) & 3
        if kind < 2:
            pos = (1, 2, 1, 3)[form]
            size = int.from_bytes(data[:pos], "little") >> (4 if form & 1 else 3)
            _damaged_if(size > self.block_max)
            used = 1 if kind else size
            text = data[pos : pos + used]
            _damaged_if(len(text) != used)
            return (text * size if kind else text), pos + used
        pos = (3, 3, 4, 5)[form]
        width = (10, 10, 14, 18)[form]
        value = int.from_bytes(data[:pos], "little") >> 4
        size, packed = value & _MASKS[width], value >> width
        end = pos + packed
        _damaged_if(size > self.block_max or end > len(data))
        if kind == 2:
            weights, used = _read_weights(data[pos:end])
            self.huffman = _Huffman(weights)
            pos += used
        huffman = self.huffman
        if huffman is None:
            raise ZstdError("The compressed data is damaged.")
        if not form:
            return huffman.decode(data[pos:end], size), end
        streams = data[pos:end]
        _damaged_if(len(streams) < 10)
        part = (size + 3) // 4
        start, texts = 6, []
        for index in range(3):
            stop = start + int.from_bytes(streams[2 * index : 2 * index + 2], "little")
            _damaged_if(stop >= len(streams))
            texts.append(huffman.decode(streams[start:stop], part))
            start = stop
        texts.append(huffman.decode(streams[start:], size - 3 * part))
        return b"".join(texts), end

    def _read_table(self, index: int, mode: int, data: bytes, pos: int) -> int:
        """Prepare the table for literal lengths, offsets or match lengths. Return the new position."""
        kind = _KINDS[index]
        if mode == 3:
            _damaged_if(not self.tables[index][1])
            return pos
        if mode == 1:
            self.tables[index] = (0, [(*kind.values[data[pos]], 0, 0)])
            return pos + 1
        if mode == 0:
            counts: list[int] | tuple[int, ...] = kind.usual_counts
            accuracy, used = kind.usual_accuracy, 0
        else:
            counts, accuracy, used = _read_counts(data[pos:], kind.accuracy_max, len(kind.values))
        table = [
            (*kind.values[symbol], width, base) for symbol, width, base in _build_table(counts, accuracy)
        ]
        self.tables[index] = (accuracy, table)
        return pos + used

    def _sequences(self, data: bytes, count: int, literals: bytes) -> None:
        """Copy literals and earlier text to the end of out, as the sequences say."""
        out, masks, window = self.out, _MASKS, self.window
        (literal_bits, literal_table), (offset_bits, offset_table), (match_bits, match_table) = self.tables
        recent1, recent2, recent3 = self.recent
        length = len(out)
        limit = length + self.block_max
        frame_start = self.start
        taken = 0

        _damaged_if(not data or not data[-1])
        end = max(0, len(data) - _REFILL)
        held = int.from_bytes(data[end:], "little")
        left = held.bit_length() - 1
        left -= literal_bits
        literal_state = (held >> left) & masks[literal_bits]
        left -= offset_bits
        offset_state = (held >> left) & masks[offset_bits]
        left -= match_bits
        match_state = (held >> left) & masks[match_bits]
        while True:
            if left < 96 and end:
                start = max(0, end - _REFILL)
                shift = 8 * (end - start)
                held = ((held & ((1 << left) - 1)) << shift) | int.from_bytes(data[start:end], "little")
                left += shift
                end = start
            literal, extra, literal_width, literal_base = literal_table[literal_state]
            match, match_extra, match_width, match_base = match_table[match_state]
            offset, offset_extra, offset_width, offset_base = offset_table[offset_state]
            if offset_extra:
                left -= offset_extra
                offset += (held >> left) & masks[offset_extra]
            if match_extra:
                left -= match_extra
                match += (held >> left) & masks[match_extra]
            if extra:
                left -= extra
                literal += (held >> left) & masks[extra]

            if offset > 3:
                offset -= 3
                recent3, recent2, recent1 = recent2, recent1, offset
            else:
                if not literal:
                    offset += 1
                if offset == 1:
                    offset = recent1
                elif offset == 2:
                    offset = recent2
                    recent2, recent1 = recent1, offset
                else:
                    offset = recent3 if offset == 3 else recent1 - 1
                    recent3, recent2, recent1 = recent2, recent1, offset

            if literal:
                out += literals[taken : taken + literal]
                taken += literal
                length += literal
            source = length - offset
            if source < frame_start or not offset or offset > window:
                raise ZstdError("The compressed data is damaged.")
            if offset >= match:
                out += out[source : source + match]
            else:
                out += (out[source:] * (match // offset + 1))[:match]
            length += match
            if length > limit:
                raise ZstdError("The compressed data is damaged.")

            count -= 1
            if not count:
                break
            left -= literal_width
            literal_state = literal_base + ((held >> left) & masks[literal_width])
            left -= match_width
            match_state = match_base + ((held >> left) & masks[match_width])
            left -= offset_width
            offset_state = offset_base + ((held >> left) & masks[offset_width])
        self.recent = (recent1, recent2, recent3)
        _damaged_if(left or end or taken > len(literals) or len(out) != length)
        out += literals[taken:]
        _damaged_if(len(out) > limit)
