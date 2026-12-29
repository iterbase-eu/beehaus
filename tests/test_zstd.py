"""The reader for compressed chats gives back exactly what was packed, and refuses damaged data."""

import base64
import hashlib
import io
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import zstd
from beehaus.zstd import ZstdError, decompress, stated_size

NATIVE = sys.version_info >= (3, 14)
READERS = [zstd._decompress_python] + ([zstd._decompress_native] if NATIVE else [])
BIG = 1 << 26

# Packed with the zstd program, then: the size of the text and its SHA-256. Together they use every part
# of the format: each kind of block, of literals, of tables and of Huffman weights.
SAMPLES = {
    # zstd -3 --no-check --stream-size=0
    # block raw
    "empty": (
        "KLUv/SAAAQAA",
        0,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    # zstd -3 --no-check --stream-size=1
    # block raw
    "one_letter": (
        "KLUv/SABCQAAYQ==",
        1,
        "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
    ),
    # zstd -3 --no-check --stream-size=300000
    # block rle, length table usual, literals raw, match table usual, offset table usual
    "long_run": (
        "KLUv/aDgkwQAVAAAEAAAAQD7/znAAgIAEAADnwQA",
        300000,
        "886715e4051e827f4fe215df3053af3f85ad0d352db2c829c7487af6d78efe30",
    ),
    # zstd -3 --no-check --stream-size=3919
    # length table own, literals huffman 1 stream, match table own, offset table own, weights
    # compressed
    "chat": (
        "KLUv/WBPDr0YADKNIxqAp2kDnx8XWcLpLS9WdpO0tjGSIpdDGmGBnef3NPw5XTaPreHdnW1/vRfvhk7DM6xhnZnI2akgYujeGteW"
        "jnEa0rkzyUtSAuQ8fUg2SwsH0HE35gQ6p3tCx+2wICOHfFShAiaKjcHhUIYLbuQLIBZkktfofmBSRJ3zOSzKQJSPGmNCAdSAzVJE"
        "WSmcMgSBPqgBH0mS+tNmIQQIAkEsDGoPEmAyeZRMGWJKREKJfyXIDkyf5t8UW1Ski/a0OgDQczKsEUzz7JAilth6+jOsBV7q7VqV"
        "zzYFRNCf2r/8qWrq7GelLhEBsZDMtS4HkHyuqT7lNViy9Aq5fBOqXLxpNBuX82s1JI7tSWsULLLi57NRJ/LJN9BYr+h5PKzEBewY"
        "O8Ekpzu0kiNdT+MbvE9Y/dITaCQKEbB2PJ/xA0qEvmhQMex+o+WOHllihWZMnecobyYjxKExB+sKYWZVtGk3wO1UfiUmjAQi+88f"
        "CslftHRW/8Ex9hjb4AUrSIeD1oVXU1QsuOSS8gPNKz/4jhQn0i/glHEGH+K9OzdbIi2pxtVjNHgZqEUnmpoPnCQvTBWalzrSHz6Q"
        "1FjgWk1hxMwmhbLiJVJgD4OZ9l+I1b8ZH7b2qEJHOZDNKGtmxA+grjUieXJj0zF9BBtiUhObpZ+5a9X5lGHV7r6Ooh4GT3ucYZ0N"
        "yZK84wAFqSp9nMZBmoqpAo2kB8/D8RMhf3kWKh4bFSQYCortN98dAvaMrDrOMPPgYTzGt/Kw/MkOEjg0QJjxoGVOnXBsfn0+c9G5"
        "kEEOrlGgn8PO/DW6039zygHUiVeI3+1pzN/uxXBrqhkrgYXj89y7xYlwcNF2dt/E8ZXzLQPdakX8KJlyb1Tl2ehqQisxjsJ1zJLz"
        "Y6230XJFXopIQ/fl/mMbwguhbvT0gjaQZE7Z1uReAFJmHzNFht8wAy9gG2xENcsRXyti8R+w/RxqMHCvjM4GNJSCIDkTZKY2yJod"
        "JKDiewZ9lhyPO82mkNsxXhk6Sp83n9RVuP3oC3Eqbg4o9JITh3kFP5Yy3PLmqQFiNFQB",
        3919,
        "08681dbbedf716e3372484b6d15f03aa13865b9a258a693e130e238e2a584d3c",
    ),
    # zstd -19 --no-check --stream-size=6104
    # length table own, literals huffman 1 stream, match table own, offset table own, weights
    # compressed
    "one_stream": (
        "KLUv/WDYFmUhAGLPJhiQqTnY/yIUBJskPqRtK7cdu7v2+9adjydpXdb7wTt9t8dj3nkQe9/NW+tJox48iJrusr6917pvW3Y8d53M"
        "e0THgwkiVUN8jof1Nq/daCq5x1JdHjxo3juZOYSPHcqjnQeIhyUwJWcsbacMPU6A3EqZAFgsEpRedtsZUg9Wu6PdCCa7i1Hyl8ej"
        "KIxySJU6QgmUwilDMcoliSyKgb+oIVNJkspemwEhCIJAkIQthT4iIGyEkfCM8oIiIhNJ/CdBpQf0oCDnf30ymiLYI+j2VUL4mqJC"
        "jRc6HLRnqQOVkRTlmFCxmQxmBhgyXpkzU0ebIEUPLxVSjdhqOss5NflLjAYT5ebvjY/1u2aXzmlaUEswBHewoNdaE9GWxCvKkH2L"
        "GgwE8dcZhWg1QzugEgWiKSlY9O6NSnkd3me++P5lcEpcdRMJrzWXpfcktTASJ6LC0bTOchG043JxTXhdRAC92MehnsICmd1bhLyQ"
        "zxm7Ivpz4UALh/m7APGNb1ADqo8BNG/g9+lC3i5ARKJD/LV8ZnUlLnl2iAqtk8/7xG5GDzFEZOhjeIDhs4hZqZ0hOEpP2wS2+ZqA"
        "dM1hRXF0sB6l0tmnz6oN+QdXp35tbsCDwSpngn4jY74qt9WdE2Lqcseo/E1LG0k1RmL5ISkBfGyV8iMaaOtkeVEG9r2L+ioY9RRA"
        "+kFSPxfiVdC83rFKevA2uqAvZTjSa4S/7PxhfjExwTjL5OalGJzY8hj3d+GfwwArCwxC29IPw4bfDFB7/wjUgfE00ASKKYGRpfPL"
        "Lwvmxgpx4dskhj/pW4NP2l3CjU1fIFjuWqEVmTiFsWYpRNWQirHbhq/j8mulNYcxq3aYB7EJzVE8ZTuL/3jxf9BFHTfMCWNWFkfx"
        "ZPMJolllZ3AjED9ZGIJpEJJO8eAB6ItuCQ8Ena5l9vuqMgpZOqTUWlnsB2oQ0WnBoxVv3BV9e3YLPo9TF+BWuPc3utM3g/JN3TuL"
        "yrVHmOQjoNaDdJmKN20pEI3RY6Ib0SIN4R0POvBnc5vR3JnEtkkP0B2p4fbx3vKJ3ooN1zO6lQGlXadcuJj87ZqyXW2SIf2pI6e7"
        "hDSqIwlJpG00F1u9mMSSMCo7XS5p2T+sVaXwEpoWctcIyFbFCwjO16vHp2a71vzOgUdTdYCcMHYw1KoASzIWh04dmOAlM2I4j8E4"
        "3v+7dAZXZIwocoeaBkCPSFWXgfS5HdlqQZpwp6qvzvqvRmGACYwV3MP4RqsN8aC9CKqMbcozzgfKqZDhzm0EV+AH2puAVzkdXpnb"
        "7ckGTM2BSVz8tNCNYI868EFk4KnYhxYVcqjJYm5YbypdLZarDD0AeMdoaBOwjNkewwAWoZtXcp16aOxApD68lX151IZEAMJ8AV5S"
        "oGEVfDjLCKAAJwsKwj/AVV8bpXIK6ckoGMZVBQ==",
        6104,
        "5ae824e0aa06d365c70e08a198a54d6401946df2c02bbc5f6acf2f840d42199f",
    ),
    # zstd -3 --no-check --stream-size=400
    # length table usual, literals raw, match table usual, offset table own
    "raw_literals": (
        "KLUv/WCQAJ0EAKh4eHl4eXh4eXl5eXl5eXh5eXh4eHg6IDACoyAsD2DAXwgYyYACTBpkMYBNdH4IY4ZWBpwTrDnAgLVQGoGXCKhb"
        "4AZB7AENENYgrW4ZohEB0wbnAQULVgLcy7GTACDYA7QWkEUAPiAdASoDMigQ2BeQBToAJK4MkXwhbJC3gAUPg3ghLEIKoALuhXju"
        "MDBzTMvBAQ==",
        400,
        "36cb5330b295a82a5d12be24090582051c68ad049995ae73e090c53fb856e6a9",
    ),
    # zstd -1 --no-check --stream-size=56
    # length table rle, literals raw, match table usual, offset table rle
    "one_offset": (
        "KLUv/SA4dQAAMGJhYmFiYQNQAgCJdwQ=",
        56,
        "d049eade77f01b19a8589e70399f3e568f33acd863afc62fa6a529fdc6054f86",
    ),
    # zstd -19 --no-check --stream-size=72
    # length table rle, literals raw, match table rle, offset table rle
    "one_match_length": (
        "KLUv/SBI/QAAwO8fOW7OYvUJcZFW/8rzmoGJiYmJu7u7uxBUAQAAAQ==",
        72,
        "381cc63f0a66c6a5135df7f92df5e97fe7c5ba7393cce35faa2a36d15198c6f7",
    ),
    # zstd -19 --no-check --stream-size=300
    # length table usual, literals huffman 4 streams, match table usual, offset table usual, weights
    # direct
    "few_symbols": (
        "KLUv/WAsAEUCAPbRD4EhDgAOAA0AJ6Hknt4NmS1OjArHPAR9frwbyMhkQlIkglwUQyUef/LyDPSe888wBgfMsU04J4BVXo5n42RG"
        "AgEAFQeYAg==",
        300,
        "250cdec4527c80a3bea3c1b023965edf1b91ba3e123590bbd85c909c6a08c50b",
    ),
    # zstd -15 --no-check --stream-size=282955
    # length table own, length table repeat, literals huffman 4 streams, literals raw, literals
    # treeless 4 streams, match table own, match table repeat, offset table own, offset table
    # repeat, weights compressed
    "tables_again": (
        "KLUv/aBLUQQAtBAAthUwGIApyQHgixWjxRUpc5O0GAklodIgxEx6DzgAJAAjAPvIbunsH03ijC0iif+AYSCGAsDCGMugmCeKhIKD"
        "wbBAELjgUBwcCNQicTCJYRgJhEmMAAHDQAyFYz2xFD/5OzI5fDny0Z5ENoociWVzj0RxX9k+UlejNxJVNFcD8zZR45VTjipJci9a"
        "To+7sfVM6lqG2uiTlNVnysq8VWcrmknz+M39ppFNcZtUERHZ9H3+lxvF01Gn+ysvlSdXbbvuvYlnWKjhpKOO4c3+G3EEhRDBpJz1"
        "8hLYQaBB8P//DoL4BxF0Ow3v3y5RtWhnGuJ2BYSt7cxxfdzR9bS2cxqJu4RX2c6tkeyO251Xbbcll+LurYfVDvGEduA93k6JguIu"
        "1/PjzmiM7aQx83ZkDt7chQoUd2p75+5Yn+0YXuF2MFi7XTB/Zbe+XWkc7cD720XWm7uW5LUzY+J2S9KA7HDtRO1Qgd520GnYzrB2"
        "tBuPx3D3H/TkdrIvbfdYp7fTl8Rrp7xJO7SetTPW9+1yPZjtMkkFd/Sj0a6NmW83H6S1Ow+SXc7dREOf3d4OwxPZbiXB7epHVLvg"
        "xbWb1qd2pDHRLjVQ2YXH0U6eMm13nObtjqRxO+PRtEMa0nYGr9euvFe78MzufjWXXXg87cq6r53wRu0+kpDdhXbEG9sR2pHn0M4z"
        "bnbe7MRrmB16gxhbsJAUzAEroK0CBA8AJ1IfHwAdAB4AIrSIcu2kXKr5376sCC8z97prpj07tDXCKeW35fVpCJM4I1o1dvtLs7oX"
        "97smXaT3dUhXQ2o+02SxtHPla6sRcUpt5Cf6oo0pnDbiWCRrPpvEm6Hnc7hT5mMrkk87s4lHNrncilybrf7mp+VavxK/nbjmf0k2"
        "igxX6FGERwgMYhjU7AMSiBD4//+fQdD+axAYaEKrc7dJlZhdt4tVrnMnNQ3czm5lvF2SLbNd/jht1/f1t5OSoO1yxIk7bWINd/5j"
        "wV23oTNut5kd2+mSPncdPbvcKe/i27UF7nbFyoFz13godzk303ZctuF2PVhJO7g+d2JSuDvT2na3GYy8nXdz4k71pnOHkbvbneGJ"
        "7bjnx+1ueNpui/vljqbh26VR8NvNbg7e7vGw7caj9NzhRGBsh55+unvHkNsZHXS7NWuMdtTa4Q7dt2y3woNsF/HKdsceljv5Fb3e"
        "ThdAudPsouWOm5/SDjzfrgDdvZ3NG3Q70fzZjkN8347Yk91x5rPodskxw3YKL6N25YmzU+7MKPp2ZkMA2WV3DISF7bZTut0cdG3X"
        "AdLchVGotktJynZfEsfdSgLcdfO95e54/exc2tkCz122b007m/RQO5gUbscloe0OCN2JMgBcXQIA4GhmZWVhZmhnaGRnYmZlYWVi"
        "ZmVnYmFiY2hoY2EL/NuJj4E7vsQ/63a+K7ezRpokthMNrO3iKWk78OSyY+4wcntzu5Q9qHbQ211W",
        282955,
        "3a5a75d85e5e54a69462ec3cc89e4f4db072b13b219715f89949fdd4655587a2",
    ),
    # made by hand: one literal, 20 times, and no sequences
    "literal_run": (
        "KLUv/SAUHQAAoXgA",
        20,
        "d4fc1db665446507dc51b0c9392dd9649291581bfe1b48e241b2b08032b3b647",
    ),
    # zstd -3 --check
    # length table usual, literals huffman 1 stream, match table usual, offset table usual, weights
    # compressed
    "checksum": (
        "KLUv/QRYPQYAEgsfGpClaQN/fUTYEkZLWaEkhLK1ZqbFkrGNl7QLQ5JUsnnPdmOHj+knr37xjlnSx0w2VzALKzp7Ot4xbfBUb+Cf"
        "PXuJkOi4YQPNJZ9c0nv+2SFJ6opYcQCbn4xnEvnIozY+cMVHkAkUUYtfzKIKRN2Y6gclqIArUkT9IGwVAhsA4CtQMBdkCDCfAIwt"
        "DGH5nGjBCswuI0IYEPxIEFgDRhPOxsU5m4OJtvg2+H3LsERDJF4gmDCcsahCtBkowIfZ0isGjOcJZgERi3s=",
        529,
        "12a6827527a9917bf5f8e8a2f263989618006c69506b0b10e582383b67fc27e1",
    ),
    # zstd -3 --no-content-size --no-check
    # length table usual, literals huffman 1 stream, match table usual, offset table usual, weights
    # compressed
    "no_size": (
        "KLUv/QBYPQYAEgsfGpClaQN/fUTYEkZLWaEkhLK1ZqbFkrGNl7QLQ5JUsnnPdmOHj+knr37xjlnSx0w2VzALKzp7Ot4xbfBUb+Cf"
        "PXuJkOi4YQPNJZ9c0nv+2SFJ6opYcQCbn4xnEvnIozY+cMVHkAkUUYtfzKIKRN2Y6gclqIArUkT9IGwVAhsA4CtQMBdkCDCfAIwt"
        "DGH5nGjBCswuI0IYEPxIEFgDRhPOxsU5m4OJtvg2+H3LsERDJF4gmDCcsahCtBkowIfZ0isGjOcJZg==",
        529,
        "12a6827527a9917bf5f8e8a2f263989618006c69506b0b10e582383b67fc27e1",
    ),
}


def packed(name):
    return base64.b64decode(SAMPLES[name][0])


def text_of(name):
    return zstd._decompress_python(io.BytesIO(packed(name)), BIG)


class Drip(io.RawIOBase):
    """A stream that gives only a few bytes at a time."""

    def __init__(self, data):
        super().__init__()
        self._data = io.BytesIO(data)

    def readable(self):
        return True

    def read(self, size=-1):
        return self._data.read(min(size, 3) if size >= 0 else size)


def frame(body, flags=0x20, size=b"\x40"):
    """One frame with one compressed block around body. The frame says that it has 64 bytes."""
    block = ((len(body) << 3) | (2 << 1) | 1).to_bytes(3, "little")
    return b"\x28\xb5\x2f\xfd" + bytes((flags,)) + size + block + body


class SamplesTest(unittest.TestCase):
    def test_every_sample_gives_back_its_text(self):
        for name, (_, size, digest) in SAMPLES.items():
            for reader in READERS:
                with self.subTest(sample=name, reader=reader.__name__):
                    text = reader(io.BytesIO(packed(name)), BIG)
                    self.assertEqual((len(text), hashlib.sha256(text).hexdigest()), (size, digest))

    def test_frames_after_each_other_and_skipped_ones(self):
        skipped = b"\x5a\x2a\x4d\x18" + (7).to_bytes(4, "little") + b"skip me"
        data = skipped + packed("chat") + packed("empty") + skipped + packed("long_run") + skipped
        for reader in READERS:
            with self.subTest(reader=reader.__name__):
                self.assertEqual(reader(io.BytesIO(data), BIG), text_of("chat") + text_of("long_run"))

    def test_stops_after_max_bytes(self):
        text = text_of("tables_again")
        for reader in READERS:
            for size in (0, 1, 131071, 131072, 131073, len(text) - 1, len(text), len(text) + 1):
                with self.subTest(size=size, reader=reader.__name__):
                    self.assertEqual(reader(io.BytesIO(packed("tables_again")), size), text[:size])

    def test_does_not_decode_much_more_than_max_bytes(self):
        later = packed("long_run") + b"this is no frame"
        self.assertEqual(zstd._decompress_python(io.BytesIO(later), 1000), b"\0" * 1000)

    def test_a_stream_may_give_a_few_bytes_at_a_time(self):
        for name in ("chat", "tables_again", "checksum"):
            with self.subTest(sample=name):
                self.assertEqual(zstd._decompress_python(Drip(packed(name)), BIG), text_of(name))

    def test_reads_from_where_the_stream_stands(self):
        stream = io.BytesIO(b"something else" + packed("chat"))
        stream.seek(len(b"something else"))
        self.assertEqual(decompress(stream, BIG), text_of("chat"))

    def test_uses_the_reader_of_python_if_there_is_one(self):
        self.assertEqual(decompress(io.BytesIO(packed("chat")), BIG), text_of("chat"))
        calls = []
        name = "_decompress_native" if NATIVE else "_decompress_python"
        original = getattr(zstd, name)
        setattr(zstd, name, lambda *args: calls.append(args) or b"")
        try:
            decompress(io.BytesIO(b""), 1)
        finally:
            setattr(zstd, name, original)
        self.assertEqual(len(calls), 1)


    def test_works_with_a_python_that_was_built_without_the_library(self) -> None:
        with mock.patch.dict(sys.modules, {"compression": None}):
            self.assertEqual(decompress(io.BytesIO(packed("chat")), BIG), text_of("chat"))

    def test_never_takes_a_foreign_package_of_the_same_name(self) -> None:
        foreign = types.ModuleType("compression")
        foreign.zstd = types.ModuleType("compression.zstd")
        with mock.patch.dict(sys.modules, {"compression": foreign}), mock.patch.object(sys, "version_info", (3, 13)):
            self.assertIsNone(zstd._native_module())


class StatedSizeTest(unittest.TestCase):
    def test_the_size_from_the_first_frame(self):
        self.assertEqual(stated_size(packed("chat")[:18]), 3919)
        self.assertEqual(stated_size(packed("tables_again")[:18]), SAMPLES["tables_again"][1])
        self.assertEqual(stated_size(packed("empty")), 0)

    def test_none_if_the_frame_does_not_say_or_is_no_frame(self):
        for head in (
            packed("no_size"),
            packed("chat")[:5],
            b"",
            b"\x28\xb5",
            b"\x28\xb5\x2f\xfd",
            b"{\"type\":\"user\"}",
        ):
            with self.subTest(head=head[:8]):
                self.assertIsNone(stated_size(head))


class DamageTest(unittest.TestCase):
    def refuse(self, data, readers=READERS):
        for reader in readers:
            with self.subTest(reader=reader.__name__, data=data[:12]):
                with self.assertRaises(ZstdError):
                    reader(io.BytesIO(data), BIG)

    def test_no_data_and_other_data(self):
        for data in (b"", b"\x28", b"\x28\xb5\x2f\xfd", b"{\"type\":\"user\"}\n", b"PK\x03\x04" + bytes(40)):
            self.refuse(data)

    def test_something_after_the_last_frame(self):
        self.refuse(packed("chat") + b"more")

    def test_data_that_ends_too_early(self):
        for name in ("one_stream", "tables_again", "checksum"):
            data = packed(name)
            for end in range(5, len(data), 7):
                self.refuse(data[:end], READERS[:1])

    def test_a_skipped_part_that_ends_too_early(self):
        self.refuse(b"\x50\x2a\x4d\x18" + (100).to_bytes(4, "little") + b"short", READERS[:1])

    def test_a_dictionary_and_a_huge_window_are_not_supported(self):
        self.refuse(b"\x28\xb5\x2f\xfd\x21\x07\x01\x01\x00\x00a")
        self.refuse(b"\x28\xb5\x2f\xfd\x00\xf8\x01\x00\x00")

    def test_reserved_bits(self):
        self.refuse(b"\x28\xb5\x2f\xfd\x28\x01\x09\x00\x00a")
        self.refuse(b"\x28\xb5\x2f\xfd\x20\x01\x0f\x00\x00a")

    def test_a_wrong_size_in_the_frame(self):
        data = packed("chat")
        stated = (3919 - 256).to_bytes(2, "little")
        self.assertEqual(data[5:8].count(stated), 1)
        self.refuse(data.replace(stated, (3919 - 255).to_bytes(2, "little"), 1))

    def test_copying_from_before_the_start(self):
        # No literals, one sequence: copy 3 bytes from 1 byte back, but nothing is there yet.
        self.refuse(frame(b"\x00\x01\x54\x00\x00\x00\x01"))

    def test_a_few_bytes_cannot_ask_for_gigabytes(self):
        # One literal, then 20,000 sequences that each copy up to 131,074 bytes.
        count = 20000
        head = b"\x08a" + bytes((128 + (count >> 8), count & 255))
        body = head + b"\x54\x01\x00\x34" + b"\xff" * 4000 + b"\x01"
        self.refuse(frame(body, flags=0x00, size=b"\x58"))

    def test_changed_bytes_never_end_in_another_error(self):
        for name in sorted(set(SAMPLES) - {"empty", "one_letter", "long_run"}):
            data = packed(name)
            for position in range(4, len(data)):
                changed = bytearray(data)
                changed[position] ^= 1 << (position % 8)
                try:
                    text = zstd._decompress_python(io.BytesIO(bytes(changed)), BIG)
                except ZstdError:
                    continue
                self.assertLessEqual(len(text), 1 << 20)
                if NATIVE:
                    try:
                        self.assertEqual(text, zstd._decompress_native(io.BytesIO(bytes(changed)), BIG))
                    except ZstdError:
                        self.assertEqual(data[4] & 4, 4, "only a wrong checksum may go unnoticed")


if __name__ == "__main__":
    unittest.main()
