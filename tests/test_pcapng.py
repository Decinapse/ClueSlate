"""Small synthetic captures for the built-in reader, independent of Scapy."""
from io import BufferedReader, FileIO
from struct import pack
import sys

import pytest

from analysis import network_scan


@pytest.fixture
def capture(tmp_path, monkeypatch):
    # The original reader sought back to the section header after every block.
    # Fail promptly even on Windows if that loop comes back.
    class GuardedReader(BufferedReader):
        rewinds = 0

        def seek(self, offset, whence=0):
            if offset == whence == 0:
                self.rewinds += 1
                if self.rewinds > 2:
                    pytest.fail("Capture reader repeatedly returned to the first block")
            return super().seek(offset, whence)

    def guarded_open(path, mode):
        return GuardedReader(FileIO(path, mode))

    monkeypatch.setattr(network_scan, "open", guarded_open, raising=False)
    return tmp_path / "lab.pcapng"


def block(order, kind, body):
    size = len(body) + 12
    return pack(order + "II", kind, size) + body + pack(order + "I", size)


def section(order="<", resolution=None, linktype=1):
    header = pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    interface = pack(order + "HHI", linktype, 0, 65535)
    if resolution is not None:  # if_tsresol, padding, end of options
        interface += pack(order + "HHB3xHH", 9, 1, resolution, 0, 0)
    return block(order, 0x0A0D0D0A, header) + block(order, 1, interface)


FRAME = bytes(range(61))  # Deliberately unaligned so the padding must be removed.


def packet(order="<", ticks=1_500_000, interface=0):
    fields = pack(order + "IIIII", interface, ticks >> 32, ticks & 0xFFFFFFFF,
                  len(FRAME), len(FRAME))
    return block(order, 6, fields + FRAME + bytes(3))


def test_empty_capture_finishes(capture):
    capture.write_bytes(section())
    assert list(network_scan._read_pcap_minimal(capture)) == []
    _, stats = network_scan.analyze_pcap_minimal(capture, {"id": 1})
    assert stats["packets"] == 0


def test_one_ethernet_frame_after_unknown_block(capture):
    capture.write_bytes(section() + block("<", 0xABCD, bytes(4)) + packet())
    assert list(network_scan._read_pcap_minimal(capture)) == [(1.5, 1, FRAME)]


def test_simple_packet_has_no_timestamp_and_uses_first_interface(capture):
    # Interface 1 uses a different link type and a signed two-second offset.
    second = block("<", 1, pack("<HHIHHqHH", 101, 0, 65535, 14, 8, -2, 0, 0))
    simple = block("<", 3, pack("<I", len(FRAME)) + FRAME + bytes(3))
    capture.write_bytes(section() + second + packet(ticks=3_000_000, interface=1) + simple)
    assert list(network_scan._read_pcap_minimal(capture)) == [(1.0, 101, FRAME), (None, 1, FRAME)]


def test_sections_reset_byte_order_interfaces_and_resolution(capture):
    capture.write_bytes(
        section("<", 9, 101) + packet("<", 5_250_000_000)
        + section(">", 0x80 | 10) + packet(">", 1536)
        + section() + packet("<", 250_000)
    )
    expected = [(5.25, 101, FRAME), (1.5, 1, FRAME), (0.25, 1, FRAME)]
    assert list(network_scan._read_pcap_minimal(capture)) == expected
    assert list(network_scan._read_pcap_minimal(capture, max_packets=1)) == expected[:1]
    assert list(network_scan._read_pcap_minimal(capture, max_packets=0)) == []


@pytest.mark.parametrize("order, magic, fraction", [
    ("<", 0xA1B2C3D4, 250_000),      # Microseconds
    (">", 0xA1B23C4D, 250_000_000),  # Nanoseconds
])
def test_classic_pcap(capture, order, magic, fraction):
    path = capture.with_suffix(".pcap")
    header = pack(order + "IHHIIII", magic, 2, 4, 0, 0, 65535, 1)
    record = pack(order + "IIII", 1, fraction, len(FRAME), len(FRAME)) + FRAME
    path.write_bytes(header + record)
    assert list(network_scan._read_pcap_minimal(path)) == [(1.25, 1, FRAME)]


@pytest.mark.parametrize("tail", [
    pack("<II", 6, 32 * 1024 * 1024),            # Exceeds allocation limit
    packet(interface=1),                           # Undeclared interface
    packet()[:-1],                                 # Truncated block
    packet()[:-4] + pack("<I", 12),                # Mismatched trailing size
    pack("<III", 6, 8, 8),                        # Impossible block size
    block("<", 6, pack("<IIIII", 0, 0, 0, 4, 4)),  # Missing frame bytes
])
def test_rejects_invalid_lengths(capture, tail):
    capture.write_bytes(section() + tail)
    with pytest.raises(ValueError):
        list(network_scan._read_pcap_minimal(capture))


def test_invalid_capture_becomes_an_error_finding(capture, monkeypatch):
    monkeypatch.setitem(sys.modules, "scapy.all", None)
    capture.write_bytes(section() + packet()[:-1])
    context = network_scan.AnalyzerContext(db=None, store=None, config=None, case_id=1)
    evidence = {"id": 1, "stored_path": str(capture)}
    finding, = network_scan.NetworkScan().analyze(evidence, context)
    assert finding.category == "error"
    assert capture.name in finding.title and "truncated" in finding.description.lower()
