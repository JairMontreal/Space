"""
This module contains the pytest-based test suite for the ccsds_tm module.

It includes:
- A session-scoped fixture for the CCSDSTmParser instance.
- Tests that replicate the original unittest golden tests.
- A marker (@pytest.mark.hw) for tests that would be run on hardware.
"""
import pytest
import struct
from ccsds_tm import create_tm_packet, CCSDSTmParser, crc16_ccitt

# Define a session-scoped fixture for the parser instance.
# The `scope="session"` means the fixture is created once per entire test run.
@pytest.fixture(scope="session")
def parser():
    """Provides a single instance of CCSDSTmParser for all tests."""
    return CCSDSTmParser()

def test_basic_valid_packet(parser):
    """Verifies parsing of a standard, valid packet."""
    data = b'\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09'
    apid = 123
    seq_count = 456
    packet = create_tm_packet(0, apid, seq_count, data)
    parsed = parser.parse(packet)
    assert parsed['packet_version_number'] == 0
    assert parsed['packet_type'] == 0
    assert parsed['application_process_id'] == apid
    assert parsed['packet_sequence_count'] == seq_count
    assert parsed['data_field'] == data
    assert parsed['packet_length'] == len(data) - 1

def test_max_apid_and_seq_count(parser):
    """Tests packets with the maximum valid APID and Sequence Count values."""
    apid = 0x07FF  # 2047
    seq_count = 0x3FFF  # 16383
    data = b'test_data'
    packet = create_tm_packet(0, apid, seq_count, data)
    parsed = parser.parse(packet)
    assert parsed['application_process_id'] == apid
    assert parsed['packet_sequence_count'] == seq_count

def test_packet_with_empty_data_field(parser):
    """Tests parsing a packet with a zero-length data field."""
    apid = 100
    seq_count = 200
    data = b''
    packet = create_tm_packet(0, apid, seq_count, data)
    parsed = parser.parse(packet)
    assert parsed['packet_length'] == 0xFFFF
    assert parsed['data_field'] == data

def test_full_packet_length_calculation(parser):
    """Tests if the parser correctly handles a large, valid packet."""
    apid = 100
    seq_count = 200
    data_length = 1000
    data = b'\x00' * data_length
    packet = create_tm_packet(0, apid, seq_count, data)
    parsed = parser.parse(packet)
    assert len(parsed['data_field']) == data_length
    assert len(packet) == 6 + data_length + 2

@pytest.mark.hw
def test_invalid_crc(parser):
    """
    Simulates a corrupted packet by flipping a bit and verifies the CRC failure.
    This is marked as a hardware test as it often validates data integrity
    on a communication bus.
    """
    packet = create_tm_packet(0, 100, 200, b'some_data')
    invalid_packet = packet[:-1] + b'\x00'
    with pytest.raises(ValueError, match="CRC checksum failed."):
        parser.parse(invalid_packet)

def test_short_packet(parser):
    """Tests if a packet shorter than the minimum is rejected."""
    short_packet = b'\x00\x01\x02\x03\x04\x05\x06'
    with pytest.raises(ValueError, match="Packet is too short"):
        parser.parse(short_packet)

def test_packet_length_mismatch(parser):
    """Verifies that the parser detects a mismatch between header length and actual size."""
    apid = 100
    seq_count = 200
    data = b'12345'
    packet = create_tm_packet(0, apid, seq_count, data)
    truncated_packet = packet[:-1]
    with pytest.raises(ValueError, match="Packet length mismatch."):
        parser.parse(truncated_packet)

def test_non_zero_version_and_flags(parser):
    """Checks parsing with non-standard version and sequence flags."""
    version = 1
    seq_flags = 1
    apid = 100
    seq_count = 200
    data = b'test_data'
    packet = create_tm_packet(version, apid, seq_count, data, seq_flags=seq_flags)
    parsed = parser.parse(packet)
    assert parsed['packet_version_number'] == version
    assert parsed['sequence_flags'] == seq_flags

@pytest.mark.hw
def test_very_large_packet(parser):
    """
    A specific test for large packets that might stress hardware.
    This test is marked for hardware validation.
    """
    apid = 100
    seq_count = 200
    data = b'\x01\x02' * 5000  # 10,000 bytes of data
    packet = create_tm_packet(0, apid, seq_count, data)
    parsed = parser.parse(packet)
    assert len(parsed['data_field']) == 10000
    assert parsed['packet_length'] == 9999
