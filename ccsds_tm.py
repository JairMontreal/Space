"""
This module contains a parser for CCSDS TM Space Packets,
conforming to the CCSDS 133.0-B-2 standard.
It includes a parser class, a CRC-16 CCITT checksum function, and a
suite of golden tests for verification.
"""
import struct
import unittest

def crc16_ccitt(data: bytes, initial_value: int = 0xFFFF, poly: int = 0x1021) -> int:
    """
    Calculates the CRC-16-CCITT checksum for a given byte string.

    This function uses the standard CRC-16-CCITT algorithm with the specified
    initial value and polynomial, which are the standard for CCSDS.

    Args:
        data (bytes): The byte string for which to compute the CRC.
        initial_value (int): The initial value of the CRC register.
            Defaults to 0xFFFF.
        poly (int): The CRC polynomial. Defaults to 0x1021.

    Returns:
        int: The computed 16-bit CRC checksum.
    """
    crc = initial_value
    for byte in data:
        crc ^= (byte << 8)
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) & 0xFFFF) ^ poly
            else:
                crc = (crc << 1) & 0xFFFF
    return crc

def create_tm_packet(version: int, apid: int, seq_count: int, data: bytes, sec_header_flag: int = 0, seq_flags: int = 3) -> bytes:
    """
    A helper function to create a valid CCSDS TM packet for testing purposes.

    This utility packs the primary header fields and appends the CRC-16
    checksum to create a complete, valid packet byte string.

    Args:
        version (int): The packet version number (3 bits).
        apid (int): The Application Process ID (11 bits).
        seq_count (int): The packet sequence count (14 bits).
        data (bytes): The raw data to be included in the packet's data field.
        sec_header_flag (int): Secondary header flag (1 bit). Defaults to 0.
        seq_flags (int): Sequence flags (2 bits). Defaults to 3 (unsegmented).

    Returns:
        bytes: The complete, valid CCSDS TM packet.

    Raises:
        ValueError: If any of the header fields are out of their valid bit ranges.
    """
    if not (0 <= version <= 7):
        raise ValueError("Packet version number must be between 0 and 7.")
    if not (0 <= apid <= 2047):
        raise ValueError("APID must be between 0 and 2047.")
    if not (0 <= seq_count <= 16383):
        raise ValueError("Sequence count must be between 0 and 16383.")

    # Primary header construction (CCSDS TM requires big-endian)
    header_word1 = (version << 13) | (0 << 12) | (sec_header_flag << 11) | apid
    header_word2 = (seq_flags << 14) | seq_count
    
    # CCSDS standard defines Packet Data Length as len(data_field) - 1.
    # For a zero-length data field, the value is -1, which is represented by 0xFFFF.
    if not data:
        packet_length = 0xFFFF
    else:
        packet_length = len(data) - 1

    header_word3 = packet_length

    # Pack the primary header
    primary_header = struct.pack('>HHH', header_word1, header_word2, header_word3)
    packet_without_crc = primary_header + data
    
    # Calculate CRC-16 and append to the packet
    calculated_crc = crc16_ccitt(packet_without_crc)
    packet_with_crc = packet_without_crc + struct.pack('>H', calculated_crc)
    
    return packet_with_crc

class CCSDSTmParser:
    """
    A parser for CCSDS TM Space Packets.

    This class provides a method to parse a complete CCSDS TM packet from
    a byte string, validating its length and CRC-16 checksum before
    returning a dictionary of the packet's contents.
    """

    def parse(self, packet_bytes: bytes) -> dict:
        """
        Parses a full CCSDS TM packet from a byte string.

        This method validates the packet's integrity via its CRC-16
        checksum and length before deconstructing it into its constituent
        parts.

        Args:
            packet_bytes (bytes): The complete byte string of the CCSDS packet.

        Returns:
            dict: A dictionary containing the parsed packet fields.

        Raises:
            ValueError: If the packet is too short, has a length mismatch
                        or an invalid CRC checksum.
        """
        # A valid TM packet must be at least 8 bytes long (6-byte header + 2-byte CRC)
        if len(packet_bytes) < 8:
            raise ValueError("Packet is too short (must be at least 8 bytes).")

        packet_without_crc = packet_bytes[:-2]
        received_crc = struct.unpack('>H', packet_bytes[-2:])[0]
        calculated_crc = crc16_ccitt(packet_without_crc)

        if received_crc != calculated_crc:
            raise ValueError("CRC checksum failed.")

        # Unpack the primary header (6 bytes)
        primary_header = packet_without_crc[:6]
        try:
            header_word1, header_word2, packet_length = struct.unpack('>HHH', primary_header)
        except struct.error as e:
            raise ValueError(f"Failed to unpack primary header: {e}")
        
        # Calculate expected data length based on the `packet_length` field
        if packet_length == 0xFFFF:
            expected_data_length = 0
        else:
            expected_data_length = packet_length + 1

        # Validate total packet length
        expected_total_length = 6 + expected_data_length + 2
        if len(packet_bytes) != expected_total_length:
            raise ValueError("Packet length mismatch.")


        # Extract header fields
        packet_version_number = (header_word1 >> 13) & 0x7
        packet_type = (header_word1 >> 12) & 0x1
        secondary_header_flag = (header_word1 >> 11) & 0x1
        apid = header_word1 & 0x7FF
        sequence_flags = (header_word2 >> 14) & 0x3
        packet_sequence_count = header_word2 & 0x3FFF

        # Extract the data field
        data_field = packet_without_crc[6:]
        
        # Check if the extracted data field length matches the length field
        if len(data_field) != expected_data_length:
             raise ValueError("Data field length does not match specified packet length.")

        return {
            'packet_version_number': packet_version_number,
            'packet_type': packet_type,
            'secondary_header_flag': secondary_header_flag,
            'application_process_id': apid,
            'sequence_flags': sequence_flags,
            'packet_sequence_count': packet_sequence_count,
            'packet_length': packet_length,
            'data_field': data_field,
            'crc_checksum': received_crc,
        }

class TestCCSDSTmParser(unittest.TestCase):
    """
    Golden tests for the CCSDSTmParser and its helper functions.
    """
    def setUp(self):
        self.parser = CCSDSTmParser()

    def test_basic_valid_packet(self):
        data = b'\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09'
        apid = 123
        seq_count = 456
        packet = create_tm_packet(0, apid, seq_count, data)
        parsed = self.parser.parse(packet)
        self.assertEqual(parsed['packet_version_number'], 0)
        self.assertEqual(parsed['packet_type'], 0)
        self.assertEqual(parsed['application_process_id'], apid)
        self.assertEqual(parsed['packet_sequence_count'], seq_count)
        self.assertEqual(parsed['data_field'], data)
        self.assertEqual(parsed['packet_length'], len(data) - 1)

    def test_max_apid_and_seq_count(self):
        apid = 0x07FF # 2047
        seq_count = 0x3FFF # 16383
        data = b'test_data'
        packet = create_tm_packet(0, apid, seq_count, data)
        parsed = self.parser.parse(packet)
        self.assertEqual(parsed['application_process_id'], apid)
        self.assertEqual(parsed['packet_sequence_count'], seq_count)

    def test_packet_with_empty_data_field(self):
        apid = 100
        seq_count = 200
        data = b''
        packet = create_tm_packet(0, apid, seq_count, data)
        parsed = self.parser.parse(packet)
        self.assertEqual(parsed['packet_length'], 0xFFFF)
        self.assertEqual(parsed['data_field'], data)
    
    def test_full_packet_length_calculation(self):
        apid = 100
        seq_count = 200
        data_length = 1000
        data = b'\x00' * data_length
        packet = create_tm_packet(0, apid, seq_count, data)
        parsed = self.parser.parse(packet)
        self.assertEqual(len(parsed['data_field']), data_length)
        self.assertEqual(len(packet), 6 + data_length + 2)

    def test_invalid_crc(self):
        packet = create_tm_packet(0, 100, 200, b'some_data')
        invalid_packet = packet[:-1] + b'\x00' # Corrupt the last byte
        with self.assertRaises(ValueError) as cm:
            self.parser.parse(invalid_packet)
        self.assertIn("CRC checksum failed", str(cm.exception))

    def test_short_packet(self):
        short_packet = b'\x00\x01\x02\x03\x04\x05\x06'
        with self.assertRaises(ValueError) as cm:
            self.parser.parse(short_packet)
        self.assertIn("Packet is too short", str(cm.exception))

    def test_packet_length_mismatch(self):
        apid = 100
        seq_count = 200
        data = b'12345'
        packet = create_tm_packet(0, apid, seq_count, data)
        truncated_packet = packet[:-1] # Remove a byte
        with self.assertRaises(ValueError) as cm:
            self.parser.parse(truncated_packet)
        self.assertIn("Packet length mismatch", str(cm.exception))

    def test_non_zero_version_and_flags(self):
        version = 1
        seq_flags = 1
        apid = 100
        seq_count = 200
        data = b'test_data'
        packet = create_tm_packet(version, apid, seq_count, data, seq_flags=seq_flags)
        parsed = self.parser.parse(packet)
        self.assertEqual(parsed['packet_version_number'], version)
        self.assertEqual(parsed['sequence_flags'], seq_flags)

    def test_large_packet(self):
        apid = 100
        seq_count = 200
        data = b'\x01\x02' * 512
        packet = create_tm_packet(0, apid, seq_count, data)
        parsed = self.parser.parse(packet)
        self.assertEqual(len(parsed['data_field']), 1024)
        self.assertEqual(parsed['packet_length'], 1023)

if __name__ == '__main__':
    unittest.main()
