"""Synthetic harness inputs only. No phone required."""
import struct
import unittest
from unittest.mock import patch

from tools import qa_hardware as hw


class HardwareTest(unittest.TestCase):
    def test_selection(self):
        devices = 'List of devices attached\nA\tdevice\nB\tdevice'
        for absent in ('', 'C', None):
            with self.assertRaises(hw.Blocked):
                hw.select_device(devices, absent)
        self.assertEqual(hw.select_device(devices, 'B'), 'B')

    def test_blocks_emulator_and_unavailable(self):
        for devices, selected in [('', 'A'), ('A\toffline', 'A'), ('B\tunauthorized', 'B'),
                                  ('emulator-5582\tdevice', 'emulator-5582')]:
            with self.assertRaises(hw.Blocked):
                hw.select_device(devices, selected)

    @patch.dict('os.environ', TEST_SERIAL='test-serial')
    def test_inventory_filter(self):
        responses = {'devices': 'test-serial\tdevice', 'ro.product.manufacturer': 'samsung',
                     'ro.product.model': 'SM-S938X', 'ro.product.cpu.abilist': 'arm64-v8a',
                     'PAGE_SIZE': '16384', 'battery': '  level: 52\n  temperature: 316',
                     'features': 'feature:android.hardware.camera\nfeature:other'}
        with patch.object(hw, 'run', side_effect=lambda *args: responses.get(args[-1], '')):
            result = hw.phone()
            self.assertEqual(result['physical_tests'], 'pending')
            self.assertNotIn('test-serial', str(result))
            self.assertEqual(result['features'], ['android.hardware.camera'])
            self.assertEqual(result['battery_temperature_tenths_c'], 316)
            self.assertIsNone(result['battery_scale'])
            responses['ro.kernel.qemu'] = '1'
            with self.assertRaises(hw.Blocked):
                hw.phone()

    def test_segments(self):
        buf = bytearray(176)
        buf[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<H', buf, 18, 183)
        struct.pack_into('<Q', buf, 32, 64)
        struct.pack_into('<HH', buf, 54, 56, 2)
        for start, alignment in [(64, 16384), (120, 4096)]:
            struct.pack_into('<II6Q', buf, start, 1, 0, 0, 0, 0, 0, 0, alignment)
        self.assertEqual(hw.load_alignments(buf), [16384, 4096])
        with self.assertRaises(hw.Blocked):
            hw.load_alignments(buf[:-1])
        struct.pack_into('<Q', buf, 128, 1)
        with self.assertRaises(hw.Blocked):
            hw.load_alignments(buf)
