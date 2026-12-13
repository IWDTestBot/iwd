#!/usr/bin/python3

import unittest
import sys

sys.path.append('../util')
import iwd
from iwd import IWD
from iwd import PSKAgent
from iwd import NetworkType
from hostapd import HostapdCLI

class Test(unittest.TestCase):

    def validate_ask_again(self):
        # A known network whose password was changed on the AP
        IWD.copy_to_storage("profiles/ssidSAE.psk.changed", name="ssidSAE.psk")
        self.hostapd.wait_for_event("AP-ENABLED")

        wd = IWD(True)
        psk_agent = PSKAgent("secret123")
        wd.register_psk_agent(psk_agent)

        devices = wd.list_devices(1)
        self.assertIsNotNone(devices)
        device = devices[0]

        network = device.get_ordered_network('ssidSAE')
        self.assertEqual(network.type, NetworkType.psk)

        condition = 'not obj.connected'
        wd.wait_for_object_condition(network.network_object, condition)

        # The saved passphrase is used and fails
        with self.assertRaises(iwd.FailedEx):
            network.network_object.connect()

        self.assertEqual(psk_agent.passphrases, ["secret123"])

        # The next Connect asks the agent instead of retrying the saved one
        network.network_object.connect()

        self.assertEqual(psk_agent.passphrases, [])

        condition = 'obj.state == DeviceState.connected'
        wd.wait_for_object_condition(device, condition)

        device.disconnect()

        condition = 'not obj.connected'
        wd.wait_for_object_condition(network.network_object, condition)

        wd.unregister_psk_agent(psk_agent)

    def test_ask_again_after_rejected_confirm(self):
        # The AP rejects our Confirm
        self.validate_ask_again()

    def test_ask_again_after_unverified_confirm(self):
        # The AP sends its Confirm without waiting for ours, which then
        # does not verify
        self.hostapd.set_value('sae_confirm_immediate', '1')
        self.validate_ask_again()

    def setUp(self):
        self.hostapd.default()

    def tearDown(self):
        IWD.clear_storage()

    @classmethod
    def setUpClass(cls):
        cls.hostapd = HostapdCLI(config='ssidSAE.conf')

    @classmethod
    def tearDownClass(cls):
        IWD.clear_storage()

if __name__ == '__main__':
    unittest.main(exit=True)
