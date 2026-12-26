"""Needs SoftHSM2 and python-pkcs11: OSF_PKCS11=/usr/lib/softhsm/libsofthsm2.so (token "osf", pin 1234)."""
import os
import unittest

import _bootstrap  # noqa: F401
import osf

LIB = os.environ.get("OSF_PKCS11")


@unittest.skipUnless(LIB, "set OSF_PKCS11 to run")
class TestHsm(unittest.TestCase):
    def test_hardware_key(self):
        from osf.hsm import HsmKey
        n = os.urandom(4).hex()
        h = HsmKey.create(LIB, "osf", "1234", "m" + n)
        with self.assertRaises(osf.InvalidKey):
            h.text()
        from pkcs11 import Attribute
        with self.assertRaises(Exception):
            h._h[Attribute.VALUE]                               # the device itself refuses
        srv = osf.LoginServer(h)
        c = osf.LoginClient("u", srv.enroll("u"))
        self.assertIsNotNone(srv.login(c.answer(srv.challenge("u", c.start()["nonce"]))))
        soft = osf.new_key()
        hard = HsmKey.load(LIB, "osf", "1234", "s" + n, soft)
        self.assertEqual(osf.tag(soft, 1, "n"), osf.tag(hard, 1, "n"))
        self.assertEqual(osf.decrypt(soft, osf.encrypt(hard, "x")), b"x")
        for again in (lambda: HsmKey.create(LIB, "osf", "1234", "m" + n), lambda: HsmKey.load(LIB, "osf", "1234", "s" + n, soft)):
            with self.assertRaisesRegex(osf.OsfError, "already"):
                again()
        with self.assertRaisesRegex(osf.OsfError, "PIN"):
            HsmKey.find(LIB, "osf", "9999", "s" + n)
        with self.assertRaises(KeyError):
            HsmKey.find(LIB, "osf", "1234", "none" + n)
        self.assertEqual(HsmKey.find(LIB, "osf", "1234", "s" + n).fingerprint(), osf.Key.parse(soft).fingerprint())


if __name__ == "__main__":
    unittest.main()
