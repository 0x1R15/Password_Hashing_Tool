import unittest
import os
import shutil
import storage
import hashing_engine

class TestHashingEngine(unittest.TestCase):
    def test_bcrypt(self):
        password = "mySecretPassword123!"
        hashed_val, salt_hex, params, duration = hashing_engine.create_hash(password, 'bcrypt')
        self.assertIsNotNone(hashed_val)
        self.assertIsNone(salt_hex)
        self.assertIn("rounds", params)
        self.assertTrue(duration > 0)
        
        # Verify success
        entry = {"algorithm": "bcrypt", "hash": hashed_val, "salt": salt_hex, "parameters": params}
        self.assertTrue(hashing_engine.verify_password(password, entry))
        
        # Verify fail
        self.assertFalse(hashing_engine.verify_password("wrong_password", entry))

    def test_argon2(self):
        password = "mySecretPassword123!"
        hashed_val, salt_hex, params, duration = hashing_engine.create_hash(password, 'argon2')
        self.assertIsNotNone(hashed_val)
        self.assertIsNone(salt_hex)
        self.assertIn("time_cost", params)
        self.assertTrue(duration > 0)
        
        # Verify success
        entry = {"algorithm": "argon2", "hash": hashed_val, "salt": salt_hex, "parameters": params}
        self.assertTrue(hashing_engine.verify_password(password, entry))
        
        # Verify fail
        self.assertFalse(hashing_engine.verify_password("wrong_password", entry))

    def test_pbkdf2(self):
        password = "mySecretPassword123!"
        hashed_val, salt_hex, params, duration = hashing_engine.create_hash(password, 'pbkdf2')
        self.assertIsNotNone(hashed_val)
        self.assertIsNotNone(salt_hex)
        self.assertIn("iterations", params)
        self.assertTrue(duration > 0)
        
        # Verify success
        entry = {"algorithm": "pbkdf2", "hash": hashed_val, "salt": salt_hex, "parameters": params}
        self.assertTrue(hashing_engine.verify_password(password, entry))
        
        # Verify fail
        self.assertFalse(hashing_engine.verify_password("wrong_password", entry))

    def test_sha256(self):
        password = "mySecretPassword123!"
        hashed_val, salt_hex, params, duration = hashing_engine.create_hash(password, 'sha256')
        self.assertIsNotNone(hashed_val)
        self.assertIsNone(salt_hex)
        self.assertIn("unsalted", params)
        self.assertTrue(duration > 0)
        
        # Verify success
        entry = {"algorithm": "sha256", "hash": hashed_val, "salt": salt_hex, "parameters": params}
        self.assertTrue(hashing_engine.verify_password(password, entry))
        
        # Verify fail
        self.assertFalse(hashing_engine.verify_password("wrong_password", entry))

class TestStorage(unittest.TestCase):
    def setUp(self):
        # Backup existing database
        self.original_db = storage.DB_FILE
        self.backup_path = storage.DB_FILE + ".bak"
        if os.path.exists(self.original_db):
            shutil.copy2(self.original_db, self.backup_path)
            os.remove(self.original_db)

    def tearDown(self):
        # Restore backup database
        if os.path.exists(self.original_db):
            os.remove(self.original_db)
        if os.path.exists(self.backup_path):
            shutil.move(self.backup_path, self.original_db)

    def test_save_and_load(self):
        # Initially empty
        hashes = storage.load_hashes()
        self.assertEqual(hashes, [])

        # Add item
        entry = storage.add_hash("test_user", "bcrypt", "dummy_hash_val", None, {"rounds": 10})
        self.assertIsNotNone(entry)
        self.assertEqual(entry["label"], "test_user")
        self.assertEqual(entry["algorithm"], "bcrypt")
        
        # Load again
        loaded = storage.load_hashes()
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0]["label"], "test_user")
        self.assertEqual(loaded[0]["hash"], "dummy_hash_val")

if __name__ == "__main__":
    unittest.main()
