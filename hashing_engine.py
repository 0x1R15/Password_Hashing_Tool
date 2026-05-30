import os
import hashlib
import time
import bcrypt
import argon2

# Security Defaults
BCRYPT_ROUNDS = 12
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536
ARGON2_PARALLELISM = 4
PBKDF2_ITERATIONS = 600000
PBKDF2_HASH = 'sha256'

def hash_bcrypt(password: str, rounds=BCRYPT_ROUNDS):
    """
    Hash password using bcrypt.
    bcrypt generates its own secure salt and prepends it to the hashed string.
    """
    start = time.perf_counter()
    salt = bcrypt.gensalt(rounds=rounds)
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    duration = time.perf_counter() - start
    return hashed.decode('utf-8'), None, {"rounds": rounds}, duration

def verify_bcrypt(password: str, hashed_str: str) -> bool:
    """Verify password against a bcrypt hash."""
    try:
        return bcrypt.checkpw(password.encode('utf-8'), hashed_str.encode('utf-8'))
    except Exception:
        return False

def hash_argon2(password: str, time_cost=ARGON2_TIME_COST, memory_cost=ARGON2_MEMORY_COST, parallelism=ARGON2_PARALLELISM):
    """
    Hash password using Argon2id.
    argon2-cffi's PasswordHasher automatically handles random salt generation.
    """
    start = time.perf_counter()
    ph = argon2.PasswordHasher(
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism
    )
    hashed = ph.hash(password)
    duration = time.perf_counter() - start
    return hashed, None, {
        "time_cost": time_cost,
        "memory_cost": memory_cost,
        "parallelism": parallelism
    }, duration

def verify_argon2(password: str, hashed_str: str) -> bool:
    """Verify password against an Argon2 hash."""
    ph = argon2.PasswordHasher()
    try:
        ph.verify(hashed_str, password)
        return True
    except argon2.exceptions.VerifyMismatchError:
        return False
    except Exception:
        return False

def hash_pbkdf2(password: str, iterations=PBKDF2_ITERATIONS, salt=None):
    """
    Hash password using PBKDF2-HMAC-SHA256.
    Uses os.urandom if salt is not provided.
    """
    start = time.perf_counter()
    if salt is None:
        salt = os.urandom(16)
    elif isinstance(salt, str):
        salt = bytes.fromhex(salt)
    
    hashed = hashlib.pbkdf2_hmac(
        PBKDF2_HASH,
        password.encode('utf-8'),
        salt,
        iterations
    )
    duration = time.perf_counter() - start
    return hashed.hex(), salt.hex(), {
        "iterations": iterations,
        "hash_func": PBKDF2_HASH
    }, duration

def verify_pbkdf2(password: str, hashed_hex: str, salt_hex: str, iterations=PBKDF2_ITERATIONS) -> bool:
    """Verify password against a PBKDF2-HMAC-SHA256 hash."""
    try:
        salt = bytes.fromhex(salt_hex)
        hashed = hashlib.pbkdf2_hmac(
            PBKDF2_HASH,
            password.encode('utf-8'),
            salt,
            iterations
        )
        return hashed.hex() == hashed_hex
    except Exception:
        return False

def hash_sha256(password: str):
    """
    Hash password using raw unsalted SHA-256.
    WARNING: For educational comparison only! Highly insecure.
    """
    start = time.perf_counter()
    hasher = hashlib.sha256()
    hasher.update(password.encode('utf-8'))
    hashed = hasher.hexdigest()
    duration = time.perf_counter() - start
    return hashed, None, {"unsalted": True}, duration

def verify_sha256(password: str, hashed_hex: str) -> bool:
    """Verify password against an unsalted SHA-256 hash."""
    hasher = hashlib.sha256()
    hasher.update(password.encode('utf-8'))
    return hasher.hexdigest() == hashed_hex

def create_hash(password: str, algorithm: str, **kwargs):
    """General function to create a password hash based on the algorithm name."""
    algo = algorithm.lower()
    if algo == 'bcrypt':
        return hash_bcrypt(password, **kwargs)
    elif algo == 'argon2':
        return hash_argon2(password, **kwargs)
    elif algo == 'pbkdf2':
        return hash_pbkdf2(password, **kwargs)
    elif algo == 'sha256':
        return hash_sha256(password)
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

def verify_password(password: str, entry: dict) -> bool:
    """General function to verify a password against a stored database entry."""
    algo = entry.get("algorithm", "").lower()
    hashed_val = entry.get("hash", "")
    salt = entry.get("salt")
    params = entry.get("parameters", {})
    
    if algo == 'bcrypt':
        return verify_bcrypt(password, hashed_val)
    elif algo == 'argon2':
        return verify_argon2(password, hashed_val)
    elif algo == 'pbkdf2':
        iterations = params.get("iterations", PBKDF2_ITERATIONS)
        return verify_pbkdf2(password, hashed_val, salt, iterations)
    elif algo == 'sha256':
        return verify_sha256(password, hashed_val)
    else:
        return False
