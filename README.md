# Password Hashing & Verification Tool

A lightweight, educational CLI tool designed to demonstrate secure password hashing and verification. This tool helps developers and cybersecurity students understand the differences between various cryptographic hashing algorithms (bcrypt, Argon2, PBKDF2, and SHA-256), the role of salting, key stretching, and computational hardness.

---

## 🔒 Security Concepts Explained

### 1. What is Hashing?
Hashing is a one-way mathematical function that maps input data of any size to a fixed-size string of characters (the hash). Unlike encryption, hashing is **irreversible**. You cannot "decrypt" a hash to retrieve the original password; instead, verification is done by hashing the incoming password attempt and comparing the resulting hashes.

### 2. The Danger of Fast Hashes (e.g., SHA-256, MD5)
Standard hashing algorithms like **SHA-256, SHA-1, and MD5** are designed to be extremely fast. They are meant to verify large files or verify transaction blocks in milliseconds. 
However, for password storage, **fast hashes are dangerous**:
- An attacker with a GPU array can compute **billions** of SHA-256 hashes per second.
- If they steal a database of SHA-256 hashes, they can brute-force most passwords almost instantly.
- Fast hashes are highly vulnerable to **precomputed lookup tables (Rainbow Tables)**.

### 3. Salts (Preventing Rainbow Tables)
A **salt** is a cryptographically secure random value generated for each password and concatenated with it before hashing.
- **Without Salts**: If two users have the password `123456`, their stored hashes will be identical. An attacker only needs to crack this hash once to compromise both accounts.
- **With Salts**: Each user gets a unique salt. Even if they use the same password, the resulting hashes are completely different. This forces attackers to crack each password individually, rendering precomputed Rainbow Tables useless.

### 4. Key Stretching (Slowing Down Attackers)
Algorithms like bcrypt and PBKDF2 use **key stretching** to deliberately slow down computation.
- By running the hash thousands or millions of times (iterations), the compute time increases to ~100–300 milliseconds.
- A user logging in won't notice a 0.2-second delay.
- An attacker trying to guess millions of passwords will be slowed down to a crawl (e.g., only a few thousand guesses per second instead of billions).

### 5. Memory Hardness (Argon2id)
Modern graphics cards (GPUs) and custom chips (ASICs) have thousands of cores that can test passwords in parallel.
- **Argon2id** (the modern standard) is designed to be **memory-hard**.
- It requires a configurable amount of physical RAM to compute each hash, preventing attackers from using massive GPU or ASIC arrays to run cracks in parallel.

---

## 🛠️ Supported Hashing Algorithms

| Algorithm | Hardness Type | Recommended for Prod? | Notes |
|---|---|---|---|
| **Argon2id** | Memory-hard | **Yes (Best)** | Modern industry standard. Highly resistant to hardware acceleration. |
| **bcrypt** | CPU-hard | **Yes** | Blowfish-based, robust, time-tested, and widely deployed. |
| **PBKDF2** | CPU-hard | *Legacy* | Good, but vulnerable to GPU acceleration. Used in older systems. |
| **SHA-256** | None (Unsalted) | ❌ **No (Weak)** | Used only in this tool for educational comparison. Extremely weak. |

---

## 🚀 Installation & Setup

1. **Prerequisites**: Python 3.x installed.
2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

---

## 💻 CLI Usage

All database hashes are persisted to a local `hashes.json` file.

### 1. Hash a Password
Create a secure hash of a password using the default algorithm (`bcrypt`) or select another.

```bash
# Hash with default algorithm (bcrypt) and store it with a label
python hashtool.py hash "mySecurePassword" --label "admin_user"

# Hash using Argon2
python hashtool.py hash "mySecurePassword" --algo argon2 --label "user_argon"

# Hash using PBKDF2 with custom iterations (e.g., 800000 rounds)
python hashtool.py hash "mySecurePassword" --algo pbkdf2 --iterations 800000 --label "user_pbkdf2"

# Hash using educational unsalted SHA-256 (shows warning)
python hashtool.py hash "mySecurePassword" --algo sha256 --label "weak_test"
```

### 2. Verify a Password
Input a password to search if it matches any of the stored hashes in the database.

```bash
python hashtool.py verify "mySecurePassword"
```

### 3. List Stored Hashes
List all stored records, labels, algorithms, and creation dates.

```bash
python hashtool.py list
```

### 4. Compare Hashing Performance (Benchmark)
Compare the computational speed of all 4 algorithms on your machine and read an explanation of the security metrics.

```bash
python hashtool.py compare
```
