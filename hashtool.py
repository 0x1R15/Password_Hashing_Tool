import argparse
import sys
import time
from storage import load_hashes, add_hash
from hashing_engine import (
    create_hash, verify_password,
    BCRYPT_ROUNDS, ARGON2_TIME_COST, ARGON2_MEMORY_COST, ARGON2_PARALLELISM, PBKDF2_ITERATIONS
)

# Terminal colors for professional formatting
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

def print_header(title):
    print(f"\n{BOLD}{BLUE}=== {title} ==={RESET}")

def print_warning(msg):
    print(f"{RED}{BOLD}[!] WARNING: {msg}{RESET}")

def print_success(msg):
    print(f"{GREEN}{BOLD}[+] {msg}{RESET}")

def print_info(msg):
    print(f"{CYAN}[i] {msg}{RESET}")

def handle_hash(args):
    print_header("PASSWORD HASHING ENGINE")
    password = args.password
    if password is None:
        try:
            password = input("Enter plaintext password to hash: ")
        except (KeyboardInterrupt, EOFError):
            print()
            sys.exit(0)
    algo = args.algo.lower()
    label = args.label

    print_info(f"Hashing password using algorithm: {BOLD}{algo}{RESET}")

    # Set parameters depending on chosen algorithm
    kwargs = {}
    if algo == 'bcrypt':
        kwargs['rounds'] = args.rounds if args.rounds else BCRYPT_ROUNDS
    elif algo == 'argon2':
        kwargs['time_cost'] = args.time_cost if args.time_cost else ARGON2_TIME_COST
        kwargs['memory_cost'] = args.memory_cost if args.memory_cost else ARGON2_MEMORY_COST
        kwargs['parallelism'] = args.parallelism if args.parallelism else ARGON2_PARALLELISM
    elif algo == 'pbkdf2':
        kwargs['iterations'] = args.iterations if args.iterations else PBKDF2_ITERATIONS

    try:
        hashed_val, salt_hex, params, duration = create_hash(password, algo, **kwargs)
    except Exception as e:
        print_warning(f"Error computing hash: {e}")
        sys.exit(1)

    print(f"Time Taken: {YELLOW}{duration:.6f} seconds{RESET} (Key Stretching)")
    
    if salt_hex:
        print(f"Salt (Hex): {salt_hex}")
    else:
        print(f"Salt: {GREEN}Embedded directly in hash output{RESET}")

    print(f"Hash Output: {BOLD}{hashed_val}{RESET}")
    print(f"Parameters: {params}")

    # Education / Recommendations
    if algo == 'argon2':
        print_success("Argon2id: Modern industry standard. Excellent protection against GPU/ASIC brute-forcing.")
    elif algo == 'bcrypt':
        print_success("bcrypt: Robust and time-tested. Highly recommended for standard web applications.")
    elif algo == 'pbkdf2':
        print(f"{YELLOW}[~] PBKDF2: Older standard. Secure if iterations are high, but vulnerable to GPU acceleration.{RESET}")
    elif algo == 'sha256':
        print_warning("SHA-256: Fast unsalted hash. Extremely vulnerable to rainbow tables and GPU cracking. NEVER use for user passwords!")

    # Store hash
    entry = add_hash(label, algo, hashed_val, salt_hex, params)
    if entry:
        print_success(f"Hash successfully stored in database with ID: {entry['id']} (Label: '{entry['label']}')")
    else:
        print_warning("Failed to store the hash in the database.")

def handle_verify(args):
    print_header("PASSWORD VERIFICATION")
    password = args.password
    if password is None:
        try:
            password = input("Enter password to verify: ")
        except (KeyboardInterrupt, EOFError):
            print()
            sys.exit(0)
    hashes = load_hashes()

    if not hashes:
        print_warning("No stored hashes found. Create one first using the 'hash' command.")
        sys.exit(1)

    print_info(f"Scanning {len(hashes)} stored hash(es) for matches...")
    matches = []
    
    for entry in hashes:
        start_time = time.perf_counter()
        matched = verify_password(password, entry)
        duration = time.perf_counter() - start_time
        
        if matched:
            matches.append((entry, duration))

    if matches:
        print_success(f"MATCH FOUND! Password verified against {len(matches)} record(s):")
        for match, duration in matches:
            print(f"\n{BOLD}Record ID: {match['id']}{RESET}")
            print(f"  Label: {match['label']}")
            print(f"  Algorithm: {GREEN}{match['algorithm'].upper()}{RESET}")
            print(f"  Stored Hash: {match['hash'][:30]}...")
            print(f"  Verification Time: {YELLOW}{duration:.6f} seconds{RESET}")
            
            # Educational tips based on algorithm
            if match['algorithm'] == 'sha256':
                print(f"  {RED}{BOLD}Note: This hash was matched in virtually 0 seconds. This shows how dangerously fast SHA-256 is!{RESET}")
            elif match['algorithm'] in ['bcrypt', 'argon2']:
                print(f"  {GREEN}Note: The delay of {duration:.3f}s is deliberate key-stretching to prevent automated guessing.{RESET}")
    else:
        print_warning("No matches found. Access Denied.")

def handle_list(args):
    print_header("STORED HASHES DATABASE")
    hashes = load_hashes()

    if not hashes:
        print_warning("The database is currently empty.")
        print("Use the 'hash' command to add password hashes, e.g.:")
        print("  python hashtool.py hash \"mypassword\"")
        return

    # Print a nice table
    col_template = "{:<4} | {:<12} | {:<8} | {:<20} | {:<20}"
    print(BOLD + col_template.format("ID", "Label", "Algo", "Hash (Truncated)", "Created At") + RESET)
    print("-" * 75)
    for entry in hashes:
        truncated_hash = entry['hash'][:17] + "..." if len(entry['hash']) > 20 else entry['hash']
        # Extract timezone or format
        date_str = entry['created_at'].split("T")[0] + " " + entry['created_at'].split("T")[1][:8]
        print(col_template.format(
            entry['id'],
            entry['label'][:12],
            entry['algorithm'].upper(),
            truncated_hash,
            date_str
        ))
    print(f"\nTotal: {len(hashes)} record(s)")

def handle_compare(args):
    print_header("HASH STRENGTH & PERFORMANCE BENCHMARK")
    password = args.password or "SecurityDemo123!"
    print_info(f"Running benchmark with password: '{password}'\n")

    algorithms = [
        ('sha256', "SHA-256 (Unsalted)", "Educational Only", RED, {}),
        ('pbkdf2', "PBKDF2-HMAC-SHA256", "Legacy Standard", YELLOW, {"iterations": 600000}),
        ('bcrypt', "bcrypt", "Recommended", GREEN, {"rounds": 12}),
        ('argon2', "Argon2id", "Modern Standard", GREEN, {
            "time_cost": 3,
            "memory_cost": 65536,
            "parallelism": 4
        })
    ]

    results = []
    for code, name, status, color, kwargs in algorithms:
        print(f"Computing {name}...")
        try:
            hashed_val, salt_hex, params, duration = create_hash(password, code, **kwargs)
            results.append((name, duration, status, color))
        except Exception as e:
            print_warning(f"Failed to benchmark {name}: {e}")

    print_header("BENCHMARK RESULTS")
    col_template = "{:<22} | {:<18} | {:<18} | {:<15}"
    print(BOLD + col_template.format("Algorithm", "Compute Time (s)", "Guesses / Sec (Est)", "Security Level") + RESET)
    print("-" * 78)
    
    for name, duration, status, color in results:
        # Calculate theoretical guesses per second on a single thread
        guesses_per_sec = 1.0 / duration if duration > 0 else float('inf')
        
        if guesses_per_sec == float('inf'):
            gps_str = "Millions"
        elif guesses_per_sec > 10000:
            gps_str = f"{guesses_per_sec:,.0f}"
        else:
            gps_str = f"{guesses_per_sec:.2f}"
            
        print(col_template.format(
            name,
            f"{duration:.6f}",
            gps_str,
            f"{color}{status}{RESET}"
        ))

    print("\n" + BOLD + "=== Cryptographic Concepts Explained ===" + RESET)
    print(f"\n1. {BOLD}Key Stretching (Why slow is good){RESET}:")
    print("   Unlike typical algorithms (like SHA-256, MD5, SHA-1) designed to hash gigabytes of data")
    print("   instantly, password hashing algorithms are intentionally designed to be computationally")
    print("   expensive. A user does not mind a 0.2-second delay to log in, but an attacker attempting")
    print("   to guess billions of passwords via dictionary attacks will find it computationally impossible.")
    
    print(f"\n2. {BOLD}Salt Generation (Preventing Rainbow Tables){RESET}:")
    print("   A 'salt' is a random string added to the password before hashing. Even if two users share the")
    print("   exact same password, their hashes will look completely different due to their unique salts.")
    print("   This prevents attackers from using precomputed lookup tables (Rainbow Tables) to reverse-lookup hashes.")

    print(f"\n3. {BOLD}Memory Hardness (Argon2 / Argon2id){RESET}:")
    print("   Modern hardware (GPUs, ASICs) can run calculations in parallel to crack passwords fast.")
    print("   Argon2 is 'memory-hard'—it requires a substantial amount of RAM to compute, which limits")
    print("   an attacker's ability to use GPUs and custom hardware arrays effectively, leveling the playing field.")

def main():
    parser = argparse.ArgumentParser(
        description="Password Hashing Tool - Secure hashing, verification, and benchmark comparison.",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="command", required=True, help="Command to run")

    # Hash Command
    parser_hash = subparsers.add_parser("hash", help="Securely hash a password and save it")
    parser_hash.add_argument("password", type=str, nargs="?", default=None, help="The password to hash (if omitted, you will be prompted)")
    parser_hash.add_argument("--algo", type=str, choices=["bcrypt", "argon2", "pbkdf2", "sha256"], default="bcrypt", help="Hashing algorithm to use (default: bcrypt)")
    parser_hash.add_argument("--label", type=str, default="", help="Label or username for the stored hash")
    # Custom parameter overrides
    parser_hash.add_argument("--rounds", type=int, help="bcrypt work factor (rounds)")
    parser_hash.add_argument("--time-cost", type=int, help="Argon2 time cost")
    parser_hash.add_argument("--memory-cost", type=int, help="Argon2 memory cost in KB")
    parser_hash.add_argument("--parallelism", type=int, help="Argon2 parallelism factor")
    parser_hash.add_argument("--iterations", type=int, help="PBKDF2 iteration count")

    # Verify Command
    parser_verify = subparsers.add_parser("verify", help="Verify a password against stored hashes")
    parser_verify.add_argument("password", type=str, nargs="?", default=None, help="The password to verify (if omitted, you will be prompted)")

    # List Command
    subparsers.add_parser("list", help="List all stored hashes and metadata")

    # Compare Command
    parser_compare = subparsers.add_parser("compare", help="Compare speed & strength of supported algorithms")
    parser_compare.add_argument("--password", type=str, help="Optional password to use for the benchmark")

    args = parser.parse_args()

    if args.command == "hash":
        handle_hash(args)
    elif args.command == "verify":
        handle_verify(args)
    elif args.command == "list":
        handle_list(args)
    elif args.command == "compare":
        handle_compare(args)

if __name__ == "__main__":
    main()
