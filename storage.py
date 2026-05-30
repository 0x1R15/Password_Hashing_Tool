import os
import json
from datetime import datetime, timezone

DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hashes.json")

def load_hashes():
    """Load and return all stored hashes from the JSON database."""
    if not os.path.exists(DB_FILE):
        return []
    try:
        with open(DB_FILE, "r") as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError):
        return []

def save_hashes(hashes):
    """Write hashes list to the JSON database."""
    try:
        with open(DB_FILE, "w") as f:
            json.dump(hashes, f, indent=4)
        return True
    except IOError:
        return False

def add_hash(label, algorithm, hashed_val, salt_hex=None, parameters=None):
    """Add a new hash record to the database."""
    hashes = load_hashes()
    new_id = max([item.get("id", 0) for item in hashes]) + 1 if hashes else 1
    
    new_entry = {
        "id": new_id,
        "label": label or f"entry_{new_id}",
        "algorithm": algorithm.lower(),
        "hash": hashed_val,
        "salt": salt_hex,
        "parameters": parameters or {},
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    }
    hashes.append(new_entry)
    if save_hashes(hashes):
        return new_entry
    return None
