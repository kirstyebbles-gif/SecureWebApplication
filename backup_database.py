
import os
import sqlite3
from datetime import datetime

DATABASE_PATH = "instance/secure_records.db"
BACKUP_FOLDER = "instance/backups"

os.makedirs(BACKUP_FOLDER, exist_ok=True)

timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

backup_path = os.path.join(
    BACKUP_FOLDER,
    f"secure_records_backup_{timestamp}.db"
)

try:
    source = sqlite3.connect(DATABASE_PATH)
    destination = sqlite3.connect(backup_path)

    with destination:
        source.backup(destination)

    source.close()
    destination.close()

    os.chmod(backup_path, 0o600)

    print("Database backup completed successfully.")
    print(f"Backup location: {backup_path}")

except sqlite3.Error as error:
    print(f"Database backup failed: {error}")
