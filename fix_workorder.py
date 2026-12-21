import json
import tempfile
from pathlib import Path

workorder_path = Path(__file__).resolve().parent / "workorders" / "cli-cli" / "workorder.json"
repo_dir = Path(tempfile.gettempdir()) / "opencode" / "cli-cli-explore"

with open(workorder_path, "r", encoding="utf-8") as f:
    data = json.load(f)

new_files = []
for entry in data["files"]:
    if "from" in entry:
        # The source is in the repo_dir
        source = repo_dir / entry["from"]
        if source.exists():
            print(f"Converting {entry['from']} to content")
            new_entry = {
                "path": entry["path"],
                "content": source.read_text(encoding="utf-8")
            }
            new_files.append(new_entry)
        else:
            print(f"ERROR: Source {source} not found")
    else:
        new_files.append(entry)

data["files"] = new_files

with open(workorder_path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2, ensure_ascii=False)

print("Workorder updated successfully.")
