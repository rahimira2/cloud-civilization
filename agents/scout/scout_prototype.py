import subprocess
import json
import sys

def run_gh_command(command_list):
    """Runs a GitHub CLI command and returns the output."""
    try:
        result = subprocess.run(
            ["gh"] + command_list,
            capture_output=True,
            text=True,
            check=True
        )
        return result.stdout
    except subprocess.CalledProcessError as e:
        print(f"Error running gh command: {e.stderr}", file=sys.stderr)
        return None

def scout_find_ripe_projects(limit=5):
    """
    The Scout's core logic: Find repositories with 'help-wanted' label.
    In a real civilization, this would use more complex queries.
    """
    print(f"SCOUT: Scanning the digital void for ripe projects (limit: {limit})...")
    
    # Using the command we discovered
    command = [
        "search", "repos", 
        "label:help-wanted", 
        "--json", "fullName,description,url", 
        "--limit", str(limit)
    ]
    
    output = run_gh_command(command)
    
    if not output:
        print("ERROR: Scout failed to find any projects.")
        return []

    try:
        projects = json.loads(output)
        return projects
    except json.JSONDecodeError:
        print("ERROR: Failed to parse Scout's findings.")
        return []

def main():
    projects = scout_find_ripe_projects(5)
    
    if not projects:
        print("The digital void is empty. No ripe projects found.")
        return

    print(f"SUCCESS: Scout has discovered {len(projects)} potential targets:\n")
    
    findings = []
    for i, repo in enumerate(projects, 1):
        name = repo.get("fullName", "Unknown")
        desc = repo.get("description", "No description provided")
        url = repo.get("url", "No URL")
        
        print(f"{i}. REPO: {name}")
        print(f"   DESC: {desc}")
        print(f"   URL: {url}\n")
        
        findings.append({
            "id": i,
            "name": name,
            "url": url
        })

    print("--------------------------------------------------")
    print("Next Step for the Civilization: Hand these to the Architect.")

if __name__ == "__main__":
    main()
