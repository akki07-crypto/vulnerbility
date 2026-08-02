import asyncio
import sys
import os

# Add current directory to path to ensure imports work
sys.path.insert(0, os.path.dirname(__file__))

# Import the scanner function
from scanner.quick_checks import run_quick_scan_internal

async def test():
    # Safe local target URL
    target_url = "http://localhost:5000"
    print(f"Testing scanner locally on {target_url}")
    try:
        findings = await run_quick_scan_internal(target_url)
        print(f"Findings count: {len(findings)}")
        if findings:
            for f in findings[:5]:
                name = f.get('finding_name') or f.get('title')
                sev = f.get('severity')
                print(f" - {name} ({sev})")
        else:
            print("No findings returned.")
    except Exception as e:
        print(f"ERROR: {e}")

if __name__ == "__main__":
    asyncio.run(test())
