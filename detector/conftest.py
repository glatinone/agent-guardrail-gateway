import sys
from pathlib import Path

# tests import the service the same way uvicorn does (from the detector directory)
sys.path.insert(0, str(Path(__file__).parent))
