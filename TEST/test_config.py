import sys
from pathlib import Path

# Adds the parent directory (E:\AI-SOC-Analyst) to sys.path
sys.path.append(str(Path(__file__).resolve().parent.parent))

from config import settings  # Now Python can find 'config.py'




print(settings.HOST)
print(settings.PORT)
print(settings.DATABASE_NAME)
print(settings.OLLAMA_HOST)