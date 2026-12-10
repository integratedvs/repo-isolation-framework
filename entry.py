"""Isolated Python entry: import only the bundled trusted source, not current repo."""
import sys
from pathlib import Path
if sys.version_info < (3, 10):
    raise SystemExit('Python 3.10+ required')
sys.path.insert(0, str(Path(__file__).resolve().parent / 'src'))
import framework
import remote
try:
    raise SystemExit(framework.main())
except (remote.Refusal, OSError, ValueError, KeyError, TypeError) as exc:
    import json
    message = str(exc) if isinstance(exc, remote.Refusal) else 'Invalid input or local I/O failure; inspect private evidence'
    print(json.dumps({'status': 'refused', 'reason': message}), file=sys.stderr)
    raise SystemExit(2)
