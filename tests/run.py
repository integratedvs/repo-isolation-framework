"""Offline-only tests: prohibit live networking and subprocess effects."""
from pathlib import Path
import socket
import subprocess
import sys
import unittest
from unittest.mock import patch
suite = unittest.defaultTestLoader.discover(str(Path(__file__).parent), pattern='test_*.py')
with patch.object(socket.socket, 'connect', side_effect=AssertionError('Network forbidden')), \
     patch.object(socket, 'create_connection', side_effect=AssertionError('Network forbidden')), \
     patch.object(subprocess, 'run', side_effect=AssertionError('Processes forbidden')), \
     patch.object(subprocess, 'call', side_effect=AssertionError('Processes forbidden')):
    result = unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(not result.wasSuccessful())
