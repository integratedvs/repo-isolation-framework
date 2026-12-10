"""Run tests with real process execution and networking blocked by default."""
import pathlib
import socket
import subprocess
import sys
import unittest
from unittest.mock import patch

HERE = pathlib.Path(__file__).resolve().parent
suite = unittest.defaultTestLoader.discover(str(HERE), pattern='test_*.py')
with patch.object(subprocess, 'run', side_effect=AssertionError('Real subprocess prohibited in offline suite')), \
     patch.object(subprocess, 'call', side_effect=AssertionError('Real subprocess prohibited in offline suite')), \
     patch.object(socket, 'create_connection', side_effect=AssertionError('Real network prohibited')), \
     patch.object(socket.socket, 'connect', side_effect=AssertionError('Real network prohibited')):
    result = unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(not result.wasSuccessful())
