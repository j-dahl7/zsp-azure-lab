"""Run the real permission retirement helper against in-memory provider state."""
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7.6 is required")
class RetirementTests(unittest.TestCase):
    def test_retirement_preview_drift_partial_failure_and_exact_verification(self):
        fixture = Path(__file__).parent / "fixtures" / "retirement.ps1"
        result = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(fixture)],
                                text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("retirement cases passed", result.stdout)
