import unittest

from pe_analyzer import (
    calculate_entropy,
    classify_suspicious_strings,
    extract_strings,
)


class AnalyzerHelperTests(unittest.TestCase):
    def test_entropy_empty_data_is_zero(self):
        self.assertEqual(calculate_entropy(b""), 0.0)

    def test_entropy_detects_low_and_high_entropy_data(self):
        low_entropy = calculate_entropy(b"A" * 512)
        high_entropy = calculate_entropy(bytes(range(256)) * 2)

        self.assertEqual(low_entropy, 0.0)
        self.assertEqual(high_entropy, 8.0)

    def test_extract_strings_reads_ascii_and_utf16le(self):
        data = b"\x00cmd.exe /c whoami\x00" + "powershell.exe".encode("utf-16le")

        strings = extract_strings(data)

        self.assertIn("cmd.exe /c whoami", strings)
        self.assertIn("powershell.exe", strings)

    def test_classify_suspicious_strings_categorizes_findings(self):
        findings = classify_suspicious_strings(
            ["https://example.test/a", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"],
            limit=10,
        )

        categories = {finding.category for finding in findings}
        self.assertIn("network_url", categories)
        self.assertIn("registry", categories)
        self.assertIn("persistence", categories)


if __name__ == "__main__":
    unittest.main()
