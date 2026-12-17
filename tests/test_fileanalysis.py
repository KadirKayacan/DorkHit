from __future__ import annotations

import io
import json
import unittest
import zipfile
import zlib

from dorkhit.false_positive import (
    control_url_for, evaluate_control, is_placeholder_value, text_similarity,
)
from dorkhit.fileanalysis import analyse_file_content, detect_file_type
from dorkhit.validate import assess_exposure


def make_pdf(text: str, compress: bool = True) -> bytes:
    content = f"BT /F1 12 Tf ({text}) Tj ET".encode("latin-1", "ignore")
    if compress:
        stream = zlib.compress(content)
        return (b"%PDF-1.4\n1 0 obj\n<< /Length " + str(len(stream)).encode() + b" >>\nstream\n"
                + stream + b"\nendstream\nendobj\n%%EOF")
    return b"%PDF-1.4\n1 0 obj\nstream\n" + content + b"\nendstream\nendobj\n%%EOF"


def make_docx(text: str, creator: str = "") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml",
                    f"<w:document><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>")
        if creator:
            zf.writestr("docProps/core.xml", f"<cp:coreProperties><dc:creator>{creator}</dc:creator></cp:coreProperties>")
    return buf.getvalue()


def make_xlsx(text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", '<workbook><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>')
        zf.writestr("xl/sharedStrings.xml", f"<sst><si><t>{text}</t></si></sst>")
        zf.writestr("xl/worksheets/sheet1.xml", '<worksheet><sheetData><row><c t="s"><v>0</v></c></row></sheetData></worksheet>')
    return buf.getvalue()


class FileAnalysisTests(unittest.TestCase):
    def test_pdf_content_secret_detection_and_redaction(self):
        secret = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"
        raw = make_pdf(f"Confidential report api_key={secret}")
        result = analyse_file_content("https://example.com/report.pdf", raw_bytes=raw, content_type="application/pdf")
        self.assertEqual(result["file_type"], "pdf")
        self.assertTrue(result["analyzed"])
        self.assertEqual(result["verdict_hint"], "confirmed")
        labels = " ".join(f["label"] for f in result["findings"])
        self.assertIn("OpenAI", labels)
        self.assertNotIn(secret, json.dumps(result))

        verdict = assess_exposure("https://example.com/report.pdf", {"content-type": "application/pdf"},
                                  raw.decode("latin-1"), "application/pdf", "", 200, raw_bytes=raw)
        self.assertEqual(verdict["verdict"], "confirmed")
        self.assertEqual(verdict["kind"], "sensitive_document")
        self.assertNotIn(secret, " ".join(verdict["evidence"]))
        self.assertEqual(verdict["file_analysis"]["file_type"], "pdf")

    def test_docx_detects_pii_and_metadata_without_leaking(self):
        raw = make_docx("Contact john.doe@company.com about the project", creator="Alice Example")
        result = analyse_file_content("https://example.com/files/report.docx", raw_bytes=raw)
        self.assertEqual(result["file_type"], "docx")
        self.assertEqual(result["verdict_hint"], "probable")
        text = json.dumps(result)
        self.assertNotIn("john.doe@company.com", text)
        self.assertNotIn("Alice Example", text)
        self.assertTrue(any(f["category"] == "personal_data" for f in result["findings"]))
        verdict = assess_exposure("https://example.com/files/report.docx", {}, "", "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                                  "", 200, raw_bytes=raw)
        self.assertEqual(verdict["verdict"], "probable")
        self.assertEqual(verdict["kind"], "sensitive_document")

    def test_xlsx_detects_aws_key_and_sheet_metadata(self):
        raw = make_xlsx("AKIAABCDEFGHIJKLMNOP")
        result = analyse_file_content("https://example.com/report.xlsx", raw_bytes=raw)
        self.assertEqual(result["file_type"], "xlsx")
        self.assertEqual(result["verdict_hint"], "confirmed")
        self.assertIn("AWS access key", " ".join(f["label"] for f in result["findings"]))
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", json.dumps(result))
        verdict = assess_exposure("https://example.com/report.xlsx", {}, "", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                  "", 200, raw_bytes=raw)
        self.assertEqual(verdict["verdict"], "confirmed")
        self.assertEqual(verdict["kind"], "sensitive_document")

    def test_json_xml_and_config_analysis(self):
        body = json.dumps({"database": {"db_password": "S3cur3Pass!", "host": "db.internal"},
                           "contact": "alice@company.com"})
        result = analyse_file_content("https://example.com/config.json", body_text=body, content_type="application/json")
        self.assertEqual(result["file_type"], "json")
        self.assertTrue(result["analyzed"])
        self.assertTrue(any(f["category"] == "credentials" for f in result["findings"]))
        self.assertNotIn("S3cur3Pass!", json.dumps(result))

        xml = "<config><password>S3cur3Pass!</password><email>alice@company.com</email><db_host>localhost</db_host></config>"
        xml_result = analyse_file_content("https://example.com/config.xml", body_text=xml, content_type="application/xml")
        self.assertEqual(xml_result["file_type"], "xml")
        self.assertTrue(xml_result["analyzed"])
        self.assertIn(xml_result["verdict_hint"], ("confirmed", "probable"))
        self.assertNotIn("S3cur3Pass!", json.dumps(xml_result))

        cfg = "DB_PASSWORD=S3cur3Pass!\nAPI_TOKEN=tok_live_9f8e7d6c5b4a\nDEBUG=true\n"
        cfg_result = analyse_file_content("https://example.com/settings.cfg", body_text=cfg, content_type="text/plain")
        self.assertEqual(cfg_result["file_type"], "config")
        self.assertEqual(cfg_result["verdict_hint"], "confirmed")
        self.assertNotIn("S3cur3Pass!", json.dumps(cfg_result))

    def test_placeholders_do_not_confirm(self):
        self.assertTrue(is_placeholder_value("changeme"))
        self.assertTrue(is_placeholder_value("your_api_key"))
        self.assertTrue(is_placeholder_value("xxxxxxxx"))
        self.assertFalse(is_placeholder_value("S3cur3Pass!"))
        placeholder_env = "DB_PASSWORD=changeme\nAPI_TOKEN=your_api_key\nSECRET_KEY=xxxxxxxx\n"
        r = assess_exposure("https://example.com/.env", {}, placeholder_env, "text/plain", "", 200)
        self.assertEqual(r["verdict"], "not_confirmed")
        self.assertIn("placeholder", " ".join(r["evidence"]).lower())
        placeholder_json = '{"db_password": "changeme", "api_key": "your_api_key"}'
        r2 = assess_exposure("https://example.com/app.json", {}, placeholder_json, "application/json", "", 200)
        self.assertEqual(r2["verdict"], "not_confirmed")
        self.assertEqual(detect_file_type("https://example.com/app.json"), "json")


class FalsePositiveTests(unittest.TestCase):
    def test_control_url_preserves_extension_and_determinism(self):
        control = control_url_for("https://example.com/backups/.env")
        self.assertTrue(control.startswith("https://example.com/backups/.dorkhit-control-"))
        self.assertTrue(control.endswith(".env"))
        self.assertEqual(control, control_url_for("https://example.com/backups/.env"))

    def test_evaluate_control_wildcard_and_strong_signature(self):
        body = "DB_HOST=localhost\nDB_PASSWORD=S3cur3Pass!\nSECRET_KEY=abc123456\n"
        candidate_val = {"verdict": "confirmed", "kind": "env_file", "confidence": 92}
        control_val = {"verdict": "confirmed", "kind": "env_file", "confidence": 92}
        control = {"control_url": "https://example.com/.dorkhit-control-1.env", "status_code": 200,
                   "text": body, "error": "", "final_url": "https://example.com/.dorkhit-control-1.env"}
        result = evaluate_control("https://example.com/.env", body, candidate_val, control, control_val)
        self.assertTrue(result["checked"])
        self.assertTrue(result["suppressed"])
        self.assertGreater(result["similarity"], 0.9)

        # Strong signature on candidate only should not be suppressed by a generic control page.
        generic_control = {"control_url": "https://example.com/.dorkhit-control-1.env", "status_code": 200,
                           "text": "<html><title>Home</title><body>Welcome to our site</body></html>",
                           "error": "", "final_url": "https://example.com/.dorkhit-control-1.env"}
        result2 = evaluate_control("https://example.com/.env", body, candidate_val, generic_control,
                                   {"verdict": "informational", "kind": "generic", "confidence": 35})
        self.assertFalse(result2["suppressed"])

        # Reflected soft-404 template.
        cand = "<html><body>Sorry, /a/b.env was not found. Try searching.</body></html>"
        ctrl = "<html><body>Sorry, /a/.dorkhit-control-1234.env was not found. Try searching.</body></html>"
        control3 = {"control_url": "https://example.com/a/.dorkhit-control-1234.env", "status_code": 200,
                    "text": ctrl, "error": "", "final_url": "https://example.com/a/.dorkhit-control-1234.env"}
        result3 = evaluate_control("https://example.com/a/b.env", cand,
                                   {"verdict": "probable", "kind": "generic", "confidence": 66},
                                   control3, {"verdict": "probable", "kind": "generic", "confidence": 66})
        self.assertTrue(result3["reflected_soft_404"])
        self.assertTrue(result3["suppressed"])

        # Control request failure must never suppress.
        failed = {"control_url": "x", "status_code": None, "text": "", "error": "timeout"}
        result4 = evaluate_control("https://example.com/.env", body, candidate_val, failed, None)
        self.assertFalse(result4["checked"])
        self.assertFalse(result4["suppressed"])
        self.assertTrue(0.0 <= text_similarity("a", "b") <= 1.0)


if __name__ == "__main__":
    unittest.main()
