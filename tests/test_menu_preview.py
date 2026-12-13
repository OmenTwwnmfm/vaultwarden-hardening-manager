from pathlib import Path
import runpy
import unittest
import xml.etree.ElementTree as ElementTree


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = runpy.run_path(str(ROOT / "tools" / "generate-menu-preview.py"))
SOURCE = (ROOT / "scripts" / "vh-manager.sh").read_text(encoding="utf-8")
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()


class MenuPreviewTests(unittest.TestCase):
    def test_real_menu_contains_all_actions(self):
        menu = "\n".join(GENERATOR["menu_lines"](SOURCE, VERSION))
        for action in range(28):
            self.assertIn(f"[{action:02d}] ", menu)

    def test_menu_edit_changes_preview(self):
        changed = SOURCE.replace("首次配置 / 识别 Vaultwarden 实例", "测试菜单修改")
        preview = GENERATOR["render_preview"](changed, VERSION)
        self.assertIn("测试菜单修改", preview)
        self.assertNotEqual(preview, GENERATOR["render_preview"](SOURCE, VERSION))

    def test_version_is_read_without_duplication(self):
        preview = GENERATOR["render_preview"](SOURCE, "9.8.7")
        self.assertIn("v9.8.7", preview)

    def test_svg_is_safe_and_deterministic(self):
        preview = GENERATOR["render_preview"](SOURCE, VERSION)
        self.assertEqual(preview, GENERATOR["render_preview"](SOURCE, VERSION))
        root = ElementTree.fromstring(preview)
        allowed = {"svg", "title", "desc", "metadata", "rect", "g", "path", "text"}
        for element in root.iter():
            self.assertIn(element.tag.rsplit("}", 1)[-1], allowed)
            self.assertFalse(any(name.startswith("on") for name in element.attrib))
        self.assertIn("所有服务状态均为示例", preview)
        self.assertIn("demo", preview)

    def test_missing_renderer_fails(self):
        with self.assertRaisesRegex(ValueError, "real render_menu"):
            GENERATOR["extract_renderer"]("render_menu() { :; }\n")

    def test_committed_preview_is_current(self):
        expected = GENERATOR["render_preview"](SOURCE, VERSION).encode("utf-8")
        self.assertEqual((ROOT / "docs" / "menu-preview.svg").read_bytes(), expected)


if __name__ == "__main__":
    unittest.main()
