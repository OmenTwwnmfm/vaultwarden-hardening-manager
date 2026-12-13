import argparse
import hashlib
import html
import os
from pathlib import Path
import re
import subprocess
import sys
import unicodedata


ROOT = Path(__file__).resolve().parents[1]
PREVIEW = ROOT / "docs" / "menu-preview.svg"
DEMO_STATUS = (
    "当前 SSH 登录用户：demo",
    "SSH 端口：2222 · 密码登录：关 · 密钥登录：开 · 2FA：开",
    "1Panel：运行中 · 防火墙：iptables",
    "Fail2Ban：运行中 · Vaultwarden：注册关 · 后台关",
)
CELL = 11
LINE = 31
MARGIN = 28
FONT_SIZE = 20


def display_width(text):
    return sum(
        0 if unicodedata.combining(character)
        else 2 if unicodedata.east_asian_width(character) in ("F", "W")
        else 1
        for character in text
    )


def extract_renderer(source):
    match = re.search(
        r"^render_menu\(\) \{\n.*?<<'PYMENU'\n(.*?)^PYMENU$",
        source,
        re.MULTILINE | re.DOTALL,
    )
    if not match:
        raise ValueError("Cannot find the real render_menu() PYMENU renderer")
    return match.group(1)


def menu_lines(source, version):
    renderer = extract_renderer(source)
    result = subprocess.run(
        [sys.executable, "-", version, *DEMO_STATUS],
        input=renderer,
        capture_output=True,
        encoding="utf-8",
        timeout=10,
        check=True,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )
    lines = result.stdout.splitlines()
    if not lines or any(display_width(line) != 72 for line in lines):
        raise ValueError("Expected a complete, fixed-width 72-column menu")
    if any(ord(character) < 32 for line in lines for character in line):
        raise ValueError("Unexpected control character in menu output")
    return lines


def text_elements(text, row_index, color):
    elements = []
    column = 1
    baseline = MARGIN + row_index * LINE + 22
    for run in re.findall(r"[\x20-\x7e]+|[^\x20-\x7e]+", text):
        columns = display_width(run)
        visible = run.strip()
        leading = len(run) - len(run.lstrip(" "))
        if visible:
            position = MARGIN + (column + leading) * CELL
            length = display_width(visible) * CELL
            elements.append(
                f'<text x="{position}" y="{baseline}" fill="{color}" '
                f'textLength="{length}" lengthAdjust="spacingAndGlyphs">'
                f'{html.escape(visible)}</text>'
            )
        column += columns
    return elements


def render_preview(source, version):
    lines = menu_lines(source, version)
    image_width = MARGIN * 2 + 72 * CELL
    image_height = MARGIN * 2 + len(lines) * LINE + 30
    fingerprint = hashlib.sha256(
        (extract_renderer(source) + version + "\n".join(DEMO_STATUS)).encode("utf-8")
    ).hexdigest()
    elements = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{image_width}" '
        f'height="{image_height}" viewBox="0 0 {image_width} {image_height}">',
        f'<title>VHM v{html.escape(version)} 主菜单示例</title>',
        '<desc>由真实 render_menu() 自动生成。所有服务状态均为示例，'
        '不代表服务器实测结果。重新生成：python3 tools/generate-menu-preview.py</desc>',
        f'<metadata>menu-source-sha256:{fingerprint}</metadata>',
        '<rect width="100%" height="100%" fill="#0f171f"/>',
        '<g font-family="Consolas, Liberation Mono, Noto Sans Mono CJK SC, '
        f'Microsoft YaHei, monospace" font-size="{FONT_SIZE}">',
    ]
    left = MARGIN + CELL // 2
    right = MARGIN + 71 * CELL + CELL // 2
    for row_index, line in enumerate(lines):
        center = MARGIN + row_index * LINE + LINE // 2
        if line[0] in "╭├╰":
            elements.append(
                f'<path d="M {left} {center} H {right}" stroke="#587384"/>'
            )
            continue
        content = line[1:-1].rstrip()
        color = "#cdd9e0"
        if content.strip() == "Vaultwarden Hardening Manager":
            color = "#f2f7fa"
        elif re.match(r"\s*\d{2} · ", content):
            color = "#7ed4cb"
        elements.extend(text_elements(content, row_index, color))
    top = MARGIN + LINE // 2
    bottom = MARGIN + (len(lines) - 1) * LINE + LINE // 2
    elements.extend([
        f'<path d="M {left} {top} V {bottom} M {right} {top} V {bottom}" '
        'stroke="#587384"/>',
        f'<text x="{MARGIN}" y="{image_height - 22}" fill="#8da6b5" '
        'font-size="15">示例状态 · 从真实菜单自动生成 · 不读取服务器配置</text>',
        '</g>',
        '</svg>',
    ])
    return "\n".join(elements) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Generate the README menu from the real VHM renderer")
    parser.add_argument("--check", action="store_true", help="Fail if the committed preview is stale")
    arguments = parser.parse_args()
    try:
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        source = (ROOT / "scripts" / "vh-manager.sh").read_text(encoding="utf-8")
        preview = render_preview(source, version).encode("utf-8")
        if arguments.check:
            if not PREVIEW.is_file() or PREVIEW.read_bytes() != preview:
                print("Stale menu preview: run python3 tools/generate-menu-preview.py", file=sys.stderr)
                return 1
            print("PASS menu preview matches VERSION and render_menu()")
        else:
            PREVIEW.write_bytes(preview)
            print(f"Generated {PREVIEW.relative_to(ROOT)}")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Menu preview failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
