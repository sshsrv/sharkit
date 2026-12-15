from sharkit.output.renderer import Renderer, _visible_len, truncate_text
from sharkit.output.theme import PINK, RESET, WHITE


def test_renderer_info(capsys):
    renderer = Renderer()
    renderer.info("Test message")
    captured = capsys.readouterr()
    assert "Test message" in captured.out


def test_renderer_success(capsys):
    renderer = Renderer()
    renderer.success("Success message")
    captured = capsys.readouterr()
    assert "Success message" in captured.out


def test_renderer_warning(capsys):
    renderer = Renderer()
    renderer.warning("Warning message")
    captured = capsys.readouterr()
    assert "Warning message" in captured.out


def test_renderer_error(capsys):
    renderer = Renderer()
    renderer.error("Error message")
    captured = capsys.readouterr()
    assert "Error message" in captured.out


def test_renderer_panel(capsys):
    renderer = Renderer()
    renderer.panel("Title", "Content here")
    captured = capsys.readouterr()
    assert "Title" in captured.out
    assert "Content here" in captured.out
    assert "╭" in captured.out
    assert "╮" in captured.out
    assert "╰" in captured.out
    assert "╯" in captured.out


def test_renderer_raw(capsys):
    renderer = Renderer()
    renderer.raw("Raw text")
    captured = capsys.readouterr()
    assert "Raw text" in captured.out


def test_renderer_table(capsys):
    renderer = Renderer()
    renderer.table("Test", ["Name", "Value"], [["foo", "bar"], ["baz", "qux"]])
    captured = capsys.readouterr()
    assert "Name" in captured.out
    assert "Value" in captured.out
    assert "foo" in captured.out
    assert "bar" in captured.out
    assert "├" in captured.out
    assert "┤" in captured.out


def test_truncate_text_keeps_visible_width():
    assert truncate_text("abcdefgh", 5) == "abcd…"
    assert _visible_len(truncate_text("abcdefgh", 5)) == 5
    assert truncate_text("abc", 5) == "abc"


def test_table_fits_narrow_terminal(capsys):
    Renderer().table(
        "tools",
        ["Tool", "Installed", "Description"],
        [
            [
                "osint/recon/network/shodan_internetdb",
                "Yes",
                "A very long description that would wrap on a narrow terminal",
            ]
        ],
        max_width=50,
    )
    out = capsys.readouterr().out
    assert "…" in out
    assert all(_visible_len(line) <= 54 for line in out.splitlines())


def test_support_creator_builds_links_without_git_suffix(capsys):
    renderer = Renderer()
    renderer.support_creator("author", "tool", "https://github.com/o/r.git")
    out = capsys.readouterr().out
    assert "https://github.com/o/r/issues" in out
    assert ".git/issues" not in out


def test_support_creator_without_url_does_not_print_none(capsys):
    renderer = Renderer()
    renderer.support_creator("author", "tool", None)
    out = capsys.readouterr().out
    assert "None" not in out
    assert "PyPI or GitHub" in out


def test_theme_colors_exist():
    assert PINK is not None
    assert WHITE is not None
    assert RESET is not None
