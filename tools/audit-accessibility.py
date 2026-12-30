"""Fail the build when a screen breaks Vigil's accessibility rules.

Checks the phone app's Compose screens, its drawn overlays and layouts, and the watch app, without running anything:

  small-text      text under 12 sp, body styles under 14 sp, or text sized in dp or pixels
  icon-label      an icon button (or another control that shows only an icon) with nothing for a screen reader to say
  role            .clickable/.combinedClickable/.toggleable/.selectable without a role
  switch-label    a switch, checkbox, radio button or slider that acts on its own but has no name
  contrast        theme color pairs under 4.5:1 (text) or 3:1 (controls), and colors written straight into a screen
  faded-text      text or icons faded with copy(alpha = ...), which quietly drops their contrast
  fixed-height    text inside a box of fixed height, which is cut off when the person uses large text
  drawing         a Canvas with no spoken summary

A line that is right for a reason the script can't see carries a comment: `// a11y-ok: <why>` on it or on the line above.
A color meant for one fixed background says which: `// a11y-on: #112211` (text, 4.5:1) or `// a11y-on: #112211 icon` (3:1).

Rules: WCAG 2.2 AA 1.4.1, 1.4.3, 1.4.4, 1.4.11, 4.1.2; developer.android.com/develop/ui/compose/accessibility.
Usage: python3 tools/audit-accessibility.py [project root]
"""
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
APP = root / 'app/src/main/kotlin/app/vigil/security'
WEAR = root / 'wear/src/main/kotlin'
THEME = APP / 'ui/theme/Theme.kt'
problems = []


# ---- Reading Kotlin -------------------------------------------------------------------------------------------------------

def blank(code):
    """The same text with string contents and comments replaced by spaces, so brackets and words inside them don't count."""
    out = list(code)
    i, n = 0, len(code)

    def wipe(a, b):
        for k in range(a, min(b, n)):
            if out[k] != '\n':
                out[k] = ' '

    def string(i):
        """Skip a string starting at [i], keeping the code inside ${...}; returns the index after it."""
        triple = code.startswith('"""', i)
        q = '"""' if triple else '"'
        j = i + len(q)
        while j < n:
            if code.startswith(q, j):
                return j + len(q)
            if code[j] == '\\' and not triple:
                wipe(j, j + 2)
                j += 2
                continue
            if code.startswith('${', j):
                depth, k = 1, j + 2
                while k < n and depth:
                    if code[k] == '"':
                        k = string(k)
                        continue
                    depth += {'{': 1, '}': -1}.get(code[k], 0)
                    k += 1
                wipe(j, k)
                j = k
                continue
            wipe(j, j + 1)
            j += 1
        return n

    while i < n:
        if code.startswith('//', i):
            j = code.find('\n', i)
            j = n if j < 0 else j
            wipe(i, j)
            i = j
        elif code.startswith('/*', i):
            j = code.find('*/', i)
            j = n if j < 0 else j + 2
            wipe(i, j)
            i = j
        elif code[i] == '"':
            i = string(i)
        elif code[i] == "'" and re.match(r"'(\\.[0-9a-fA-F]{0,4}|[^\\])'", code[i:i + 9]):
            j = i + re.match(r"'(\\.[0-9a-fA-F]{0,4}|[^\\])'", code[i:i + 9]).end()
            wipe(i + 1, j - 1)
            i = j
        else:
            i += 1
    return ''.join(out)


def close(text, i):
    """Index just after the bracket that closes the one at [i]."""
    pairs = {'(': ')', '{': '}', '[': ']'}
    stack = []
    while i < len(text):
        c = text[i]
        if c in pairs:
            stack.append(pairs[c])
        elif c in ')}]':
            if not stack or stack.pop() != c:
                return i + 1
            if not stack:
                return i + 1
        i += 1
    return len(text)


class Call:
    """name(args) { body }"""
    def __init__(self, text, m):
        self.start = m.start(1)
        i = m.end() - 1
        self.args = self.body = ''
        if text[i] == '(':
            j = close(text, i)
            self.args = text[i + 1:j - 1]
            self.args_at = i + 1
            i = j
            while i < len(text) and text[i] in ' \t':
                i += 1
        if i < len(text) and text[i] == '{':
            j = close(text, i)
            self.body = text[i:j]
            i = j
        self.end = i


def calls(text, names):
    for m in re.finditer(r'(?<![\w.])(' + names + r')\s*[({]', text):
        if re.search(r'\b(fun|class|object)\s+$', text[max(0, m.start() - 12):m.start()]):
            continue
        yield m[1], Call(text, m)


def top_args(args):
    """Split an argument list at its own commas."""
    parts, depth, start = [], 0, 0
    for i, c in enumerate(args):
        depth += (c in '([{') - (c in ')]}')
        if c == ',' and depth == 0:
            parts.append(args[start:i])
            start = i + 1
    parts.append(args[start:])
    return [p.strip() for p in parts if p.strip()]


def named(args, name):
    for p in top_args(args):
        m = re.match(name + r'\s*=(?!=)\s*(.*)', p, re.S)
        if m:
            return m[1]
    return None


class File:
    def __init__(self, path):
        self.path = path
        self.raw = path.read_text()
        self.lines = self.raw.split('\n')
        self.text = blank(self.raw)

    def report(self, rule, at, why):
        line = self.raw.count('\n', 0, at) + 1
        here = self.lines[max(0, line - 2):line]
        if any('a11y-ok:' in x for x in here):
            return
        on = re.search(r'a11y-on: #([0-9A-Fa-f]{6})( icon)?', here[-1])
        if rule == 'contrast' and on:
            # The color is for one fixed background: check it against that one.
            hexes = re.findall(r'0x[0-9A-Fa-f]{2}([0-9A-Fa-f]{6})', here[-1])
            got, least = min(ratio(int(h, 16), int(on[1], 16)) for h in hexes), 3.0 if on[2] else 4.5
            if got < least:
                problems.append(f'{self.path.relative_to(root)}:{line}: contrast: {got:.2f}:1 on #{on[1]}, needs {least}:1')
            return
        problems.append(f'{self.path.relative_to(root)}:{line}: {rule}: {why}')


# ---- Rules for code -------------------------------------------------------------------------------------------------------

LABEL = re.compile(r'\bText\s*\(|contentDescription\s*=(?!\s*null\b)|onClickLabel|\blabel\s*=')


def icon_labeled(body):
    """True when something inside [body] gives the control a name."""
    if LABEL.search(body):
        return True
    for m in re.finditer(r'(?<![\w.])(?:Icon|Image|AsyncImage)\s*\(', body):
        j = close(body, m.end() - 1)
        args = top_args(body[m.end():j - 1])
        if any(a.startswith('contentDescription') for a in args):
            continue                                       # the LABEL pattern has already judged a named one
        if len(args) > 1 and args[1] != 'null' and not re.match(r'\w+\s*=(?!=)', args[1]):
            return True
    return False


def check_code(f, wear=False):
    t = f.text

    # Text size
    for m in re.finditer(r'\b(fontSize|textSize)\s*=\s*([^\n]*)', t):
        for size in re.findall(r'(?<![\w.])(\d+(?:\.\d+)?)\.sp\b', m[2].split(', letterSpacing')[0].split('lineHeight')[0]):
            if float(size) < 12:
                f.report('small-text', m.start(), f'{size} sp; the smallest allowed is 12 sp')
        if re.match(r'[^,)]*\d\.dp\b', m[2]):
            f.report('small-text', m.start(), 'text sized in dp does not grow with the phone\'s text size')
        view = re.match(r'(\d+(?:\.\d+)?)f\b', m[2])
        if m[1] == 'textSize' and view and float(view[1]) < 12:
            f.report('small-text', m.start(), f'{view[1]} sp; the smallest allowed is 12 sp')
    for m in re.finditer(r'\btv\([^\n]*?,\s*(\d+(?:\.\d+)?)f,', t):
        if float(m[1]) < 12:
            f.report('small-text', m.start(), f'{m[1]} sp; the smallest allowed is 12 sp')

    # Icon-only controls
    buttons = 'IconButton|FilledIconButton|FilledTonalIconButton|OutlinedIconButton|IconToggleButton|FilledIconToggleButton|' \
              'FloatingActionButton|SmallFloatingActionButton|LargeFloatingActionButton|Button|FilledTonalButton|OutlinedButton|TextButton'
    for name, c in calls(t, buttons):
        if not c.body or not re.search(r'\bIcon\s*\(|\bImage\s*\(', c.body):
            continue
        if re.search(r'contentDescription\s*=(?!\s*null)|onClickLabel', c.args):
            continue
        if not icon_labeled(c.body):
            f.report('icon-label', c.start, f'{name} shows only an icon and has no label for screen readers')

    # Material's extended button hides its text from screen readers and speaks the icon's label
    for name, c in calls(t, 'ExtendedFloatingActionButton'):
        icon = named(c.args, 'icon')
        if icon and not icon_labeled(icon):
            f.report('icon-label', c.start, f'{name} needs the label on its icon; its text is not spoken')

    # Role of tappable things
    for m in re.finditer(r'\.(clickable|combinedClickable|toggleable|selectable|triStateToggleable)\s*([({])', t):
        args = ''
        if m[2] == '(':
            args = t[m.end():close(t, m.end() - 1) - 1]
        if not re.search(r'\brole\s*=', args):
            f.report('role', m.start(), f'{m[1]} has no role')

    # Switches that act on their own need a name; inside a toggleable row they get onCheckedChange = null
    if not wear:
        for name, c in calls(t, 'Switch|Checkbox|RadioButton|TriStateCheckbox|Slider|RangeSlider'):
            args = top_args(c.args)
            handler = named(c.args, 'onClick' if name in ('RadioButton', 'TriStateCheckbox') else 'onValueChange' if 'Slider' in name else 'onCheckedChange')
            if handler is None and not c.body and len(args) > 1 and not re.match(r'\w+\s*=(?!=)', args[1]):
                handler = args[1]
            if handler is None and c.body:
                handler = c.body
            if handler is None or handler.strip() == 'null':
                continue
            if 'contentDescription' not in c.args and 'spoken(' not in c.args:
                f.report('switch-label', c.start, f'{name} acts on its own but has no name; make its row toggleable')

    # Faded text and icons
    for name, c in calls(t, 'Text|Icon'):
        for key in ('color', 'tint'):
            v = named(c.args, key)
            if v and re.search(r'\.copy\s*\(\s*alpha\s*=', v):
                f.report('faded-text', c.start, f'{name} is faded with copy(alpha = ...)')

    # Fixed heights around text
    for name, c in calls(t, r'Button|OutlinedButton|TextButton|FilledTonalButton|Surface|Card|OutlinedCard|Row|Column|Box|Text|OutlinedTextField|TextField'):
        mod = named(c.args, 'modifier') or next((a for a in top_args(c.args) if re.match('[mM]odifier', a)), '')
        h = re.search(r'\.(?:height|requiredHeight)\s*\(\s*(\d+)\.dp\s*\)', mod)
        if not h:
            continue
        inner = c.body
        if name in ('Text', 'OutlinedTextField', 'TextField') or re.search(r'(?<![\w.])Text\s*\(', inner):
            if not re.search(r'verticalScroll', mod):
                f.report('fixed-height', c.start, f'{name} is fixed at {h[1]} dp but holds text; use heightIn(min = ...)')

    # Drawings
    for m in re.finditer(r'(?<![\w.])(?:androidx\.compose\.foundation\.)?(Canvas)\s*\(\s*(?=[mM]odifier|\n)', t):
        c = Call(t, re.compile(r'(Canvas)\s*\(').match(t, m.start(1)))
        if c.body and not re.search(r'emantics|\.picture\(|\.decorative\(', c.args):
            f.report('drawing', c.start, 'Canvas has no spoken summary (semantics) and is not marked as decoration')

    # Colors written into a screen
    if f.path != THEME and not wear:
        for m in re.finditer(r'(?<!\w)Color\(\s*0x([0-9A-Fa-f]{8})\s*\)', t):
            if t.startswith('.readable()', m.end()):
                continue
            f.report('contrast', m.start(), f'color #{m[1]} is not checked against the theme; use .readable()')


# ---- Theme ----------------------------------------------------------------------------------------------------------------

def lum(h):
    def ch(v):
        c = v / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * ch(h >> 16 & 255) + 0.7152 * ch(h >> 8 & 255) + 0.0722 * ch(h & 255)


def ratio(a, b):
    lo, hi = sorted((lum(a), lum(b)))
    return (hi + 0.05) / (lo + 0.05)


def over(top, alpha, under):
    return sum(round((under >> s & 255) + ((top >> s & 255) - (under >> s & 255)) * alpha) << s for s in (16, 8, 0))


def check_theme():
    code = blank(THEME.read_text())
    names = {n: int(v, 16) & 0xFFFFFF for n, v in re.findall(r'val (\w+) = Color\(0x([0-9A-Fa-f]{8})\)', code)}
    names['Color.White'] = 0xFFFFFF
    where = THEME.relative_to(root)
    pairs = 0
    for theme, builder in (('Dark', 'darkColorScheme'), ('Light', 'lightColorScheme')):
        m = re.search(builder + r'\s*\(', code)
        body = code[m.end():close(code, m.end() - 1) - 1]
        scheme = {}
        for a in top_args(body):
            k, v = (x.strip() for x in a.split('=', 1))
            lit = re.fullmatch(r'Color\(0x([0-9A-Fa-f]{8})\)', v)
            if not lit and v not in names:
                problems.append(f'{where}: contrast: {theme} {k} = {v} cannot be read; use a named color or Color(0x...)')
                continue
            scheme[k] = int(lit[1], 16) & 0xFFFFFF if lit else names[v]
        surfaces = [k for k in scheme if k in ('background', 'surface', 'surfaceVariant') or k.startswith('surfaceContainer')]

        def need(fg, bg, least, wash=False):
            nonlocal pairs
            if fg not in scheme or bg not in scheme:
                problems.append(f'{where}: contrast: {theme} theme does not set {fg if fg not in scheme else bg}')
                return
            pairs += 1
            got = ratio(scheme[fg], scheme[bg])
            if wash:
                got = min(got, ratio(scheme[fg], over(scheme[fg], 0.15, scheme[bg])))
            if got < least:
                problems.append(f'{where}: contrast: {theme} {fg} on {bg} is {got:.2f}:1, needs {least}:1')

        for s in surfaces:
            for fg in ('onBackground', 'onSurface', 'onSurfaceVariant'):
                need(fg, s, 4.5)
            for fg in ('primary', 'secondary', 'tertiary', 'error'):
                need(fg, s, 4.5, wash=True)
            need('outline', s, 3.0)
        for k in ('primary', 'secondary', 'tertiary', 'error'):
            on = 'on' + k[0].upper() + k[1:]
            need(on, k, 4.5)
            need(on + 'Container', k + 'Container', 4.5)
        for n, v in names.items():
            if n.endswith('On' + theme):
                for s in surfaces:
                    pairs += 1
                    got = min(ratio(v, scheme[s]), ratio(v, over(v, 0.15, scheme[s])))
                    if got < 4.5:
                        problems.append(f'{where}: contrast: {n} on {theme} {s} is {got:.2f}:1, needs 4.5:1')
    for style, size in re.findall(r'(\w+) = TextStyle\(fontSize = (\d+(?:\.\d+)?)\.sp', code):
        least = 14 if style.startswith('body') else 12
        if float(size) < least:
            problems.append(f'{where}: small-text: {style} is {size} sp, needs {least}')
    return pairs


def check_layouts():
    ns = '{http://schemas.android.com/apk/res/android}'
    n = 0
    for x in [*root.glob('app/src/*/res/layout*/*.xml'), *root.glob('wear/src/*/res/layout*/*.xml')]:
        n += 1
        for node in ET.parse(x).iter():
            size = node.get(ns + 'textSize', '')
            v = re.fullmatch(r'([\d.]+)(\w+)', size)
            if v and (v[2] != 'sp' or float(v[1]) < 12):
                problems.append(f'{x.relative_to(root)}: small-text: {node.tag} text is {size}')
            if node.tag in ('ImageButton', 'ImageView') and node.get(ns + 'contentDescription') is None \
                    and node.get(ns + 'importantForAccessibility') != 'no':
                problems.append(f'{x.relative_to(root)}: icon-label: {node.tag} has no contentDescription')
    return n


files = 0
for base, wear in ((APP, False), (WEAR, True)):
    for path in sorted(base.rglob('*.kt')):
        code = path.read_text()
        if '@Composable' in code or 'android.widget.' in code:
            files += 1
            check_code(File(path), wear)
pairs = check_theme()
layouts = check_layouts()
if not files or not pairs:
    raise SystemExit('Found no screens or no theme to check')
print(f'Checked {files} screen files, {layouts} layouts and {pairs} theme color pairs.')
if problems:
    print('\n'.join(problems))
    raise SystemExit(f'{len(problems)} accessibility problem(s)')
print('No accessibility problems found.')
