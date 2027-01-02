"""Local structure checks. Install tree-sitter, tree-sitter-swift and openstep-parser."""
from pathlib import Path
from xml.etree import ElementTree as ET
import json
import plistlib
import struct
import re
from openstep_parser import OpenStepDecoder
from tree_sitter import Language, Parser
import tree_sitter_swift

root = Path(__file__).resolve().parents[1] / "ios"
proj = root / "Vigil.xcodeproj"
with (proj / "project.pbxproj").open() as f:
    project = OpenStepDecoder.ParseFromFile(f)
objects = project["objects"]
assert objects[project["rootObject"]]["isa"] == "PBXProject"
scheme = ET.parse(proj / "xcshareddata/xcschemes/Vigil.xcscheme")
for entry in scheme.findall(".//BuildableReference"):
    assert objects[entry.get("BlueprintIdentifier")]["isa"] == "PBXNativeTarget"
for ref in re.findall(r"\b[A-F0-9]{24}\b", (proj / "project.pbxproj").read_text()):
    assert ref in objects, ref
parents = {child: group for group in objects.values() if group["isa"] == "PBXGroup"
           for child in group["children"]}
for identifier, item in objects.items():
    if item["isa"] == "PBXFileReference" and item["sourceTree"] != "BUILT_PRODUCTS_DIR":
        assert item["sourceTree"] in ("<group>", "SOURCE_ROOT"), item
        folder = parents[identifier].get("path", "") if item["sourceTree"] == "<group>" else ""
        assert (root / folder / item["path"]).exists(), item
parser = Parser(Language(tree_sitter_swift.language()))
for path in sorted(root.glob("*/*.swift")):
    assert not parser.parse(path.read_bytes()).root_node.has_error, path
    print("Syntax OK", path.name)
manifest = plistlib.loads((root / "Vigil/PrivacyInfo.xcprivacy").read_bytes())
assert manifest["NSPrivacyTracking"] is False
icons = root / "Vigil/Assets.xcassets/AppIcon.appiconset"
item = json.loads((icons / "Contents.json").read_text())["images"][0]
png = (icons / item["filename"]).read_bytes()
assert struct.unpack(">IIBB", png[16:26]) == (1024, 1024, 8, 2)
print("Project references, shared scheme, privacy plist and opaque app icon OK. Native Xcode build still required.")

app = (root / "Vigil/VigilApp.swift").read_text()
for page in ("privacy", "support"):
    assert f"https://shieldlark.holysteps.org/iphone/{page}.html" in app
    assert "mailto:vigil@getonthejob.com" in (root / f"Review/{page}.html").read_text()
print("iPhone review pages and local link targets OK. Check live URLs before distribution.")
