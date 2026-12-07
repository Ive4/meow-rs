
import json
import shutil
import sys
from pathlib import Path

fixture, probe = map(Path, sys.argv[1:])
if fixture.resolve() == probe.resolve():
    sys.exit("Use a separate directory for the probe application")
for directory in ("AppScope", "hvigor", "entry/src", "entry/libs"):
    shutil.copytree(fixture / directory, probe / directory, dirs_exist_ok=True)
for file in ("build-profile.json5", "oh-package.json5", "hvigorfile.ts",
             "entry/build-profile.json5", "entry/oh-package.json5", "entry/hvigorfile.ts"):
    shutil.copy2(fixture / file, probe / file)
app_path = probe / "AppScope/app.json5"
app = json.loads(app_path.read_text(encoding="utf-8"))
app["app"]["bundleName"] = "org.meowrs.tunprobe"
app_path.write_text(json.dumps(app, indent=2) + "\n", encoding="utf-8")
manifest_path = probe / "entry/src/main/module.json5"
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
manifest["module"].pop("extensionAbilities")
manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
label = probe / "AppScope/resources/base/element/string.json"
label.write_text('{"string":[{"name":"app_name","value":"Meow TUN probe"}]}\n',
                 encoding="utf-8")
page_path = probe / "entry/src/main/ets/pages/Index.ets"
page = page_path.read_text(encoding="utf-8")
page = "\n".join(line for line in page.splitlines()
                 if "Button('Start VPN')" not in line and "Button('Stop VPN')" not in line)
page_path.write_text(page + "\n", encoding="utf-8")
