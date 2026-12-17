"""Extract Mole's safe_clean rules into (section, glob, label) TSV, following its call graph."""
import re, sys, collections, pathlib
mole = pathlib.Path(sys.argv[1])
ENTRY = {
 "User essentials": ["clean_user_essentials", "clean_finder_metadata"],
 "App caches": ["clean_app_caches"],
 "Browsers": ["clean_browsers"],
 "Developer tools": ["clean_developer_tools"],
 "Apps & utilities": ["clean_user_gui_applications"],
 "Virtualization": ["clean_virtualization_tools"],
 "Application Support": ["clean_application_support_logs"],
}
func_re = re.compile(r'^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{')
rule_re = re.compile(r'(?:_user_safe_clean_process_guarded\s+\S+\s+"([^"]*)"\s+"[^"]*"|safe_clean(?:_guarded\s+[A-Za-z_]+)?)\s+([~$][^"|]*?)\s+"([^"]+)"')
calls, rules = collections.defaultdict(set), collections.defaultdict(list)
names = set()
files = list((mole / "lib" / "clean").glob("*.sh"))
texts = {f: f.read_text(errors="replace").replace("\\\n", " ") for f in files}
for text in texts.values():
    for line in text.splitlines():
        if m := func_re.match(line): names.add(m[1])
for text in texts.values():
    current = None
    for line in text.splitlines():
        if m := func_re.match(line):
            current = m[1]; continue
        if current is None or line.lstrip().startswith("#"): continue
        for word in re.findall(r'[A-Za-z_][A-Za-z0-9_]*', line):
            if word in names and word != current: calls[current].add(word)
        for m in rule_re.finditer(line):
            family, path, label = m[1] or "", m[2].strip(), m[3]
            if "$" in path.replace("$HOME", ""):   # dynamic paths need code, skip
                continue
            for one in re.split(r'(?<!\\)\s+', path):   # several paths in one call
                if one.startswith("~") or one.startswith("$HOME"):
                    rules[current].append((one.replace("$HOME", "~"), label, family))
seen = set()
for section, entries in ENTRY.items():
    stack, visited = list(entries), set()
    while stack:
        f = stack.pop()
        if f in visited: continue
        visited.add(f); stack += calls[f]
        for path, label, family in rules[f]:
            if path in seen: continue
            seen.add(path)
            print(f"{section}\t{path}\t{label}\t{family}")
