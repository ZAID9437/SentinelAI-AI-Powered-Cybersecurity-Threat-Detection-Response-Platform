import re

with open('backend/server.js', 'r', encoding='utf-8') as f:
    text = f.read()

routes = re.findall(r'app\.(get|post|put|delete|patch)\(\s*["\']([^"\'\?]+)', text)
for m, p in set(routes):
    print(f"{m.upper():6} {p}")
