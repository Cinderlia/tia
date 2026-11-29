from pathlib import Path

p = Path("src/tia/dom/rollback.py")
s = p.read_text()

inject_block = '''    if _permission_wall(notes):
        return FailureReport(
            stage="I2",
            agent="inject",
            reason="a login or permission wall blocked the page; relocate it with another account",
            detail=detail,
            request=request,
            response=response,
            error=error,
            verdict=verdict,
            tri_state=tri,
            needs="account",
        )'''

trigger_block = inject_block.replace('stage="I2"', 'stage="P1"').replace('agent="inject"', 'agent="trigger"').replace("relocate it with another account", "relocate the read page with another account")
direct_block = inject_block.replace('stage="I2"', 'stage="D2"').replace('agent="inject"', 'agent="direct"').replace("relocate it with another account", "relocate the page with another account")

# locate the second and third occurrences of the anchor line group and append
anchor = '''    request, response, error = _attempt_material(notes)
    tri = _tri_state(notes)
    detail = _feedback(notes)'''
parts = s.split(anchor)
print("anchor count", len(parts) - 1)
if len(parts) >= 3:
    # parts[1] inserts into classify_direct, parts[2] into classify_trigger (source order)
    parts[1] = parts[1]  # unchanged for now; handled below by explicit text
    s = anchor.join(parts)

# simpler: insert by function slices
def insert_after(func_name: str, block: str) -> None:
    global s
    start = s.index(f"def {func_name}(")
    idx = s.index(anchor, start)
    s = s[: idx + len(anchor)] + "\n" + block + s[idx + len(anchor) :]

if "stage=\"D2\"" not in s:
    insert_after("classify_direct", direct_block)
if "stage=\"P1\"\n            agent=\"trigger\"" not in s:
    insert_after("classify_trigger", trigger_block)
p.write_text(s)
print("patched")
